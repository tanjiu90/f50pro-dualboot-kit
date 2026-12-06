"""Inspect a verified F50 Pro BROM backup without storing raw PII/secrets."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path
from typing import Any

from common import (
    REPO_ROOT,
    TRUSTOS_AVB_SIG_OFFSET,
    TRUSTOS_AVB_SIG_ORIG,
    TRUSTOS_PATCH_OPCODE,
    align_up,
    build_backup_identity_record,
    decompress_lz4_legacy,
    file_has_nonzero_bytes,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    parse_dhtb_header,
    parse_newc_cpio,
    parse_simghdr,
    sha256_bytes,
    write_json,
)


def _extract_ramdisk_bytes(image: bytes) -> bytes:
    page = 4096
    k_sz = struct.unpack_from("<I", image, 8)[0]
    r_sz = struct.unpack_from("<I", image, 12)[0]
    r_off = page + align_up(k_sz, page)
    return image[r_off : r_off + r_sz]


def _is_arm64_prologue(insn: int) -> bool:
    return (insn & 0xFFC07FFF) == 0xA9807BFD or (insn & 0xFFC003FF) == 0xD10003FF


def _locate_arm64_dis_avb_hits(trustos_bytes: bytes, payload_sz: int) -> list[int]:
    """Exhaustive ARM64 dis_avb xref + epilogue scanner collecting every candidate hit across all matching regions."""
    dhtb = 0x200
    end = min(len(trustos_bytes), dhtb + payload_sz)
    mem = trustos_bytes[:end]

    def _find_all(needle: bytes) -> list[int]:
        found: list[int] = []
        pos = dhtb
        while True:
            idx = mem.find(needle, pos)
            if idx < 0:
                break
            found.append(idx)
            pos = idx + 1
        return found

    markers = sorted(set(_find_all(b"### enter avb_slot_verify. ###")) | set(_find_all(b"enter avb_slot_verify")))
    if not markers:
        return []
    targets = {m - dhtb for m in markers}

    page = [0] * 32
    valid = [False] * 32
    refs: list[int] = []
    for i in range(dhtb, len(mem) - 4, 4):
        insn = struct.unpack_from("<I", mem, i)[0]
        if (insn & 0x9F000000) == 0x90000000:
            rd = insn & 31
            imm = (((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page[rd] = (((i - dhtb) & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
            valid[rd] = True
        elif (insn & 0xFF800000) == 0x91000000:
            rn = (insn >> 5) & 31
            imm12 = (insn >> 10) & 0xFFF
            if insn & (1 << 22):
                imm12 <<= 12
            if valid[rn] and (page[rn] + imm12) in targets:
                refs.append(i)
    if not refs:
        return []

    seen_ranges: set[tuple[int, int]] = set()
    hits: set[int] = set()
    for ref in refs:
        lo = dhtb
        for i in range(ref, dhtb, -4):
            if struct.unpack_from("<I", mem, i - 4)[0] == 0xD65F03C0:
                lo = i
                break
        scan_lo = lo
        for i in range(lo, ref, 4):
            if _is_arm64_prologue(struct.unpack_from("<I", mem, i)[0]):
                scan_lo = i
                break
        scan_hi = len(mem)
        seen_ret = False
        for i in range(scan_lo + 4, len(mem) - 4, 4):
            insn = struct.unpack_from("<I", mem, i)[0]
            if insn == 0xD65F03C0:
                seen_ret = True
            elif seen_ret and _is_arm64_prologue(insn):
                scan_hi = i
                break
        if (scan_lo, scan_hi) in seen_ranges:
            continue
        seen_ranges.add((scan_lo, scan_hi))

        start_pos = 0
        for i in range(scan_lo, scan_hi - 32 + 1, 4):
            cur = struct.unpack_from("<I", mem, i)[0]
            if cur == 0xD65F03C0 or (cur & 0xFF00FFFF) == 0xA8007BFD:
                start_pos = 0
            elif (cur & 0xFF00FFFF) == 0xA9007BFD:
                start_pos = i
            elif start_pos:
                ldp = 0
                for m in range(0, 20, 4):
                    if mem[i + m + 3] == 0xA9:
                        ldp += 1
                    else:
                        break
                if ldp == 5 and any(struct.unpack_from("<I", mem, i + m)[0] == 0xD65F03C0 for m in range(24, 32, 4)):
                    if (
                        i >= dhtb + 8
                        and (struct.unpack_from("<H", mem, i - 4)[0] == 0x03E0 or mem[i - 4 : i] == TRUSTOS_PATCH_OPCODE)
                        and mem[i - 7] == 0x03
                    ):
                        c1 = sum(1 for m in range(start_pos, i, 4) if (struct.unpack_from("<I", mem, m)[0] >> 16) == 0x9400)
                        c2 = sum(1 for m in range(start_pos, i, 4) if (struct.unpack_from("<I", mem, m)[0] >> 16) == 0xB400)
                        if c1 and c2 and (c1 + c2 > 2):
                            hits.add((i - 4) - dhtb)
    return sorted(hits)


def _locate_arm64_dis_avb(trustos_bytes: bytes, payload_sz: int) -> int | None:
    hits = _locate_arm64_dis_avb_hits(trustos_bytes, payload_sz)
    if len(hits) > 1:
        raise ValueError(f"Expected unique arm64_dis_avb offset in trustos payload, found {len(hits)}: {[hex(h) for h in hits]}")
    return hits[0] if hits else None


def locate_trustos_patch_offset(trustos_bytes: bytes) -> dict[str, Any]:
    """Locate the unique AVB check instruction offset inside stock or already-SML-wrapped trustos."""
    dhtb = parse_dhtb_header(trustos_bytes)
    simg = parse_simghdr(trustos_bytes, trailer_offset=dhtb["trailer_offset"])
    already_sml_wrapped = simg["pay_off"] > 0x200 and simg["data_sz"] < dhtb["payload_sz"]
    tos_scan_sz = (simg["pay_off"] - 0x200) if already_sml_wrapped else simg["data_sz"]
    payload = trustos_bytes[0x200 : 0x200 + tos_scan_sz]
    arm_off = _locate_arm64_dis_avb(trustos_bytes, tos_scan_sz)
    if arm_off is not None:
        return {
            "patch_code_offset": arm_off,
            "patch_code_hex": hex(arm_off),
            "payload_size": tos_scan_sz,
            "method": "arm64_dis_avb",
            "already_patched": payload[arm_off : arm_off + 4] == TRUSTOS_PATCH_OPCODE,
            "already_sml_wrapped": already_sml_wrapped,
        }
    patched_sig = (
        TRUSTOS_AVB_SIG_ORIG[:TRUSTOS_AVB_SIG_OFFSET]
        + TRUSTOS_PATCH_OPCODE
        + TRUSTOS_AVB_SIG_ORIG[TRUSTOS_AVB_SIG_OFFSET + 4 :]
    )
    hits: list[int] = []
    for sig in (TRUSTOS_AVB_SIG_ORIG, patched_sig):
        start = 0
        while True:
            idx = payload.find(sig, start)
            if idx < 0:
                break
            off = idx + TRUSTOS_AVB_SIG_OFFSET
            if off not in hits:
                hits.append(off)
            start = idx + 1
    if len(hits) != 1:
        raise ValueError(f"Expected exactly 1 trustos AVB signature match, found {len(hits)}: {hits}")
    return {
        "patch_code_offset": hits[0],
        "patch_code_hex": hex(hits[0]),
        "payload_size": tos_scan_sz,
        "method": "context_signature",
        "already_patched": payload[hits[0] : hits[0] + 4] == TRUSTOS_PATCH_OPCODE,
        "already_sml_wrapped": already_sml_wrapped,
    }


def inspect_vendor_boot(vb_bytes: bytes) -> dict[str, Any]:
    """Extract DTB digest, dtbo_idx, and hardware string from stock vendor_boot_a."""
    if not vb_bytes.startswith(b"VNDRBOOT"):
        raise ValueError("Missing VNDRBOOT header")
    hdr_ver, page, _ka, _ra, v_ram_sz = struct.unpack_from("<5I", vb_bytes, 8)
    hdr_sz, dtb_sz, _dtb_addr = struct.unpack_from("<IIQ", vb_bytes, 2096)
    tbl_sz, _n, _es, bc_sz = struct.unpack_from("<4I", vb_bytes, 2112)
    off_ram = align_up(hdr_sz, page)
    off_dtb = off_ram + align_up(v_ram_sz, page)
    off_bc = off_dtb + align_up(dtb_sz, page) + align_up(tbl_sz, page)
    dtb = vb_bytes[off_dtb : off_dtb + dtb_sz]
    bc = vb_bytes[off_bc : off_bc + bc_sz].rstrip(b"\x00\n").decode("utf-8", "replace")
    return {
        "header_version": hdr_ver,
        "dtb_size": dtb_sz,
        "dtb_sha256": sha256_bytes(dtb),
        "bootconfig": [ln for ln in bc.splitlines() if ln.strip()],
    }


def inspect_init_boot(ib_bytes: bytes) -> dict[str, Any]:
    """Read Android build properties and AVB metadata from init_boot_a."""
    cpio_raw = decompress_lz4_legacy(_extract_ramdisk_bytes(ib_bytes))
    entries = parse_newc_cpio(cpio_raw)
    props: dict[str, str] = {}
    for entry in entries:
        if entry["name"] == "system/etc/ramdisk/build.prop":
            for line in entry["data"].decode("utf-8", "replace").splitlines():
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()
    footer = parse_avb_footer(ib_bytes)
    already_magisk = any(entry.get("name") == ".backup/init.xz" for entry in entries)
    return {
        "entry_count": len(entries),
        "avb_offset": footer["vbmeta_offset"],
        "avb_size": footer["vbmeta_size"],
        "model": props.get("ro.product.bootimage.model"),
        "sdk": props.get("ro.bootimage.build.version.sdk"),
        "fingerprint": props.get("ro.bootimage.build.fingerprint"),
        "incremental": props.get("ro.bootimage.build.version.incremental"),
        "already_magisk": already_magisk,
    }


def inspect_boot_banner(boot_bytes: bytes) -> dict[str, Any]:
    """Identify stock Android GKI kernel banner from boot_a."""
    k_sz = struct.unpack_from("<I", boot_bytes, 8)[0]
    m = re.search(rb"Linux version [^\x00\n]{10,160}", boot_bytes[4096 : 4096 + k_sz])
    return {
        "kernel_size": k_sz,
        "kernel_banner": m.group(0).decode("ascii", "replace") if m else None,
        "avb": parse_avb_footer(boot_bytes),
    }


_file_has_nonzero_bytes = file_has_nonzero_bytes

LP_GEOMETRY_MAGIC = 0x616C4467
LP_HEADER_MAGIC = 0x414C5030
LP_GEOMETRY_OFFSETS = (4096, 8192)
LP_GEOMETRY_SIZE = 52
LP_PRIMARY_METADATA_OFFSET = 12288
LP_MIN_SUPER_BYTES = 16384
LP_MAX_METADATA_BYTES = 16 << 20
LP_PARTITION_ENTRY_SIZE = 52
LP_EXTENT_ENTRY_SIZE = 24
LP_TARGET_TYPE_LINEAR = 0
_LP_ZERO_SHA256 = b"\x00" * 32


def _lp_geometry_valid(raw_geo: bytes) -> tuple[int, int, int] | None:
    if len(raw_geo) != LP_GEOMETRY_SIZE:
        return None
    magic, struct_size = struct.unpack_from("<II", raw_geo, 0)
    if magic != LP_GEOMETRY_MAGIC or struct_size != LP_GEOMETRY_SIZE:
        return None
    if raw_geo[8:40] != _LP_ZERO_SHA256:
        buf = bytearray(raw_geo)
        buf[8:40] = _LP_ZERO_SHA256
        if hashlib.sha256(bytes(buf)).digest() != raw_geo[8:40]:
            return None
    metadata_max_size, metadata_slot_count, logical_block_size = struct.unpack_from("<III", raw_geo, 40)
    if not (128 <= metadata_max_size <= LP_MAX_METADATA_BYTES) or metadata_slot_count < 1 or logical_block_size == 0:
        return None
    return metadata_max_size, metadata_slot_count, logical_block_size


def _read_lp_metadata_copy(fh: Any, file_size: int, offset: int, metadata_max_size: int) -> dict[str, Any] | None:
    if offset < 0 or offset + metadata_max_size > file_size:
        return None
    fh.seek(offset)
    meta = fh.read(metadata_max_size)
    if len(meta) != metadata_max_size or struct.unpack_from("<I", meta, 0)[0] != LP_HEADER_MAGIC:
        return None
    header_size = struct.unpack_from("<I", meta, 8)[0]
    tables_size = struct.unpack_from("<I", meta, 44)[0]
    if header_size < 104 or header_size + tables_size > len(meta):
        return None
    if meta[12:44] != _LP_ZERO_SHA256:
        hz = bytearray(meta[:header_size])
        hz[12:44] = _LP_ZERO_SHA256
        if hashlib.sha256(bytes(hz)).digest() != meta[12:44]:
            return None
    tables = meta[header_size : header_size + tables_size]
    if meta[48:80] != _LP_ZERO_SHA256 and hashlib.sha256(tables).digest() != meta[48:80]:
        return None
    p_off, p_num, p_esz = struct.unpack_from("<III", meta, 80)
    e_off, e_num, e_esz = struct.unpack_from("<III", meta, 92)
    if p_esz < LP_PARTITION_ENTRY_SIZE or e_esz < LP_EXTENT_ENTRY_SIZE:
        return None
    if p_off + p_num * p_esz > len(tables) or e_off + e_num * e_esz > len(tables):
        return None

    extents: list[tuple[int, int, int, int]] = []
    for i in range(e_num):
        num_sectors, target_type, target_data, target_source = struct.unpack_from("<QIQI", tables, e_off + i * e_esz)
        extents.append((num_sectors, target_type, target_data, target_source))

    per_slot: dict[str, dict[str, int]] = {"a": {}, "b": {}}
    spans: dict[str, list[tuple[int, int, int]]] = {"a": [], "b": []}
    for i in range(p_num):
        ent = p_off + i * p_esz
        name = tables[ent : ent + 36].split(b"\x00", 1)[0].decode("ascii", "replace")
        first_extent, num_extents = struct.unpack_from("<II", tables, ent + 40)
        if first_extent + num_extents > e_num:
            return None
        if len(name) < 3 or name[-2:] not in ("_a", "_b"):
            continue
        slot = name[-1]
        base = name[:-2]
        nbytes = 0
        for num_sectors, target_type, target_data, target_source in extents[first_extent : first_extent + num_extents]:
            if target_type == LP_TARGET_TYPE_LINEAR and num_sectors > 0:
                nbytes += num_sectors * 512
                spans[slot].append((target_source, target_data, target_data + num_sectors))
        per_slot[slot][base] = per_slot[slot].get(base, 0) + nbytes
    return {"per_slot": per_slot, "spans": spans}


def _is_region_all_zero(fh: Any, file_size: int, offset: int, size: int) -> bool:
    if offset < 0 or offset + size > file_size:
        return False
    fh.seek(offset)
    buf = fh.read(size)
    return len(buf) == size and buf == b"\x00" * size


def _spans_overlap(spans_a: list[tuple[int, int, int]], spans_b: list[tuple[int, int, int]]) -> bool:
    if not spans_a or not spans_b:
        return False
    by_src_a: dict[int, list[tuple[int, int]]] = {}
    by_src_b: dict[int, list[tuple[int, int]]] = {}
    for src, start, end in spans_a:
        by_src_a.setdefault(src, []).append((start, end))
    for src, start, end in spans_b:
        if src in by_src_a:
            by_src_b.setdefault(src, []).append((start, end))
    for src, raw_b in by_src_b.items():
        list_a = sorted(by_src_a[src])
        list_b = sorted(raw_b)
        ia = ib = 0
        while ia < len(list_a) and ib < len(list_b):
            sa, ea = list_a[ia]
            sb, eb = list_b[ib]
            if sa < eb and sb < ea:
                return True
            if ea <= eb:
                ia += 1
            else:
                ib += 1
    return False


def inspect_super_slots(super_path: Path) -> dict[str, Any]:
    """Parse Android liblp super metadata per-slot (slot 0 -> _a, slot 1 -> _b, with backup fallback) and report bytes.

    Factory units that never took an OTA only populate *_a; post-OTA Virtual A/B units on _b populate *_b in
    metadata slot 1 while metadata slot 0 retains the pre-OTA _a table. Missing, undersized, or non-liblp files
    degrade safely to lp_parsed=False.
    """
    present = super_path.is_file()
    unparsed: dict[str, Any] = {"present": present, "lp_parsed": False, "slots": {}, "bootable_slots": []}
    if not present:
        return unparsed
    try:
        file_size = super_path.stat().st_size
        if file_size < LP_MIN_SUPER_BYTES:
            return unparsed
        with super_path.open("rb") as fh:
            geo: tuple[int, int, int] | None = None
            for geo_off in LP_GEOMETRY_OFFSETS:
                fh.seek(geo_off)
                geo = _lp_geometry_valid(fh.read(LP_GEOMETRY_SIZE))
                if geo is not None:
                    break
            if geo is None:
                return unparsed
            metadata_max_size, metadata_slot_count, _logical_block_size = geo

            def _read_slot(slot_idx: int) -> tuple[dict[str, Any] | None, str]:
                if slot_idx >= metadata_slot_count:
                    return None, "none"
                primary_off = LP_PRIMARY_METADATA_OFFSET + slot_idx * metadata_max_size
                parsed = _read_lp_metadata_copy(fh, file_size, primary_off, metadata_max_size)
                if parsed is not None:
                    return parsed, f"primary:{slot_idx}"
                backup_off = LP_PRIMARY_METADATA_OFFSET + (metadata_slot_count + slot_idx) * metadata_max_size
                parsed_bak = _read_lp_metadata_copy(fh, file_size, backup_off, metadata_max_size)
                if parsed_bak is not None:
                    return parsed_bak, f"backup:{slot_idx}"
                return None, "none"

            m0, src_a = _read_slot(0)
            m1, src_b = _read_slot(1)
            if m0 is None and m1 is None:
                return unparsed

            if m0 is not None:
                parts_a = m0["per_slot"]["a"]
                spans_a = m0["spans"]["a"]
            else:
                parts_a = {}
                spans_a = []
                src_a = "none"

            if m1 is not None:
                parts_b = m1["per_slot"]["b"]
                spans_b = m1["spans"]["b"]
            elif m0 is not None:
                p1_off = LP_PRIMARY_METADATA_OFFSET + metadata_max_size
                b1_off = LP_PRIMARY_METADATA_OFFSET + (metadata_slot_count + 1) * metadata_max_size
                allow_fallback = metadata_slot_count == 1 or (
                    _is_region_all_zero(fh, file_size, p1_off, metadata_max_size)
                    and (b1_off + metadata_max_size > file_size or _is_region_all_zero(fh, file_size, b1_off, metadata_max_size))
                )
                if allow_fallback:
                    parts_b = m0["per_slot"]["b"]
                    spans_b = m0["spans"]["b"]
                    src_b = "fallback:0"
                else:
                    parts_b = {}
                    spans_b = []
                    src_b = "none"
            else:
                parts_b = {}
                spans_b = []
                src_b = "none"
    except (OSError, struct.error):
        return unparsed

    per_slot_resolved = {"a": parts_a, "b": parts_b}
    slots: dict[str, Any] = {}
    for slot in ("a", "b"):
        parts = per_slot_resolved[slot]
        system_bytes = int(parts.get("system", 0))
        vendor_bytes = int(parts.get("vendor", 0))
        slots[slot] = {
            "partitions": {f"{base}_{slot}": nbytes for base, nbytes in sorted(parts.items())},
            "system_bytes": system_bytes,
            "vendor_bytes": vendor_bytes,
            "total_bytes": int(sum(parts.values())),
            "bootable": bool(system_bytes > 0 and vendor_bytes > 0),
        }
    return {
        "present": True,
        "lp_parsed": True,
        "slots": slots,
        "bootable_slots": [s for s in ("a", "b") if slots[s]["bootable"]],
        "slots_overlap": _spans_overlap(spans_a, spans_b),
        "metadata_slot_sources": {"a": src_a, "b": src_b},
    }


def _probe_slot_os(backup_dir: Path, slot: str) -> dict[str, Any]:
    """Probe one physical slot (_a or _b) to determine whether it holds Android or OpenWrt."""
    info: dict[str, Any] = {
        "slot": slot,
        "boot_info": None,
        "vb_info": None,
        "ib_info": None,
        "ib_ok": False,
        "is_openwrt_kernel": False,
        "is_valid_android": False,
    }
    boot_p = backup_dir / f"boot_{slot}"
    vb_p = backup_dir / f"vendor_boot_{slot}"
    ib_p = backup_dir / f"init_boot_{slot}"
    if boot_p.is_file():
        try:
            boot_info = inspect_boot_banner(boot_p.read_bytes())
            info["boot_info"] = boot_info
            banner_low = str(boot_info.get("kernel_banner") or "").lower()
            info["is_openwrt_kernel"] = ("u30pro" in banner_low) or ("openwrt" in banner_low)
        except Exception:
            pass
    if vb_p.is_file():
        try:
            info["vb_info"] = inspect_vendor_boot(vb_p.read_bytes())
        except Exception:
            pass
    if ib_p.is_file():
        try:
            info["ib_info"] = inspect_init_boot(ib_p.read_bytes())
            info["ib_ok"] = True
        except Exception:
            pass

    b_ok = info["boot_info"] is not None
    v_ok = info["vb_info"] is not None
    i_ok = info["ib_ok"]
    if b_ok and v_ok and i_ok and not info["is_openwrt_kernel"]:
        vb_bc = info["vb_info"].get("bootconfig") or []
        ib_model = (info["ib_info"] or {}).get("model")
        if any("ums9632" in item for item in vb_bc) and ib_model == "MU3356":
            info["is_valid_android"] = True
    return info


def inspect_backup_dir(
    backup_dir: Path,
    out_path: Path | None = None,
    *,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit a BROM backup directory across arbitrary A/B and non-fresh states and confirm MU3356 compatibility."""
    misc_info = parse_boot_control((backup_dir / "misc").read_bytes())
    raw_suffix = str(misc_info.get("suffix") or "")
    if raw_suffix not in ("_a", "_b"):
        raise ValueError(f"Unsupported active slot suffix in misc+2048 BCAB: {raw_suffix!r}; expected '_a' or '_b'")

    slot_probes = {s: _probe_slot_os(backup_dir, s) for s in ("a", "b")}
    android_candidates = [s for s in ("a", "b") if slot_probes[s]["is_valid_android"]]
    if len(android_candidates) == 1:
        android_slot = android_candidates[0]
    else:
        android_slot = "a" if raw_suffix == "_a" else "b"
    openwrt_slot = opposite_slot(android_slot)
    opp_probe = slot_probes[openwrt_slot]

    boot_part = f"boot_{android_slot}"
    vb_part = f"vendor_boot_{android_slot}"
    ib_part = f"init_boot_{android_slot}"
    tos_part = f"trustos_{android_slot}"

    boot_info = slot_probes[android_slot]["boot_info"] or inspect_boot_banner((backup_dir / boot_part).read_bytes())
    vb_info = slot_probes[android_slot]["vb_info"] or inspect_vendor_boot((backup_dir / vb_part).read_bytes())
    ib_info = slot_probes[android_slot]["ib_info"] or inspect_init_boot((backup_dir / ib_part).read_bytes())
    tos_info = locate_trustos_patch_offset((backup_dir / tos_part).read_bytes())

    hw_ok = any("ums9632" in item for item in vb_info["bootconfig"]) and ib_info["model"] == "MU3356"
    if not hw_ok:
        raise ValueError(f"Unsupported device: model={ib_info['model']}, bootconfig={vb_info['bootconfig']}")

    fulldump_sz = (backup_dir / "fulldumpdb").stat().st_size
    empty_opp = {
        p: not _file_has_nonzero_bytes(backup_dir / p)
        for p in (f"boot_{openwrt_slot}", f"vendor_boot_{openwrt_slot}", f"init_boot_{openwrt_slot}")
        if (backup_dir / p).is_file()
    }
    opp_coproc_populated = {
        f"{base}_{openwrt_slot}": _file_has_nonzero_bytes(backup_dir / f"{base}_{openwrt_slot}")
        for base in ("l_agdsp", "pm_sys", "ch_sys", "nr_modem", "nr_phy", "nr_phy_npi", "nr_deltanv")
        if (backup_dir / f"{base}_{openwrt_slot}").is_file()
    }
    firmware_build = {
        "android_slot": android_slot,
        "openwrt_slot": openwrt_slot,
        "model": ib_info.get("model"),
        "sdk": ib_info.get("sdk"),
        "fingerprint": ib_info.get("fingerprint"),
        "incremental": ib_info.get("incremental"),
        "dtb_sha256": vb_info.get("dtb_sha256"),
        "patch_code_offset": tos_info.get("patch_code_offset"),
    }
    identity = build_backup_identity_record(
        backup_dir,
        board_id=board_id,
        usb_topology=usb_topology,
        firmware_build=firmware_build,
        android_slot=android_slot,
    )

    ow_present = bool(opp_probe.get("is_openwrt_kernel"))
    super_slots = inspect_super_slots(backup_dir / "super")
    report = {
        "device_family": "ZTE F50 Pro (MU3356 / UMS9632)",
        "supported": True,
        "android_slot": android_slot,
        "openwrt_slot": openwrt_slot,
        "active_slot_from_misc": raw_suffix,
        "non_fresh_state": {
            "openwrt_already_present": ow_present,
            "openwrt_active_in_misc": bool(raw_suffix == f"_{openwrt_slot}" and ow_present),
            "unexpected_opposite_slot_active": bool(raw_suffix == f"_{openwrt_slot}" and not ow_present),
            "trustos_already_patched": bool(tos_info.get("already_patched")),
            "trustos_already_sml_wrapped": bool(tos_info.get("already_sml_wrapped")),
            "init_boot_already_magisk": bool(ib_info.get("already_magisk")),
            "super_bootable_slots": list(super_slots.get("bootable_slots") or []),
            "android_super_slot_empty": bool(
                super_slots.get("lp_parsed")
                and not (super_slots.get("slots") or {}).get(android_slot, {}).get("bootable")
            ),
        },
        "super_slots": super_slots,
        "device_identity": identity,
        "boot_active": boot_info,
        "vendor_boot_active": vb_info,
        "init_boot_active": ib_info,
        "trustos_active": tos_info,
        boot_part: boot_info,
        vb_part: vb_info,
        ib_part: ib_info,
        tos_part: tos_info,
        "misc": misc_info,
        "fulldumpdb_bytes": fulldump_sz,
        "slot_opposite_initially_empty": empty_opp,
        "slot_opposite_coprocessor_populated": opp_coproc_populated,
        "firmware_support_note": (
            f"Detected MU3356 firmware build incremental={ib_info.get('incremental') or 'UNKNOWN'} on active slot _{android_slot}. "
            "B15 (board_id=1) & B28 (board_id=6) are live-hardware verified; B16 and other MU3356 variants are currently "
            "backup and dry-run verified only (always run read-only backup + dry-run plan review before flashing)."
        ),
        "variant_notes": {
            "board_id=6 (插卡版, e.g. B28 — 实机已验证)": "Supports physical Nano-SIM + eSIM mux; OpenWrt patches f50pro-card.sh cleanly.",
            "board_id=1 (内置双 eSIM 版, e.g. B15 — 实机已验证)": "Built-in dual eSIM layout (is_support_psim=0); supported natively in f50pro-card.sh.",
            "board_id=0,2,3,4,5 (其他 MU3356 变体 / B16 — 仅备份与干跑兼容)": "Derived dynamically per unit; requires live verification on target board_id before flashing.",
        },
    }
    if android_slot == "a":
        report["slot_b_initially_empty"] = empty_opp
    if out_path is not None:
        write_json(out_path, report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    bdir = args.backup_dir if args.backup_dir.is_absolute() else (REPO_ROOT / args.backup_dir)
    out = (args.out if args.out.is_absolute() else (REPO_ROOT / args.out)) if args.out else None
    print(json.dumps(inspect_backup_dir(bdir, out), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
