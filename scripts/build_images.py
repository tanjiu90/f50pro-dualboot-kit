"""Pure-Python offline builder for all 3 F50 Pro flashing profiles (no WSL required)."""
from __future__ import annotations

import argparse
import base64
import hashlib
import secrets
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any

from common import (
    ASSETS_DIR,
    BSP_SYNC_PAIRS_F50PRO,
    DEFAULT_TOOLS_DIR,
    F50PRO_VENDOR_BOOT_EXTRA_ARGS,
    FORBIDDEN_PARTITIONS,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_BROM_OPS,
    PROFILES,
    REPO_ROOT,
    TRUSTOS_ORIG_OPCODE,
    TRUSTOS_PATCH_OPCODE,
    allowed_brom_ops_for_slots,
    bsp_sync_pairs,
    build_slot_bcab_block,
    build_trial_bcab,
    decompress_lz4_legacy,
    dhtb_data_size,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    parse_dhtb_header,
    parse_newc_cpio,
    parse_simghdr,
    read_json,
    repack_boot_v4_with_avb,
    repack_vendor_boot_v4,
    sha256_bytes,
    sha256_file,
    write_json,
    xz_compress_crc32,
)
from inspect_backup import inspect_backup_dir

MAGISK_ENV_SOURCES = {
    "magisk": ("lib/arm64-v8a/libmagisk.so", "0755"),
    "magisk32": ("lib/armeabi-v7a/libmagisk.so", "0755"),
    "busybox": ("lib/arm64-v8a/libbusybox.so", "0755"),
    "magiskboot": ("lib/arm64-v8a/libmagiskboot.so", "0755"),
    "magiskinit": ("lib/arm64-v8a/libmagiskinit.so", "0755"),
    "magiskpolicy": ("lib/arm64-v8a/libmagiskpolicy.so", "0755"),
    "init-ld": ("lib/arm64-v8a/libinit-ld.so", "0755"),
    "stub.apk": ("assets/stub.apk", "0644"),
    "util_functions.sh": ("assets/util_functions.sh", "0755"),
    "boot_patch.sh": ("assets/boot_patch.sh", "0755"),
}


def validate_adb_pubkey(pub_path: Path) -> tuple[str, str]:
    """Validate RSA-2048 ADB public key line and return (line, sha256)."""
    line = pub_path.read_text(encoding="utf-8").strip()
    if "\n" in line or not line:
        raise ValueError(f"Expected single-line ADB public key: {pub_path}")
    decoded = base64.b64decode(line.split()[0], validate=True)
    if len(decoded) != 524 or struct.unpack_from("<I", decoded)[0] != 64:
        raise ValueError("Invalid RSA-2048 ADB public key binary structure")
    return line, sha256_bytes(decoded)


def derive_own_trustos_noavb(
    sml_bytes: bytes,
    tos_bytes: bytes,
    patch_code_offset: int,
    *,
    pad_to_size: int | None = None,
) -> bytes:
    """Wrap this device's patched trustos code with its own trimmed signed sml header/trailer."""
    sml_trim = sml_bytes[: dhtb_data_size(sml_bytes)]
    tos_trim = tos_bytes[: dhtb_data_size(tos_bytes)]
    sml_dhtb = parse_dhtb_header(sml_trim)
    parse_simghdr(sml_trim, trailer_offset=sml_dhtb["trailer_offset"])
    tos_dhtb = parse_dhtb_header(tos_trim)
    parse_simghdr(tos_trim, trailer_offset=tos_dhtb["trailer_offset"])

    tos_pay_sz = tos_dhtb["payload_sz"]
    tos_code = bytearray(tos_trim[0x200 : 0x200 + tos_pay_sz])
    if tos_code[patch_code_offset : patch_code_offset + 4] != TRUSTOS_ORIG_OPCODE:
        raise ValueError(f"Unexpected instruction at 0x{patch_code_offset:x}")
    tos_code[patch_code_offset : patch_code_offset + 4] = TRUSTOS_PATCH_OPCODE

    hdr = bytearray(sml_trim[:0x200])
    old_img_sz = struct.unpack_from("<I", hdr, 0x30)[0]
    struct.pack_into("<I", hdr, 0x30, old_img_sz + tos_pay_sz)

    sml_rest = bytearray(sml_trim[0x200:])
    tr_rel = sml_dhtb["trailer_offset"] - 0x200
    for field_off in (0x18, 0x28):
        val = struct.unpack_from("<Q", sml_rest, tr_rel + field_off)[0]
        struct.pack_into("<Q", sml_rest, tr_rel + field_off, val + tos_pay_sz)

    wrapped = bytes(hdr) + bytes(tos_code) + bytes(sml_rest)
    if pad_to_size is not None:
        if len(wrapped) > pad_to_size:
            raise ValueError(f"Derived trustos ({len(wrapped)} B) exceeds partition capacity ({pad_to_size} B)")
        wrapped = wrapped.ljust(pad_to_size, b"\x00")
    return wrapped


def _render_template(path: Path, replacements: dict[str, str]) -> bytes:
    text = path.read_text(encoding="utf-8")
    for k, v in replacements.items():
        text = text.replace(k, v)
    return text.replace("\r\n", "\n").encode("utf-8")


def retarget_openwrt_initramfs_for_slots(
    ramdisk_lz4: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
    stock_android_bcab: bytes | None = None,
) -> bytes:
    """Retarget OpenWrt initramfs slot metadata when installing OpenWrt into slot _a (post-OTA Android on _b).

    When android_slot=='a' and openwrt_slot=='b', returns the upstream initramfs bytes unmodified.
    When android_slot=='b' and openwrt_slot=='a', updates `/etc/mu300-android-slot` to 'b' and injects
    `/etc/misc-bc-slot-b.bin` and `/etc/misc-bc-slot-a-trial.bin` so initramfs rescue/first-boot restore
    and `/opt/mu300/bin/mu300-next-boot` operate symmetrically on Android=_b / OpenWrt=_a.
    """
    if android_slot not in ("a", "b") or openwrt_slot != opposite_slot(android_slot):
        raise ValueError(f"Invalid slot pair for initramfs retargeting: android={android_slot!r}, openwrt={openwrt_slot!r}")
    if android_slot == "a" and openwrt_slot == "b":
        return ramdisk_lz4

    raw_cpio = decompress_lz4_legacy(ramdisk_lz4)
    entries = parse_newc_cpio(raw_cpio)
    by_name = {e["name"]: dict(e) for e in entries}
    if "etc/mu300-android-slot" not in by_name:
        raise ValueError("Upstream OpenWrt initramfs missing etc/mu300-android-slot; cannot safely retarget for slot _a")

    android_bcab: bytes | None = None
    if stock_android_bcab is not None and len(stock_android_bcab) == 32:
        try:
            parsed_stock = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_android_bcab)
            if parsed_stock.get("suffix") == "_b" and (parsed_stock.get("slots", {}).get("b") or {}).get("successful"):
                android_bcab = stock_android_bcab
        except Exception:
            android_bcab = None
    if android_bcab is None:
        android_bcab = build_slot_bcab_block("b", trial=False)
    # Derive slot _a trial block directly from the device's stock Android _b BCAB so header/verity/reserved bytes stay aligned.
    linux_trial_bcab = build_trial_bcab(android_bcab, "a", tries=2)

    by_name["etc/mu300-android-slot"]["data"] = b"b\n"
    by_name["etc/misc-bc-slot-b.bin"] = {"name": "etc/misc-bc-slot-b.bin", "mode": 0o100644, "data": android_bcab}
    by_name["etc/misc-bc-slot-a-trial.bin"] = {"name": "etc/misc-bc-slot-a-trial.bin", "mode": 0o100644, "data": linux_trial_bcab}

    reordered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for orig in entries:
        nm = orig["name"]
        reordered.append(by_name[nm])
        seen.add(nm)
    for extra in ("etc/misc-bc-slot-b.bin", "etc/misc-bc-slot-a-trial.bin"):
        if extra not in seen:
            reordered.append(by_name[extra])

    rebuilt = encode_lz4_legacy_stored(encode_newc_cpio(reordered))
    # Roundtrip verify critical slot entries
    chk = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(rebuilt))}
    if chk.get("etc/mu300-android-slot") != b"b\n":
        raise RuntimeError("Initramfs retarget verification failed: etc/mu300-android-slot != 'b'")
    if parse_boot_control(b"\x00" * MISC_BC_OFFSET + chk["etc/misc-bc-slot-b.bin"])["suffix"] != "_b":
        raise RuntimeError("Initramfs retarget verification failed: etc/misc-bc-slot-b.bin suffix != '_b'")
    if parse_boot_control(b"\x00" * MISC_BC_OFFSET + chk["etc/misc-bc-slot-a-trial.bin"])["suffix"] != "_a":
        raise RuntimeError("Initramfs retarget verification failed: etc/misc-bc-slot-a-trial.bin suffix != '_a'")
    return rebuilt


def build_magisk_init_boot_pure_python(
    *,
    stock_init_boot: bytes,
    magisk_apk_path: Path,
    adb_key_line: str,
    known_good_b_bcab: bytes | None,
    usb_mode: str,
    enable_return_b_timer: bool,
    env_dir: Path,
    rollback_token: str | None = None,
    android_slot: str = "a",
) -> tuple[bytes, dict[str, Any]]:
    """Patch stock Android init_boot (slot _a or _b) with Magisk 28103 overlay cleanly using stdlib Python + AVB0 preservation."""
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot {android_slot!r}")
    android_slot_suffix = f"_{android_slot}"
    page = 4096
    k_sz = struct.unpack_from("<I", stock_init_boot, 8)[0]
    r_sz = struct.unpack_from("<I", stock_init_boot, 12)[0]
    r_off = page + ((k_sz + page - 1) // page) * page
    stock_cpio_raw = decompress_lz4_legacy(stock_init_boot[r_off : r_off + r_sz])
    stock_entries = parse_newc_cpio(stock_cpio_raw)
    dedup = {e["name"]: dict(e) for e in stock_entries}
    stock_init_bytes = dedup["init"]["data"]
    stock_sha1 = hashlib.sha1(stock_init_boot).hexdigest()

    env_dir.mkdir(parents=True, exist_ok=True)
    env_files = []
    with zipfile.ZipFile(magisk_apk_path) as apk:
        for dst_name, (arc_name, mode) in MAGISK_ENV_SOURCES.items():
            raw = apk.read(arc_name)
            (env_dir / dst_name).write_bytes(raw)
            env_files.append({"name": dst_name, "mode": mode, "bytes": len(raw), "sha256": sha256_bytes(raw)})
        magiskinit = apk.read("lib/arm64-v8a/libmagiskinit.so")
        magisk_bin = apk.read("lib/arm64-v8a/libmagisk.so")
        init_ld = apk.read("lib/arm64-v8a/libinit-ld.so")
        stub = apk.read("assets/stub.apk")
    write_json(env_dir / "manifest.json", {"magisk_version": "1e3edb88 (28103)", "files": env_files})

    scripts_dir = ASSETS_DIR / "android-scripts"
    rc_bytes = _render_template(scripts_dir / "overlay-root.rc", {})
    onboot_bytes = _render_template(
        scripts_dir / "overlay-onboot.sh.tpl",
        {"__USB_MODE__": usb_mode, "__ANDROID_SLOT_SUFFIX__": android_slot_suffix},
    )
    effective_token = (
        (rollback_token if rollback_token is not None else secrets.token_hex(16))
        if enable_return_b_timer
        else ""
    )
    return_b_bytes = _render_template(
        scripts_dir / "overlay-return-b.sh.tpl",
        {
            "__ENABLE_RETURN_B_TIMER__": "1" if enable_return_b_timer else "0",
            "__ROLLBACK_TOKEN__": effective_token,
            "__ANDROID_SLOT_SUFFIX__": android_slot_suffix,
        },
    )

    new_items = [
        {"name": "overlay.d", "mode": 0o040750, "data": b""},
        {"name": "overlay.d/f50pro-root.rc", "mode": 0o100644, "data": rc_bytes},
        {"name": "overlay.d/sbin", "mode": 0o040750, "data": b""},
        {"name": "overlay.d/sbin/f50pro-adb-authorized-key.pub", "mode": 0o100644, "data": (adb_key_line + "\n").encode("utf-8")},
        {"name": "overlay.d/sbin/f50pro-root-onboot.sh", "mode": 0o100755, "data": onboot_bytes},
        {"name": "overlay.d/sbin/f50pro-test-return-b.sh", "mode": 0o100755, "data": return_b_bytes},
        {"name": "overlay.d/sbin/init-ld.xz", "mode": 0o100644, "data": xz_compress_crc32(init_ld)},
        {"name": "overlay.d/sbin/magisk.xz", "mode": 0o100644, "data": xz_compress_crc32(magisk_bin)},
        {"name": "overlay.d/sbin/stub.xz", "mode": 0o100644, "data": xz_compress_crc32(stub)},
    ]
    if known_good_b_bcab is not None:
        new_items.insert(
            4,
            {"name": "overlay.d/sbin/f50pro-known-good-b-bcab.bin", "mode": 0o100644, "data": known_good_b_bcab},
        )

    rmlist = b"\x00".join(item["name"].encode("utf-8") for item in new_items) + b"\x00"
    cfg = (
        "KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n"
        f"PREINITDEVICE=metadata\nSHA1={stock_sha1}\n"
    ).encode("utf-8")

    merged = list(dedup.values())
    for item in merged:
        if item["name"] == "init":
            item["mode"] = 0o100750
            item["data"] = magiskinit
    merged.extend(new_items)
    merged.extend([
        {"name": ".backup", "mode": 0o040000, "data": b""},
        {"name": ".backup/.magisk", "mode": 0o100000, "data": cfg},
        {"name": ".backup/.rmlist", "mode": 0o100000, "data": rmlist},
        {"name": ".backup/init.xz", "mode": 0o100750, "data": xz_compress_crc32(stock_init_bytes)},
    ])

    cpio_bytes = encode_newc_cpio(merged)
    lz4_bytes = encode_lz4_legacy_stored(cpio_bytes)
    candidate, meta = repack_boot_v4_with_avb(stock_init_boot, ramdisk=lz4_bytes)
    # Roundtrip sanity check of footer & CPIO
    parse_avb_footer(candidate)
    meta["entry_count"] = len(merged)
    meta["rollback_token"] = effective_token
    return candidate, meta


def _op(
    part: str,
    file_path: Path,
    method: str = "w",
    offset: int = 0,
    *,
    backup_dir: Path | None = None,
) -> dict[str, Any]:
    if part in FORBIDDEN_PARTITIONS:
        raise ValueError(f"Refusing to add forbidden partition to plan: {part}")
    sz = file_path.stat().st_size
    item: dict[str, Any] = {
        "op": method,
        "partition": part,
        "file": str(file_path),
        "size_bytes": sz,
        "sha256": sha256_file(file_path),
    }
    if offset:
        item["offset"] = offset
    if backup_dir is not None:
        bak_part = backup_dir / part
        if bak_part.is_file():
            bak_sz = bak_part.stat().st_size
            if method == "wof" and bak_sz >= offset + sz:
                with bak_part.open("rb") as fh:
                    fh.seek(offset)
                    item["expected_before_size_bytes"] = sz
                    item["expected_before_sha256"] = sha256_bytes(fh.read(sz))
            elif method in ("w", "w_force") and bak_sz > 0:
                before_len = min(bak_sz, sz)
                with bak_part.open("rb") as fh:
                    item["expected_before_size_bytes"] = before_len
                    item["expected_before_sha256"] = sha256_bytes(fh.read(before_len))
    return item


def verify_magisk_runtime(plan: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Check the exact runtime staged by the approved plan before any device writes."""
    runtime = plan.get("magisk_runtime") or {}
    manifest_path = Path(runtime.get("manifest") or "")
    if not manifest_path.is_file() or sha256_file(manifest_path) != runtime.get("sha256"):
        raise ValueError("Magisk runtime manifest is missing or differs from the approved plan; rebuild the plan")
    manifest = read_json(manifest_path)
    entries = {item["name"]: item for item in manifest["files"]}
    if set(entries) != set(MAGISK_ENV_SOURCES) or len(entries) != len(manifest["files"]):
        raise ValueError("Magisk runtime manifest has an unexpected file set")
    for name, (_, mode) in MAGISK_ENV_SOURCES.items():
        item = entries[name]
        local = manifest_path.parent / name
        if item["mode"] != mode or not local.is_file() or local.stat().st_size != item["bytes"] or sha256_file(local) != item["sha256"]:
            raise ValueError(f"Magisk runtime artifact failed verification: {name}")
    return manifest_path, entries


def build_profile(
    *,
    backup_dir: Path,
    profile_id: str,
    out_dir: Path,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    adb_pubkey_path: Path | None = None,
    usb_mode: str | None = None,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    rollback_token: str | None = None,
    android_slot: str = "auto",
) -> dict[str, Any]:
    """Assemble offline images and strict target-bound flash_plan.json for the selected profile (symmetric A/B aware)."""
    if profile_id not in PROFILES:
        raise ValueError(f"Unknown profile {profile_id!r}; expected one of {list(PROFILES)}")
    profile = PROFILES[profile_id]
    hw = inspect_backup_dir(
        backup_dir,
        out_dir / "hardware_facts.json",
        board_id=board_id,
        usb_topology=usb_topology,
    )

    detected_android_slot = str(hw["android_slot"])
    if android_slot == "auto":
        effective_android_slot = detected_android_slot
    elif android_slot in ("a", "b"):
        if android_slot != detected_android_slot:
            raise ValueError(
                f"Refusing to override android_slot={android_slot!r} against live backup misc active slot "
                f"'_{detected_android_slot}' (would risk overwriting the currently running Android OS slot)."
            )
        effective_android_slot = android_slot
    else:
        raise ValueError(f"Invalid android_slot {android_slot!r}; expected 'auto', 'a', or 'b'")
    effective_openwrt_slot = opposite_slot(effective_android_slot)

    stage3 = out_dir / "stage3"
    stage3.mkdir(parents=True, exist_ok=True)
    ops: list[dict[str, Any]] = []
    android_stage: dict[str, Any] | None = None

    gpt_caps: dict[str, int] = {}
    xml_path = backup_dir / "partition_list.xml"
    if xml_path.is_file():
        from brom_backup import parse_partition_xml

        gpt_caps = parse_partition_xml(xml_path)

    sml_src_part = f"sml_{effective_android_slot}"
    tos_src_part = f"trustos_{effective_android_slot}"
    tos_ow_part = f"trustos_{effective_openwrt_slot}"
    boot_src_part = f"boot_{effective_android_slot}"
    boot_ow_part = f"boot_{effective_openwrt_slot}"
    vb_src_part = f"vendor_boot_{effective_android_slot}"
    vb_ow_part = f"vendor_boot_{effective_openwrt_slot}"
    ib_src_part = f"init_boot_{effective_android_slot}"
    ib_ow_part = f"init_boot_{effective_openwrt_slot}"

    sml_src = (backup_dir / sml_src_part).read_bytes()
    tos_src = (backup_dir / tos_src_part).read_bytes()
    # Use real GPT partition capacity rather than spd_dump's potentially trimmed dump size (e.g. post-OTA).
    tos_ow_cap = gpt_caps.get(tos_ow_part) or (backup_dir / tos_ow_part).stat().st_size
    tos_and_cap = gpt_caps.get(tos_src_part) or (backup_dir / tos_src_part).stat().st_size
    if profile["openwrt"] and profile["android_root"]:
        tos_cap = min(tos_ow_cap, tos_and_cap)
    elif profile["android_root"]:
        tos_cap = tos_and_cap
    else:
        tos_cap = tos_ow_cap
    tos_noavb = derive_own_trustos_noavb(
        sml_src, tos_src, hw["trustos_active"]["patch_code_offset"], pad_to_size=tos_cap
    )
    tos_path = stage3 / "trustos_noavb.img"
    tos_path.write_bytes(tos_noavb)

    rollback_path: Path | None = None
    initramfs_retargeted = False
    if profile["openwrt"]:
        owrt_pack = tools_dir / "openwrt-base"
        k_path = owrt_pack / "Image-6.12.94-u30pro-p1.wrapped"
        ram_path = owrt_pack / "initramfs-f50pro-generic.cpio.lz4"
        rootfs_path = owrt_pack / "openwrt-f50pro-25.12.5-base-rootfs.ext4"
        for req in (k_path, ram_path, rootfs_path):
            if not req.is_file():
                raise FileNotFoundError(f"Missing OpenWrt base asset: {req}. Run fetch_assets.py first.")

        for src_p, dst_p in bsp_sync_pairs(effective_android_slot, effective_openwrt_slot):
            sf = backup_dir / src_p
            df = backup_dir / dst_p
            if not sf.is_file() or not df.is_file():
                raise FileNotFoundError(f"Missing BSP pair {src_p} -> {dst_p} in backup")
            dst_cap = gpt_caps.get(dst_p) or df.stat().st_size
            if sf.stat().st_size == 0 or sf.stat().st_size > dst_cap:
                raise ValueError(
                    f"Source {src_p} ({sf.stat().st_size} B) exceeds target {dst_p} capacity ({dst_cap} B)"
                )
            ops.append(_op(dst_p, sf, backup_dir=backup_dir))

        ops.append(_op(tos_ow_part, tos_path, backup_dir=backup_dir))

        misc_live = (backup_dir / "misc").read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
        ram_bytes = retarget_openwrt_initramfs_for_slots(
            ram_path.read_bytes(),
            android_slot=effective_android_slot,
            openwrt_slot=effective_openwrt_slot,
            stock_android_bcab=misc_live,
        )
        initramfs_retargeted = effective_openwrt_slot == "a"
        if initramfs_retargeted:
            (stage3 / "initramfs-retargeted-slot-a.cpio.lz4").write_bytes(ram_bytes)

        boot_ow, _ = repack_boot_v4_with_avb(
            (backup_dir / boot_src_part).read_bytes(),
            kernel=k_path.read_bytes(),
            ramdisk=ram_bytes,
        )
        hdr_ow = bytearray(boot_ow)
        hdr_ow[44:1580] = b"loglevel=5\x00".ljust(1536, b"\x00")
        struct.pack_into("<I", hdr_ow, 1580, 0)
        boot_ow_path = stage3 / f"{boot_ow_part}.6.12.94.img"
        boot_ow_path.write_bytes(bytes(hdr_ow))
        ops.append(_op(boot_ow_part, boot_ow_path, backup_dir=backup_dir))

        vb_ow, _ = repack_vendor_boot_v4(
            (backup_dir / vb_src_part).read_bytes(),
            F50PRO_VENDOR_BOOT_EXTRA_ARGS,
            expected_dtb_sha256=hw["vendor_boot_active"]["dtb_sha256"],
            ramdisk=ram_bytes,
        )
        vb_ow_path = stage3 / f"{vb_ow_part}.6.12.94.img"
        vb_ow_path.write_bytes(vb_ow)
        ops.append(_op(vb_ow_part, vb_ow_path, backup_dir=backup_dir))

        ops.append(_op("fulldumpdb", rootfs_path, backup_dir=backup_dir))

        empty_ram = encode_lz4_legacy_stored(encode_newc_cpio([]))
        ib_ow, _ = repack_boot_v4_with_avb((backup_dir / ib_src_part).read_bytes(), ramdisk=empty_ram)
        ib_ow_path = stage3 / f"{ib_ow_part}.img"
        ib_ow_path.write_bytes(ib_ow)
        ops.append(_op(ib_ow_part, ib_ow_path, method="w_force", backup_dir=backup_dir))

        trial_ow = build_trial_bcab(misc_live, effective_openwrt_slot, tries=3)
        trial_ow_path = stage3 / f"misc_trial_{effective_openwrt_slot}.bin"
        trial_ow_path.write_bytes(trial_ow)
        rollback_path = stage3 / f"misc_rollback_{effective_android_slot}.bin"
        rollback_path.write_bytes(misc_live)
        ops.append(_op("misc", trial_ow_path, method="wof", offset=MISC_BC_OFFSET, backup_dir=backup_dir))

    if profile["android_root"]:
        apk_path = tools_dir / "android-pkgs" / "Magisk-canary-28103.apk"
        if not apk_path.is_file():
            raise FileNotFoundError(f"Missing {apk_path}; run fetch_assets.py first.")
        if adb_pubkey_path is None:
            adb_pubkey_path = Path.home() / ".android" / "adbkey.pub"
        key_line, key_sha = validate_adb_pubkey(adb_pubkey_path)
        chosen_usb = usb_mode or profile["default_usb_mode"] or "charging,adb"

        # Compute expected good OpenWrt BCAB block if OpenWrt is part of this profile
        known_ow_bcab: bytes | None = None
        if profile["openwrt"]:
            misc_live = (backup_dir / "misc").read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            known_ow_bcab = build_trial_bcab(misc_live, effective_openwrt_slot, tries=6)
            known_ow_path = stage3 / f"known-good-{effective_openwrt_slot}-bcab.bin"
            known_ow_path.write_bytes(known_ow_bcab)
            if effective_openwrt_slot != "b":
                # Keep compatibility path alongside slot-named file for downstream tooling
                (stage3 / "known-good-openwrt-bcab.bin").write_bytes(known_ow_bcab)

        # Reuse existing rollback_token ONLY when retrying an unfinished deployment (same out_dir + profile +
        # backup manifest + usb_mode + adb_pubkey, AND token was NOT already disarmed on the device) so
        # interrupted runs resume idempotently without ever letting an old completion marker suppress rollback.
        effective_rollback_token = rollback_token
        sums_p_chk = backup_dir / "SHA256SUMS.txt"
        cur_sums_sha = sha256_file(sums_p_chk) if sums_p_chk.is_file() else None
        prev_plan_p = out_dir / "flash_plan.json"
        disarmed_p = out_dir / ".rollback_token_disarmed"
        disarmed_tokens = (
            {ln.strip() for ln in disarmed_p.read_text(encoding="utf-8").splitlines() if ln.strip()}
            if disarmed_p.is_file()
            else set()
        )
        prev_android_done = (out_dir / "android_provision_report.json").is_file()
        if (
            effective_rollback_token is None
            and profile["openwrt"]
            and cur_sums_sha
            and prev_plan_p.is_file()
            and not prev_android_done
        ):
            try:
                prev_plan = read_json(prev_plan_p)
                prev_stage = prev_plan.get("android_a_stage") if isinstance(prev_plan, dict) else None
                prev_tok = str(prev_stage.get("rollback_token") or "") if isinstance(prev_stage, dict) else ""
                if (
                    isinstance(prev_plan, dict)
                    and prev_plan.get("profile") == profile_id
                    and prev_plan.get("android_slot", "a") == effective_android_slot
                    and prev_plan.get("backup_sha256sums_sha256") == cur_sums_sha
                    and isinstance(prev_stage, dict)
                    and prev_stage.get("usb_mode") == chosen_usb
                    and prev_stage.get("adb_pubkey_sha256") == key_sha
                    and prev_tok
                    and prev_tok not in disarmed_tokens
                ):
                    effective_rollback_token = prev_tok
            except Exception:
                pass

        magisk_dir = stage3 / ("magisk-a" if effective_android_slot == "a" else f"magisk-{effective_android_slot}")
        cand_ib, ib_meta = build_magisk_init_boot_pure_python(
            stock_init_boot=(backup_dir / ib_src_part).read_bytes(),
            magisk_apk_path=apk_path,
            adb_key_line=key_line,
            known_good_b_bcab=known_ow_bcab,
            usb_mode=chosen_usb,
            enable_return_b_timer=bool(profile["openwrt"]),
            env_dir=magisk_dir / "magisk-env",
            rollback_token=effective_rollback_token,
            android_slot=effective_android_slot,
        )
        ib_and_path = magisk_dir / f"{ib_src_part}.magisk-28103.img"
        ib_and_path.write_bytes(cand_ib)

        if profile_id == "1-android-ufi":
            # Profile 1 touches ONLY the active stock Android slot directly via BROM spd_dump
            ops.append(_op(tos_src_part, tos_path, backup_dir=backup_dir))
            ops.append(_op(ib_src_part, ib_and_path, backup_dir=backup_dir))
        else:
            # Profile 3 boots OpenWrt first via BROM, then safely writes active Android slot from OpenWrt root
            android_stage = {
                "apply_from_openwrt": True,
                "android_slot": effective_android_slot,
                "openwrt_slot": effective_openwrt_slot,
                "trustos_part": tos_src_part,
                "init_boot_part": ib_src_part,
                "magisk_env_dir": str(magisk_dir / "magisk-env"),
                "usb_mode": chosen_usb,
                "adb_pubkey_sha256": key_sha,
                "rollback_token": ib_meta.get("rollback_token", ""),
                tos_src_part: {
                    "file": str(tos_path),
                    "size_bytes": len(tos_noavb),
                    "sha256": sha256_bytes(tos_noavb),
                    "expected_stock_first_bytes": (backup_dir / tos_src_part).stat().st_size,
                    "expected_stock_sha256": sha256_file(backup_dir / tos_src_part),
                },
                ib_src_part: {
                    "file": str(ib_and_path),
                    "size_bytes": len(cand_ib),
                    "sha256": sha256_bytes(cand_ib),
                    "expected_stock_sha256": sha256_file(backup_dir / ib_src_part),
                    "meta": ib_meta,
                },
            }

    sums_path = backup_dir / "SHA256SUMS.txt"
    touches_a = profile["android_root"] if effective_android_slot == "a" else profile["openwrt"]
    touches_b = profile["openwrt"] if effective_android_slot == "a" else profile["android_root"]
    magisk_runtime = None
    if profile["android_root"]:
        runtime_manifest = magisk_dir / "magisk-env" / "manifest.json"
        magisk_runtime = {"manifest": str(runtime_manifest), "sha256": sha256_file(runtime_manifest)}
    plan = {
        "plan_version": 3,
        "profile": profile_id,
        "profile_name": profile["name"],
        "android_slot": effective_android_slot,
        "openwrt_slot": effective_openwrt_slot,
        "initramfs_retargeted_for_slot_a": initramfs_retargeted,
        "slot_layout_verification_note": (
            "Standard Android _a / OpenWrt _b layout."
            if effective_android_slot == "a"
            else "Symmetric post-OTA Android _b / OpenWrt _a layout (BSP B->A + retargeted initramfs); offline-verified, physical B28 live hardware test pending."
        ),
        "backup_dir": str(backup_dir),
        "backup_sha256sums_sha256": sha256_file(sums_path) if sums_path.is_file() else None,
        "out_dir": str(out_dir),
        "rollback_file": str(rollback_path) if rollback_path is not None else None,
        "device_identity": hw["device_identity"],
        "allowed_operations_policy": allowed_brom_ops_for_slots(
            profile_id,
            android_slot=effective_android_slot,
            openwrt_slot=effective_openwrt_slot,
        ),
        "touches_android_slot": bool(profile["android_root"]),
        "touches_openwrt_slot": bool(profile["openwrt"]),
        "touches_slot_a": bool(touches_a),
        "touches_slot_b": bool(touches_b),
        "operations": ops,
        "total_brom_write_bytes": sum(o["size_bytes"] for o in ops),
        "android_a_stage": android_stage,
        "magisk_runtime": magisk_runtime,
    }
    write_json(out_dir / "flash_plan.json", plan)
    return plan


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, required=True)
    parser.add_argument("--profile", required=True, choices=list(PROFILES))
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--adb-pubkey", type=Path)
    parser.add_argument("--usb-mode", help="Android USB mode override (e.g. charging,adb or rndis,serial_smd,diag,adb)")
    args = parser.parse_args()

    bdir = args.backup_dir if args.backup_dir.is_absolute() else (REPO_ROOT / args.backup_dir)
    odir = args.out_dir if args.out_dir.is_absolute() else (REPO_ROOT / args.out_dir)
    plan = build_profile(
        backup_dir=bdir,
        profile_id=args.profile,
        out_dir=odir,
        tools_dir=args.tools_dir,
        adb_pubkey_path=args.adb_pubkey,
        usb_mode=args.usb_mode,
    )
    print(f"Built profile {args.profile}: {len(plan['operations'])} BROM ops ({plan['total_brom_write_bytes'] / (1024*1024):.2f} MiB) -> {odir / 'flash_plan.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
