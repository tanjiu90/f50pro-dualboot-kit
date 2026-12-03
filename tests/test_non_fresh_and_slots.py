"""Offline tests covering non-fresh dual-booted devices and swapped A/B slot layouts."""
from __future__ import annotations

import hashlib
import shutil
import struct
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from brom_backup import parse_partition_xml
from build_images import build_magisk_init_boot_pure_python, build_profile, derive_own_trustos_noavb
from common import (
    BOOT_MAGIC,
    MISC_BC_OFFSET,
    build_slot_bcab_block,
    build_trial_bcab,
    decompress_lz4_legacy,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    parse_boot_control,
    parse_newc_cpio,
)
from conftest import make_synthetic_boot_v4, make_synthetic_vendor_boot_v4
from flash_images import _is_expected_openwrt_boot_log_drift, execute_flash, execute_rollback_a, validate_plan_safety
from inspect_backup import inspect_backup_dir


def _rehash_backup(bdir: Path) -> None:
    lines = []
    for p in sorted(bdir.iterdir()):
        if p.is_file() and p.name not in ("SHA256SUMS.txt", "verification_report.json"):
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
    (bdir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _make_ext4_stub(total_size: int = 268435456 // 64, tag: bytes = b"V1") -> bytes:
    buf = bytearray(total_size)
    buf[0x438:0x43A] = b"\x53\xef"
    buf[0x400:0x400 + len(tag)] = tag
    return bytes(buf)


def _install_openwrt_slot_and_retarget_tools(
    bdir: Path,
    tools_dir: Path,
    *,
    android_slot: str,
    openwrt_slot: str,
) -> Path:
    """Turn a synthetic backup into an already-dual-booted, Magisk-rooted, OpenWrt-active state."""
    # Pre-derive SML-wrapped + patched trustos on android_slot AND mirror onto openwrt_slot
    hw_initial = inspect_backup_dir(bdir)
    sml_bytes = (bdir / f"sml_{android_slot}").read_bytes()
    tos_stock = (bdir / f"trustos_{android_slot}").read_bytes()
    tos_wrapped = derive_own_trustos_noavb(
        sml_bytes,
        tos_stock,
        hw_initial["trustos_active"]["patch_code_offset"],
        pad_to_size=len(tos_stock),
    )
    (bdir / f"trustos_{android_slot}").write_bytes(tos_wrapped)
    (bdir / f"trustos_{openwrt_slot}").write_bytes(tos_wrapped)

    # Pre-Magisk init_boot on android_slot with an old stale file inside overlay.d/.rmlist
    adb_key = (tools_dir.parent / "id_test_adb.pub")
    if not adb_key.is_file():
        # Reuse fixture adbkey if present in test_non_fresh helper
        raise FileNotFoundError(adb_key)
    stock_ib = (bdir / f"init_boot_{android_slot}").read_bytes()
    mag_dir = tools_dir.parent / f"_pre_magisk_{android_slot}"
    prev_ib, _ = build_magisk_init_boot_pure_python(
        stock_init_boot=stock_ib,
        magisk_apk_path=tools_dir / "android-pkgs" / "Magisk-canary-28103.apk",
        adb_key_line=adb_key.read_text(encoding="utf-8").strip(),
        known_good_b_bcab=build_trial_bcab(build_slot_bcab_block(android_slot, trial=False), openwrt_slot, tries=6),
        usb_mode="charging,adb",
        enable_return_b_timer=True,
        env_dir=mag_dir,
        rollback_token="oldtok1234",
        android_slot=android_slot,
    )
    # Inject a stale file in overlay.d + rmlist to verify cleanup during re-root
    k_sz, r_sz = struct.unpack_from("<II", prev_ib, 8)
    r_off = 4096 + ((k_sz + 4095) // 4096) * 4096
    ents = parse_newc_cpio(decompress_lz4_legacy(prev_ib[r_off : r_off + r_sz]))
    ents.append({"name": "overlay.d/sbin/stale-old.sh", "mode": 0o100755, "data": b"#!/bin/sh\n# stale\n"})
    for e in ents:
        if e["name"] == ".backup/.rmlist":
            e["data"] = e["data"] + b"overlay.d/sbin/stale-old.sh\x00"
    from common import repack_boot_v4_with_avb

    prev_ib_stale, _ = repack_boot_v4_with_avb(prev_ib, ramdisk=encode_lz4_legacy_stored(encode_newc_cpio(ents)))
    (bdir / f"init_boot_{android_slot}").write_bytes(prev_ib_stale)

    # Mark opposite slot as active OpenWrt kernel + empty stub init_boot + RW ext4 fulldumpdb + OpenWrt-active misc
    ow_banner = b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00"
    ow_boot = make_synthetic_boot_v4(
        encode_lz4_legacy_stored(encode_newc_cpio([])),
        kernel=ow_banner.ljust(1024, b"\x00"),
    )
    (bdir / f"boot_{openwrt_slot}").write_bytes(ow_boot)
    (bdir / f"vendor_boot_{openwrt_slot}").write_bytes((bdir / f"vendor_boot_{android_slot}").read_bytes())
    (bdir / f"init_boot_{openwrt_slot}").write_bytes(
        make_synthetic_boot_v4(encode_lz4_legacy_stored(encode_newc_cpio([])))
    )
    (bdir / "fulldumpdb").write_bytes(_make_ext4_stub(total_size=1 << 20, tag=b"OLD_RW_1"))

    misc = bytearray((bdir / "misc").read_bytes())
    and_canon = build_slot_bcab_block(android_slot, trial=False)
    trial_ow = build_trial_bcab(and_canon, openwrt_slot, tries=4)
    misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = trial_ow
    (bdir / "misc").write_bytes(bytes(misc))

    # Provide realistic upstream-shaped OpenWrt initramfs in tools_dir
    sym_init = (
        b"#!/bin/sh\nrescue() {\n"
        b'    log "stage=rescue reason=$*"\n'
        b'    [ -z "$misc" ] || restore_android || log \'Android next-boot restoration failed\'\n'
        b"    setup_usb_gadget || true\n"
        b"}\n"
    )
    ow_initramfs = encode_newc_cpio(
        [
            {"name": "init", "mode": 0o100755, "data": sym_init},
            {"name": "etc", "mode": 0o040755, "data": b""},
            {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            {"name": "etc/misc-bc-slot-a.bin", "mode": 0o100644, "data": build_slot_bcab_block("a", trial=False)},
            {
                "name": "etc/misc-bc-slot-b-trial.bin",
                "mode": 0o100644,
                "data": build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2),
            },
        ]
    )
    (tools_dir / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4").write_bytes(
        encode_lz4_legacy_stored(ow_initramfs)
    )
    _rehash_backup(bdir)
    return prev_ib_stale


def test_non_fresh_openwrt_active_a_android_b_openwrt(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Verify full lifecycle on non-fresh device (Magisk _a + SML trustos + currently booted in OpenWrt _b)."""
    bdir = tmp_path / "non_fresh_bdir"
    tools_dir = tmp_path / "tools_nf"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools_dir)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")

    _install_openwrt_slot_and_retarget_tools(bdir, tools_dir, android_slot="a", openwrt_slot="b")

    facts = inspect_backup_dir(bdir)
    assert facts["android_slot"] == "a"
    assert facts["openwrt_slot"] == "b"
    assert facts["active_slot_from_misc"] == "_b"
    nf = facts["non_fresh_state"]
    assert nf["openwrt_already_present"] is True
    assert nf["openwrt_active_in_misc"] is True
    assert nf["trustos_already_patched"] is True
    assert nf["trustos_already_sml_wrapped"] is True
    assert nf["init_boot_already_magisk"] is True

    # Profile 2 plan passes validation, doesn't double-wrap trustos, builds Android _a rollback block
    out2 = tmp_path / "out_p2"
    p2 = build_profile(backup_dir=bdir, profile_id="2-dual-stock-openwrt", out_dir=out2, tools_dir=tools_dir)
    assert p2["expected_live_misc_suffix"] == "_b"
    assert (out2 / "stage3" / "trustos_noavb.img").read_bytes() == (bdir / "trustos_a").read_bytes()
    rb_a = (out2 / "stage3" / "misc_rollback_a.bin").read_bytes()
    assert parse_boot_control(b"\x00" * MISC_BC_OFFSET + rb_a)["suffix"] == "_a"
    validate_plan_safety(p2)
    dry_rb = execute_rollback_a(out2 / "flash_plan.json", tools_dir=tools_dir, execute=False)
    assert dry_rb["target_slot"] == "_a"

    # Profile 3 re-roots Magisk cleanly from .backup/init.xz, preserves stock SHA1, strips stale overlay.d
    out3 = tmp_path / "out_p3"
    p3 = build_profile(
        backup_dir=bdir,
        profile_id="3-dual-full",
        out_dir=out3,
        tools_dir=tools_dir,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    validate_plan_safety(p3)
    ib_new = Path(p3["android_a_stage"]["init_boot_a"]["file"]).read_bytes()
    k_sz, r_sz = struct.unpack_from("<II", ib_new, 8)
    r_off = 4096 + ((k_sz + 4095) // 4096) * 4096
    new_ents = parse_newc_cpio(decompress_lz4_legacy(ib_new[r_off : r_off + r_sz]))
    names = [e["name"] for e in new_ents]
    assert "overlay.d/sbin/stale-old.sh" not in names
    assert len(names) == len(set(names))

    # execute_flash allows RW ext4 fulldumpdb + OpenWrt tries decrement (4->3), rejects bootloader drift
    xml_tbl = list(parse_partition_xml(bdir / "partition_list.xml").items())
    staged_files: dict[str, bytes] = {}
    live_misc = bytearray((bdir / "misc").read_bytes())
    bc_dec = bytearray(live_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32])
    bc_dec[14] = (bc_dec[14] & 0x8F) | (3 << 4)  # U-Boot decremented _b tries: 4 -> 3
    struct.pack_into("<I", bc_dec, 28, zlib.crc32(bytes(bc_dec[:28])) & 0xFFFFFFFF)
    live_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = bytes(bc_dec)
    live_full_rw = _make_ext4_stub(total_size=1 << 20, tag=b"NEW_RW_2")

    def _mock_read(part: str, sz: int, fname: str) -> bytes:
        if "_rb.bin" in fname or "_after.bin" in fname:
            return staged_files[part][:sz]
        if part == "misc":
            return bytes(live_misc[:sz])
        if part == "fulldumpdb":
            return live_full_rw[:sz]
        return (bdir / part).read_bytes()[:sz]

    def _mock_cmd(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_files[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            staged = Path(str(args[3])).read_bytes()
            live_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = staged
            staged_files["misc"] = bytes(live_misc)
        return "ok"

    sess = MagicMock()
    sess.table.return_value = xml_tbl
    sess.read_part.side_effect = _mock_read
    sess.cmd.side_effect = _mock_cmd
    sess._reset_written = True
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess),
    ):
        res = execute_flash(out2 / "flash_plan.json", tools_dir=tools_dir, execute=True)
    assert res["status"] == "FLASH_AND_READBACK_VERIFIED"

    # Negative guard: tampering uboot_b live bytes must STILL abort even when openwrt_active_in_misc=True
    def _dirty_uboot_read(part: str, sz: int, fname: str) -> bytes:
        if part == "uboot_b" and "_pre.bin" in fname:
            return b"\xdd" * sz
        return (bdir / part).read_bytes()[:sz] if part != "misc" else bytes(live_misc[:sz])

    sess_bad = MagicMock()
    sess_bad.table.return_value = xml_tbl
    sess_bad.read_part.side_effect = _dirty_uboot_read
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess_bad),
    ):
        with pytest.raises(RuntimeError, match="differs from verified backup baseline"):
            execute_flash(out2 / "flash_plan.json", tools_dir=tools_dir, execute=True)


def test_non_fresh_swapped_slots_b_android_a_openwrt(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Verify non-fresh device with Android on _b + OpenWrt on _a (currently booted into OpenWrt _a)."""
    bdir = tmp_path / "swapped_nf_bdir"
    tools_dir = tmp_path / "tools_swap"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools_dir)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")

    # Swap stock Android _a -> _b cleanly first, then make it non-fresh with OpenWrt active on _a
    for base in (
        "boot",
        "vendor_boot",
        "init_boot",
        "trustos",
        "sml",
        "uboot",
        "teecfg",
        "dtbo",
        "vbmeta",
        "vbmeta_system",
        "vbmeta_vendor",
        "vbmeta_system_ext",
        "vbmeta_product",
        "vbmeta_odm",
        "logo",
        "fbootlogo",
    ):
        shutil.copy2(bdir / f"{base}_a", bdir / f"{base}_b")
    misc_sw = bytearray((bdir / "misc").read_bytes())
    misc_sw[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_slot_bcab_block("b", trial=False)
    (bdir / "misc").write_bytes(bytes(misc_sw))
    _rehash_backup(bdir)

    _install_openwrt_slot_and_retarget_tools(bdir, tools_dir, android_slot="b", openwrt_slot="a")

    facts = inspect_backup_dir(bdir)
    assert facts["android_slot"] == "b"
    assert facts["openwrt_slot"] == "a"
    assert facts["active_slot_from_misc"] == "_a"

    out2 = tmp_path / "out_swap_p2"
    p2 = build_profile(backup_dir=bdir, profile_id="2-dual-stock-openwrt", out_dir=out2, tools_dir=tools_dir)
    assert p2["android_slot"] == "b" and p2["openwrt_slot"] == "a"
    assert p2["initramfs_retargeted_for_slot_a"] is True
    assert p2["expected_live_misc_suffix"] == "_a"
    op_parts = [o["partition"] for o in p2["operations"]]
    assert "boot_a" in op_parts and "trustos_a" in op_parts and "init_boot_a" in op_parts
    assert not any(p.endswith("_b") for p in op_parts)
    validate_plan_safety(p2)

    # Retargeted initramfs must have /etc/mu300-android-slot=b and /etc/misc-bc-slot-b.bin targeting _b
    boot_a_img = (out2 / "stage3" / "boot_a.6.12.94.img").read_bytes()
    k_sz, r_sz = struct.unpack_from("<II", boot_a_img, 8)
    r_off = 4096 + ((k_sz + 4095) // 4096) * 4096
    re_ents = {e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(boot_a_img[r_off : r_off + r_sz]))}
    assert re_ents["etc/mu300-android-slot"] == b"b\n"
    assert parse_boot_control(b"\x00" * MISC_BC_OFFSET + re_ents["etc/misc-bc-slot-b.bin"])["suffix"] == "_b"
    assert parse_boot_control(b"\x00" * MISC_BC_OFFSET + re_ents["etc/misc-bc-slot-a-trial.bin"])["suffix"] == "_a"
    assert execute_rollback_a(out2 / "flash_plan.json", tools_dir=tools_dir, execute=False)["target_slot"] == "_b"


def test_openwrt_boot_tail_log_drift_guard(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Allow MU300-PERSIST-BEGIN log writes at boot_<ow>+0x3000000 while rejecting kernel/footer/unmarked writes."""
    bdir = tmp_path / "boot_log_bdir"
    tools_dir = tmp_path / "tools_bl"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools_dir)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    _install_openwrt_slot_and_retarget_tools(bdir, tools_dir, android_slot="a", openwrt_slot="b")

    # Resize backup boot_a & boot_b to 49 MiB (0x3100000 > 0x3000000 log offset) to match MiB XML cleanly
    full_sz = 49 << 20
    (bdir / "boot_a").write_bytes(
        make_synthetic_boot_v4(
            encode_lz4_legacy_stored(encode_newc_cpio([])),
            kernel=b"KERN" * 256,
            total_size=full_sz,
        )
    )
    ow_banner = b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00"
    bak_boot = bytearray(
        make_synthetic_boot_v4(
            encode_lz4_legacy_stored(encode_newc_cpio([])),
            kernel=ow_banner.ljust(1024, b"\x00"),
            total_size=full_sz,
        )
    )
    (bdir / "boot_b").write_bytes(bytes(bak_boot))
    xml_p = bdir / "partition_list.xml"
    xml_txt = xml_p.read_text(encoding="utf-8")
    xml_txt = xml_txt.replace('<Partition id="boot_a" size="2"/>', '<Partition id="boot_a" size="49"/>')
    xml_txt = xml_txt.replace('<Partition id="boot_b" size="2"/>', '<Partition id="boot_b" size="49"/>')
    xml_p.write_text(xml_txt, encoding="utf-8")
    _rehash_backup(bdir)

    live_good = bytearray(bak_boot)
    marker = b"MU300-PERSIST-BEGIN uptime=99\nstage=switch-root\n"
    live_good[0x3000000 : 0x3000000 + len(marker)] = marker
    assert _is_expected_openwrt_boot_log_drift(bytes(live_good), bytes(bak_boot)) is True

    # Negative 1: kernel byte tamper before 0x3000000
    live_bad_kern = bytearray(live_good)
    live_bad_kern[4096] ^= 0xFF
    assert _is_expected_openwrt_boot_log_drift(bytes(live_bad_kern), bytes(bak_boot)) is False

    # Negative 2: tail write without MU300-PERSIST-BEGIN prefix
    live_bad_tag = bytearray(bak_boot)
    live_bad_tag[0x3000000 : 0x3000010] = b"ARBITRARY_BYTES!"
    assert _is_expected_openwrt_boot_log_drift(bytes(live_bad_tag), bytes(bak_boot)) is False

    # Negative 3: 1-byte tamper in final 64B AVB footer
    live_bad_footer = bytearray(live_good)
    live_bad_footer[-1] ^= 0x01
    assert _is_expected_openwrt_boot_log_drift(bytes(live_bad_footer), bytes(bak_boot)) is False

    # End-to-end mocked execute_flash passes when boot_b has only MU300-PERSIST-BEGIN tail drift
    out_bl = tmp_path / "out_bl"
    plan_bl = build_profile(backup_dir=bdir, profile_id="2-dual-stock-openwrt", out_dir=out_bl, tools_dir=tools_dir)
    # Trim synthetic boot_b op expectation isn't needed; mock read_part returns full 0x3002000 for boot_b pre-read
    op_boot = next(o for o in plan_bl["operations"] if o["partition"] == "boot_b")
    assert op_boot["expected_before_size_bytes"] == full_sz

    xml_tbl = list(parse_partition_xml(bdir / "partition_list.xml").items())
    staged_files: dict[str, bytes] = {}
    live_misc = bytearray((bdir / "misc").read_bytes())

    def _mock_read(part: str, sz: int, fname: str) -> bytes:
        if "_rb.bin" in fname or "_after.bin" in fname:
            return staged_files[part][:sz]
        if part == "boot_b" and "_pre.bin" in fname:
            return bytes(live_good)
        if part == "misc":
            return bytes(live_misc[:sz])
        return (bdir / part).read_bytes()[:sz]

    def _mock_cmd(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_files[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            staged = Path(str(args[3])).read_bytes()
            live_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = staged
            staged_files["misc"] = bytes(live_misc)
        return "ok"

    sess = MagicMock()
    sess.table.return_value = xml_tbl
    sess.read_part.side_effect = _mock_read
    sess.cmd.side_effect = _mock_cmd
    sess._reset_written = True
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess),
    ):
        res = execute_flash(out_bl / "flash_plan.json", tools_dir=tools_dir, execute=True)
    assert res["status"] == "FLASH_AND_READBACK_VERIFIED"


def _add_xml_partitions(bdir: Path, entries: list[tuple[str, int]]) -> None:
    xml_p = bdir / "partition_list.xml"
    lines = xml_p.read_text(encoding="utf-8").splitlines()
    insert = [f'  <Partition id="{name}" size="{sz_mib}"/>' for name, sz_mib in entries]
    out_lines = lines[:-1] + insert + [lines[-1]]
    xml_p.write_text("\n".join(out_lines), encoding="utf-8")


def _stage_reverse_stock_b_backup(bdir: Path, tools_dir: Path) -> None:
    """Turn a stock slot-_a backup into a stock post-OTA slot-_b backup (Android=_b, OpenWrt target=_a)."""
    for base in (
        "boot",
        "vendor_boot",
        "init_boot",
        "trustos",
        "sml",
        "uboot",
        "teecfg",
        "dtbo",
        "vbmeta",
        "vbmeta_system",
        "vbmeta_vendor",
        "vbmeta_system_ext",
        "vbmeta_product",
        "vbmeta_odm",
        "logo",
        "fbootlogo",
    ):
        shutil.copy2(bdir / f"{base}_a", bdir / f"{base}_b")
    misc_sw = bytearray((bdir / "misc").read_bytes())
    misc_sw[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_slot_bcab_block("b", trial=False)
    (bdir / "misc").write_bytes(bytes(misc_sw))

    sym_init = (
        b"#!/bin/sh\nrescue() {\n"
        b'    log "stage=rescue reason=$*"\n'
        b'    [ -z "$misc" ] || restore_android || log \'Android next-boot restoration failed\'\n'
        b"    setup_usb_gadget || true\n"
        b"}\n"
    )
    ow_initramfs = encode_newc_cpio(
        [
            {"name": "init", "mode": 0o100755, "data": sym_init},
            {"name": "etc", "mode": 0o040755, "data": b""},
            {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
            {"name": "etc/misc-bc-slot-a.bin", "mode": 0o100644, "data": build_slot_bcab_block("a", trial=False)},
            {
                "name": "etc/misc-bc-slot-b-trial.bin",
                "mode": 0o100644,
                "data": build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2),
            },
        ]
    )
    (tools_dir / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4").write_bytes(
        encode_lz4_legacy_stored(ow_initramfs)
    )


def test_populated_l_agdsp_auto_zeroed_on_reverse_and_ota_slots(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Populated l_agdsp_<ow_slot> is auto-zeroed (once, idempotently) while zero l_agdsp_<ow_slot> is skipped."""
    from brom_backup import RESTORABLE_REQUIRED_PARTITIONS, verify_backup_dir

    assert {"l_agdsp_a", "l_agdsp_b"}.issubset(RESTORABLE_REQUIRED_PARTITIONS)
    mib = 1 << 20

    # Case 1: Reverse-slot (_b Android, _a OpenWrt) with populated 1 MiB l_agdsp_a + l_agdsp_b
    bdir_rev = tmp_path / "rev_agdsp_bdir"
    tools_rev = tmp_path / "tools_rev"
    shutil.copytree(synthetic_env["backup_dir"], bdir_rev)
    shutil.copytree(synthetic_env["tools_dir"], tools_rev)
    _stage_reverse_stock_b_backup(bdir_rev, tools_rev)
    (bdir_rev / "l_agdsp_a").write_bytes(b"\x5a" * mib)
    (bdir_rev / "l_agdsp_b").write_bytes(b"\xa5" * mib)
    _add_xml_partitions(bdir_rev, [("l_agdsp_a", 1), ("l_agdsp_b", 1)])
    _rehash_backup(bdir_rev)
    assert verify_backup_dir(bdir_rev, require_complete_table=True)["checks_passed"] is True

    out_rev = tmp_path / "out_rev_agdsp"
    plan_rev = build_profile(
        backup_dir=bdir_rev,
        profile_id="2-dual-stock-openwrt",
        out_dir=out_rev,
        tools_dir=tools_rev,
    )
    assert plan_rev["android_slot"] == "b" and plan_rev["openwrt_slot"] == "a"
    assert plan_rev["l_agdsp_zeroed_for_openwrt"] is True
    op_names = [o["partition"] for o in plan_rev["operations"]]
    assert "l_agdsp_a" in op_names
    assert "l_agdsp_b" not in op_names
    assert op_names.index("l_agdsp_a") < op_names.index("misc")
    agdsp_op = next(o for o in plan_rev["operations"] if o["partition"] == "l_agdsp_a")
    assert agdsp_op["op"] == "w"
    assert agdsp_op["size_bytes"] == mib
    zero_bytes = Path(agdsp_op["file"]).read_bytes()
    assert len(zero_bytes) == mib and not any(zero_bytes)
    validate_plan_safety(plan_rev)

    # First mocked execute_flash writes all-zero l_agdsp_a and readback-verifies it
    xml_tbl = list(parse_partition_xml(bdir_rev / "partition_list.xml").items())
    staged_files: dict[str, bytes] = {}
    live_misc = bytearray((bdir_rev / "misc").read_bytes())

    def _mock_read_pass1(part: str, sz: int, fname: str) -> bytes:
        if "_rb.bin" in fname or "_after.bin" in fname:
            return staged_files[part][:sz]
        if part == "misc":
            return bytes(live_misc[:sz])
        return (bdir_rev / part).read_bytes()[:sz]

    def _mock_cmd(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_files[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            staged = Path(str(args[3])).read_bytes()
            live_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = staged
            staged_files["misc"] = bytes(live_misc)
        return "ok"

    sess1 = MagicMock()
    sess1.table.return_value = xml_tbl
    sess1.read_part.side_effect = _mock_read_pass1
    sess1.cmd.side_effect = _mock_cmd
    sess1._reset_written = True
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess1),
    ):
        res1 = execute_flash(out_rev / "flash_plan.json", tools_dir=tools_rev, execute=True)
    assert res1["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert staged_files["l_agdsp_a"] == b"\x00" * mib

    # Second mocked execute_flash (resume/re-flash when live l_agdsp_a is already all-zero) skips write
    staged_files2: dict[str, bytes] = {}
    live_misc2 = bytearray((bdir_rev / "misc").read_bytes())

    def _mock_read_pass2(part: str, sz: int, fname: str) -> bytes:
        if "_rb.bin" in fname or "_after.bin" in fname:
            return staged_files2[part][:sz]
        if part == "l_agdsp_a" and "_pre.bin" in fname:
            return b"\x00" * sz
        if part == "misc":
            return bytes(live_misc2[:sz])
        return (bdir_rev / part).read_bytes()[:sz]

    def _mock_cmd2(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_files2[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            staged = Path(str(args[3])).read_bytes()
            live_misc2[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = staged
            staged_files2["misc"] = bytes(live_misc2)
        return "ok"

    sess2 = MagicMock()
    sess2.table.return_value = xml_tbl
    sess2.read_part.side_effect = _mock_read_pass2
    sess2.cmd.side_effect = _mock_cmd2
    sess2._reset_written = True
    out_rev_retry = out_rev / "retry_clean"
    out_rev_retry.mkdir()
    retry_plan = out_rev_retry / "flash_plan.json"
    shutil.copy2(out_rev / "flash_plan.json", retry_plan)
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess2),
    ):
        res2 = execute_flash(retry_plan, tools_dir=tools_rev, execute=True)
    assert res2["results"]["l_agdsp_a"]["method"] == "already_verified"
    assert "l_agdsp_a" not in staged_files2

    # Case 2: Even-OTA forward-slot (_a Android, _b OpenWrt) with populated l_agdsp_b
    bdir_ota = tmp_path / "fwd_ota_agdsp_bdir"
    shutil.copytree(synthetic_env["backup_dir"], bdir_ota)
    (bdir_ota / "l_agdsp_a").write_bytes(b"\x11" * mib)
    (bdir_ota / "l_agdsp_b").write_bytes(b"\x22" * mib)
    _add_xml_partitions(bdir_ota, [("l_agdsp_a", 1), ("l_agdsp_b", 1)])
    _rehash_backup(bdir_ota)
    plan_ota = build_profile(
        backup_dir=bdir_ota,
        profile_id="2-dual-stock-openwrt",
        out_dir=tmp_path / "out_fwd_ota",
        tools_dir=synthetic_env["tools_dir"],
    )
    assert plan_ota["android_slot"] == "a" and plan_ota["openwrt_slot"] == "b"
    assert plan_ota["l_agdsp_zeroed_for_openwrt"] is True
    assert "l_agdsp_b" in [o["partition"] for o in plan_ota["operations"]]
    assert "l_agdsp_a" not in [o["partition"] for o in plan_ota["operations"]]
    validate_plan_safety(plan_ota)

    # Case 3: Fresh forward-slot (_a Android, _b OpenWrt) with all-zero l_agdsp_b skips zero-wipe op
    bdir_fresh = tmp_path / "fwd_fresh_agdsp_bdir"
    shutil.copytree(synthetic_env["backup_dir"], bdir_fresh)
    (bdir_fresh / "l_agdsp_a").write_bytes(b"\x11" * mib)
    (bdir_fresh / "l_agdsp_b").write_bytes(b"\x00" * mib)
    _add_xml_partitions(bdir_fresh, [("l_agdsp_a", 1), ("l_agdsp_b", 1)])
    _rehash_backup(bdir_fresh)
    plan_fresh = build_profile(
        backup_dir=bdir_fresh,
        profile_id="2-dual-stock-openwrt",
        out_dir=tmp_path / "out_fwd_fresh",
        tools_dir=synthetic_env["tools_dir"],
    )
    assert plan_fresh["l_agdsp_zeroed_for_openwrt"] is False
    assert "l_agdsp_b" not in [o["partition"] for o in plan_fresh["operations"]]
    validate_plan_safety(plan_fresh)
