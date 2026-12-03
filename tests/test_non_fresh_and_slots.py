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
    buf[0x488 : 0x488 + len(tag)] = tag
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


def test_v124_dsp_live_precheck_ext4_snapshot_drift_bounds_and_bcab_reconcile(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Exercise omitted-DSP live check, readback failure gate, ext4 UUID+snapshot capture, bounded boot/BCAB drift, zero-tries rollback sync, interrupted BCAB reconciliation, and serial redaction."""
    import copy
    import json
    from common import sha256_bytes
    from flash_images import _is_expected_openwrt_bcab_drift, _is_expected_openwrt_ext4_drift

    mib = 1 << 20

    def _add_xml_parts(bdir: Path, extras: list[tuple[str, int]]) -> None:
        xml_lines = (bdir / "partition_list.xml").read_text(encoding="utf-8").splitlines()
        new_elems = [f'  <Partition id="{n}" size="{s}"/>' for n, s in extras]
        (bdir / "partition_list.xml").write_text("\n".join(xml_lines[:-1] + new_elems + [xml_lines[-1]]), encoding="utf-8")

    # 1. Omitted l_agdsp_b (all-zero in backup) MUST abort before any write if live hardware has non-zero DSP
    bdir_om = tmp_path / "v124_omitted_dsp"
    shutil.copytree(synthetic_env["backup_dir"], bdir_om)
    (bdir_om / "l_agdsp_b").write_bytes(b"\x00" * mib)
    _add_xml_parts(bdir_om, [("l_agdsp_b", 1)])
    _rehash_backup(bdir_om)
    out_om = tmp_path / "v124_omitted_out"
    build_profile(backup_dir=bdir_om, profile_id="2-dual-stock-openwrt", out_dir=out_om, tools_dir=synthetic_env["tools_dir"])
    sess_om = MagicMock()
    sess_om.table.return_value = list(parse_partition_xml(bdir_om / "partition_list.xml").items())
    sess_om.read_part.side_effect = lambda p, sz, _fn: (b"\x5a" * sz) if p == "l_agdsp_b" else (bdir_om / p).read_bytes()[:sz]
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_om):
        with pytest.raises(RuntimeError, match="unexpectedly non-zero on device despite being omitted"):
            execute_flash(out_om / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True)
    sess_om.cmd.assert_not_called()

    # 2. Failed DSP readback aborts BEFORE misc+2048 wof, AND allow_dirty_target cannot skip DSP baseline mismatch
    bdir_dp = tmp_path / "v124_dsp_pop"
    shutil.copytree(synthetic_env["backup_dir"], bdir_dp)
    (bdir_dp / "l_agdsp_b").write_bytes(b"\x5a" * mib)
    _add_xml_parts(bdir_dp, [("l_agdsp_b", 1)])
    _rehash_backup(bdir_dp)
    out_dp = tmp_path / "v124_dsp_pop_out"
    plan_dp = build_profile(backup_dir=bdir_dp, profile_id="2-dual-stock-openwrt", out_dir=out_dp, tools_dir=synthetic_env["tools_dir"])

    sess_rb = MagicMock()
    sess_rb.table.return_value = list(parse_partition_xml(bdir_dp / "partition_list.xml").items())
    staged_rb: dict[str, bytes] = {}

    def _rb_fail_read(part: str, sz: int, fname: str) -> bytes:
        if "_rb.bin" in fname:
            return (b"\xff" * sz) if part == "l_agdsp_b" else staged_rb[part][:sz]
        return (bdir_dp / part).read_bytes()[:sz]

    def _rb_cmd(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_rb[str(args[1])] = Path(str(args[2])).read_bytes()
        return "ok"

    sess_rb.read_part.side_effect = _rb_fail_read
    sess_rb.cmd.side_effect = _rb_cmd
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rb):
        with pytest.raises(RuntimeError, match="Readback SHA mismatch on l_agdsp_b"):
            execute_flash(out_dp / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True)
    rb_state = json.loads((out_dp / "flash-run" / "flash_state.json").read_text(encoding="utf-8"))
    assert rb_state["slot_switched"] is False and rb_state["failed_stage"] == "readback:l_agdsp_b"
    assert not any(c.args[0][0] == "wof" for c in sess_rb.cmd.call_args_list)

    sess_dirty = MagicMock()
    sess_dirty.table.return_value = list(parse_partition_xml(bdir_dp / "partition_list.xml").items())
    staged_dirty: dict[str, bytes] = {}
    sess_dirty.read_part.side_effect = (
        lambda p, sz, fn: staged_dirty[p][:sz]
        if "_rb.bin" in fn
        else ((b"\x99" * sz) if (p == "l_agdsp_b" and "_pre.bin" in fn) else (bdir_dp / p).read_bytes()[:sz])
    )
    sess_dirty.cmd.side_effect = (
        lambda args, _ok, **_kw: staged_dirty.__setitem__(str(args[1]), Path(str(args[2])).read_bytes())
        if args[0] in ("w", "w_force")
        else "ok"
    )
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_dirty):
        with pytest.raises(RuntimeError, match="differs from verified backup baseline"):
            execute_flash(out_dp / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, allow_dirty_target=True)
    assert staged_dirty == {}
    sess_dirty.cmd.assert_not_called()

    # 3. Ext4 UUID/geometry guard + pre_overwrite_snapshots/fulldumpdb capture
    bdir_ext = tmp_path / "v124_ext4_bak"
    tools_ext = tmp_path / "v124_ext4_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir_ext)
    shutil.copytree(synthetic_env["tools_dir"], tools_ext)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    _install_openwrt_slot_and_retarget_tools(bdir_ext, tools_ext, android_slot="a", openwrt_slot="b")

    def _ext4_with_meta(uuid16: bytes, wtime: int, mnt: int) -> bytes:
        b = bytearray(mib)
        b[0x438:0x43A] = b"\x53\xef"
        b[0x418:0x41C] = struct.pack("<I", 2)  # 4 KiB blocks
        b[0x430:0x434] = struct.pack("<I", wtime)
        b[0x434:0x436] = struct.pack("<H", mnt)
        b[0x468:0x478] = uuid16
        return bytes(b)

    bak_ext = _ext4_with_meta(b"\xaa" * 16, wtime=1000, mnt=5)
    (bdir_ext / "fulldumpdb").write_bytes(bak_ext)
    _rehash_backup(bdir_ext)
    live_ext_same = _ext4_with_meta(b"\xaa" * 16, wtime=1015, mnt=6)
    live_ext_foreign = _ext4_with_meta(b"\xbb" * 16, wtime=1015, mnt=6)
    assert _is_expected_openwrt_ext4_drift(live_ext_same[:4096], bak_ext[:4096]) is True
    assert _is_expected_openwrt_ext4_drift(live_ext_foreign[:4096], bak_ext[:4096]) is False

    out_ext = tmp_path / "v124_ext4_out"
    build_profile(backup_dir=bdir_ext, profile_id="2-dual-stock-openwrt", out_dir=out_ext, tools_dir=tools_ext)
    xml_ext = list(parse_partition_xml(bdir_ext / "partition_list.xml").items())
    staged_ext: dict[str, bytes] = {}
    live_misc_ext = bytearray((bdir_ext / "misc").read_bytes())
    sess_ext = MagicMock()
    sess_ext.table.return_value = xml_ext
    sess_ext.read_part.side_effect = (
        lambda p, sz, fn: staged_ext[p][:sz]
        if ("_rb.bin" in fn or "_after.bin" in fn)
        else (bytes(live_misc_ext[:sz]) if p == "misc" else (live_ext_same[:sz] if p == "fulldumpdb" else (bdir_ext / p).read_bytes()[:sz]))
    )
    def _ext_cmd(args: list[object], _ok: str, **_kw: object) -> str:
        if args[0] in ("w", "w_force"):
            staged_ext[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            live_misc_ext[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            staged_ext["misc"] = bytes(live_misc_ext)
        return "ok"

    sess_ext.cmd.side_effect = _ext_cmd
    sess_ext._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_ext):
        res_ext = execute_flash(out_ext / "flash_plan.json", tools_dir=tools_ext, execute=True)
    snap_info = res_ext["pre_overwrite_snapshots"]["fulldumpdb"]
    snap_path = Path(snap_info["file"])
    assert snap_path.is_file() and sha256_bytes(snap_path.read_bytes()) == sha256_bytes(live_ext_same) == snap_info["sha256"]
    assert Path(snap_info["sha256_file"]).is_file()

    # 4. Bounded boot-log drift allows real-world 881 KiB early-recorder writes, rejects >8 MiB writes, & BCAB drift rejects tries increase / successful flip
    full_sz = 58 << 20
    bak_bt = make_synthetic_boot_v4(encode_lz4_legacy_stored(encode_newc_cpio([])), kernel=b"KERN" * 256, total_size=full_sz)
    real_world_881k = bytearray(bak_bt)
    real_world_881k[0x3000000 : 0x3000013] = b"MU300-PERSIST-BEGIN"
    real_world_881k[0x3000000 + 902187] = 0x55
    assert _is_expected_openwrt_boot_log_drift(bytes(real_world_881k), bak_bt) is True
    bad_over_window = bytearray(bak_bt)
    bad_over_window[0x3000000 : 0x3000013] = b"MU300-PERSIST-BEGIN"
    bad_over_window[0x3000000 + (8 * 1024 * 1024) + 16] = 0x77
    assert _is_expected_openwrt_boot_log_drift(bytes(bad_over_window), bak_bt) is False

    base_ow_bcab = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)
    inc_tries = bytearray(base_ow_bcab)
    inc_tries[14] = (inc_tries[14] & 0x8F) | (4 << 4)
    struct.pack_into("<I", inc_tries, 28, zlib.crc32(bytes(inc_tries[:28])) & 0xFFFFFFFF)
    assert _is_expected_openwrt_bcab_drift(bytes(inc_tries), base_ow_bcab, android_slot="a", openwrt_slot="b") is False

    flip_succ = bytearray(base_ow_bcab)
    flip_succ[14] |= 0x80
    struct.pack_into("<I", flip_succ, 28, zlib.crc32(bytes(flip_succ[:28])) & 0xFFFFFFFF)
    assert _is_expected_openwrt_bcab_drift(bytes(flip_succ), base_ow_bcab, android_slot="a", openwrt_slot="b") is False

    # 5. Rollback agrees with builder when backup misc Android slot has tries=0, successful=False
    bdir_dead = tmp_path / "v124_dead_try"
    shutil.copytree(synthetic_env["backup_dir"], bdir_dead)
    dead_bcab = bytearray(build_slot_bcab_block("a", trial=False))
    dead_bcab[12] = 0x0F  # prio=15, tries=0, succ=0
    struct.pack_into("<I", dead_bcab, 28, zlib.crc32(bytes(dead_bcab[:28])) & 0xFFFFFFFF)
    misc_dead = bytearray((bdir_dead / "misc").read_bytes())
    misc_dead[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = bytes(dead_bcab)
    (bdir_dead / "misc").write_bytes(bytes(misc_dead))
    _rehash_backup(bdir_dead)
    out_dead = tmp_path / "v124_dead_out"
    build_profile(backup_dir=bdir_dead, profile_id="2-dual-stock-openwrt", out_dir=out_dead, tools_dir=synthetic_env["tools_dir"])
    dry_dead = execute_rollback_a(out_dead / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=False)
    assert dry_dead["rollback_sha256"] == sha256_bytes(build_slot_bcab_block("a", trial=False))

    # 6. Interrupted BCAB commit reconciliation succeeds ONLY when all w_ops match target digests
    out_rec = tmp_path / "v124_reconcile_out"
    plan_rec = build_profile(
        backup_dir=synthetic_env["backup_dir"], profile_id="2-dual-stock-openwrt", out_dir=out_rec, tools_dir=synthetic_env["tools_dir"]
    )
    target_by_part = {o["partition"]: Path(o["file"]).read_bytes() for o in plan_rec["operations"] if o["op"] in ("w", "w_force")}
    committed_trial = Path([o["file"] for o in plan_rec["operations"] if o["partition"] == "misc"][0]).read_bytes()
    committed_misc = bytearray((synthetic_env["backup_dir"] / "misc").read_bytes())
    committed_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = committed_trial

    sess_rec_ok = MagicMock()
    sess_rec_ok.table.return_value = list(parse_partition_xml(synthetic_env["backup_dir"] / "partition_list.xml").items())
    sess_rec_ok.read_part.side_effect = (
        lambda p, sz, _fn: bytes(committed_misc[:sz])
        if p == "misc"
        else target_by_part.get(p, (synthetic_env["backup_dir"] / p).read_bytes())[:sz]
    )
    sess_rec_ok._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rec_ok):
        res_rec = execute_flash(out_rec / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True)
    assert res_rec["reconciled_committed_bcab"] is True and res_rec["status"] == "FLASH_AND_READBACK_VERIFIED"
    sess_rec_ok.cmd.assert_not_called()

    sess_rec_bad = MagicMock()
    sess_rec_bad.table.return_value = list(parse_partition_xml(synthetic_env["backup_dir"] / "partition_list.xml").items())
    sess_rec_bad.read_part.side_effect = (
        lambda p, sz, _fn: bytes(committed_misc[:sz])
        if p == "misc"
        else ((b"\x11" * sz) if p == "boot_b" else target_by_part.get(p, (synthetic_env["backup_dir"] / p).read_bytes())[:sz])
    )
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rec_bad):
        with pytest.raises(RuntimeError, match="already holds committed OpenWrt trial BCAB"):
            execute_flash(out_rec / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True)
    sess_rec_bad.cmd.assert_not_called()

    # 7. USB topology mismatch redacts raw serials in exceptions & failure reports
    raw_secret_plan_ser = "RAW-PLAN-SER-12345"
    raw_secret_live_ser = "RAW-LIVE-SER-67890"
    out_ser = tmp_path / "v124_ser_out"
    build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="2-dual-stock-openwrt",
        out_dir=out_ser,
        tools_dir=synthetic_env["tools_dir"],
        usb_topology={"bus": 1, "port_path": "1-2", "serial": raw_secret_plan_ser},
    )
    sess_ser = MagicMock()
    sess_ser.table.return_value = list(parse_partition_xml(synthetic_env["backup_dir"] / "partition_list.xml").items())
    sess_ser.read_part.side_effect = lambda p, sz, _fn: (synthetic_env["backup_dir"] / p).read_bytes()[:sz]
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_ser):
        with pytest.raises(RuntimeError) as ser_exc:
            execute_flash(
                out_ser / "flash_plan.json",
                tools_dir=synthetic_env["tools_dir"],
                execute=True,
                usb_topology={"bus": 1, "port_path": "1-2", "serial": raw_secret_live_ser},
            )
    err_msg = str(ser_exc.value)
    assert "sha256:" in err_msg and raw_secret_plan_ser not in err_msg and raw_secret_live_ser not in err_msg
    rep_ser_txt = (out_ser / "flash-run" / "flash_failure_report.json").read_text(encoding="utf-8")
    assert raw_secret_plan_ser not in rep_ser_txt and raw_secret_live_ser not in rep_ser_txt


def test_v124_round2_dsp_prewrite_ext4_snapshot_bcab_and_postboot_reconcile(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-2 flash safety: omitted zero-cap DSP, zero-preceding-writes on DSP mismatch, unique O_EXCL snapshots, BCAB padding/reverse slot, and post-boot drift reconciliation."""
    from flash_images import _is_expected_openwrt_bcab_drift, _is_expected_openwrt_ext4_drift

    mib = 1 << 20

    def _rehash(bdir: Path) -> None:
        lines = []
        for p in sorted(bdir.iterdir()):
            if p.is_file() and p.name not in ("SHA256SUMS.txt", "verification_report.json"):
                lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
        (bdir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 1. Omitted DSP partition with unknown/0 GPT capacity fails closed before any write
    bdir_0cap = tmp_path / "r2_0cap_dsp"
    shutil.copytree(synthetic_env["backup_dir"], bdir_0cap)
    (bdir_0cap / "l_agdsp_b").write_bytes(b"\x00" * 4096)
    xml_lines = (bdir_0cap / "partition_list.xml").read_text(encoding="utf-8").splitlines()
    (bdir_0cap / "partition_list.xml").write_text(
        "\n".join(xml_lines[:-1] + ['  <Partition id="l_agdsp_b" size="0"/>', xml_lines[-1]]),
        encoding="utf-8",
    )
    _rehash(bdir_0cap)
    out_0cap = tmp_path / "r2_0cap_out"
    build_profile(backup_dir=bdir_0cap, profile_id="2-dual-stock-openwrt", out_dir=out_0cap, tools_dir=synthetic_env["tools_dir"])
    sess_0cap = MagicMock()
    sess_0cap.table.return_value = list(parse_partition_xml(bdir_0cap / "partition_list.xml").items())
    sess_0cap.read_part.side_effect = lambda p, sz, _fn: (bdir_0cap / p).read_bytes()[:sz]
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_0cap):
        with pytest.raises(RuntimeError, match="GPT capacity is missing or zero"):
            execute_flash(out_0cap / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True)
    sess_0cap.cmd.assert_not_called()

    # 2. Additional ext4 superblock geometry fields & BCAB suffix padding + reverse slot (_b Android / _a OpenWrt)
    def _ext4_hdr(uuid16: bytes, wtime: int, mnt: int, blocks_per_grp: int = 8192, inode_sz: int = 256) -> bytes:
        b = bytearray(4096)
        b[0x438:0x43A] = b"\x53\xef"
        b[0x418:0x41C] = struct.pack("<I", 2)
        b[0x420:0x424] = struct.pack("<I", blocks_per_grp)
        b[0x430:0x434] = struct.pack("<I", wtime)
        b[0x434:0x436] = struct.pack("<H", mnt)
        b[0x458:0x45A] = struct.pack("<H", inode_sz)
        b[0x468:0x478] = uuid16
        return bytes(b)

    e_base = _ext4_hdr(b"\x11" * 16, 1000, 1)
    assert _is_expected_openwrt_ext4_drift(_ext4_hdr(b"\x11" * 16, 1020, 2, 8192, 256), e_base) is True
    assert _is_expected_openwrt_ext4_drift(_ext4_hdr(b"\x11" * 16, 1020, 2, 4096, 256), e_base) is False
    assert _is_expected_openwrt_ext4_drift(_ext4_hdr(b"\x11" * 16, 1020, 2, 8192, 128), e_base) is False

    bc_b_stock = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=3)
    bc_b_dec = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)
    assert _is_expected_openwrt_bcab_drift(bc_b_dec, bc_b_stock, android_slot="a", openwrt_slot="b") is True
    bad_pad = bytearray(bc_b_dec)
    bad_pad[2] = ord("X")
    struct.pack_into("<I", bad_pad, 28, zlib.crc32(bytes(bad_pad[:28])) & 0xFFFFFFFF)
    assert _is_expected_openwrt_bcab_drift(bytes(bad_pad), bc_b_stock, android_slot="a", openwrt_slot="b") is False

    bc_rev_stock = build_trial_bcab(build_slot_bcab_block("b", trial=False), "a", tries=3)
    bc_rev_dec = build_trial_bcab(build_slot_bcab_block("b", trial=False), "a", tries=1)
    assert _is_expected_openwrt_bcab_drift(bc_rev_dec, bc_rev_stock, android_slot="b", openwrt_slot="a") is True

    # 3. allow_dirty_target=True still captures unique O_EXCL fulldumpdb snapshots without overwriting prior runs, and rejects symlinked snapshot dirs
    bdir_sn = tmp_path / "r2_snap_bak"
    shutil.copytree(synthetic_env["backup_dir"], bdir_sn)
    (bdir_sn / "fulldumpdb").write_bytes(_ext4_hdr(b"\x22" * 16, 500, 1).ljust(mib, b"\x00"))
    _rehash(bdir_sn)
    out_sn = tmp_path / "r2_snap_out"
    build_profile(backup_dir=bdir_sn, profile_id="2-dual-stock-openwrt", out_dir=out_sn, tools_dir=synthetic_env["tools_dir"])
    live_dirty_fdb = _ext4_hdr(b"\x33" * 16, 900, 9).ljust(mib, b"\x11")

    snap_files: list[Path] = []
    for run_idx in range(2):
        staged_sn: dict[str, bytes] = {}
        live_misc_sn = bytearray((bdir_sn / "misc").read_bytes())
        sess_sn = MagicMock()
        sess_sn.table.return_value = list(parse_partition_xml(bdir_sn / "partition_list.xml").items())
        sess_sn.read_part.side_effect = (
            lambda p, sz, fn, s_map=staged_sn, m_arr=live_misc_sn: s_map[p][:sz]
            if ("_rb.bin" in fn or "_after.bin" in fn)
            else (bytes(m_arr[:sz]) if p == "misc" else (live_dirty_fdb[:sz] if p == "fulldumpdb" else (bdir_sn / p).read_bytes()[:sz]))
        )

        def _sn_cmd(args: list[object], _ok: str, s_map=staged_sn, m_arr=live_misc_sn, **_kw: object) -> str:
            if args[0] in ("w", "w_force"):
                s_map[str(args[1])] = Path(str(args[2])).read_bytes()
            elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
                m_arr[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
                s_map["misc"] = bytes(m_arr)
            return "ok"

        sess_sn.cmd.side_effect = _sn_cmd
        sess_sn._reset_written = True
        with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_sn):
            res_sn = execute_flash(out_sn / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, allow_dirty_target=True)
        snap_p = Path(res_sn["pre_overwrite_snapshots"]["fulldumpdb"]["file"])
        assert snap_p.is_file()
        snap_files.append(snap_p)
    assert snap_files[0] != snap_files[1] and snap_files[0].is_file() and snap_files[1].is_file()

    # Symlink/reparse pre_overwrite_snapshots directory refused
    staged_sym: dict[str, bytes] = {}
    sess_sym = MagicMock()
    sess_sym.table.return_value = list(parse_partition_xml(bdir_sn / "partition_list.xml").items())
    sess_sym.read_part.side_effect = (
        lambda p, sz, fn: staged_sym[p][:sz]
        if ("_rb.bin" in fn or "_after.bin" in fn)
        else (live_dirty_fdb[:sz] if p == "fulldumpdb" else (bdir_sn / p).read_bytes()[:sz])
    )
    sess_sym.cmd.side_effect = (
        lambda args, _ok, **_kw: staged_sym.__setitem__(str(args[1]), Path(str(args[2])).read_bytes())
        if args[0] in ("w", "w_force")
        else "ok"
    )
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess_sym),
        patch("flash_images.is_link_or_reparse", side_effect=lambda p: p.name == "pre_overwrite_snapshots"),
    ):
        with pytest.raises(ValueError, match="Refusing symlink/reparse pre_overwrite_snapshots"):
            execute_flash(out_sn / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, allow_dirty_target=True)

    # 4. Same-slot interrupted BCAB commit (active _b tries=1 -> trial tries=3 -> booted to tries=2) + post-boot boot_b log & fulldumpdb ext4 drift + flash_result.json before close(reboot=True)
    bdir_same = tmp_path / "r2_same_slot"
    tools_same = tmp_path / "r2_same_tools"
    import re

    shutil.copytree(synthetic_env["backup_dir"], bdir_same)
    shutil.copytree(synthetic_env["tools_dir"], tools_same)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    xml_same_txt = (bdir_same / "partition_list.xml").read_text(encoding="utf-8")
    xml_same_txt = re.sub(r'(<Partition[^>]*id="boot_[ab]"[^>]*size=")[^"]+(")', r"\g<1>49\2", xml_same_txt)
    (bdir_same / "partition_list.xml").write_text(xml_same_txt, encoding="utf-8")
    big_stock_boot = make_synthetic_boot_v4(b"STOCK_RAMDISK", kernel=b"STOCK_KERNEL", total_size=49 << 20)
    (bdir_same / "boot_a").write_bytes(big_stock_boot)
    (bdir_same / "boot_b").write_bytes(big_stock_boot)
    _install_openwrt_slot_and_retarget_tools(bdir_same, tools_same, android_slot="a", openwrt_slot="b")
    ow_boot_49 = make_synthetic_boot_v4(
        encode_lz4_legacy_stored(encode_newc_cpio([])),
        kernel=b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00".ljust(1024, b"\x00"),
        total_size=49 << 20,
    )
    (bdir_same / "boot_b").write_bytes(ow_boot_49)
    # Set backup misc to active _b with tries=1 (less than planned trial tries=3)
    misc_tries1 = bytearray((bdir_same / "misc").read_bytes())
    misc_tries1[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=1)
    (bdir_same / "misc").write_bytes(bytes(misc_tries1))
    _rehash(bdir_same)

    out_same = tmp_path / "r2_same_out"
    plan_same = build_profile(backup_dir=bdir_same, profile_id="2-dual-stock-openwrt", out_dir=out_same, tools_dir=tools_same)
    target_map = {o["partition"]: Path(o["file"]).read_bytes() for o in plan_same["operations"] if o["op"] in ("w", "w_force")}
    # Simulate OpenWrt ALREADY booted once from the committed tries=3 trial (tries=2 now in misc+2048, plus monotonic fulldumpdb write & early boot log)
    planned_trial_3 = Path([o["file"] for o in plan_same["operations"] if o["partition"] == "misc"][0]).read_bytes()
    booted_trial_2 = build_trial_bcab(planned_trial_3, "b", tries=2)
    live_misc_booted = bytearray(misc_tries1)
    live_misc_booted[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = booted_trial_2

    orig_boot_target = target_map["boot_b"]
    live_boot_booted = bytearray(orig_boot_target)
    live_boot_booted[0x3000000 : 0x300001A] = b"MU300-PERSIST-BEGINbootlog"

    target_fdb_raw = target_map["fulldumpdb"]
    target_fdb_hdr = bytearray(max(len(target_fdb_raw), 4096))
    target_fdb_hdr[: len(target_fdb_raw)] = target_fdb_raw
    target_fdb_hdr[0x438:0x43A] = b"\x53\xef"
    target_fdb_hdr[0x418:0x41C] = struct.pack("<I", 2)
    target_fdb_hdr[0x430:0x434] = struct.pack("<I", 100)
    target_fdb_hdr[0x434:0x436] = struct.pack("<H", 0)
    target_fdb_hdr[0x468:0x478] = b"\x77" * 16
    iso_fdb = out_same / "stage3" / "rootfs_iso.ext4"
    iso_fdb.write_bytes(bytes(target_fdb_hdr))
    for o in plan_same["operations"]:
        if o["partition"] == "fulldumpdb":
            o["file"] = str(iso_fdb)
            o["size_bytes"] = len(target_fdb_hdr)
            o["sha256"] = hashlib.sha256(bytes(target_fdb_hdr)).hexdigest()
    (out_same / "flash_plan.json").write_text(
        __import__("json").dumps(plan_same, indent=2),
        encoding="utf-8",
    )
    target_map["fulldumpdb"] = bytes(target_fdb_hdr)
    live_fdb_booted = bytearray(target_fdb_hdr)
    live_fdb_booted[0x430:0x434] = struct.pack("<I", 125)
    live_fdb_booted[0x434:0x436] = struct.pack("<H", 1)

    sess_same = MagicMock()
    sess_same.table.return_value = list(parse_partition_xml(bdir_same / "partition_list.xml").items())
    sess_same.read_part.side_effect = (
        lambda p, sz, _fn: bytes(live_misc_booted[:sz])
        if p == "misc"
        else (
            bytes(live_fdb_booted[:sz])
            if p == "fulldumpdb"
            else (
                bytes(live_boot_booted[:sz])
                if p == "boot_b"
                else target_map.get(p, (bdir_same / p).read_bytes())[:sz]
            )
        )
    )
    # Assert flash_result.json is already written on disk AT THE MOMENT close(reboot=True) is invoked!
    res_json_seen_at_close: list[bool] = []

    def _close_after_persist(*_a, **_kw) -> None:
        res_json_seen_at_close.append((out_same / "flash-run" / "flash_result.json").is_file())
        raise RuntimeError("USB disappeared cleanly on reboot")

    sess_same.close.side_effect = _close_after_persist
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_same):
        res_same = execute_flash(out_same / "flash_plan.json", tools_dir=tools_same, execute=True)
    assert res_json_seen_at_close == [True]
    assert res_same["reconciled_committed_bcab"] is True
    assert res_same["status"] == "FLASH_AND_READBACK_VERIFIED"
    assert res_same["results"]["boot_b"]["method"] == "already_verified_post_boot_drift"
    assert res_same["results"]["boot_b"]["observed_sha256"] == hashlib.sha256(bytes(live_boot_booted)).hexdigest()
    assert res_same["results"]["boot_b"]["expected_sha256"] == hashlib.sha256(orig_boot_target).hexdigest()
    assert res_same["results"]["boot_b"]["verified_scope"] == "boot_log_bounded_window"
    assert res_same["results"]["fulldumpdb"]["method"] == "already_verified_post_boot_drift"
    assert res_same["results"]["fulldumpdb"]["observed_sha256"] == hashlib.sha256(bytes(live_fdb_booted)).hexdigest()
    assert res_same["results"]["fulldumpdb"]["expected_sha256"] == hashlib.sha256(bytes(target_fdb_hdr)).hexdigest()
    assert res_same["results"]["fulldumpdb"]["verified_scope"] == "ext4_superblock_header"
    assert (out_same / "flash-run" / "flash_result.json").is_file()
    sess_same.cmd.assert_not_called()


def test_v124_round3_reconcile_ext4_dirty_atomic_staging_and_resume(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-3 flash hardening: 2->3->2 / 2->3->1 vs untouched 2->1, ext4 0x404/0x45C, allow_dirty misc/w_op snapshots, atomic write_json, on_reset_written, resume pending_reset, and staging preflight."""
    import json

    import brom_backup as bb
    import common
    import flash_images as fi
    import kit

    # 1. Same-slot tries=2->3->2 and 2->3->1 reconcile ONLY when targets match, never for untouched stock 2->1
    bdir_t = tmp_path / "r3_tries_bdir"
    tools_t = tmp_path / "r3_tries_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir_t)
    shutil.copytree(synthetic_env["tools_dir"], tools_t)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    _install_openwrt_slot_and_retarget_tools(bdir_t, tools_t, android_slot="a", openwrt_slot="b")
    misc_2 = bytearray((bdir_t / "misc").read_bytes())
    misc_2[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)
    (bdir_t / "misc").write_bytes(bytes(misc_2))
    _rehash_backup(bdir_t)

    out_t = tmp_path / "r3_tries_out"
    plan_t = build_profile(backup_dir=bdir_t, profile_id="2-dual-stock-openwrt", out_dir=out_t, tools_dir=tools_t)
    tmap = {o["partition"]: Path(o["file"]).read_bytes() for o in plan_t["operations"] if o["op"] in ("w", "w_force")}
    trial3_bytes = Path([o["file"] for o in plan_t["operations"] if o["partition"] == "misc"][0]).read_bytes()
    misc_1 = bytearray(misc_2)
    misc_1[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(trial3_bytes, "b", tries=1)

    for label, live_misc_buf in (("tries_2_3_2", misc_2), ("tries_2_3_1", misc_1)):
        sess_ok = MagicMock()
        sess_ok.table.return_value = list(parse_partition_xml(bdir_t / "partition_list.xml").items())
        sess_ok.read_part.side_effect = (
            lambda p, sz, _fn, lm=live_misc_buf: bytes(lm[:sz])
            if p == "misc"
            else tmap.get(p, (bdir_t / p).read_bytes())[:sz]
        )
        sess_ok._reset_written = True
        with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_ok):
            res_rec = execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True)
        assert res_rec["reconciled_committed_bcab"] is True, label
        sess_ok.cmd.assert_not_called()

    # Untouched 2->1 (targets still hold backup bytes != plan target bytes) MUST NOT reconcile and MUST execute writes
    written_untouched: dict[str, bytes] = {}
    live_misc_unt = bytearray(misc_1)

    def _untouched_read(p: str, sz: int, fn: str) -> bytes:
        if "_rb.bin" in fn or "_after.bin" in fn:
            return written_untouched[p][:sz]
        if p == "misc":
            return bytes(live_misc_unt[:sz])
        return (bdir_t / p).read_bytes()[:sz]

    def _untouched_cmd(args: list, _ok: str, **_kw) -> str:
        if args[0] in ("w", "w_force"):
            written_untouched[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            live_misc_unt[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            written_untouched["misc"] = bytes(live_misc_unt)
        return "ok"

    sess_unt = MagicMock()
    sess_unt.table.return_value = list(parse_partition_xml(bdir_t / "partition_list.xml").items())
    sess_unt.read_part.side_effect = _untouched_read
    sess_unt.cmd.side_effect = _untouched_cmd
    sess_unt._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_unt):
        res_unt = execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True)
    assert res_unt["reconciled_committed_bcab"] is False
    assert sess_unt.cmd.call_count >= 1

    # 2. _is_expected_openwrt_ext4_drift rejects 0x404 and 0x45C mutations
    base_ext4 = bytearray(4096)
    base_ext4[0x438:0x43A] = b"\x53\xef"
    base_ext4[0x468:0x478] = b"\x22" * 16
    assert fi._is_expected_openwrt_ext4_drift(bytes(base_ext4), bytes(base_ext4)) is True
    bad_0x404 = bytearray(base_ext4)
    bad_0x404[0x404] = 9
    assert fi._is_expected_openwrt_ext4_drift(bytes(bad_0x404), bytes(base_ext4)) is False
    bad_0x45c = bytearray(base_ext4)
    bad_0x45c[0x45C] = 7
    assert fi._is_expected_openwrt_ext4_drift(bytes(bad_0x45c), bytes(base_ext4)) is False

    # 3. allow_dirty_target=True rejects unsafe misc without Android fallback AND snapshots dirty misc + dirty non-fulldumpdb w_op
    bad_fb = bytearray(build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=3))
    bad_fb[12] = 0
    struct.pack_into("<I", bad_fb, 28, zlib.crc32(bytes(bad_fb[:28])) & 0xFFFFFFFF)
    bad_misc_buf = bytearray((bdir_t / "misc").read_bytes())
    bad_misc_buf[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = bytes(bad_fb)
    bad_written: dict[str, bytes] = {}
    sess_bad_dirty = MagicMock()
    sess_bad_dirty.table.return_value = list(parse_partition_xml(bdir_t / "partition_list.xml").items())
    sess_bad_dirty.read_part.side_effect = (
        lambda p, sz, fn: bad_written[p][:sz]
        if ("_rb.bin" in fn or "_after.bin" in fn) and p in bad_written
        else (bytes(bad_misc_buf[:sz]) if p == "misc" else (bdir_t / p).read_bytes()[:sz])
    )
    sess_bad_dirty.cmd.side_effect = (
        lambda args, _ok, **_kw: bad_written.__setitem__(str(args[1]), Path(str(args[2])).read_bytes()) or "ok"
        if args[0] in ("w", "w_force")
        else "ok"
    )
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_bad_dirty):
        with pytest.raises(RuntimeError, match="Unsafe live misc\\+2048 BCAB under allow_dirty_target=True"):
            execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True, allow_dirty_target=True)

    dirty_boot_live = bytearray((bdir_t / "boot_b").read_bytes())
    dirty_boot_live[128:136] = b"DIRTY_B!"
    dirty_misc_live = bytearray(build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=5))
    dirty_misc_full = bytearray((bdir_t / "misc").read_bytes())
    dirty_misc_full[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = dirty_misc_live
    dirty_written: dict[str, bytes] = {}
    dirty_misc_cur = bytearray(dirty_misc_full)

    def _dirty_read(p: str, sz: int, fn: str) -> bytes:
        if "_rb.bin" in fn or "_after.bin" in fn:
            return dirty_written[p][:sz]
        if p == "misc":
            return bytes(dirty_misc_cur[:sz])
        if p == "boot_b":
            return bytes(dirty_boot_live[:sz])
        return (bdir_t / p).read_bytes()[:sz]

    def _dirty_cmd(args: list, _ok: str, **_kw) -> str:
        if args[0] in ("w", "w_force"):
            dirty_written[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            dirty_misc_cur[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            dirty_written["misc"] = bytes(dirty_misc_cur)
        return "ok"

    sess_dirty = MagicMock()
    sess_dirty.table.return_value = list(parse_partition_xml(bdir_t / "partition_list.xml").items())
    sess_dirty.read_part.side_effect = _dirty_read
    sess_dirty.cmd.side_effect = _dirty_cmd
    sess_dirty._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_dirty):
        res_dirty = execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True, allow_dirty_target=True)
    assert "boot_b" in res_dirty["pre_overwrite_snapshots"]
    assert "misc" in res_dirty["pre_overwrite_snapshots"]
    assert Path(res_dirty["pre_overwrite_snapshots"]["boot_b"]["file"]).read_bytes() == bytes(dirty_boot_live)
    assert Path(res_dirty["pre_overwrite_snapshots"]["misc"]["file"]).read_bytes() == bytes(dirty_misc_full)

    # 4. Atomic write_json + SpdSession on_reset_written before proc.wait() + pre-reset close on error
    wj_dir = tmp_path / "r3_wj"
    wj_dir.mkdir()
    wj_file = wj_dir / "state.json"
    common.write_json(wj_file, {"ok": 1})
    assert list(wj_dir.glob("*.tmp")) == []
    with patch("common.is_link_or_reparse", return_value=True):
        with pytest.raises(ValueError, match="Refusing symlink/junction/reparse JSON target"):
            common.write_json(wj_file, {"ok": 2})

    events: list[str] = []

    class _FakeProc:
        def __init__(self) -> None:
            self.stdin = MagicMock()
            self.stdin.write.side_effect = lambda s: events.append(f"write:{s.strip()}")

        def poll(self):
            return None if "wait" not in events else 0

        def wait(self, timeout: float = 15.0) -> int:
            events.append("wait")
            return 0

    fake_sess = object.__new__(bb.SpdSession)
    fake_sess.proc = _FakeProc()
    fake_sess.log = MagicMock(closed=False)
    fake_sess._reader_thread = None
    fake_sess._reset_written = False
    fake_sess.on_reset_written = lambda: events.append("on_reset_written")
    fake_sess.close(reboot=True)
    assert fake_sess._reset_written is True
    assert events.index("write:\"reset\"") < events.index("on_reset_written") < events.index("wait")

    sess_fail_pre = MagicMock()
    sess_fail_pre.table.side_effect = RuntimeError("table failed pre-reset")
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess_fail_pre),
        pytest.raises(RuntimeError, match="table failed pre-reset"),
    ):
        execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True)
    sess_fail_pre.close.assert_called_once_with(reboot=False)

    # 5. kit.run_auto --resume accepts pending_reset checkpoint when OpenWrt TCP:22 is alive
    work_res = tmp_path / "r3_resume_ws"
    res_dir = work_res / "build"
    res_bdir = tmp_path / "r3_resume_bdir"
    shutil.copytree(synthetic_env["backup_dir"], res_bdir)
    res_plan = build_profile(backup_dir=res_bdir, profile_id="2-dual-stock-openwrt", out_dir=res_dir, tools_dir=synthetic_env["tools_dir"])
    res_plan_sha = common.sha256_file(res_dir / "flash_plan.json")
    ckpt = {
        "status": "FLASH_AND_READBACK_VERIFIED",
        "profile": "2-dual-stock-openwrt",
        "plan_sha256": res_plan_sha,
        "backup_sha256sums_sha256": res_plan["backup_sha256sums_sha256"],
        "reset_sent": False,
        "reset_stage": "pending_reset",
    }
    common.write_json(res_dir / "flash-run" / "flash_result.json", ckpt)
    common.write_json(res_dir / "flash-run" / "flash_state.json", ckpt)
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    with (
        patch("kit.fetch_and_extract", return_value={"status": "ok"}),
        patch("kit.run_preflight", return_value={"ready": True, "blocking_reasons": [], "host_routes": {"usb_default_route_leak": False}}),
        patch("kit.socket.create_connection", return_value=fake_sock),
        patch("kit.execute_flash", side_effect=AssertionError("Must not re-flash on valid pending_reset resume")),
        patch("kit.provision_openwrt", return_value={"status": "OPENWRT_PROVISIONED"}),
        patch("kit.verify_environment", return_value={"overall_status": "PASS"}),
    ):
        r_resumed = kit.run_auto(
            kit.build_parser().parse_args([
                "auto",
                "--profile", "2-dual-stock-openwrt",
                "--work-dir", str(work_res),
                "--backup-dir", str(res_bdir),
                "--tools-dir", str(synthetic_env["tools_dir"]),
                "--reuse-backup",
                "--resume",
                "--skip-openwrt-updater",
                "--no-host-isolate",
                "--execute",
                "--expected-plan-sha256", res_plan_sha,
            ])
        )
    assert r_resumed["flash"]["resumed_from_verified_flash"] is True
    assert r_resumed["flash"]["reset_sent"] is True
    assert r_resumed["flash"]["reset_stage"] == "confirmed_live_boot"

    # 6. Staging disk-space & link/reparse ancestry preflight
    with (
        patch("flash_images.shutil.disk_usage", return_value=shutil._ntuple_diskusage(1024, 512, 512)),
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", side_effect=AssertionError("Must not open SPD session when disk full")),
        pytest.raises(RuntimeError, match="Insufficient free disk space in workspace staging directory"),
    ):
        execute_flash(out_t / "flash_plan.json", tools_dir=tools_t, execute=True)
    anc_p = tmp_path / "anc_a" / "anc_b" / "file.bin"
    anc_p.parent.mkdir(parents=True)
    assert common.has_link_or_reparse_in_ancestry(anc_p, check_fn=lambda p: p == tmp_path / "anc_a") is True
    with (
        patch("common.sys.platform", "darwin"),
        patch("common.os.path.islink", side_effect=lambda p: p == Path("/tmp")),
        patch("common.os.readlink", return_value="private/tmp"),
    ):
        assert common.has_link_or_reparse_in_ancestry(Path("/tmp/work/file.bin"), check_fn=lambda p: p == Path("/tmp")) is False


def test_v124_round4_same_version_active_openwrt_reflash_no_skip(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-4 P1 fix: untouched same-version active OpenWrt (backup boot_b already holds MU300-PERSIST-BEGIN & fulldumpdb same UUID) MUST NOT false-reconcile on tries=2->2 or 2->1."""
    import json
    import re

    bdir_sv = tmp_path / "r4_sv_bdir"
    tools_sv = tmp_path / "r4_sv_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir_sv)
    shutil.copytree(synthetic_env["tools_dir"], tools_sv)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    xml_txt = (bdir_sv / "partition_list.xml").read_text(encoding="utf-8")
    (bdir_sv / "partition_list.xml").write_text(
        re.sub(r'(<Partition[^>]*id="boot_[ab]"[^>]*size=")[^"]+(")', r"\g<1>49\2", xml_txt),
        encoding="utf-8",
    )
    big_a = make_synthetic_boot_v4(b"STOCK_RAMDISK", kernel=b"STOCK_KERNEL", total_size=49 << 20)
    (bdir_sv / "boot_a").write_bytes(big_a)
    (bdir_sv / "boot_b").write_bytes(big_a)
    _install_openwrt_slot_and_retarget_tools(bdir_sv, tools_sv, android_slot="a", openwrt_slot="b")
    ow_49 = make_synthetic_boot_v4(
        encode_lz4_legacy_stored(encode_newc_cpio([])),
        kernel=b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00".ljust(1024, b"\x00"),
        total_size=49 << 20,
    )
    (bdir_sv / "boot_b").write_bytes(ow_49)
    misc_2 = bytearray((bdir_sv / "misc").read_bytes())
    misc_2[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)
    (bdir_sv / "misc").write_bytes(bytes(misc_2))
    _rehash_backup(bdir_sv)

    # Generate exact same-version target boot_b + fulldumpdb, then simulate device already running THAT exact OpenWrt (with boot log in backup boot_b + ext4 drift in fulldumpdb)
    pre_out = tmp_path / "r4_sv_pre_out"
    pre_plan = build_profile(backup_dir=bdir_sv, profile_id="2-dual-stock-openwrt", out_dir=pre_out, tools_dir=tools_sv)
    exact_target_boot = Path([o["file"] for o in pre_plan["operations"] if o["partition"] == "boot_b"][0]).read_bytes()
    bak_boot_with_log = bytearray(exact_target_boot)
    bak_boot_with_log[0x3000000 : 0x300001A] = b"MU300-PERSIST-BEGIN\nprior1"
    (bdir_sv / "boot_b").write_bytes(bytes(bak_boot_with_log))

    fdb_base = bytearray(max((bdir_sv / "fulldumpdb").stat().st_size, 4096))
    fdb_base[0x438:0x43A] = b"\x53\xef"
    fdb_base[0x418:0x41C] = struct.pack("<I", 2)
    fdb_base[0x430:0x434] = struct.pack("<I", 100)
    fdb_base[0x434:0x436] = struct.pack("<H", 0)
    fdb_base[0x468:0x478] = b"\x33" * 16
    (bdir_sv / "fulldumpdb").write_bytes(bytes(fdb_base))
    _rehash_backup(bdir_sv)

    out_sv = tmp_path / "r4_sv_out"
    plan_sv = build_profile(backup_dir=bdir_sv, profile_id="2-dual-stock-openwrt", out_dir=out_sv, tools_dir=tools_sv)
    # Force target fulldumpdb op in plan_sv to also share the UUID so fulldumpdb passes _is_expected_openwrt_ext4_drift
    same_uuid_fdb = out_sv / "stage3" / "rootfs_same_uuid.ext4"
    same_uuid_fdb.write_bytes(bytes(fdb_base))
    for op in plan_sv["operations"]:
        if op["partition"] == "fulldumpdb":
            op["file"] = str(same_uuid_fdb)
            op["size_bytes"] = len(fdb_base)
            op["sha256"] = hashlib.sha256(bytes(fdb_base)).hexdigest()
    (out_sv / "flash_plan.json").write_text(json.dumps(plan_sv, indent=2), encoding="utf-8")

    live_fdb_mounted = bytearray(fdb_base)
    live_fdb_mounted[0x430:0x434] = struct.pack("<I", 120)
    live_fdb_mounted[0x434:0x436] = struct.pack("<H", 1)
    misc_1 = bytearray(misc_2)
    misc_1[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=1)

    for case_name, live_misc_buf in (("same_ver_tries_2_to_2", misc_2), ("same_ver_tries_2_to_1", misc_1)):
        cur_misc = bytearray(live_misc_buf)
        written: dict[str, bytes] = {}

        def _sv_read(p: str, sz: int, fn: str, cm=cur_misc, wmap=written) -> bytes:
            if "_rb.bin" in fn or "_after.bin" in fn:
                return wmap[p][:sz]
            if p == "misc":
                return bytes(cm[:sz])
            if p == "fulldumpdb":
                return bytes(live_fdb_mounted[:sz])
            return (bdir_sv / p).read_bytes()[:sz]

        def _sv_cmd(args: list, _ok: str, cm=cur_misc, wmap=written, **_kw) -> str:
            if args[0] in ("w", "w_force"):
                wmap[str(args[1])] = Path(str(args[2])).read_bytes()
            elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
                cm[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
                wmap["misc"] = bytes(cm)
            return "ok"

        sess_sv = MagicMock()
        sess_sv.table.return_value = list(parse_partition_xml(bdir_sv / "partition_list.xml").items())
        sess_sv.read_part.side_effect = _sv_read
        sess_sv.cmd.side_effect = _sv_cmd
        sess_sv._reset_written = True
        with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_sv):
            res_sv = execute_flash(out_sv / "flash_plan.json", tools_dir=tools_sv, execute=True)
        assert res_sv["reconciled_committed_bcab"] is False, case_name
        assert "boot_b" in written and sess_sv.cmd.call_count >= 1, case_name


def test_v124_round5_same_slot_clock_rollback_and_clean_backup_drift_no_skip(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-5 P1 fix: same-slot reconciliation must not false-skip on RTC clock rollback or clean same-version backup boot drift."""
    import json
    import re

    import common

    # Case A: Batteryless RTC clock rollback on untouched same-version active OpenWrt (target_wtime=100, bak_wtime=500, live_wtime=200, live_mnt=1, tries=2->1)
    bdir_rtc = tmp_path / "r5_rtc_bdir"
    tools_rtc = tmp_path / "r5_rtc_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir_rtc)
    shutil.copytree(synthetic_env["tools_dir"], tools_rtc)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    xml_txt = (bdir_rtc / "partition_list.xml").read_text(encoding="utf-8")
    (bdir_rtc / "partition_list.xml").write_text(
        re.sub(r'(<Partition[^>]*id="boot_[ab]"[^>]*size=")[^"]+(")', r"\g<1>49\2", xml_txt),
        encoding="utf-8",
    )
    big_a = make_synthetic_boot_v4(b"STOCK_RAMDISK", kernel=b"STOCK_KERNEL", total_size=49 << 20)
    (bdir_rtc / "boot_a").write_bytes(big_a)
    (bdir_rtc / "boot_b").write_bytes(big_a)
    _install_openwrt_slot_and_retarget_tools(bdir_rtc, tools_rtc, android_slot="a", openwrt_slot="b")
    ow_49 = make_synthetic_boot_v4(
        encode_lz4_legacy_stored(encode_newc_cpio([])),
        kernel=b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00".ljust(1024, b"\x00"),
        total_size=49 << 20,
    )
    (bdir_rtc / "boot_b").write_bytes(ow_49)
    misc_2 = bytearray((bdir_rtc / "misc").read_bytes())
    misc_2[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)
    (bdir_rtc / "misc").write_bytes(bytes(misc_2))

    fdb_bak = bytearray(max((bdir_rtc / "fulldumpdb").stat().st_size, 4096))
    fdb_bak[0x438:0x43A] = b"\x53\xef"
    fdb_bak[0x418:0x41C] = struct.pack("<I", 2)
    fdb_bak[0x430:0x434] = struct.pack("<I", 500)
    fdb_bak[0x434:0x436] = struct.pack("<H", 0)
    fdb_bak[0x468:0x478] = b"\x44" * 16
    (bdir_rtc / "fulldumpdb").write_bytes(bytes(fdb_bak))
    _rehash_backup(bdir_rtc)

    out_rtc = tmp_path / "r5_rtc_out"
    plan_rtc = build_profile(backup_dir=bdir_rtc, profile_id="2-dual-stock-openwrt", out_dir=out_rtc, tools_dir=tools_rtc)
    fdb_target = bytearray(fdb_bak)
    fdb_target[0x430:0x434] = struct.pack("<I", 100)
    fdb_target_path = out_rtc / "stage3" / "rootfs_rtc_target.ext4"
    fdb_target_path.write_bytes(bytes(fdb_target))
    for op in plan_rtc["operations"]:
        if op["op"] not in ("w", "w_force"):
            continue
        if op["partition"] == "fulldumpdb":
            op["file"] = str(fdb_target_path)
            op["size_bytes"] = len(fdb_target)
            op["sha256"] = hashlib.sha256(bytes(fdb_target)).hexdigest()
        else:
            raw_op = Path(op["file"]).read_bytes()
            (bdir_rtc / op["partition"]).write_bytes(raw_op)
            op["expected_before_sha256"] = op["sha256"]
            op["expected_before_size_bytes"] = len(raw_op)
    _rehash_backup(bdir_rtc)
    plan_rtc["backup_sha256sums_sha256"] = common.sha256_file(bdir_rtc / "SHA256SUMS.txt")
    (out_rtc / "flash_plan.json").write_text(json.dumps(plan_rtc, indent=2), encoding="utf-8")

    misc_1 = bytearray(misc_2)
    misc_1[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=1)
    fdb_live_rtc = bytearray(fdb_bak)
    fdb_live_rtc[0x430:0x434] = struct.pack("<I", 200)
    fdb_live_rtc[0x434:0x436] = struct.pack("<H", 1)

    rtc_written: dict[str, bytes] = {}
    rtc_cur_misc = bytearray(misc_1)

    def _rtc_read(p: str, sz: int, fn: str) -> bytes:
        if "_rb.bin" in fn or "_after.bin" in fn:
            return rtc_written[p][:sz]
        if p == "misc":
            return bytes(rtc_cur_misc[:sz])
        if p == "fulldumpdb":
            return bytes(fdb_live_rtc[:sz])
        return (bdir_rtc / p).read_bytes()[:sz]

    def _rtc_cmd(args: list, _ok: str, **_kw) -> str:
        if args[0] in ("w", "w_force"):
            rtc_written[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            rtc_cur_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            rtc_written["misc"] = bytes(rtc_cur_misc)
        return "ok"

    sess_rtc = MagicMock()
    sess_rtc.table.return_value = list(parse_partition_xml(bdir_rtc / "partition_list.xml").items())
    sess_rtc.read_part.side_effect = _rtc_read
    sess_rtc.cmd.side_effect = _rtc_cmd
    sess_rtc._reset_written = True

    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rtc):
        with pytest.raises(RuntimeError, match="Live partition fulldumpdb differs from verified backup baseline before write"):
            execute_flash(out_rtc / "flash_plan.json", tools_dir=tools_rtc, execute=True, allow_dirty_target=False)
    sess_rtc.cmd.assert_not_called()

    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rtc):
        res_rtc_dirty = execute_flash(out_rtc / "flash_plan.json", tools_dir=tools_rtc, execute=True, allow_dirty_target=True)
    assert res_rtc_dirty["reconciled_committed_bcab"] is False
    assert sess_rtc.cmd.call_count >= 1
    assert "fulldumpdb" in res_rtc_dirty["pre_overwrite_snapshots"]

    # Clean same-version backup: every w_op has sha256 == expected_before_sha256
    bdir_cl = tmp_path / "r5_clean_bdir"
    tools_cl = tmp_path / "r5_clean_tools"
    shutil.copytree(bdir_rtc, bdir_cl)
    shutil.copytree(tools_rtc, tools_cl)
    out_cl = tmp_path / "r5_clean_out"
    plan_cl = build_profile(backup_dir=bdir_cl, profile_id="2-dual-stock-openwrt", out_dir=out_cl, tools_dir=tools_cl)
    fdb_clean = bytearray(max((bdir_cl / "fulldumpdb").stat().st_size, 4096))
    fdb_clean[0x438:0x43A] = b"\x53\xef"
    fdb_clean[0x418:0x41C] = struct.pack("<I", 2)
    fdb_clean[0x430:0x434] = struct.pack("<I", 100)
    fdb_clean[0x434:0x436] = struct.pack("<H", 0)
    fdb_clean[0x468:0x478] = b"\x55" * 16
    fdb_clean_p = out_cl / "stage3" / "rootfs_clean.ext4"
    fdb_clean_p.write_bytes(bytes(fdb_clean))
    for op in plan_cl["operations"]:
        if op["op"] not in ("w", "w_force"):
            continue
        if op["partition"] == "fulldumpdb":
            op["file"] = str(fdb_clean_p)
            op["size_bytes"] = len(fdb_clean)
            op["sha256"] = hashlib.sha256(bytes(fdb_clean)).hexdigest()
            raw_op = bytes(fdb_clean)
        else:
            raw_op = Path(op["file"]).read_bytes()
        (bdir_cl / op["partition"]).write_bytes(raw_op)
        op["expected_before_sha256"] = op["sha256"]
        op["expected_before_size_bytes"] = len(raw_op)
    _rehash_backup(bdir_cl)
    plan_cl["backup_sha256sums_sha256"] = common.sha256_file(bdir_cl / "SHA256SUMS.txt")
    (out_cl / "flash_plan.json").write_text(json.dumps(plan_cl, indent=2), encoding="utf-8")

    cl_tmap = {o["partition"]: Path(o["file"]).read_bytes() for o in plan_cl["operations"] if o["op"] in ("w", "w_force")}
    live_boot_drift = bytearray(cl_tmap["boot_b"])
    live_boot_drift[0x3000000 : 0x3000018] = b"MU300-PERSIST-BEGINcln1\n"
    live_fdb_drift = bytearray(fdb_clean)
    live_fdb_drift[0x430:0x434] = struct.pack("<I", 125)
    live_fdb_drift[0x434:0x436] = struct.pack("<H", 1)

    # Case B: Clean same-version backup + boot/ext4 drift + tries=2->1 MUST NOT false-reconcile and MUST rewrite drifted parts + misc
    cl_written_b: dict[str, bytes] = {}
    cl_misc_b = bytearray(misc_1)

    def _cl_b_read(p: str, sz: int, fn: str) -> bytes:
        if "_rb.bin" in fn or "_after.bin" in fn:
            return cl_written_b[p][:sz]
        if p == "misc":
            return bytes(cl_misc_b[:sz])
        if p == "boot_b":
            return bytes(live_boot_drift[:sz])
        if p == "fulldumpdb":
            return bytes(live_fdb_drift[:sz])
        return cl_tmap.get(p, (bdir_cl / p).read_bytes())[:sz]

    def _cl_b_cmd(args: list, _ok: str, **_kw) -> str:
        if args[0] in ("w", "w_force"):
            cl_written_b[str(args[1])] = Path(str(args[2])).read_bytes()
        elif args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            cl_misc_b[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            cl_written_b["misc"] = bytes(cl_misc_b)
        return "ok"

    sess_cl_b = MagicMock()
    sess_cl_b.table.return_value = list(parse_partition_xml(bdir_cl / "partition_list.xml").items())
    sess_cl_b.read_part.side_effect = _cl_b_read
    sess_cl_b.cmd.side_effect = _cl_b_cmd
    sess_cl_b._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_cl_b):
        res_cl_b = execute_flash(out_cl / "flash_plan.json", tools_dir=tools_cl, execute=True)
    assert res_cl_b["reconciled_committed_bcab"] is False
    assert "boot_b" in cl_written_b and "fulldumpdb" in cl_written_b and "misc" in cl_written_b

    # Case C: All w_ops match byte-for-byte, but live misc is tries=2 (!= planned tries=3) -> MUST still write wof misc
    cl_written_c: dict[str, bytes] = {}
    cl_misc_c = bytearray(misc_2)

    def _cl_c_read(p: str, sz: int, fn: str) -> bytes:
        if "_rb.bin" in fn or "_after.bin" in fn:
            return cl_written_c[p][:sz]
        if p == "misc":
            return bytes(cl_misc_c[:sz])
        return cl_tmap.get(p, (bdir_cl / p).read_bytes())[:sz]

    def _cl_c_cmd(args: list, _ok: str, **_kw) -> str:
        if args[:3] == ["wof", "misc", MISC_BC_OFFSET]:
            cl_misc_c[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = Path(str(args[3])).read_bytes()
            cl_written_c["misc"] = bytes(cl_misc_c)
        return "ok"

    sess_cl_c = MagicMock()
    sess_cl_c.table.return_value = list(parse_partition_xml(bdir_cl / "partition_list.xml").items())
    sess_cl_c.read_part.side_effect = _cl_c_read
    sess_cl_c.cmd.side_effect = _cl_c_cmd
    sess_cl_c._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_cl_c):
        res_cl_c = execute_flash(out_cl / "flash_plan.json", tools_dir=tools_cl, execute=True)
    assert res_cl_c["reconciled_committed_bcab"] is False
    assert "misc" in cl_written_c and sess_cl_c.cmd.call_count >= 1

    # Case D: Interrupted right after wof misc (all w_ops exact AND live misc == planned_trial tries=3) -> cleanly reconciles with 0 writes
    planned_trial_cl = Path([o["file"] for o in plan_cl["operations"] if o["partition"] == "misc"][0]).read_bytes()
    cl_misc_d = bytearray(misc_2)
    cl_misc_d[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = planned_trial_cl
    sess_cl_d = MagicMock()
    sess_cl_d.table.return_value = list(parse_partition_xml(bdir_cl / "partition_list.xml").items())
    sess_cl_d.read_part.side_effect = lambda p, sz, _fn: bytes(cl_misc_d[:sz]) if p == "misc" else cl_tmap.get(p, (bdir_cl / p).read_bytes())[:sz]
    sess_cl_d._reset_written = True
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_cl_d):
        res_cl_d = execute_flash(out_cl / "flash_plan.json", tools_dir=tools_cl, execute=True)
    assert res_cl_d["reconciled_committed_bcab"] is True
    sess_cl_d.cmd.assert_not_called()


def test_v125_prewrite_safe_reboot_and_8mib_boot_log_drift(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Verify v1.2.5 0-write FDL2 auto-reset, post-write reboot=False preservation, and 8 MiB boot-log drift."""
    from types import SimpleNamespace
    import re
    import brom_backup as bb
    import kit

    # 1. Zero-write pre_read:boot_b baseline mismatch with responsive channel -> close(reboot=True), device_mutated=False
    bdir = tmp_path / "v125_prewrite_bdir"
    tools = tmp_path / "v125_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools)
    shutil.copy2(synthetic_env["adb_pubkey"], tmp_path / "id_test_adb.pub")
    _install_openwrt_slot_and_retarget_tools(bdir, tools, android_slot="a", openwrt_slot="b")
    xml_txt = (bdir / "partition_list.xml").read_text(encoding="utf-8")
    xml_txt = re.sub(r'(<Partition[^>]*id="boot_[ab]"[^>]*size=")[^"]+(")', r"\g<1>58\2", xml_txt)
    (bdir / "partition_list.xml").write_text(xml_txt, encoding="utf-8")
    big_stock = make_synthetic_boot_v4(b"STOCK_RAMDISK", kernel=b"STOCK_KERNEL", total_size=58 << 20)
    (bdir / "boot_a").write_bytes(big_stock)
    (bdir / "boot_b").write_bytes(
        make_synthetic_boot_v4(
            encode_lz4_legacy_stored(encode_newc_cpio([])),
            kernel=b"Linux version 6.12.94-u30pro-p1 (openwrt@builder) #1 SMP\x00".ljust(1024, b"\x00"),
            total_size=58 << 20,
        )
    )
    _rehash_backup(bdir)

    out1 = tmp_path / "v125_out1"
    plan1 = build_profile(backup_dir=bdir, profile_id="2-dual-stock-openwrt", out_dir=out1, tools_dir=tools)
    tbl1 = list(parse_partition_xml(bdir / "partition_list.xml").items())
    tmap1 = {o["partition"]: Path(o["file"]).read_bytes() for o in plan1["operations"] if o["op"] in ("w", "w_force")}
    unexpected_boot = bytearray((bdir / "boot_b").read_bytes())
    unexpected_boot[4096] ^= 0x5A

    sess1 = MagicMock()
    sess1.table.return_value = tbl1
    sess1._reset_written = True
    sess1.read_part.side_effect = (
        lambda p, sz, _fn: bytes(unexpected_boot[:sz])
        if p == "boot_b"
        else (tmap1[p][:sz] if p in tmap1 else (bdir / p).read_bytes()[:sz])
    )
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess1),
        pytest.raises(RuntimeError, match="differs from verified backup baseline"),
    ):
        execute_flash(out1 / "flash_plan.json", tools_dir=tools, execute=True)
    sess1.close.assert_called_once_with(reboot=True)
    rep1 = __import__("json").loads((out1 / "flash-run" / "flash_failure_report.json").read_text(encoding="utf-8"))
    assert rep1["device_mutated"] is False
    assert rep1["safe_abort_reboot"] is True
    assert rep1["reset_sent"] is True

    # 2. Failure AFTER first partition write -> close(reboot=False), device_mutated=True, reset_sent=False
    sess2 = MagicMock()
    sess2.table.return_value = tbl1
    sess2._reset_written = False
    wrote_ops: list[str] = []

    def _cmd_fail_second(args: list, _ok: str, **_kw) -> str:
        wrote_ops.append(str(args[1]))
        if len(wrote_ops) >= 2:
            raise RuntimeError("BSL_REP_OPERATION_FAILED mid-write")
        return "ok"

    sess2.read_part.side_effect = (
        lambda p, sz, fn: tmap1[p][:sz] if ("_rb.bin" in fn and p in tmap1) else (bdir / p).read_bytes()[:sz]
    )
    sess2.cmd.side_effect = _cmd_fail_second
    with (
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images._SpdSession", return_value=sess2),
        pytest.raises(RuntimeError, match="mid-write"),
    ):
        execute_flash(out1 / "flash_plan.json", tools_dir=tools, execute=True)
    sess2.close.assert_called_once_with(reboot=False)
    rep2 = __import__("json").loads((out1 / "flash-run" / "flash_failure_report.json").read_text(encoding="utf-8"))
    assert rep2["device_mutated"] is True
    assert rep2["safe_abort_reboot"] is False
    assert rep2["reset_sent"] is False

    # 3. kit.run_auto single-session build_profile failure before execute_flash -> brom_sess.close(reboot=True)
    ws_k = tmp_path / "v125_kit_ws"
    (ws_k / "backup").mkdir(parents=True)
    fake_brom_sess = MagicMock()
    auto_args = SimpleNamespace(
        execute=True,
        work_dir=ws_k,
        backup_dir=ws_k / "backup",
        tools_dir=tools,
        cache_dir=tmp_path / "v125_cache",
        profile="2-dual-stock-openwrt",
        host_platform="win64",
        openclash=False,
        local_release_dir=tmp_path,
        offline_only=True,
        reuse_backup=False,
        expected_plan_sha256=None,
        adb_pubkey=None,
        usb_mode=None,
        webui_password=None,
        webui_host="auto",
        openwrt_host="192.168.77.1",
        wifi_ssid="F50Pro-OpenWrt",
        wifi_password=None,
        root_password=None,
        generate_password=True,
        authorize_device_reboot=True,
        adb_serial=None,
        spd_mode="auto",
        usb_dev=None,
        skip_openwrt_updater=True,
        ssh_host_key_sha256=None,
        allow_dirty_target=False,
    )
    with (
        patch("kit.fetch_and_extract", return_value={"status": "ok", "network_downloads": []}),
        patch("kit.assert_preflight_ready", return_value={"ready": True}),
        patch("kit.run_brom_backup_session", return_value=({"checks_passed": True}, fake_brom_sess)),
        patch("kit.inspect_backup_dir", return_value={"board_id": 6}),
        patch("kit.build_profile", side_effect=RuntimeError("synthetic pre-flash build failure")),
        pytest.raises(RuntimeError, match="synthetic pre-flash build failure"),
    ):
        kit.run_auto(auto_args)
    fake_brom_sess.close.assert_called_once_with(reboot=True)

    # 4. run_brom_backup_session non-transport failure -> sess.close(reboot=True)
    bak_out = tmp_path / "v125_bak_fail"
    bak_run = tmp_path / "v125_bak_run"
    mock_bak_sess = MagicMock()
    mock_bak_sess.launch_meta = {"mode": "mock"}
    with (
        patch("brom_backup.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("brom_backup.open_sprd4_session", return_value=(mock_bak_sess, {"method": "mock"})),
        patch("brom_backup.verify_backup_dir", side_effect=ValueError("synthetic backup verify failure")),
        pytest.raises(ValueError, match="synthetic backup verify failure"),
    ):
        bb.run_brom_backup_session(
            bak_out,
            bak_run,
            tools_dir=tools,
            authorize_device_reboot=True,
        )
    mock_bak_sess.close.assert_called_once_with(reboot=True)


def test_v126_ext4_mount_count_drift_and_firstboot_misc(tmp_path):
    """Verify v1.2.6 ext4 mount-count drift allowance (0..32) and first-boot Android->Linux misc transition."""
    import struct
    import common
    import flash_images
    import provision_openwrt

    bak = bytearray(0x600)
    struct.pack_into("<H", bak, 0x438, 0xEF53)
    bak[0x468:0x478] = b"\x22" * 16
    struct.pack_into("<IH", bak, 0x430, 1700000000, 10)

    live_ok = bytearray(bak)
    struct.pack_into("<IH", live_ok, 0x430, 1700000050, 15)
    assert flash_images._is_expected_openwrt_ext4_drift(bytes(live_ok), bytes(bak)) is True

    live_limit = bytearray(bak)
    struct.pack_into("<IH", live_limit, 0x430, 1700000050, 42)
    assert flash_images._is_expected_openwrt_ext4_drift(bytes(live_limit), bytes(bak)) is True

    live_over = bytearray(bak)
    struct.pack_into("<IH", live_over, 0x430, 1700000050, 43)
    assert flash_images._is_expected_openwrt_ext4_drift(bytes(live_over), bytes(bak)) is False

    live_neg = bytearray(bak)
    struct.pack_into("<IH", live_neg, 0x430, 1700000050, 9)
    assert flash_images._is_expected_openwrt_ext4_drift(bytes(live_neg), bytes(bak)) is False

    live_uuid = bytearray(live_ok)
    live_uuid[0x468] ^= 0xFF
    assert flash_images._is_expected_openwrt_ext4_drift(bytes(live_uuid), bytes(bak)) is False

    bak_dir = tmp_path / "bak"
    bak_dir.mkdir()
    bak_bcab = common.build_slot_bcab_block("a", trial=False)
    (bak_dir / "misc").write_bytes((b"\x00" * 2048) + bak_bcab + (b"\xff" * (1048576 - 2080)))
    trial_file = tmp_path / "misc_trial.bin"
    trial_file.write_bytes(common.build_trial_bcab(bak_bcab, "b", tries=2))
    plan_obj = {
        "backup_dir": str(bak_dir),
        "operations": [{"partition": "misc", "op": "wof", "file": str(trial_file)}],
    }

    pre_a = common.build_slot_bcab_block("a", trial=False)
    post_b = common.build_slot_bcab_block("b", trial=True, tries=6)
    state = {"bcab": pre_a}

    def fake_exec(cmd, _t):
        if "mu300-next-boot linux" in cmd:
            state["bcab"] = post_b
            return 0, ""
        if "MISC_BCAB=" in cmd:
            return (
                0,
                f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                f"MISC_HEAD={'0' * 64}\nMISC_BCAB={state['bcab'].hex()}\nMISC_TAIL={'f' * 64}\n",
            )
        return 0, ""

    res_bcab = provision_openwrt._commit_openwrt_next_boot_verified(
        fake_exec,
        expected_ow_slot="b",
        plan_obj=plan_obj,
    )
    assert res_bcab == post_b


def test_v127_adb_transient_transport_retry_and_postreboot_identity_recovery(tmp_path):
    """Verify v1.2.7 transient ADB transport retry and post-reboot EOF identity/su recovery without retrying reboots or real mismatches."""
    from types import SimpleNamespace
    from unittest.mock import patch
    import pytest
    import provision_android as pa

    adb_bin = tmp_path / "adb.exe"
    adb_bin.write_bytes(b"")

    # 1. _adb retries transient USB transport failure (not found) and succeeds on attempt 2
    sub_calls = []

    def fake_run_retry(cmd, **_kw):
        sub_calls.append(cmd)
        if len(sub_calls) == 1:
            return SimpleNamespace(returncode=1, stdout="", stderr="error: device '324462933606' not found")
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")

    with patch("provision_android.subprocess.run", side_effect=fake_run_retry), patch("provision_android.time.sleep") as m_sleep:
        assert pa._adb(adb_bin, ["shell", "echo ok"], serial="324462933606") == "ok"
    assert len(sub_calls) == 2
    assert m_sleep.call_count == 1

    # 2. _adb NEVER retries reboot, switch-to-openwrt.sh, or non-transport failures
    for no_retry_args, rc_err in (
        (["reboot"], (1, "error: closed")),
        (["shell", "/system/bin/sh /data/adb/switch-to-openwrt.sh"], (1, "device offline")),
        (["install", "-r", "app.apk"], (1, "Failure [INSTALL_FAILED_INVALID_APK]")),
    ):
        nr_calls = []

        def fake_no_retry(cmd, err_pair=rc_err, calls=nr_calls, **_kw):
            calls.append(cmd)
            return SimpleNamespace(returncode=err_pair[0], stdout="", stderr=err_pair[1])

        with patch("provision_android.subprocess.run", side_effect=fake_no_retry), patch("provision_android.time.sleep") as m_sleep_nr:
            with pytest.raises(RuntimeError, match="failed rc=1"):
                pa._adb(adb_bin, no_retry_args)
        assert len(nr_calls) == 1
        assert m_sleep_nr.call_count == 0

    # 3. resolve_android_su_bin retries empty transient output and recovers /debug_ramdisk/su
    probe_replies = iter(["", "/debug_ramdisk/su"])
    with (
        patch("provision_android._adb", side_effect=lambda *_a, **_k: next(probe_replies)),
        patch("provision_android.time.sleep") as m_sleep_su,
    ):
        assert pa.resolve_android_su_bin(adb_bin, serial="S1") == "/debug_ramdisk/su"
    assert m_sleep_su.call_count == 1

    # 4. _run_su_with_adb_recovery recovers empty EOF via wait_for_adb_slot_a, but never retries real wrong digests
    eof_replies = iter(["", "fe3d" * 16 + "\n"])
    with (
        patch("provision_android._su", side_effect=lambda *_a, **_k: next(eof_replies)),
        patch("provision_android.wait_for_adb_slot_a", return_value="_a") as m_wait,
        patch("provision_android.time.sleep"),
    ):
        assert pa._run_su_with_adb_recovery(adb_bin, "head -c 1 /dev/zero", serial="S1").strip() == "fe3d" * 16
    m_wait.assert_called_once()

    wrong_calls = []

    def fake_wrong(*_a, **_k):
        wrong_calls.append(1)
        return "0" * 64 + "\n"

    with (
        patch("provision_android._su", side_effect=fake_wrong),
        patch("provision_android.wait_for_adb_slot_a") as m_wait_wrong,
        patch("provision_android.time.sleep"),
    ):
        assert pa._run_su_with_adb_recovery(adb_bin, "head -c 1 /dev/zero", serial="S1").strip() == "0" * 64
    assert len(wrong_calls) == 1
    m_wait_wrong.assert_not_called()
