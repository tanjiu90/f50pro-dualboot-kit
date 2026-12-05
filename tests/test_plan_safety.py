"""Safety guardrail, forbidden-partition, dry-run, and CLI dispatch tests."""
from __future__ import annotations

import pytest
from pathlib import Path

from build_images import _op, build_profile
from common import FORBIDDEN_PARTITIONS, write_json
from flash_images import execute_flash, validate_plan_safety
from kit import main as kit_main


@pytest.mark.parametrize("part", sorted(FORBIDDEN_PARTITIONS))
def test_forbidden_partitions_rejected_everywhere(tmp_path: Path, part: str) -> None:
    """Ensure every protected calibration/NV/super/userdata partition triggers hard rejection."""
    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"1234")
    with pytest.raises(ValueError, match="forbidden partition"):
        _op(part, dummy)

    bad_plan = {
        "profile": "3-dual-full",
        "operations": [{"op": "w", "partition": part, "file": str(dummy), "sha256": "0" * 64}],
    }
    with pytest.raises(ValueError, match="Forbidden partition"):
        validate_plan_safety(bad_plan)


def test_profile_2_forbids_slot_a_mutations(tmp_path: Path) -> None:
    """Profile 2 must fail hard if a tampered plan tries touching any _a partition."""
    dummy = tmp_path / "init_boot_a.img"
    dummy.write_bytes(b"ABCD")
    tampered = {
        "profile": "2-dual-stock-openwrt",
        "operations": [{"op": "w", "partition": "init_boot_a", "file": str(dummy), "sha256": "0" * 64}],
    }
    with pytest.raises(ValueError, match="forbids touching slot _a"):
        validate_plan_safety(tampered)


def test_corrupted_artifact_sha_fails_dry_run(synthetic_env: dict[str, Path]) -> None:
    """Verify execute_flash checks SHA-256 even in dry-run before touching hardware."""
    out_dir = synthetic_env["out_dir"] / "p1_tamper"
    plan = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="1-android-ufi",
        out_dir=out_dir,
        tools_dir=synthetic_env["tools_dir"],
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    dry = execute_flash(out_dir / "flash_plan.json", execute=False)
    assert dry["dry_run"] is True
    assert dry["device_mutated"] is False

    plan["operations"][0]["sha256"] = "0" * 64
    write_json(out_dir / "flash_plan.json", plan)
    with pytest.raises(ValueError, match="Missing or corrupted"):
        execute_flash(out_dir / "flash_plan.json", execute=False)


def test_dual_boot_plan_requires_all_boot_partitions(synthetic_env: dict[str, Path]) -> None:
    plan = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="2-dual-stock-openwrt",
        out_dir=synthetic_env["out_dir"] / "incomplete_plan",
        tools_dir=synthetic_env["tools_dir"],
    )
    plan["operations"] = [op for op in plan["operations"] if op["partition"] != "uboot_b"]
    with pytest.raises(ValueError, match="Missing required.*uboot_b"):
        validate_plan_safety(plan)


def test_missing_magisk_runtime_is_rejected_during_preview(synthetic_env: dict[str, Path]) -> None:
    out_dir = synthetic_env["out_dir"] / "missing_runtime"
    plan = build_profile(
        backup_dir=synthetic_env["backup_dir"], profile_id="1-android-ufi", out_dir=out_dir,
        tools_dir=synthetic_env["tools_dir"], adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    plan.pop("magisk_runtime")
    path = out_dir / "flash_plan.json"
    write_json(path, plan)
    with pytest.raises(ValueError, match="Magisk runtime manifest"):
        execute_flash(path, execute=False)


def test_kit_cli_preflight_and_dry_run(synthetic_env: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Exercise kit.py preflight, backup --verify-only, build, and flash dry-run CLI commands."""
    assert kit_main(["preflight"]) == 0
    assert kit_main(["backup", "--output-dir", str(synthetic_env["backup_dir"]), "--verify-only"]) == 0
    out_dir = synthetic_env["out_dir"] / "cli_p2"
    assert kit_main([
        "build",
        "--backup-dir",
        str(synthetic_env["backup_dir"]),
        "--profile",
        "2-dual-stock-openwrt",
        "--out-dir",
        str(out_dir),
        "--tools-dir",
        str(synthetic_env["tools_dir"]),
    ]) == 0
    capsys.readouterr()
    assert kit_main(["flash", "--plan", str(out_dir / "flash_plan.json")]) == 0
    stdout = capsys.readouterr().out
    assert '"dry_run": true' in stdout
    assert '"device_mutated": false' in stdout


def test_l_agdsp_safety_guardrails_reject_tamper_truncation_omission_and_android_slot(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Verify validate_plan_safety rejects non-zero, truncated, omitted, or active-slot l_agdsp ops."""
    import copy
    import hashlib
    import shutil
    from brom_backup import verify_backup_dir
    from common import MISC_BC_OFFSET, build_slot_bcab_block, build_trial_bcab, encode_lz4_legacy_stored, encode_newc_cpio

    mib = 1 << 20
    bdir = tmp_path / "agdsp_sec_bdir"
    tools_dir = tmp_path / "tools_sec"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools_dir)
    for base in (
        "boot", "vendor_boot", "init_boot", "trustos", "sml", "uboot", "teecfg", "dtbo",
        "vbmeta", "vbmeta_system", "vbmeta_vendor", "vbmeta_system_ext", "vbmeta_product", "vbmeta_odm",
        "logo", "fbootlogo",
    ):
        shutil.copy2(bdir / f"{base}_a", bdir / f"{base}_b")
    misc_sw = bytearray((bdir / "misc").read_bytes())
    misc_sw[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_slot_bcab_block("b", trial=False)
    (bdir / "misc").write_bytes(bytes(misc_sw))
    (bdir / "l_agdsp_a").write_bytes(b"\x5a" * mib)
    (bdir / "l_agdsp_b").write_bytes(b"\xa5" * mib)
    xml_lines = (bdir / "partition_list.xml").read_text(encoding="utf-8").splitlines()
    (bdir / "partition_list.xml").write_text(
        "\n".join(xml_lines[:-1] + ['  <Partition id="l_agdsp_a" size="1"/>', '  <Partition id="l_agdsp_b" size="1"/>', xml_lines[-1]]),
        encoding="utf-8",
    )
    (bdir / "SHA256SUMS.txt").unlink()
    assert verify_backup_dir(bdir, require_complete_table=True)["checks_passed"] is True

    sym_init = (
        b"#!/bin/sh\nrescue() {\n"
        b'    log "stage=rescue reason=$*"\n'
        b'    [ -z "$misc" ] || restore_android || log \'Android next-boot restoration failed\'\n'
        b"    setup_usb_gadget || true\n}\n"
    )
    ow_initramfs = encode_newc_cpio([
        {"name": "init", "mode": 0o100755, "data": sym_init},
        {"name": "etc", "mode": 0o040755, "data": b""},
        {"name": "etc/mu300-android-slot", "mode": 0o100644, "data": b"a\n"},
        {"name": "etc/misc-bc-slot-a.bin", "mode": 0o100644, "data": build_slot_bcab_block("a", trial=False)},
        {"name": "etc/misc-bc-slot-b-trial.bin", "mode": 0o100644, "data": build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=2)},
    ])
    (tools_dir / "openwrt-base" / "initramfs-f50pro-generic.cpio.lz4").write_bytes(encode_lz4_legacy_stored(ow_initramfs))

    out_dir = tmp_path / "out_agdsp_sec"
    plan = build_profile(
        backup_dir=bdir,
        profile_id="2-dual-stock-openwrt",
        out_dir=out_dir,
        tools_dir=tools_dir,
    )
    validate_plan_safety(plan)

    # 1. Non-zero byte in l_agdsp_a payload MUST be rejected even with matching digest
    bad_nonzero = copy.deepcopy(plan)
    nz_file = tmp_path / "l_agdsp_a.nonzero.img"
    nz_buf = bytearray(mib)
    nz_buf[1234] = 0x01
    nz_file.write_bytes(bytes(nz_buf))
    for op in bad_nonzero["operations"]:
        if op["partition"] == "l_agdsp_a":
            op["file"] = str(nz_file)
            op["sha256"] = hashlib.sha256(nz_buf).hexdigest()
    with pytest.raises(ValueError, match="only zero bytes"):
        validate_plan_safety(bad_nonzero)

    # 2. Truncated zero payload smaller than full GPT capacity MUST be rejected
    bad_short = copy.deepcopy(plan)
    short_file = tmp_path / "l_agdsp_a.short.img"
    short_buf = b"\x00" * 4096
    short_file.write_bytes(short_buf)
    for op in bad_short["operations"]:
        if op["partition"] == "l_agdsp_a":
            op["file"] = str(short_file)
            op["size_bytes"] = len(short_buf)
            op["sha256"] = hashlib.sha256(short_buf).hexdigest()
    with pytest.raises(ValueError, match="full GPT capacity"):
        validate_plan_safety(bad_short)

    # 3. Omitting l_agdsp_a when backup holds non-zero l_agdsp_a MUST fail even if metadata is tampered
    bad_omitted = copy.deepcopy(plan)
    bad_omitted["operations"] = [op for op in bad_omitted["operations"] if op["partition"] != "l_agdsp_a"]
    bad_omitted["slot_opposite_coprocessor_populated"]["l_agdsp_a"] = False
    with pytest.raises(ValueError, match="Missing required.*l_agdsp_a"):
        validate_plan_safety(bad_omitted)

    # 4. Touching active Android slot's l_agdsp_b MUST be forbidden
    bad_android_slot = copy.deepcopy(plan)
    and_zero = tmp_path / "l_agdsp_b.zero.img"
    and_zero.write_bytes(b"\x00" * mib)
    bad_android_slot["operations"].append({
        "op": "w",
        "partition": "l_agdsp_b",
        "file": str(and_zero),
        "size_bytes": mib,
        "sha256": hashlib.sha256(b"\x00" * mib).hexdigest(),
    })
    with pytest.raises(ValueError, match="forbids touching slot _b"):
        validate_plan_safety(bad_android_slot)


def test_v124_p0_slot_binding_provenance_cli_hash_and_lock(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Reject unbound slot roles, foreign boot/BSP/DTB payloads, short DSP baselines, OpenWrt-active P1, unpinned CLI --execute, and concurrent workspace locks."""
    import copy
    import hashlib
    import shutil
    import sys
    from unittest.mock import patch

    from brom_backup import verify_backup_dir
    from common import MISC_BC_OFFSET, build_slot_bcab_block, build_trial_bcab, sha256_bytes
    from conftest import make_synthetic_dhtb, make_synthetic_vendor_boot_v4
    from flash_images import _WorkspaceLock, main as flash_main

    out_dir = synthetic_env["out_dir"] / "v124_p2_sec"
    plan = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="2-dual-stock-openwrt",
        out_dir=out_dir,
        tools_dir=synthetic_env["tools_dir"],
    )
    dry = execute_flash(out_dir / "flash_plan.json", execute=False)
    assert "plan_sha256" in dry and len(dry["plan_sha256"]) == 64

    # 1. Swapped slot roles in Profile 2 plan rejected against verified backup
    bad_slots = copy.deepcopy(plan)
    bad_slots["android_slot"] = "b"
    bad_slots["openwrt_slot"] = "a"
    with pytest.raises(ValueError, match="slot roles.*mismatch verified backup"):
        validate_plan_safety(bad_slots)

    # 2. Foreign BSP sync target rejected even if plan sha256 updated
    bad_bsp = copy.deepcopy(plan)
    foreign_uboot = tmp_path / "foreign_uboot.bin"
    foreign_uboot.write_bytes(b"EVIL" * (1 << 18))
    for op in bad_bsp["operations"]:
        if op["partition"] == "uboot_b":
            op["file"] = str(foreign_uboot)
            op["size_bytes"] = foreign_uboot.stat().st_size
            op["sha256"] = sha256_bytes(foreign_uboot.read_bytes())
    with pytest.raises(ValueError, match="BSP sync payload"):
        validate_plan_safety(bad_bsp)

    # 3. Foreign TrustOS DHTB rejected even with matching size & sha256
    bad_tos = copy.deepcopy(plan)
    foreign_tos = make_synthetic_dhtb(b"\x99" * 0x4000, total_size=1 << 20)
    ft_path = tmp_path / "foreign_tos.img"
    ft_path.write_bytes(foreign_tos)
    for op in bad_tos["operations"]:
        if op["partition"] == "trustos_b":
            op["file"] = str(ft_path)
            op["size_bytes"] = len(foreign_tos)
            op["sha256"] = sha256_bytes(foreign_tos)
    with pytest.raises(ValueError, match="TrustOS payload"):
        validate_plan_safety(bad_tos)

    # 4. Foreign vendor_boot DTB rejected even with matching declared sha256
    bad_vb = copy.deepcopy(plan)
    foreign_vb = make_synthetic_vendor_boot_v4(b"FDTX" * 512)
    fvb_path = tmp_path / "foreign_vb.img"
    fvb_path.write_bytes(foreign_vb)
    for op in bad_vb["operations"]:
        if op["partition"] == "vendor_boot_b":
            op["file"] = str(fvb_path)
            op["size_bytes"] = len(foreign_vb)
            op["sha256"] = sha256_bytes(foreign_vb)
    with pytest.raises(ValueError, match="DTB/header mismatches verified backup"):
        validate_plan_safety(bad_vb)

    # 5. Truncated DSP baseline (expected_before_size_bytes) rejected by validate_plan_safety
    mib = 1 << 20
    bdir_dsp = tmp_path / "v124_dsp_bak"
    shutil.copytree(synthetic_env["backup_dir"], bdir_dsp)
    (bdir_dsp / "l_agdsp_b").write_bytes(b"\x5a" * mib)
    xml_lines = (bdir_dsp / "partition_list.xml").read_text(encoding="utf-8").splitlines()
    (bdir_dsp / "partition_list.xml").write_text(
        "\n".join(xml_lines[:-1] + ['  <Partition id="l_agdsp_b" size="1"/>', xml_lines[-1]]),
        encoding="utf-8",
    )
    (bdir_dsp / "SHA256SUMS.txt").unlink()
    verify_backup_dir(bdir_dsp, require_complete_table=True)
    plan_dsp = build_profile(
        backup_dir=bdir_dsp,
        profile_id="2-dual-stock-openwrt",
        out_dir=tmp_path / "v124_dsp_out",
        tools_dir=synthetic_env["tools_dir"],
    )
    bad_dsp_pre = copy.deepcopy(plan_dsp)
    for op in bad_dsp_pre["operations"]:
        if op["partition"] == "l_agdsp_b":
            op["expected_before_size_bytes"] = 4096
    with pytest.raises(ValueError, match="expected_before_size_bytes"):
        validate_plan_safety(bad_dsp_pre)

    # 6. Profile 1 refuses OpenWrt-active backup state at both build and validate stages
    bdir_ow_act = tmp_path / "v124_p1_ow_act"
    shutil.copytree(synthetic_env["backup_dir"], bdir_ow_act)
    for ow_p in ("boot_b", "init_boot_b"):
        (bdir_ow_act / ow_p).write_bytes(
            Path([o for o in plan["operations"] if o["partition"] == ow_p][0]["file"]).read_bytes()
        )
    misc_ow = bytearray((bdir_ow_act / "misc").read_bytes())
    misc_ow[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=3)
    (bdir_ow_act / "misc").write_bytes(bytes(misc_ow))
    (bdir_ow_act / "SHA256SUMS.txt").unlink()
    verify_backup_dir(bdir_ow_act, require_complete_table=True)
    with pytest.raises(ValueError, match="Profile '1-android-ufi' only supports Android-active"):
        build_profile(
            backup_dir=bdir_ow_act,
            profile_id="1-android-ufi",
            out_dir=tmp_path / "v124_p1_ow_out",
            tools_dir=synthetic_env["tools_dir"],
            adb_pubkey_path=synthetic_env["adb_pubkey"],
        )

    bdir_p1_copy = tmp_path / "v124_p1_copy"
    shutil.copytree(synthetic_env["backup_dir"], bdir_p1_copy)
    out_p1 = tmp_path / "v124_p1_valid"
    p1_plan = build_profile(
        backup_dir=bdir_p1_copy,
        profile_id="1-android-ufi",
        out_dir=out_p1,
        tools_dir=synthetic_env["tools_dir"],
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    # Tamper copy's backup into OpenWrt-active (positive OpenWrt images + misc _b) + forged plan metadata -> must reject P1
    for ow_p in ("boot_b", "init_boot_b"):
        (bdir_p1_copy / ow_p).write_bytes(
            Path([o for o in plan["operations"] if o["partition"] == ow_p][0]["file"]).read_bytes()
        )
    (bdir_p1_copy / "misc").write_bytes(bytes(misc_ow))
    p1_forged = copy.deepcopy(p1_plan)
    p1_forged["expected_live_misc_suffix"] = "_b"
    p1_forged["non_fresh_detected"] = {**(p1_forged.get("non_fresh_detected") or {}), "openwrt_active_in_misc": True}
    with pytest.raises(ValueError, match="refuses OpenWrt-active backup"):
        validate_plan_safety(p1_forged)

    # 7. Standalone CLI flash --execute requires --expected-plan-sha256
    with pytest.raises(ValueError, match="--expected-plan-sha256"):
        kit_main(["flash", "--plan", str(out_dir / "flash_plan.json"), "--execute"])
    with patch.object(sys, "argv", ["flash_images.py", "--plan", str(out_dir / "flash_plan.json"), "--execute"]):
        with pytest.raises(ValueError, match="--expected-plan-sha256"):
            flash_main()

    # 8. Concurrent workspace lock refuses second live acquire AND shared .workspace.lock blocks flash vs rollback before unlinking result
    lock_p = tmp_path / "ws" / ".flash.lock"
    l1 = _WorkspaceLock(lock_p).acquire()
    try:
        with pytest.raises(RuntimeError, match="Workspace lock"):
            _WorkspaceLock(lock_p).acquire()
    finally:
        l1.release()
    l2 = _WorkspaceLock(lock_p).acquire()
    l2.release()


def test_v124_round2_provenance_ambiguous_slot_and_shared_lock(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-2 safety: full boot/vendor_boot/init_boot provenance, ambiguous opposite slot, zero-DSP baseline, and shared workspace lock."""
    import copy
    import shutil
    import struct
    from unittest.mock import patch

    from brom_backup import verify_backup_dir
    from common import (
        MISC_BC_OFFSET,
        align_up,
        build_slot_bcab_block,
        build_trial_bcab,
        decompress_lz4_legacy,
        encode_lz4_legacy_stored,
        encode_newc_cpio,
        parse_newc_cpio,
        sha256_bytes,
    )
    from conftest import make_synthetic_boot_v4
    from flash_images import _WorkspaceLock, execute_rollback_a

    tools = synthetic_env["tools_dir"]
    (tools / "openwrt-base" / "mu300-keys").write_bytes(b"KEYS")

    out_p2 = tmp_path / "r2_p2"
    plan2 = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="2-dual-stock-openwrt",
        out_dir=out_p2,
        tools_dir=tools,
    )

    def _with_replaced_op(base_plan: dict, part: str, payload: bytes, fname: str) -> dict:
        cloned = copy.deepcopy(base_plan)
        fp = tmp_path / fname
        fp.write_bytes(payload)
        for op in cloned["operations"]:
            if op["partition"] == part:
                op["file"] = str(fp)
                op["size_bytes"] = len(payload)
                op["sha256"] = sha256_bytes(payload)
        return cloned

    # 1. Tampering vendor_boot_b outside DTB/bootconfig (reserved byte in header) rejected
    vb_op = next(o for o in plan2["operations"] if o["partition"] == "vendor_boot_b")
    vb_tampered = bytearray(Path(vb_op["file"]).read_bytes())
    vb_tampered[2040] ^= 0xAA
    with pytest.raises(ValueError, match="DTB/header mismatches verified backup"):
        validate_plan_safety(_with_replaced_op(plan2, "vendor_boot_b", bytes(vb_tampered), "tampered_vb.img"))

    # 2. Removing required etc/mu300-android-slot or etc/misc-bc-slot-a.bin from boot_b ramdisk rejected
    boot_op = next(o for o in plan2["operations"] if o["partition"] == "boot_b")
    boot_orig = Path(boot_op["file"]).read_bytes()
    k_sz, r_sz = struct.unpack_from("<II", boot_orig, 8)
    r_off = 4096 + align_up(k_sz, 4096)
    boot_cpio = parse_newc_cpio(decompress_lz4_legacy(boot_orig[r_off : r_off + r_sz]))
    for stripped_name, match_re in (
        ("etc/mu300-android-slot", r"missing required etc/mu300-android-slot"),
        ("etc/misc-bc-slot-a.bin", r"missing required etc/misc-bc-slot-a\.bin"),
    ):
        new_ram = encode_lz4_legacy_stored(encode_newc_cpio([e for e in boot_cpio if e["name"] != stripped_name]))
        from common import repack_boot_v4_with_avb

        re_b, _ = repack_boot_v4_with_avb(
            (synthetic_env["backup_dir"] / "boot_a").read_bytes(),
            kernel=boot_orig[4096 : 4096 + k_sz],
            ramdisk=new_ram,
        )
        re_b_mut = bytearray(re_b)
        re_b_mut[44:1580] = b"loglevel=5\x00".ljust(1536, b"\x00")
        struct.pack_into("<I", re_b_mut, 1580, 0)
        with pytest.raises(ValueError, match=match_re):
            validate_plan_safety(_with_replaced_op(plan2, "boot_b", bytes(re_b_mut), f"strip_{stripped_name.replace('/', '_')}.img"))

    # 3. Tampering init_boot_b AVB region rejected
    ib_ow_op = next(o for o in plan2["operations"] if o["partition"] == "init_boot_b")
    ib_ow_tampered = bytearray(Path(ib_ow_op["file"]).read_bytes())
    ib_ow_tampered[-100] ^= 0x55
    with pytest.raises(ValueError, match="AVB/header does not derive"):
        validate_plan_safety(_with_replaced_op(plan2, "init_boot_b", bytes(ib_ow_tampered), "tampered_ib_ow.img"))

    # 4. Foreign-unit Magisk init_boot (same MU3356 model + Magisk markers, different build/vbmeta) rejected on BOTH Profile 1 & Profile 3
    other_cpio = encode_newc_cpio([
        {"name": "init", "mode": 0o100755, "data": b"#!/bin/sh\necho other unit init\n"},
        {
            "name": "system/etc/ramdisk/build.prop",
            "mode": 0o100644,
            "data": b"ro.product.bootimage.model=MU3356\nro.bootimage.build.version.incremental=foreign_build\n",
        },
    ])
    foreign_stock_ib = bytearray(make_synthetic_boot_v4(encode_lz4_legacy_stored(other_cpio), total_size=0x200000))
    foreign_stock_ib[-80:-64] = b"FOREIGN_VBMETA!!"
    from build_images import build_magisk_init_boot_pure_python

    foreign_magisk_bytes, _ = build_magisk_init_boot_pure_python(
        stock_init_boot=bytes(foreign_stock_ib),
        magisk_apk_path=tools / "android-pkgs" / "Magisk-canary-28103.apk",
        adb_key_line=synthetic_env["adb_pubkey"].read_text(encoding="utf-8").strip(),
        known_good_b_bcab=None,
        usb_mode="charging,adb",
        enable_return_b_timer=False,
        env_dir=tmp_path / "foreign_env",
        android_slot="a",
    )
    out_p1 = tmp_path / "r2_p1"
    plan1 = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="1-android-ufi",
        out_dir=out_p1,
        tools_dir=tools,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    with pytest.raises(ValueError, match=r"mismatches backed-up stock init|AVB/header does not derive"):
        validate_plan_safety(_with_replaced_op(plan1, "init_boot_a", foreign_magisk_bytes, "foreign_magisk_p1.img"))

    out_p3 = tmp_path / "r2_p3"
    plan3 = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="3-dual-full",
        out_dir=out_p3,
        tools_dir=tools,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    bad_p3 = copy.deepcopy(plan3)
    foreign_p3_f = tmp_path / "foreign_magisk_p3.img"
    foreign_p3_f.write_bytes(foreign_magisk_bytes)
    bad_p3["android_a_stage"]["init_boot_a"] = {
        "file": str(foreign_p3_f),
        "size_bytes": len(foreign_magisk_bytes),
        "sha256": sha256_bytes(foreign_magisk_bytes),
    }
    with pytest.raises(ValueError, match=r"mismatches backed-up stock init|AVB/header does not derive"):
        validate_plan_safety(bad_p3)

    # 5. Ambiguous opposite-slot misc (_b without OpenWrt boot/init_boot evidence) must NOT mark openwrt_active_in_misc and fails build+validate
    bdir_amb = tmp_path / "r2_ambig_bak"
    shutil.copytree(synthetic_env["backup_dir"], bdir_amb)
    misc_b_only = bytearray((bdir_amb / "misc").read_bytes())
    misc_b_only[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=3)
    (bdir_amb / "misc").write_bytes(bytes(misc_b_only))
    (bdir_amb / "SHA256SUMS.txt").unlink()
    verify_backup_dir(bdir_amb, require_complete_table=True)
    from inspect_backup import inspect_backup_dir

    amb_hw = inspect_backup_dir(bdir_amb)
    assert amb_hw["non_fresh_state"]["openwrt_active_in_misc"] is False
    assert amb_hw["non_fresh_state"]["unexpected_opposite_slot_active"] is True
    with pytest.raises(ValueError, match="without positive OpenWrt image evidence"):
        build_profile(backup_dir=bdir_amb, profile_id="2-dual-stock-openwrt", out_dir=tmp_path / "r2_amb_out", tools_dir=tools)

    # 6. Redundant all-zero DSP wipe op missing expected_before_sha256 still fails validate_plan_safety
    bdir_z = tmp_path / "r2_zero_dsp"
    shutil.copytree(synthetic_env["backup_dir"], bdir_z)
    (bdir_z / "l_agdsp_b").write_bytes(b"\x00" * (1 << 20))
    xml_l = (bdir_z / "partition_list.xml").read_text(encoding="utf-8").splitlines()
    (bdir_z / "partition_list.xml").write_text(
        "\n".join(xml_l[:-1] + ['  <Partition id="l_agdsp_b" size="1"/>', xml_l[-1]]),
        encoding="utf-8",
    )
    (bdir_z / "SHA256SUMS.txt").unlink()
    verify_backup_dir(bdir_z, require_complete_table=True)
    plan_z = copy.deepcopy(
        build_profile(backup_dir=bdir_z, profile_id="2-dual-stock-openwrt", out_dir=tmp_path / "r2_zero_dsp_out", tools_dir=tools)
    )
    z_img = Path(plan_z["out_dir"]) / "stage3" / "l_agdsp_b.zero.img"
    z_img.write_bytes(b"\x00" * (1 << 20))
    plan_z["operations"].append(
        {
            "op": "w",
            "partition": "l_agdsp_b",
            "file": str(z_img),
            "size_bytes": len(z_img.read_bytes()),
            "sha256": sha256_bytes(z_img.read_bytes()),
        }
    )
    with pytest.raises(ValueError, match="requires full-partition expected_before_size_bytes"):
        validate_plan_safety(plan_z)

    # 7. Shared out_dir/.workspace.lock blocks both execute_flash and execute_rollback_a without deleting prior flash_result.json
    res_keep = out_p2 / "flash-run" / "flash_result.json"
    res_keep.parent.mkdir(parents=True, exist_ok=True)
    res_keep.write_text('{"status":"FLASH_AND_READBACK_VERIFIED"}\n', encoding="utf-8")
    shared_lk = _WorkspaceLock(out_p2 / ".workspace.lock").acquire()
    try:
        with pytest.raises(RuntimeError, match="Workspace lock"):
            execute_flash(out_p2 / "flash_plan.json", tools_dir=tools, execute=True)
        with pytest.raises(RuntimeError, match="Workspace lock"):
            execute_rollback_a(out_p2 / "flash_plan.json", tools_dir=tools, execute=True)
        assert res_keep.is_file()
    finally:
        shared_lk.release()


def test_v124_round3_plan_provenance_rollback_and_android_stage(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-3 safety: /init & overlay provenance, empty init_boot_b guard, rollback slot/snapshot checks, and Profile 3 pin + validated stage."""
    import hashlib
    import inspect
    import json
    import shutil
    import struct
    import zlib
    from pathlib import Path
    from unittest.mock import MagicMock, patch

    import build_images as bi
    import brom_backup as bb
    import flash_images as fi
    import inspect_backup as ib
    import provision_android as pa
    from common import (
        MISC_BC_OFFSET,
        align_up,
        build_slot_bcab_block,
        build_trial_bcab,
        decompress_lz4_legacy,
        derive_expected_rollback_bcab,
        encode_lz4_legacy_stored,
        encode_newc_cpio,
        parse_newc_cpio,
        repack_boot_v4_with_avb,
        sha256_bytes,
    )

    # 1. Tampered /init, overlay script, or extra CPIO entry in init_boot_<a> is rejected by validate_plan_safety
    bdir_p3 = tmp_path / "r3_p3_bdir"
    tools_p3 = tmp_path / "r3_p3_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir_p3)
    shutil.copytree(synthetic_env["tools_dir"], tools_p3)
    out_p3 = tmp_path / "r3_p3_out"
    plan3 = bi.build_profile(
        backup_dir=bdir_p3,
        profile_id="3-dual-full",
        out_dir=out_p3,
        tools_dir=tools_p3,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    fi.validate_plan_safety(plan3)
    ib_p = Path(plan3["android_a_stage"]["init_boot_a"]["file"])
    orig_ib_bytes = ib_p.read_bytes()

    def _mutate_ib_cpio(mut_fn) -> dict:
        k_sz, r_sz = struct.unpack_from("<II", orig_ib_bytes, 8)
        r_off = 4096 + align_up(k_sz, 4096)
        ents = parse_newc_cpio(decompress_lz4_legacy(orig_ib_bytes[r_off : r_off + r_sz]))
        mut_fn(ents)
        repacked, _ = repack_boot_v4_with_avb(orig_ib_bytes, ramdisk=encode_lz4_legacy_stored(encode_newc_cpio(ents)))
        ib_p.write_bytes(repacked)
        mut_plan = json.loads(json.dumps(plan3))
        mut_plan["android_a_stage"]["init_boot_a"]["size_bytes"] = len(repacked)
        mut_plan["android_a_stage"]["init_boot_a"]["sha256"] = sha256_bytes(repacked)
        return mut_plan

    def _tamper_init(ents: list[dict]) -> None:
        for e in ents:
            if e["name"] == "init":
                e["data"] = b"X" * len(e["data"])

    with pytest.raises(ValueError, match=r"/init executable mismatches verified magiskinit binary"):
        fi.validate_plan_safety(_mutate_ib_cpio(_tamper_init))

    def _tamper_onboot(ents: list[dict]) -> None:
        for e in ents:
            if e["name"] == "overlay.d/sbin/f50pro-root-onboot.sh":
                e["data"] = e["data"] + b"\n# evil\n"

    with pytest.raises(ValueError, match=r"overlay script 'overlay.d/sbin/f50pro-root-onboot.sh' mismatches verified asset template"):
        fi.validate_plan_safety(_mutate_ib_cpio(_tamper_onboot))

    def _add_extra_entry(ents: list[dict]) -> None:
        ents.append({"name": "overlay.d/sbin/evil.sh", "mode": 0o100755, "data": b"#!/bin/sh\n"})

    with pytest.raises(ValueError, match=r"unexpected ramdisk entry set"):
        fi.validate_plan_safety(_mutate_ib_cpio(_add_extra_entry))

    ib_p.write_bytes(orig_ib_bytes)

    # 2. Empty opposite-slot init_boot_b alone does NOT mark openwrt_already_present=True
    bdir_empty_ib = tmp_path / "r3_empty_ib"
    shutil.copytree(synthetic_env["backup_dir"], bdir_empty_ib)
    (bdir_empty_ib / "boot_b").write_bytes((bdir_empty_ib / "boot_a").read_bytes())
    empty_ib, _ = repack_boot_v4_with_avb(
        (bdir_empty_ib / "init_boot_a").read_bytes(),
        ramdisk=encode_lz4_legacy_stored(encode_newc_cpio([])),
    )
    (bdir_empty_ib / "init_boot_b").write_bytes(empty_ib)
    sums_lines = []
    for fp in sorted(bdir_empty_ib.iterdir()):
        if fp.is_file() and fp.name not in ("SHA256SUMS.txt", "verification_report.json"):
            sums_lines.append(f"{sha256_bytes(fp.read_bytes())}  {fp.name}")
    (bdir_empty_ib / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    hw_empty = ib.inspect_backup_dir(bdir_empty_ib)
    assert hw_empty["non_fresh_state"]["openwrt_already_present"] is False

    # 3. execute_rollback_a checks plan slot roles against backup AND captures unexpected misc snapshot
    out_rb = tmp_path / "r3_rb_out"
    plan_rb = bi.build_profile(backup_dir=synthetic_env["backup_dir"], profile_id="2-dual-stock-openwrt", out_dir=out_rb, tools_dir=synthetic_env["tools_dir"])
    bad_role_plan = dict(plan_rb)
    bad_role_plan["android_slot"] = "b"
    bad_role_plan["openwrt_slot"] = "a"
    bad_role_path = tmp_path / "bad_role_plan.json"
    bad_role_path.write_text(json.dumps(bad_role_plan), encoding="utf-8")
    with pytest.raises(ValueError, match="Rollback plan slot roles .* mismatch verified backup"):
        fi.execute_rollback_a(bad_role_path, tools_dir=synthetic_env["tools_dir"], execute=False)

    rb_exp = Path(plan_rb["rollback_file"]).read_bytes()
    weird_bc = bytearray(build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=3))
    weird_bc[13] = 99  # mismatched Android verity/priority field -> not compatible_openwrt_slot
    struct.pack_into("<I", weird_bc, 28, zlib.crc32(bytes(weird_bc[:28])) & 0xFFFFFFFF)
    weird_misc = bytearray((synthetic_env["backup_dir"] / "misc").read_bytes())
    weird_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = bytes(weird_bc)
    after_misc = bytearray(weird_misc)
    after_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] = rb_exp

    sess_rb = MagicMock()
    sess_rb.table.return_value = list(bb.parse_partition_xml(synthetic_env["backup_dir"] / "partition_list.xml").items())
    sess_rb.read_part.side_effect = (
        lambda p, sz, fn: bytes(after_misc[:sz])
        if ("after" in fn and p == "misc")
        else (bytes(weird_misc[:sz]) if p == "misc" else (synthetic_env["backup_dir"] / p).read_bytes()[:sz])
    )
    sess_rb.cmd.return_value = "ok"
    with patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"), patch("flash_images._SpdSession", return_value=sess_rb):
        with pytest.raises(RuntimeError, match="Unexpected live misc\\+2048 BCAB state"):
            fi.execute_rollback_a(out_rb / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, allow_unexpected_misc=False)
        rb_res = fi.execute_rollback_a(out_rb / "flash_plan.json", tools_dir=synthetic_env["tools_dir"], execute=True, allow_unexpected_misc=True)
    snap_misc_path = Path(rb_res["pre_overwrite_snapshots"]["misc"]["file"])
    assert snap_misc_path.is_file() and snap_misc_path.read_bytes() == bytes(weird_misc)

    # 4. apply_slot_a_from_openwrt & provision_android: expected_stock_sha256, validate_plan_safety, SSH pin on both waits, and verified next-boot android
    bad_stock_plan = json.loads(json.dumps(plan3))
    bad_stock_plan["android_a_stage"]["trustos_a"]["expected_stock_sha256"] = "0" * 64
    with (
        patch("provision_android.wait_for_openwrt_ssh", side_effect=AssertionError("Must not open SSH on bad expected_stock_sha256")),
        pytest.raises(ValueError, match="expected_stock_sha256 mismatches verified backup"),
    ):
        pa.apply_slot_a_from_openwrt(bad_stock_plan)

    hk_hex = "cd" * 32
    (out_p3 / "openwrt-host-key.json").write_text(json.dumps({"host": "192.168.77.1", "ssh_host_key_sha256": hk_hex}), encoding="utf-8")
    (out_p3 / "openwrt-credentials.json").write_text(
        json.dumps({"host": "192.168.77.1", "username": "root", "password": "Pw!", "ssh_host_key_sha256": hk_hex}),
        encoding="utf-8",
    )
    (bdir_p3 / "SHA256SUMS.txt").read_bytes()
    stock_tos_sha = sha256_bytes((bdir_p3 / "trustos_a").read_bytes()[: plan3["android_a_stage"]["trustos_a"]["size_bytes"]])
    stock_ib_sha = sha256_bytes((bdir_p3 / "init_boot_a").read_bytes()[: plan3["android_a_stage"]["init_boot_a"]["size_bytes"]])
    new_tos_sha = plan3["android_a_stage"]["trustos_a"]["sha256"]
    new_ib_sha = plan3["android_a_stage"]["init_boot_a"]["sha256"]
    stock_misc_bc = (bdir_p3 / "misc").read_bytes()[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
    from common import build_android_trial_bcab_with_openwrt_fallback

    pre_b_bc = build_trial_bcab(stock_misc_bc, "b", tries=6)
    post_a_bc = build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)
    assert post_a_bc[12] == 0x3F and post_a_bc[14] == 0xFE
    assert post_a_bc != derive_expected_rollback_bcab(stock_misc_bc, "a")

    seen_pins: list[str | None] = []
    written_parts: set[str] = set()
    nextboot_state = {"done": False}
    seen_targets: list[str] = []
    # Android-side misc after the first trial boot consumed one try (3 -> 2); provisioning must re-arm tries=3.
    android_misc = {"bcab": build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=2), "staged": b""}

    def _fake_wait(host, **kw):
        seen_pins.append(kw.get("pinned_host_key"))
        s = MagicMock()
        s._f50pro_host_key = hk_hex
        return s

    def _fake_ssh_run(client, cmd, *, check=True, timeout=60.0):
        if "MISC_BCAB=" in cmd:
            bc = post_a_bc if nextboot_state["done"] else pre_b_bc
            return (
                0,
                f"MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
                f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bc.hex()}\nMISC_TAIL={'f' * 64}\n",
                "",
            )
        if "blockdev --getsize64" in cmd:
            return (0, str(64 << 20), "")
        if "head -c" in cmd and "trustos_a" in cmd:
            return (0, new_tos_sha if "trustos_a" in written_parts else stock_tos_sha, "")
        if "head -c" in cmd and "init_boot_a" in cmd:
            return (0, new_ib_sha if "init_boot_a" in written_parts else stock_ib_sha, "")
        if "sha256sum /tmp/trustos_a.new.img" in cmd:
            return (0, new_tos_sha, "")
        if "sha256sum /tmp/init_boot_a.new.img" in cmd:
            return (0, new_ib_sha, "")
        if "dd if=/tmp/trustos_a.new.img" in cmd:
            written_parts.add("trustos_a")
            return (0, "", "")
        if "dd if=/tmp/init_boot_a.new.img" in cmd:
            written_parts.add("init_boot_a")
            return (0, "", "")
        if "mu300-next-boot android" in cmd or "default-boot" in cmd:
            raise AssertionError(f"Android stage must not commit a permanent Android boot: {cmd}")
        if "seek=2048" in cmd and "conv=notrunc" in cmd and "of=\"$M\"" in cmd:
            nextboot_state["done"] = True
            return (0, "", "")
        return (0, "", "")

    boot_ids = iter(["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"])
    orig_commit = pa._commit_android_trial_boot_verified

    def _spy_commit(*a, **kw):
        seen_targets.append(f"{kw.get('android_slot')}:{kw.get('openwrt_slot')}:{kw.get('tries')}")
        return orig_commit(*a, **kw)

    def _fake_adb(_exe, args_l, **_k):
        if args_l == ["shell", "cat", "/proc/sys/kernel/random/boot_id"]:
            return next(boot_ids)
        if args_l[:1] == ["push"] and args_l[2] == "/data/local/tmp/f50pro-bcab.bin":
            android_misc["staged"] = Path(args_l[1]).read_bytes()
        if len(args_l) >= 3 and args_l[1] == "pm":
            return "package:com.minikano.f50_sms uid:10123\n"
        if "persist.sys.usb.config" in args_l:
            return "rndis,serial_cdev,adb"
        return ""

    orig_val = fi.validate_plan_safety
    val_calls = {"n": 0}

    def _spy_val(p):
        val_calls["n"] += 1
        return orig_val(p)

    def _fake_su(_exe, scmd: str, **_k):
        if scmd.startswith("id -u"):
            return "0"
        if "MISC_BCAB=" in scmd:
            return (
                f"MISC_SIZE=1048576\nMISC_HEAD={'0' * 64}\nMISC_BCAB={android_misc['bcab'].hex()}\nMISC_TAIL={'f' * 64}\n"
            )
        if "seek=2048" in scmd and "/data/local/tmp/f50pro-bcab.bin" in scmd:
            android_misc["bcab"] = android_misc["staged"]
            return ""
        if "ss -tlnp" in scmd:
            return "LISTEN 0 128 127.0.0.1:2333 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:1146 0.0.0.0:* users:((\"ttyd\",pid=4242,fd=3))\n"
        if "ps -ef" in scmd:
            return "root 4242 1 0 00:00:00 ? 00:00:00 ttyd --writable --port 1146 --interface 127.0.0.1 /data/adb/ufi-ttyd-login.sh\n"
        return ""

    with (
        patch("flash_images.validate_plan_safety", side_effect=_spy_val),
        patch("provision_android.wait_for_openwrt_ssh", side_effect=_fake_wait),
        patch("provision_android.ssh_run", side_effect=_fake_ssh_run),
        patch("provision_android.verify_target_identity_with_runner", return_value={"verified": True}),
        patch("provision_android.verify_openwrt_target_identity", return_value={"verified": True}),
        patch("provision_android.open_remote_fs", return_value=MagicMock()),
        patch("provision_android.sftp_put_bytes"),
        patch("provision_android._commit_android_trial_boot_verified", side_effect=_spy_commit),
        patch("provision_android.resolve_tool", return_value=tmp_path / "adb.exe"),
        patch("provision_android.wait_for_adb_slot_a", return_value="_a"),
        patch("provision_android._adb", side_effect=_fake_adb),
        patch("provision_android._su", side_effect=_fake_su),
        patch("provision_android.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")),
        patch("provision_android.time.sleep"),
    ):
        pa_res = pa.provision_android(
            plan_path=out_p3 / "flash_plan.json",
            tools_dir=tools_p3,
            credentials_file=out_p3 / "openwrt-credentials.json",
        )
    assert pa_res["status"] == "ANDROID_PROVISIONED" and pa_res["returned_to_openwrt"] is True
    assert val_calls["n"] >= 2
    assert seen_pins == [hk_hex, hk_hex]
    assert seen_targets == ["a:b:3"]
    assert "trustos_a" in written_parts and "init_boot_a" in written_parts
    trial_res = pa_res["from_openwrt_flash"]["android_trial_boot"]
    assert trial_res["next_boot_mode"] == "android_trial_with_openwrt_fallback"
    assert trial_res["trial_bcab_sha256"] == sha256_bytes(post_a_bc)
    assert android_misc["bcab"] == post_a_bc
    assert pa_res["android_trial_rearm"]["bcab_sha256"] == sha256_bytes(post_a_bc)
    assert pa_res["android_permanent_bcab"] is None


def test_v124_round4_provenance_stock_bytes_pin_and_cli_gate(
    synthetic_env: dict[str, Path], tmp_path: Path
) -> None:
    """Round-4 P1/P2 fixes: mandatory adb_pubkey_sha256, full expected_stock_first_bytes, deferred pin write, str credentials_file, and CLI plan SHA gate."""
    import json
    import shutil
    import sys
    from pathlib import Path
    from unittest.mock import MagicMock, patch

    import build_images as bi
    import common
    import flash_images as fi
    import kit
    import provision_android as pa

    bdir = tmp_path / "r4_bdir"
    tools = tmp_path / "r4_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools)
    out = tmp_path / "r4_out"
    plan = bi.build_profile(
        backup_dir=bdir,
        profile_id="3-dual-full",
        out_dir=out,
        tools_dir=tools,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )

    # 1. validate_plan_safety refuses plan missing mandatory adb_pubkey_sha256
    no_adb_sha_plan = json.loads(json.dumps(plan))
    no_adb_sha_plan["android_a_stage"].pop("adb_pubkey_sha256", None)
    no_adb_sha_plan["magisk_runtime"].pop("adb_pubkey_sha256", None)
    with pytest.raises(ValueError, match="missing mandatory approved adb_pubkey_sha256 fingerprint"):
        fi.validate_plan_safety(no_adb_sha_plan)

    # 2. apply_slot_a_from_openwrt rejects truncated (1) or negative (-1) expected_stock_first_bytes
    for bad_len in (1, -1):
        trunc_plan = json.loads(json.dumps(plan))
        tos_spec = trunc_plan["android_a_stage"]["trustos_a"]
        tos_spec["expected_stock_first_bytes"] = bad_len
        if bad_len > 0:
            tos_spec["expected_stock_sha256"] = common.sha256_bytes((bdir / "trustos_a").read_bytes()[:bad_len])
        with (
            patch("provision_android.wait_for_openwrt_ssh", side_effect=AssertionError("Must fail precheck")),
            pytest.raises(ValueError, match="must match full backup preimage length"),
        ):
            pa.apply_slot_a_from_openwrt(trunc_plan)

    # 3. Deferred host-key pin persistence: identity check failure must NOT write openwrt-host-key.json
    hk_p = out / "openwrt-host-key.json"
    hk_p.unlink(missing_ok=True)
    wrong_ssh = MagicMock()
    wrong_ssh._f50pro_host_key = "ab" * 32
    with (
        patch("provision_android.wait_for_openwrt_ssh", return_value=wrong_ssh),
        patch("provision_android.verify_target_identity_with_runner", side_effect=RuntimeError("wrong F50 unit")),
        pytest.raises(RuntimeError, match="wrong F50 unit"),
    ):
        pa.apply_slot_a_from_openwrt(plan, isolate_host=False)
    assert not hk_p.exists()
    wrong_ssh.close.assert_called_once()

    # 4. Standalone CLI entry points enforce --expected-plan-sha256
    plan_p = out / "flash_plan.json"
    with (
        patch("kit.assert_preflight_ready"),
        patch("kit.provision_android", side_effect=AssertionError("Must not run without --expected-plan-sha256")),
        pytest.raises(ValueError, match="requires `--expected-plan-sha256`"),
    ):
        kit.main(["provision-android", "--plan", str(plan_p)])

    with (
        patch.object(sys, "argv", ["provision_android.py", "--plan", str(plan_p)]),
        patch("provision_android.provision_android", side_effect=AssertionError("Must not run without --expected-plan-sha256")),
        pytest.raises(SystemExit) as exc_sys,
    ):
        pa.main()
    assert exc_sys.value.code == 2

    # 5. AuthContext with str credentials_file & ssh_host_key_sha256=None upgrades cleanly in common & provision_android
    cred_p = out / "openwrt-credentials.json"
    common.write_json(cred_p, {"host": "192.168.77.1", "username": "root", "password": "Pw!"})
    hk_hex = "fe" * 32
    common.write_json(hk_p, {"host": "192.168.77.1", "ssh_host_key_sha256": hk_hex})
    ctx_str = common.resolve_auth_context(credentials_file=str(cred_p), ssh_host_key_sha256=None)
    assert ctx_str.credentials_file == str(cred_p) and ctx_str.ssh_host_key_sha256 == hk_hex
    raw_str_ctx = common.AuthContext(
        host="192.168.77.1",
        username="root",
        password="Pw!",
        source="credentials_file",
        credentials_file=str(cred_p),  # type: ignore[arg-type]
        ssh_host_key_sha256=None,
    )
    with (
        patch("flash_images.validate_plan_safety"),
        patch("build_images.verify_magisk_runtime", return_value=(tmp_path / "m.json", {})),
        patch("provision_android.resolve_tool", return_value=tmp_path / "adb.exe"),
        patch("provision_android.apply_slot_a_from_openwrt", side_effect=RuntimeError("UPGRADE_OK_STOP")),
        pytest.raises(RuntimeError, match="UPGRADE_OK_STOP"),
    ):
        pa.provision_android(plan_path=plan_p, tools_dir=tools, auth_context=raw_str_ctx, ssh_host_key_sha256=hk_hex)


def test_v124_round5_rollback_cli_digest_strict_int_and_empty_cred(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Round-5 P2 fixes: rollback-a --execute digest gate, whitespace digest strip, bool/non-int expected_stock_first_bytes rejection, and blank credentials_file handling."""
    import json
    import shutil
    from unittest.mock import patch

    import build_images as bi
    import common
    import flash_images as fi
    import kit
    import provision_android as pa

    bdir = tmp_path / "r5_bdir"
    tools = tmp_path / "r5_tools"
    shutil.copytree(synthetic_env["backup_dir"], bdir)
    shutil.copytree(synthetic_env["tools_dir"], tools)
    out = tmp_path / "r5_out"
    plan = bi.build_profile(
        backup_dir=bdir,
        profile_id="3-dual-full",
        out_dir=out,
        tools_dir=tools,
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    plan_p = out / "flash_plan.json"
    plan_sha = common.sha256_file(plan_p)
    dry_rb = fi.execute_rollback_a(plan_p, tools_dir=tools, execute=False)
    rb_sha = str(dry_rb["rollback_sha256"])

    # 1. Dry-run rollback-a without digests works; --execute without BOTH digests or with whitespace-only digests MUST reject
    assert kit.main(["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools)]) == 0
    with (
        patch("kit.assert_preflight_ready"),
        patch("kit.execute_rollback_a", side_effect=AssertionError("Must not reach execute_rollback_a")),
    ):
        for bad_args in (
            ["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools), "--execute"],
            ["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools), "--execute", "--expected-plan-sha256", plan_sha],
            ["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools), "--execute", "--expected-rollback-sha256", rb_sha],
            ["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools), "--execute", "--expected-plan-sha256", "   ", "--expected-rollback-sha256", rb_sha],
            ["rollback-a", "--plan", str(plan_p), "--tools-dir", str(tools), "--execute", "--expected-plan-sha256", plan_sha, "--expected-rollback-sha256", "   "],
        ):
            with pytest.raises(ValueError, match="requires both `--expected-plan-sha256` and `--expected-rollback-sha256`"):
                kit.main(bad_args)
        with pytest.raises(ValueError, match="requires `--expected-plan-sha256`"):
            kit.main(["flash", "--plan", str(plan_p), "--execute", "--expected-plan-sha256", "   "])
        with pytest.raises(ValueError, match="requires `--expected-plan-sha256`"):
            kit.main(["provision-android", "--plan", str(plan_p), "--expected-plan-sha256", "   "])

    # 2. expected_stock_first_bytes MUST reject bool (including True with a 1-byte backup!), str, and float
    for bad_val in (False, "4096", 4096.9):
        bad_tplan = json.loads(json.dumps(plan))
        bad_tplan["android_a_stage"]["trustos_a"]["expected_stock_first_bytes"] = bad_val
        with (
            patch("provision_android.wait_for_openwrt_ssh", side_effect=AssertionError("Must fail precheck")),
            pytest.raises(ValueError, match="must be an exact int"),
        ):
            pa.apply_slot_a_from_openwrt(bad_tplan)

    bdir_1b = tmp_path / "r5_1b_bdir"
    shutil.copytree(bdir, bdir_1b)
    (bdir_1b / "trustos_a").write_bytes(b"\x5a")
    sums_lines = []
    for line in (bdir_1b / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        if line.strip().endswith("trustos_a"):
            sums_lines.append(f"{common.sha256_file(bdir_1b / 'trustos_a')}  trustos_a")
        elif line.strip():
            sums_lines.append(line)
    (bdir_1b / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    true_plan = json.loads(json.dumps(plan))
    true_plan["backup_dir"] = str(bdir_1b)
    true_plan["backup_sha256sums_sha256"] = common.sha256_file(bdir_1b / "SHA256SUMS.txt")
    true_plan["android_a_stage"]["trustos_a"]["expected_stock_first_bytes"] = True
    true_plan["android_a_stage"]["trustos_a"]["expected_stock_sha256"] = common.sha256_bytes(b"\x5a")
    with (
        patch("provision_android.wait_for_openwrt_ssh", side_effect=AssertionError("Must reject bool True")),
        pytest.raises(ValueError, match="must be an exact int"),
    ):
        pa.apply_slot_a_from_openwrt(true_plan)

    # 3. Blank/whitespace credentials_file MUST NOT resolve to CWD '.' and leak unrelated ./openwrt-host-key.json
    cwd_leak = tmp_path / "cwd_leak"
    cwd_leak.mkdir()
    common.write_json(cwd_leak / "openwrt-host-key.json", {"host": "192.168.77.1", "ssh_host_key_sha256": "aa" * 32})
    monkeypatch.chdir(cwd_leak)
    for blank in ("", "   "):
        ctx_blank = common.resolve_auth_context(credentials_file=blank)
        assert ctx_blank.credentials_file is None
        assert ctx_blank.ssh_host_key_sha256 is None
