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
