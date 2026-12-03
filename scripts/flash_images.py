"""Guarded SPRD4:AutoD (U-Boot autodloader) flasher executing ONLY a SHA-256 verified flash_plan.json.

SPRD4:AutoD operates through functional SPL + U-Boot. All partition writes—especially uboot_b
and BSP sync targets—must pass full SHA-256 readback before misc+2048 slot switching.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from brom_backup import (
    FATAL_SPD_RE,
    SpdSession,
    _explain_libusb_error,
    open_sprd4_session,
    parse_partition_xml,
    trigger_zte_webui_reboot,
)
from common import (
    DEFAULT_TOOLS_DIR,
    FORBIDDEN_PARTITIONS,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_BROM_OPS,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    allowed_brom_ops_for_slots,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    read_json,
    resolve_tool,
    sha256_bytes,
    sha256_file,
    write_json,
)


def _has_ext4_magic(buf: bytes) -> bool:
    return len(buf) >= 0x43A and buf[0x438:0x43A] == b"\x53\xef"


def _is_expected_openwrt_boot_log_drift(live_boot: bytes, bak_boot: bytes) -> bool:
    """Allow OpenWrt early-recorder boot log updates at boot_<openwrt_slot>+0x3000000 ONLY when header/kernel/ramdisk/AVB match."""
    log_off = 0x3000000
    if len(live_boot) != len(bak_boot) or len(live_boot) < log_off + 0x1000:
        return False
    if live_boot[:log_off] != bak_boot[:log_off] or live_boot[-64:] != bak_boot[-64:]:
        return False
    try:
        footer = parse_avb_footer(bak_boot)
    except Exception:
        return False
    if footer["vbmeta_offset"] + footer["vbmeta_size"] > log_off:
        return False
    return live_boot[log_off : log_off + 19] == b"MU300-PERSIST-BEGIN"


def _is_expected_openwrt_bcab_drift(
    live_slice: bytes,
    stock_slice: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
) -> bool:
    """Allow U-Boot active-OpenWrt tries_remaining decrement ONLY when header, tail, Android fallback & priorities match."""
    if len(live_slice) != 32 or len(stock_slice) != 32:
        return False
    try:
        live_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live_slice)
        stock_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_slice)
    except Exception:
        return False
    ow_suffix = f"_{openwrt_slot}"
    if live_bcab.get("suffix") != ow_suffix or stock_bcab.get("suffix") != ow_suffix:
        return False
    if live_slice[4:12] != stock_slice[4:12] or live_slice[16:28] != stock_slice[16:28]:
        return False
    and_slot_idx = 12 if android_slot == "a" else 14
    and_ver_idx = and_slot_idx + 1
    ow_slot_idx = 14 if android_slot == "a" else 12
    ow_ver_idx = ow_slot_idx + 1
    if live_slice[and_slot_idx] != stock_slice[and_slot_idx] or live_slice[and_ver_idx] != stock_slice[and_ver_idx]:
        return False
    if live_slice[ow_ver_idx] != stock_slice[ow_ver_idx]:
        return False
    # Priority nibble (& 0x0F) on active OpenWrt slot must remain unchanged; only tries/successful bits may change.
    return (live_slice[ow_slot_idx] & 0x0F) == (stock_slice[ow_slot_idx] & 0x0F)


def _token(val: object) -> str:
    s = str(val)
    if any(ch in s for ch in ('\r', '\n', '"')):
        raise ValueError(f"Unsafe spd_dump token: {s!r}")
    return f'"{s}"'


def _file_is_all_zero(path: Path) -> bool:
    """Return True if every byte in *path* is 0x00 using bounded streaming reads."""
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            if any(chunk):
                return False
    return True


def validate_plan_safety(plan: dict[str, Any]) -> None:
    """Enforce profile allowlists, symmetric A/B slot bounds, forbidden partitions, and artifact digests."""
    prof_id = plan["profile"]
    prof = PROFILES[prof_id]
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
    allowlist = allowed_brom_ops_for_slots(prof_id, android_slot=android_slot, openwrt_slot=openwrt_slot)

    part_caps: dict[str, int] | None = None
    bdir = plan.get("backup_dir")
    if bdir:
        xml_p = Path(bdir) / "partition_list.xml"
        if xml_p.is_file():
            part_caps = parse_partition_xml(xml_p)

    ops = plan.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ValueError("Flash plan contains no operations")

    seen_targets: set[tuple[str, str, int]] = set()
    for op in ops:
        part = op["partition"]
        if part in FORBIDDEN_PARTITIONS:
            raise ValueError(f"Forbidden partition in plan: {part}")
        if not prof["android_root"] and part.endswith(f"_{android_slot}"):
            raise ValueError(f"Profile {prof_id} forbids touching slot _{android_slot} (active stock Android: {part})")
        if not prof["openwrt"] and part.endswith(f"_{openwrt_slot}"):
            raise ValueError(f"Profile {prof_id} forbids touching slot _{openwrt_slot} ({part})")
        if part not in allowlist:
            raise ValueError(f"Partition '{part}' is not in profile '{prof_id}' explicit allowlist")
        spec = allowlist[part]
        if op.get("op") != spec["op"]:
            raise ValueError(f"Operation '{op.get('op')}' not permitted for '{part}' (expected '{spec['op']}')")
        offset = int(op.get("offset", 0))
        if offset != spec["offset"]:
            raise ValueError(f"Offset {offset} not permitted for '{part}' (expected {spec['offset']})")
        target_key = (str(op.get("op")), part, offset)
        if target_key in seen_targets:
            raise ValueError(f"Duplicate flash operation in plan: {target_key}")
        seen_targets.add(target_key)

        fpath = Path(op["file"])
        if not fpath.is_file() or sha256_file(fpath) != op["sha256"]:
            raise ValueError(f"Missing or corrupted artifact for {part}: {fpath}")
        actual_sz = fpath.stat().st_size
        declared_sz = int(op.get("size_bytes", actual_sz))
        if declared_sz <= 0 or actual_sz != declared_sz:
            raise ValueError(f"Size mismatch for {part}: file={actual_sz} declared={declared_sz}")
        if spec.get("exact_size") is not None and declared_sz != spec["exact_size"]:
            raise ValueError(f"Partition '{part}' requires exact length {spec['exact_size']} B, got {declared_sz}")
        if spec.get("must_be_all_zero"):
            if not _file_is_all_zero(fpath):
                raise ValueError(f"Partition '{part}' payload must contain only zero bytes")
            if part_caps is not None and part in part_caps and part_caps[part] > 0 and declared_sz != part_caps[part]:
                raise ValueError(
                    f"Zero-wipe artifact for '{part}' must match full GPT capacity ({part_caps[part]} B), got {declared_sz} B"
                )
        if part == "misc":
            artifact = fpath.read_bytes()
            boot_control = parse_boot_control(bytes(MISC_BC_OFFSET) + artifact)
            if not bdir:
                raise ValueError("OpenWrt trial boot requires backed-up boot control data")
            baseline = (Path(bdir) / "misc").read_bytes()
            stock = parse_boot_control(baseline)
            and_bootable = bool(
                stock["slots"][android_slot]["successful"] or stock["slots"][android_slot]["tries_remaining"]
            )
            trial_base = (
                baseline[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
                if (stock["suffix"] in (f"_{android_slot}", f"_{openwrt_slot}") and and_bootable)
                else build_slot_bcab_block(android_slot, trial=False)
            )
            trial = build_trial_bcab(trial_base, openwrt_slot)
            fallback = boot_control["slots"][android_slot]
            if (
                artifact != trial
                or stock["suffix"] not in (f"_{android_slot}", f"_{openwrt_slot}")
                or not (fallback["successful"] or fallback["tries_remaining"])
            ):
                raise ValueError("Boot control artifact differs from the expected bootable OpenWrt trial and Android fallback")
        if part_caps is not None and part in part_caps and part_caps[part] > 0:
            if offset + declared_sz > part_caps[part]:
                raise ValueError(
                    f"Write for '{part}' ({offset}+{declared_sz} B) exceeds GPT capacity ({part_caps[part]} B)"
                )

    required_parts = {k for k, spec in allowlist.items() if not spec.get("optional")}
    if prof["openwrt"]:
        agdsp_ow = f"l_agdsp_{openwrt_slot}"
        opp_map = plan.get("slot_opposite_coprocessor_populated") or {}
        agdsp_bak = (Path(bdir) / agdsp_ow) if bdir else None
        agdsp_populated = bool(opp_map.get(agdsp_ow)) or bool(
            agdsp_bak is not None and agdsp_bak.is_file() and not _file_is_all_zero(agdsp_bak)
        )
        if agdsp_populated:
            required_parts.add(agdsp_ow)
    missing = required_parts - {part for _, part, _ in seen_targets}
    if missing:
        raise ValueError(f"Missing required flash operations: {', '.join(sorted(missing))}")

    if bdir and not plan.get("device_identity"):
        raise ValueError("Flash plan missing mandatory device_identity target binding")
    if prof["android_root"]:
        from build_images import verify_magisk_runtime

        verify_magisk_runtime(plan)


class _SpdSession(SpdSession):
    """Subclass preserving flash_images.subprocess.Popen patchability while sharing SpdSession."""

    def __init__(
        self,
        spd_dump: Path,
        work_dir: Path,
        wait_sec: int = 120,
        *,
        tools_dir: Path = DEFAULT_TOOLS_DIR,
        spd_mode: str = "auto",
        usb_dev: str | None = None,
        cwd: Path | None = None,
        log_name: str = "spd_dump_flash.log",
        log_path: Path | None = None,
        log_mode: str = "w",
    ):
        super().__init__(
            spd_dump,
            work_dir,
            wait_sec=wait_sec,
            tools_dir=tools_dir,
            spd_mode=spd_mode,
            usb_dev=usb_dev,
            cwd=cwd,
            log_name=log_name,
            log_path=log_path,
            log_mode=log_mode,
            popen_factory=subprocess.Popen,
        )


def _probe_failure_diag(sess: Any, exc: Exception) -> dict[str, Any]:
    """Attempt read-only partition_list diagnostic on failure without sending reset or writes."""
    err_txt = str(exc)
    transport_lost = bool(
        FATAL_SPD_RE.search(err_txt)
        or isinstance(exc, TimeoutError)
        or "exited early" in err_txt.lower()
    )
    info: dict[str, Any] = {
        "probed": False,
        "responsive": False,
        "transport_lost": transport_lost,
        "note": (
            "Closed session without sending reset; whether target stays in autodloader depends on "
            "USB link and on-device timeout and cannot be guaranteed permanently."
        ),
    }
    if transport_lost:
        info["skip_reason"] = "USB/transport error or timeout detected; skipped extra diagnostic probe"
        return info
    try:
        tbl = sess.table("failure_diag.xml")
        info["probed"] = True
        info["responsive"] = bool(tbl)
        info["partition_count"] = len(tbl)
    except Exception as probe_exc:
        info["probed"] = True
        info["responsive"] = False
        info["probe_error"] = str(probe_exc)
    return info


def _verify_live_target_identity(
    sess: Any,
    plan: dict[str, Any],
    *,
    confirm_weak_identity: bool = False,
    live_board_id: str | None = None,
    live_usb_topology: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify connected device matches plan device_identity without writing raw PII/NV to logs."""
    identity = plan.get("device_identity")
    if not identity or not isinstance(identity, dict):
        raise RuntimeError("Flash plan missing target device_identity binding; re-run `kit.py build`")

    unit_specs = identity.get("unit_identity_partitions") or {}
    if identity.get("identity_strength") != "strong" or not unit_specs or not identity.get("unit_identity_sha256"):
        legacy = " The legacy confirmation option cannot authorize writing." if confirm_weak_identity else ""
        raise RuntimeError(
            "Target device identity is weak/insufficient (missing non-zero per-unit calibration/identity digest). "
            f"Capture a strongly identified backup and rebuild the plan.{legacy}"
        )
    if live_board_id and identity.get("board_id") and str(live_board_id) != str(identity["board_id"]):
        raise RuntimeError(f"Target board_id mismatch: plan={identity['board_id']} vs live={live_board_id}")
    if live_usb_topology and identity.get("usb_topology"):
        for k in ("bus", "port_path", "serial"):
            pv = identity["usb_topology"].get(k)
            lv = live_usb_topology.get(k)
            if pv and lv and str(pv) != str(lv):
                raise RuntimeError(f"Target USB topology mismatch ({k}): plan={pv} vs live={lv}")

    live_part_records: dict[str, dict[str, Any]] = {}
    for pname, spec in sorted(unit_specs.items()):
        sz = int(spec["size_bytes"])
        probe_name = f"_{pname}_id_probe.bin"
        raw = sess.read_part(pname, sz, probe_name)
        sess.safe_unlink(probe_name)
        digest = sha256_bytes(raw)
        if not raw or not any(raw):
            raise RuntimeError(f"Live identity partition '{pname}' unexpectedly all-zero on target")
        if digest != spec["sha256"]:
            raise RuntimeError(
                f"Target device identity mismatch on read-only '{pname}': connected hardware is NOT the backup source device"
            )
        live_part_records[pname] = {"size_bytes": len(raw), "sha256": digest}

    if unit_specs:
        live_unit = compute_unit_identity_digest(live_part_records)
        if live_unit["unit_identity_sha256"] != identity["unit_identity_sha256"]:
            raise RuntimeError("Target unit_identity_sha256 mismatch against bound flash plan")

    # Cross-check immutable stock firmware partition (vendor_boot_{android_slot} derived strictly from validated slot literal)
    fw = identity.get("firmware_build") or {}
    android_slot = str(plan.get("android_slot") or identity.get("android_slot") or fw.get("android_slot") or "a")
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot in plan/identity: {android_slot!r}")
    vb_part = "vendor_boot_a" if android_slot == "a" else "vendor_boot_b"
    expected_vb_sha = fw.get(f"{vb_part}_sha256")
    if expected_vb_sha:
        vb_sz = (Path(plan["backup_dir"]) / vb_part).stat().st_size
        probe_fn = f"_{vb_part}_id_probe.bin"
        vb_raw = sess.read_part(vb_part, vb_sz, probe_fn)
        sess.safe_unlink(probe_fn)
        if sha256_bytes(vb_raw) != expected_vb_sha:
            raise RuntimeError(f"Target {vb_part} firmware build digest mismatch against backup/plan")

    return {
        "verified": True,
        "identity_strength": identity.get("identity_strength"),
        "verified_sources": sorted(live_part_records.keys()),
        "unit_identity_sha256": identity.get("unit_identity_sha256"),
    }


def execute_flash(
    plan_path: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    execute: bool = False,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    confirm_weak_identity: bool = False,
    allow_dirty_target: bool = False,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    active_session: SpdSession | None = None,
    expected_plan_sha256: str | None = None,
) -> dict[str, Any]:
    """Execute or dry-run a verified flash_plan.json with full readback verification and safe failure handling."""
    if execute:
        # Invalidate any sibling checkpoint BEFORE reading/parsing plan_path so malformed JSON can never leave
        # a stale flash_result.json eligible for --resume.
        (plan_path.parent / "flash-run" / "flash_result.json").unlink(missing_ok=True)
    plan_raw = plan_path.read_bytes()
    plan_sha256 = sha256_bytes(plan_raw)
    if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
        raise ValueError(
            f"Approved flash_plan.json SHA-256 mismatch inside execute_flash: {plan_sha256} != {expected_plan_sha256}"
        )
    plan = json.loads(plan_raw.decode("utf-8"))
    if not execute:
        validate_plan_safety(plan)
        return {
            "dry_run": True,
            "device_mutated": False,
            "device_rebooted": False,
            "profile": plan["profile"],
            "spd_mode": spd_mode,
            "operations": [
                {"op": o["op"], "partition": o["partition"], "size_bytes": o["size_bytes"]}
                for o in plan["operations"]
            ],
        }

    # Also invalidate out_dir/flash-run/flash_result.json BEFORE backup/plan validation in case out_dir != plan_path.parent.
    out_dir_raw = plan.get("out_dir")
    if out_dir_raw:
        (Path(out_dir_raw) / "flash-run" / "flash_result.json").unlink(missing_ok=True)

    # Verify backup integrity BEFORE validate_plan_safety() parses partition_list.xml so malformed XML
    # always overwrites any stale checks_passed=true verification_report.json on disk (even on legacy plans
    # missing backup_sha256sums_sha256).
    backup_dir_raw = plan.get("backup_dir")
    if not backup_dir_raw:
        raise ValueError("Flash plan missing backup_dir")
    backup_dir = Path(backup_dir_raw)
    sums_path = backup_dir / "SHA256SUMS.txt"
    expected_sums_sha = plan.get("backup_sha256sums_sha256")
    from brom_backup import verify_backup_dir

    bak_rep = verify_backup_dir(
        backup_dir,
        require_complete_table=True,
        require_existing_manifest=True,
    )
    cov = bak_rep.get("backup_coverage") or {}
    if not cov.get("flashed_targets_and_boot_slots_covered", False):
        raise ValueError(f"Backup missing required boot/target partition coverage: {cov}")
    verified_parts = set(bak_rep.get("verified_partitions") or [])
    for op in plan.get("operations") or []:
        part_name = op.get("partition")
        if part_name and part_name not in verified_parts:
            raise ValueError(f"Backup missing verified pre-flash dump for target partition {part_name!r}")
    if not expected_sums_sha:
        raise ValueError(
            "Flash plan missing backup_sha256sums_sha256; rebuild flash_plan.json from the verified backup before live flashing."
        )
    if sha256_file(sums_path) != expected_sums_sha:
        raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

    validate_plan_safety(plan)

    run_dir = Path(plan["out_dir"]) / "flash-run"
    run_dir.mkdir(parents=True, exist_ok=True)
    # Invalidate any prior flash_result.json before starting a new live flash attempt so a later failure
    # can never leave a stale success checkpoint eligible for --resume.
    (run_dir / "flash_result.json").unlink(missing_ok=True)
    prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
    expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")

    sess: Any = active_session
    reused_session = active_session is not None
    if sess is not None:
        if getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
            sess.switch_dir(run_dir)
    else:
        spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
        try:
            sess, _ = open_sprd4_session(
                spd_dump,
                run_dir,
                wait_sec=90,
                tools_dir=tools_dir,
                spd_mode=spd_mode,
                usb_dev=usb_dev,
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
                webui_timeout_sec=90.0,
                session_cls=_SpdSession,
                webui_trigger_fn=trigger_zte_webui_reboot,
            )
        except Exception as exc:
            fail_state = {
                "status": "FLASH_FAILED",
                "profile": plan["profile"],
                "failed_stage": "connect_sprd4",
                "error": str(exc) or "Failed to connect to F50 Pro SPRD4/BROM port",
                "reset_sent": False,
                "slot_switched": False,
                "auto_rollback_attempted": False,
                "verified_partitions": [],
                "pending_operations": [
                    {"op": o["op"], "partition": o["partition"], "offset": o.get("offset", 0), "size_bytes": o["size_bytes"]}
                    for o in plan["operations"]
                ],
                "log_path": str(run_dir / "spd_dump_flash.log"),
            }
            write_json(run_dir / "flash_state.json", fail_state)
            (run_dir / "flash_result.json").unlink(missing_ok=True)
            raise RuntimeError(fail_state["error"]) from exc

    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
    ow_init_boot_part = f"init_boot_{openwrt_slot}"

    w_ops = [o for o in plan["operations"] if o["op"] in ("w", "w_force")]
    w_ops.sort(key=lambda o: (o["partition"] == ow_init_boot_part, o["partition"] == "fulldumpdb"))
    wof_ops = [o for o in plan["operations"] if o["op"] == "wof"]
    ordered_ops = [*w_ops, *wof_ops]

    results: dict[str, Any] = {}
    verified_partitions: list[dict[str, Any]] = []
    completed_keys: set[tuple[str, str, int]] = set()
    failed_stage = "precheck_gpt"

    def _op_key(o: dict[str, Any]) -> tuple[str, str, int]:
        return (o["op"], o["partition"], int(o.get("offset", 0)))

    try:
        before_tbl = sess.table("before.xml")
        if dict(before_tbl) != expected_xml:
            raise RuntimeError("Live GPT partition table differs from verified backup")

        failed_stage = "precheck_identity"
        identity_check = _verify_live_target_identity(
            sess,
            plan,
            confirm_weak_identity=confirm_weak_identity,
            live_board_id=board_id,
            live_usb_topology=usb_topology,
        )

        # Pre-write live misc BCAB slot check BEFORE the first full-partition write (protects against post-backup OTA slot switches).
        failed_stage = "precheck_misc_slot"
        stock_misc_p = backup_dir / "misc"
        if not stock_misc_p.is_file():
            raise FileNotFoundError(f"Backup missing required misc partition image for pre-write slot check: {stock_misc_p}")
        stock_misc_bytes = stock_misc_p.read_bytes()
        live_misc_pre = sess.read_part("misc", len(stock_misc_bytes), "misc_id_probe_slot.bin")
        sess.safe_unlink("misc_id_probe_slot.bin")
        live_bcab_pre = parse_boot_control(live_misc_pre)
        expected_misc_suffix = str(plan.get("expected_live_misc_suffix") or f"_{android_slot}")
        is_ow_active_plan = bool((plan.get("non_fresh_detected") or {}).get("openwrt_active_in_misc")) and (
            expected_misc_suffix == f"_{openwrt_slot}"
        )
        if live_bcab_pre.get("suffix") != expected_misc_suffix:
            raise RuntimeError(
                f"Live misc+2048 active slot ({live_bcab_pre.get('suffix')!r}) differs from plan's "
                f"expected slot ({expected_misc_suffix!r}); re-backup and rebuild plan before flashing."
            )
        if not allow_dirty_target and len(stock_misc_bytes) >= MISC_BC_OFFSET + 32:
            live_slice = live_misc_pre[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            stock_slice = stock_misc_bytes[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            if live_slice != stock_slice and not (
                is_ow_active_plan
                and _is_expected_openwrt_bcab_drift(
                    live_slice, stock_slice, android_slot=android_slot, openwrt_slot=openwrt_slot
                )
            ):
                raise RuntimeError(
                    "Live misc+2048 BCAB changed since backup was captured; refusing stale plan before any partition write."
                )

        # Write full partitions first (fulldumpdb before init_boot_<openwrt_slot>, which uses w_force + guard)
        for op in w_ops:
            part = op["partition"]
            fpath = Path(op["file"])
            sz = op["size_bytes"]
            exp_sha = op["sha256"]

            failed_stage = f"pre_read:{part}"
            existing = sess.read_part(part, sz, f"{part}_pre.bin")
            sess.safe_unlink(f"{part}_pre.bin")
            existing_sha = sha256_bytes(existing)
            if existing_sha == exp_sha:
                rec = {"partition": part, "method": "already_verified", "size_bytes": sz, "sha256": exp_sha}
                results[part] = {"method": "already_verified", "sha256": exp_sha}
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))
                continue
            exp_before = op.get("expected_before_sha256")
            if not allow_dirty_target:
                if not exp_before:
                    raise RuntimeError(
                        f"Flash plan missing expected_before_sha256 baseline for {part}; "
                        "rebuild from a complete backup or pass allow_dirty_target=True."
                    )
                before_len = int(op.get("expected_before_size_bytes") or sz)
                live_before_sha = sha256_bytes(existing[:before_len]) if before_len < len(existing) else existing_sha
                if live_before_sha != exp_before:
                    # Active OpenWrt mounts fulldumpdb RW as '/' between backup and flash, updating ext4 superblock/journal,
                    # and early-recorder writes boot diagnostics into unused boot_<openwrt_slot>+0x3000000 tail.
                    rw_ext4_expected = False
                    if part == "fulldumpdb" and is_ow_active_plan and (backup_dir / "fulldumpdb").is_file():
                        with (backup_dir / "fulldumpdb").open("rb") as bfh:
                            bak_hdr = bfh.read(4096)
                        rw_ext4_expected = _has_ext4_magic(bak_hdr) and _has_ext4_magic(existing[:4096])
                    boot_log_expected = False
                    if part == f"boot_{openwrt_slot}" and is_ow_active_plan and (backup_dir / part).is_file():
                        with (backup_dir / part).open("rb") as bfh:
                            bak_boot = bfh.read(len(existing))
                        boot_log_expected = _is_expected_openwrt_boot_log_drift(existing, bak_boot)
                    if not rw_ext4_expected and not boot_log_expected:
                        raise RuntimeError(
                            f"Live partition {part} differs from verified backup baseline before write "
                            f"(live={live_before_sha} != backup={exp_before}); take a fresh backup or pass allow_dirty_target=True."
                        )

            failed_stage = f"stage_verified:{part}"
            # Stage verified bytes into run_dir immediately before native write so spd_dump consumes the verified copy
            stage_dir = run_dir / "verified-stage"
            stage_dir.mkdir(parents=True, exist_ok=True)
            staged_img = stage_dir / f"{part}.verified.img"
            raw_img = fpath.read_bytes()
            if len(raw_img) != sz or sha256_bytes(raw_img) != exp_sha:
                raise RuntimeError(f"Artifact changed before staging on {part}: expected {exp_sha}")
            staged_img.write_bytes(raw_img)

            failed_stage = f"write:{part}"
            if op["op"] == "w_force":
                sess.cmd(["w_force", part, str(staged_img)], f"Force Write {part} Done", timeout=300)
                failed_stage = f"gpt_recheck_after_force:{part}"
                if sess.table("after_force.xml") != before_tbl:
                    raise RuntimeError("Partition table altered after w_force")
            else:
                sess.cmd(
                    ["w", part, str(staged_img)],
                    f"Write Part Done: {part},",
                    errs=("BSL_REP_", "incompatible", "failed", "Failed"),
                    timeout=300,
                )

            failed_stage = f"readback:{part}"
            rb = sess.read_part(part, sz, f"{part}_rb.bin")
            sess.safe_unlink(f"{part}_rb.bin")
            rb_sha = sha256_bytes(rb)
            if rb_sha != exp_sha:
                raise RuntimeError(f"Readback SHA mismatch on {part}: {rb_sha} != {exp_sha}")
            rec = {"partition": part, "method": op["op"], "size_bytes": sz, "readback_sha256": rb_sha}
            results[part] = {"method": op["op"], "size_bytes": sz, "readback_sha256": rb_sha}
            verified_partitions.append(rec)
            completed_keys.add(_op_key(op))

        # Offset writes (e.g. misc+2048 BCAB trial block) written LAST after all partitions verify
        for op in wof_ops:
            part = op["partition"]
            offset = op["offset"]
            sz = op["size_bytes"]
            exp_wof_sha = op["sha256"]
            data = Path(op["file"]).read_bytes()
            data_sha = sha256_bytes(data)
            if len(data) != sz or data_sha != exp_wof_sha:
                raise RuntimeError(
                    f"Offset write artifact changed after plan validation on {part}+{offset}: "
                    f"len={len(data)}/{sz}, sha={data_sha} != {exp_wof_sha}"
                )
            failed_stage = f"offset_pre_read:{part}+{offset}"
            before_full = sess.read_part(part, (backup_dir / part).stat().st_size, f"{part}_before.bin")
            if part == "misc":
                parse_boot_control(before_full)
            live_slice_sha = sha256_bytes(before_full[offset : offset + sz])
            if live_slice_sha == exp_wof_sha:
                rec = {"partition": f"{part}+{offset}", "method": "already_verified", "size_bytes": sz, "sha256": exp_wof_sha}
                results[f"{part}+{offset}"] = {"method": "already_verified", "sha256": exp_wof_sha}
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))
                continue
            exp_before_slice = op.get("expected_before_sha256")
            if not allow_dirty_target:
                if not exp_before_slice:
                    raise RuntimeError(
                        f"Flash plan missing expected_before_sha256 baseline for {part}+{offset}; "
                        "rebuild from a complete backup or pass allow_dirty_target=True."
                    )
                if live_slice_sha != exp_before_slice:
                    expected_bcab_drift = (
                        part == "misc"
                        and offset == MISC_BC_OFFSET
                        and is_ow_active_plan
                        and len(stock_misc_bytes) >= offset + sz
                        and _is_expected_openwrt_bcab_drift(
                            before_full[offset : offset + sz],
                            stock_misc_bytes[offset : offset + sz],
                            android_slot=android_slot,
                            openwrt_slot=openwrt_slot,
                        )
                    )
                    if not expected_bcab_drift:
                        raise RuntimeError(
                            f"Live {part}+{offset} state differs from verified backup baseline before wof "
                            f"(live={live_slice_sha} != backup={exp_before_slice}); pass --resume if BROM flash already succeeded or --allow-dirty-target."
                        )
            staged_wof = run_dir / f"{part}_{offset}_verified.bin"
            staged_wof.write_bytes(data)
            failed_stage = f"offset_write:{part}+{offset}"
            sess.cmd(["wof", part, offset, str(staged_wof)], "w_mem_to_part_offset: wrote to", timeout=60)
            failed_stage = f"offset_readback:{part}+{offset}"
            after_full = sess.read_part(part, len(before_full), f"{part}_after.bin")
            after_slice_sha = sha256_bytes(after_full[offset : offset + sz])
            if after_slice_sha != exp_wof_sha or after_full != before_full[:offset] + data + before_full[offset + sz :]:
                raise RuntimeError(f"Offset write safety check failed on {part}+{offset}")
            rec = {"partition": f"{part}+{offset}", "method": "wof", "size_bytes": sz, "sha256": exp_wof_sha}
            results[f"{part}+{offset}"] = {"method": "wof", "sha256": exp_wof_sha}
            verified_partitions.append(rec)
            completed_keys.add(_op_key(op))

        # Explicit success path: all writes and readbacks verified before attempting session reset/close.
        failed_stage = "completed"
    except Exception as exc:
        diag = _probe_failure_diag(sess, exc)
        try:
            sess.close(reboot=False)
        except Exception as close_exc:
            diag["close_error"] = str(close_exc)
        pending = [
            {
                "op": o["op"],
                "partition": o["partition"],
                "offset": o.get("offset", 0),
                "size_bytes": o["size_bytes"],
            }
            for o in ordered_ops
            if _op_key(o) not in completed_keys
        ]
        fail_state = {
            "status": "FLASH_FAILED",
            "profile": plan["profile"],
            "failed_stage": failed_stage,
            "error": str(exc),
            "reset_sent": False,
            "slot_switched": None if failed_stage.startswith(("offset_write:", "offset_readback:")) else False,
            "auto_rollback_attempted": False,
            "verified_partitions": verified_partitions,
            "pending_operations": pending,
            "diagnostic_channel": diag,
            "log_path": str(run_dir / ("spd_dump_session.log" if reused_session else "spd_dump_flash.log")),
        }
        write_json(run_dir / "flash_state.json", fail_state)
        write_json(run_dir / "flash_failure_report.json", fail_state)
        (run_dir / "flash_result.json").unlink(missing_ok=True)
        raise

    # Persist verified write+readback state BEFORE attempting session close/reboot, then update with final
    # reset_sent & close_warning so post-verification close errors never corrupt FLASH_AND_READBACK_VERIFIED.
    summary: dict[str, Any] = {
        "status": "FLASH_AND_READBACK_VERIFIED",
        "profile": plan["profile"],
        "plan_sha256": plan_sha256,
        "backup_sha256sums_sha256": expected_sums_sha,
        "reused_brom_session": reused_session,
        "device_identity_verified": identity_check,
        "reset_sent": False,
        "slot_switched": bool(wof_ops),
        "auto_rollback_attempted": False,
        "verified_partitions": verified_partitions,
        "pending_operations": [],
        "results": results,
        "log_path": str(run_dir / ("spd_dump_session.log" if reused_session else "spd_dump_flash.log")),
    }
    write_json(run_dir / "flash_state.json", summary)

    close_warning: str | None = None
    try:
        sess.close(reboot=True)
    except Exception as close_exc:
        close_warning = str(close_exc)
    raw_reset_flag = getattr(sess, "_reset_written", None)
    summary["reset_sent"] = raw_reset_flag if isinstance(raw_reset_flag, bool) else (close_warning is None)
    if close_warning is not None:
        summary["close_warning"] = close_warning
    write_json(run_dir / "flash_state.json", summary)
    write_json(run_dir / "flash_result.json", summary)
    return summary


def execute_rollback_a(
    plan_path: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    execute: bool = False,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    confirm_weak_identity: bool = False,
    allow_unexpected_misc: bool = False,
    expected_plan_sha256: str | None = None,
    expected_rollback_sha256: str | None = None,
    active_session: SpdSession | None = None,
) -> dict[str, Any]:
    """Controlled, identity- and readback-verified rollback of misc+2048 BCAB back to stock Android slot _a."""
    plan_raw = plan_path.read_bytes()
    plan_sha256 = sha256_bytes(plan_raw)
    if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
        raise ValueError(
            f"Approved rollback flash_plan.json SHA-256 mismatch: {plan_sha256} != {expected_plan_sha256}"
        )
    plan = json.loads(plan_raw.decode("utf-8"))

    backup_dir_raw = plan.get("backup_dir")
    out_dir_raw = plan.get("out_dir")
    if not backup_dir_raw or not out_dir_raw:
        raise ValueError("Flash plan missing backup_dir or out_dir")
    backup_dir = Path(backup_dir_raw)
    out_dir = Path(out_dir_raw)
    sums_path = backup_dir / "SHA256SUMS.txt"
    expected_sums_sha = plan.get("backup_sha256sums_sha256")
    if not expected_sums_sha:
        raise ValueError("Flash plan missing backup_sha256sums_sha256; cannot authorize controlled rollback.")

    from brom_backup import verify_backup_dir

    bak_rep = verify_backup_dir(backup_dir, require_complete_table=True, require_existing_manifest=True)
    cov = bak_rep.get("backup_coverage") or {}
    if not cov.get("flashed_targets_and_boot_slots_covered", False):
        raise ValueError(f"Backup missing required boot/target partition coverage before rollback: {cov}")
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
    target_suffix = f"_{android_slot}"
    openwrt_suffix = f"_{openwrt_slot}"

    verified_parts = set(bak_rep.get("verified_partitions") or [])
    for req_p in (
        "misc",
        "splloader",
        f"trustos_{android_slot}",
        f"boot_{android_slot}",
        f"vendor_boot_{android_slot}",
        f"init_boot_{android_slot}",
    ):
        if req_p not in verified_parts:
            raise ValueError(f"Backup missing verified {req_p!r}; refusing controlled rollback.")
    if sha256_file(sums_path) != expected_sums_sha:
        raise ValueError("Backup SHA256SUMS.txt digest changed after flash_plan.json was built")

    rollback_bin = (
        Path(plan["rollback_file"])
        if plan.get("rollback_file")
        else (out_dir / "stage3" / f"misc_rollback_{android_slot}.bin")
    )
    if not rollback_bin.is_file():
        raise FileNotFoundError(f"Missing verified rollback block: {rollback_bin}")
    rb_data = rollback_bin.read_bytes()
    if len(rb_data) != 32:
        raise ValueError(f"Invalid rollback block length: {len(rb_data)} != 32")

    stock_misc = (backup_dir / "misc").read_bytes()
    if len(stock_misc) < 2080:
        raise ValueError(f"Backup misc partition too small: {len(stock_misc)} B")
    stock_bcab_info = parse_boot_control(stock_misc)
    stock_bcab = stock_misc[2048:2080]
    expected_rb = (
        stock_bcab
        if stock_bcab_info.get("suffix") == target_suffix
        else build_slot_bcab_block(android_slot, trial=False)
    )
    if rb_data != expected_rb:
        raise ValueError(f"{rollback_bin.name} does not match expected Android slot rollback BCAB")
    bcab_info = parse_boot_control(b"\x00" * 2048 + rb_data)
    if bcab_info.get("suffix") != target_suffix:
        raise ValueError(
            f"Refusing rollback block whose BCAB target suffix is {bcab_info.get('suffix')!r}, not {target_suffix!r}"
        )
    rb_sha = sha256_bytes(rb_data)
    if expected_rollback_sha256 and rb_sha != expected_rollback_sha256:
        raise ValueError(
            f"Approved rollback BCAB SHA-256 mismatch: {rb_sha} != {expected_rollback_sha256}"
        )

    if not execute:
        return {
            "dry_run": True,
            "device_mutated": False,
            "device_rebooted": False,
            "plan_sha256": plan_sha256,
            "unit_identity_sha256": (plan.get("device_identity") or plan.get("target_identity") or {}).get("unit_identity_sha256"),
            "target_partition": "misc",
            "offset": 2048,
            "size_bytes": 32,
            "rollback_sha256": rb_sha,
            "target_slot": target_suffix,
        }

    run_dir = out_dir / "rollback-run"
    run_dir.mkdir(parents=True, exist_ok=True)
    expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")

    sess: Any = active_session
    if sess is not None:
        if getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
            sess.switch_dir(run_dir)
    else:
        prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
        spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
        sess, _ = open_sprd4_session(
            spd_dump,
            run_dir,
            wait_sec=90,
            tools_dir=tools_dir,
            spd_mode=spd_mode,
            usb_dev=usb_dev,
            webui_password=webui_password,
            webui_host=webui_host,
            openwrt_host=openwrt_host,
            auth_context=auth_context,
            adb_serial=adb_serial,
            webui_timeout_sec=90.0,
            session_cls=_SpdSession,
            webui_trigger_fn=trigger_zte_webui_reboot,
        )

    failed_stage = "precheck_gpt"
    try:
        before_tbl = sess.table("before.xml")
        if dict(before_tbl) != expected_xml:
            raise RuntimeError("Live GPT partition table differs from verified backup; aborting rollback.")

        failed_stage = "precheck_identity"
        identity_check = _verify_live_target_identity(
            sess,
            plan,
            confirm_weak_identity=confirm_weak_identity,
        )

        failed_stage = "pre_read:misc"
        before_full = sess.read_part("misc", len(stock_misc), "misc_before.bin")
        live_bcab = parse_boot_control(before_full)
        live_slice = before_full[2048:2080]
        if live_slice == rb_data:
            method = f"already_slot_{android_slot}"
        else:
            # Strict write-before baseline check (Android bootloader_control layout):
            #   blk[0:4]   = slot_suffix (must be the OpenWrt slot suffix, e.g. b"_b\x00\x00" or b"_a\x00\x00")
            #   blk[4:12]  = BCAB magic + version + nb_slot + recovery_tries/reserved (must match stock rb_data[4:12])
            #   android verity byte (blk[13] for _a, blk[15] for _b) must match stock rb_data
            #   OpenWrt slot metadata (tries/successful transitions permitted; priority >= Android slot)
            #   blk[16:28] = reserved tail (must match stock rb_data[16:28])
            #   blk[28:32] = CRC32 (already verified by parse_boot_control)
            slots = live_bcab.get("slots") or {}
            android_verity_idx = 13 if android_slot == "a" else 15
            expected_ow_bytes = openwrt_suffix.encode("ascii") + b"\x00\x00"
            canonical_hdr = b"BCAB\x01\x02\x00\x00"
            canonical_tail = b"\x00" * 12
            hdr_ok = (live_slice[4:12] == rb_data[4:12]) or (live_slice[4:12] == canonical_hdr)
            verity_ok = (live_slice[android_verity_idx] == rb_data[android_verity_idx]) or (live_slice[android_verity_idx] == 0)
            tail_ok = (live_slice[16:28] == rb_data[16:28]) or (live_slice[16:28] == canonical_tail)
            compatible_openwrt_slot = (
                live_slice[:4] == expected_ow_bytes
                and live_bcab.get("suffix") == openwrt_suffix
                and hdr_ok
                and verity_ok
                and tail_ok
                and int((slots.get(openwrt_slot) or {}).get("priority", 0))
                >= int((slots.get(android_slot) or {}).get("priority", 0))
            )
            if not allow_unexpected_misc and not compatible_openwrt_slot:
                raise RuntimeError(
                    f"Unexpected live misc+2048 BCAB state before rollback (suffix={live_bcab.get('suffix')!r}, "
                    f"expected={openwrt_suffix!r}, sha256={sha256_bytes(live_slice)[:16]}...); refusing to overwrite "
                    "unexpected boot control without explicit --allow-unexpected-misc."
                )
            staged = run_dir / "misc_2048_rollback_verified.bin"
            staged.write_bytes(rb_data)
            failed_stage = "offset_write:misc+2048"
            sess.cmd(["wof", "misc", 2048, str(staged)], "w_mem_to_part_offset: wrote to", timeout=60)
            failed_stage = "offset_readback:misc+2048"
            after_full = sess.read_part("misc", len(before_full), "misc_after.bin")
            if after_full != before_full[:2048] + rb_data + before_full[2080:]:
                raise RuntimeError("Rollback readback safety check failed on misc+2048; aborting without reboot.")
            method = "wof_verified"
        failed_stage = "completed"
    except Exception as exc:
        diag = _probe_failure_diag(sess, exc)
        try:
            sess.close(reboot=False)
        except Exception as close_exc:
            diag["close_error"] = str(close_exc)
        fail_state = {
            "status": "ROLLBACK_FAILED",
            "failed_stage": failed_stage,
            "error": str(exc),
            "reset_sent": False,
            "diagnostic_channel": diag,
        }
        write_json(run_dir / "rollback_state.json", fail_state)
        write_json(run_dir / "rollback_failure_report.json", fail_state)
        raise

    summary: dict[str, Any] = {
        "status": "ROLLBACK_A_VERIFIED",
        "plan_sha256": plan_sha256,
        "rollback_sha256": rb_sha,
        "method": method,
        "device_identity_verified": identity_check,
        "reset_sent": False,
    }
    write_json(run_dir / "rollback_state.json", summary)
    close_warning: str | None = None
    try:
        sess.close(reboot=True)
    except Exception as close_exc:
        close_warning = str(close_exc)
    raw_reset = getattr(sess, "_reset_written", None)
    summary["reset_sent"] = raw_reset if isinstance(raw_reset, bool) else (close_warning is None)
    if close_warning is not None:
        summary["close_warning"] = close_warning
    if not summary["reset_sent"]:
        summary["status"] = "ROLLBACK_WRITTEN_RESET_UNCONFIRMED"
        write_json(run_dir / "rollback_failure_report.json", summary)
    write_json(run_dir / "rollback_state.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--webui-password")
    parser.add_argument("--webui-host", default="auto")
    parser.add_argument("--openwrt-host", default="192.168.77.1")
    parser.add_argument("--adb-serial")
    parser.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    parser.add_argument("--usb-dev", help="Explicit Termux OTG /dev/bus/usb/XXX/YYY path for --spd-mode termux-usb")
    parser.add_argument("--confirm-weak-identity", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--allow-dirty-target", action="store_true", help="Allow overwriting live partitions that differ from verified backup baseline")
    parser.add_argument("--board-id", help="Expected target board_id (0..6)")
    parser.add_argument("--execute", action="store_true", help="Actually flash device (default is dry-run)")
    args = parser.parse_args()
    p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    res = execute_flash(
        p,
        tools_dir=args.tools_dir,
        webui_password=args.webui_password,
        webui_host=args.webui_host,
        openwrt_host=args.openwrt_host,
        adb_serial=args.adb_serial,
        execute=args.execute,
        spd_mode=args.spd_mode,
        usb_dev=args.usb_dev,
        confirm_weak_identity=args.confirm_weak_identity,
        allow_dirty_target=args.allow_dirty_target,
        board_id=args.board_id,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if args.execute and res.get("reset_sent") is not True else 0


if __name__ == "__main__":
    raise SystemExit(main())
