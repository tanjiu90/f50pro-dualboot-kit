"""Unified CLI and one-click turnkey entrypoint for ZTE F50 Pro (MU3356: B15 / B16 / B28) dual-boot provisioning."""
from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path
from typing import Any, Iterator

from brom_backup import (
    CONFIRM_MU3356_HELP,
    apply_model_confirmation,
    backup_allows_reset,
    run_brom_backup,
    run_brom_backup_session,
    spd_candidate_usb_devices,
    verify_backup_dir,
)
from build_images import build_profile
from common import (
    DEFAULT_CACHE_DIR,
    DEFAULT_TOOLS_DIR,
    MANIFEST_PATH,
    PROFILES,
    REPO_ROOT,
    TOOL_PACK_UNPACKING_MARK,
    AuthContext,
    detect_host_platform,
    has_link_or_reparse_in_ancestry,
    heartbeat_scope,
    normalize_sha256,
    parse_boot_control,
    preferred_slot,
    read_json,
    read_verified_json,
    recorded_android_slot,
    resolve_auth_context,
    resolve_tool,
    session_heartbeat,
    unfinished_in_slot,
    unfinished_partitions,
    write_json,
)
from fetch_assets import (
    PROFILE_PACK_MAP,
    fetch_and_extract,
    interactive_select,
    list_available_packs,
)
from flash_images import (
    FlashRecordConflict,
    LegacyTimerResume,
    _acquire_workspace_locks,
    check_flash_on_record,
    execute_flash,
    execute_rollback_a,
    refuse_profile_over_interrupted_write,
    validate_plan_safety,
)
from host_network import _is_f50_usb_vid_pid, audit_default_routes, public_route_audit
from inspect_backup import inspect_backup_dir
import optional_addons as oa
import repartition_tools as rp
import provision_openwrt as po
from provision_android import _detect_completed_slot_stage, provision_android
from provision_openwrt import (
    VALID_USB_NET_MODES,
    validate_usb_net_request,
    _assert_openwrt_updater_pubkey_ready,
    provision_openwrt,
    validate_openwrt_wifi_password,
    validate_openwrt_wifi_ssid,
)
from rescue_tools import RESCUE_MODES, RESCUE_TARGETS, execute_rescue_slot, reconcile_workspace_state
from verify_e2e import verify_environment

# Worker protocol version checked by the Windows GUI updater before activating a downloaded kit.
KIT_PROTOCOL_VERSION = 2

# Filled by main() so that a later failure report names the command and never prints these secrets.
_FAILURE_CONTEXT: dict[str, Any] = {"command": "", "profile": "", "args": None}
_SECRET_ARGS = ("webui_password", "wifi_password", "root_password", "wifi_ssid", "adb_serial")


def _failure_secrets(args: argparse.Namespace | None) -> list[str]:
    """What a public report must not show: the values typed in, and the passwords generated or saved for this device."""
    found = [getattr(args, name, None) for name in _SECRET_ARGS]
    own = getattr(args, "credentials_file", None)
    files = [own, Path(own).with_suffix(".pending.json")] if own else []
    for arg, sub in (("work_dir", "build"), ("work_dir", "."), ("out_dir", "."), ("plan", ".."), ("output_dir", "../build")):
        if base := getattr(args, arg, None):
            for name in ("openwrt-credentials.json", "openwrt-credentials.pending.json", "android-ttyd-credentials.json"):
                files.append(Path(os.path.normpath(Path(base) / sub / name)))
    for path in files:
        try:
            rec = read_json(_rel(path))
            found += [rec.get(key) for key in ("password", "wifi_password", "wifi_ssid")]
        except (OSError, ValueError, AttributeError):
            continue
    return list(dict.fromkeys(str(v) for v in found if v and v != "F50Pro-OpenWrt"))


def _rel(p: Path) -> Path:
    return p if p.is_absolute() else (REPO_ROOT / p)


def run_preflight(
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    adb_pubkey: Path | None = None,
    operation: str = "all",
    profile: str | None = None,
    expected_active_os: str = "auto",
) -> dict[str, Any]:
    """Verify host Python modules, extracted tools, ADB RSA pubkey, and route hygiene without touching devices."""
    plat = detect_host_platform()
    mods = {}
    for mod in ("paramiko", "serial", "pytest"):
        try:
            importlib.import_module(mod)
            mods[mod] = True
        except ImportError:
            mods[mod] = False

    tools: dict[str, str | None] = {}
    for t in ("spd_dump", "adb"):
        try:
            tools[t] = str(resolve_tool(t, tools_dir, platform_id=plat))
        except FileNotFoundError:
            tools[t] = None
    if plat == "android-arm64":
        try:
            tools["spd_dump_termux_usb"] = str(
                resolve_tool("spd_dump", tools_dir, platform_id=plat, prefer_variant="termux-usb")
            )
        except FileNotFoundError:
            tools["spd_dump_termux_usb"] = None

    need_android = profile is None or PROFILES.get(profile, {}).get("android_root", False)
    need_openwrt = profile is None or PROFILES.get(profile, {}).get("openwrt", False)
    win_serial = ("serial",) if (plat == "win64" and need_openwrt) else ()
    req_mods: tuple[str, ...] = ("paramiko", *win_serial)
    req_tools: tuple[str, ...] = ("spd_dump", "adb") if need_android else ("spd_dump",)
    if operation in ("backup", "flash"):
        req_mods = ()
        req_tools = ("spd_dump",)
    elif operation == "provision-openwrt":
        req_mods = ("paramiko", *win_serial)
        req_tools = ()
    elif operation == "addons":
        req_mods = ("paramiko",)
        req_tools = ()
    elif operation == "provision-android":
        req_mods = ("paramiko", *win_serial) if profile == "3-dual-full" else ()
        req_tools = ("adb",)
    elif operation in ("verify", "probe"):
        req_mods = ("paramiko",)
        req_tools = ("adb",) if (profile and need_android) else ()
        if operation == "verify":
            requires_adb = expected_active_os == "android" or (
                expected_active_os == "auto" and need_android and not need_openwrt
            )
            req_tools = ("adb",) if requires_adb else ()

    missing_modules = [m for m in req_mods if not mods.get(m)]
    missing_tools = [t for t in req_tools if not tools.get(t)]
    blocking_reasons: list[str] = []
    if missing_modules:
        blocking_reasons.append(f"Missing required Python modules: {missing_modules}")
    if missing_tools:
        blocking_reasons.append(f"Missing required host tools for {operation}: {missing_tools}")

    key_path = adb_pubkey or (Path.home() / ".android" / "adbkey.pub")
    if operation in ("auto", "build") and need_android and not key_path.is_file():
        blocking_reasons.append(
            f"Missing ADB RSA public key required for Android root profile: {key_path} "
            "(run bootstrap script or `adb keygen ~/.android/adbkey`)"
        )
    report: dict[str, Any] = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "host_platform": plat,
        "operation": operation,
        "profile": profile,
        "ready": not blocking_reasons,
        "missing_modules": missing_modules,
        "missing_tools": missing_tools,
        "blocking_reasons": blocking_reasons,
        "modules": mods,
        "tools": tools,
        "adb_pubkey_present": key_path.is_file(),
        "adb_pubkey_path": str(key_path),
        "host_routes": public_route_audit(audit_default_routes(include_zte_android=True)),
        "profiles": list(PROFILES.keys()),
    }
    if plat in ("linux-x64", "linux-arm64"):
        report["linux_udev_rules_installed"] = Path("/etc/udev/rules.d/99-unisoc-f50pro.rules").is_file()
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
    elif plat == "macos":
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
    elif plat == "android-arm64":
        report["is_root"] = hasattr(os, "geteuid") and os.geteuid() == 0
        report["termux_env"] = {
            "su": shutil.which("su"),
            "termux_usb": shutil.which("termux-usb"),
            "termux_adb": shutil.which("termux-adb"),
        }
    return report


def assert_preflight_ready(
    *,
    operation: str,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    profile: str | None = None,
    adb_pubkey: Path | None = None,
    expected_active_os: str = "auto",
) -> dict[str, Any]:
    """Fail immediately before live device actions when required host modules or tools are missing."""
    rep = run_preflight(
        tools_dir=tools_dir, adb_pubkey=adb_pubkey, operation=operation,
        profile=profile, expected_active_os=expected_active_os,
    )
    if not rep["ready"]:
        raise RuntimeError(f"Preflight check failed before {operation}: {rep['blocking_reasons']}")
    return rep


def _has_local_build_assets(tools_dir: Path, profile_id: str) -> bool:
    """Return True when build_profile's required asset files are already present locally."""
    need_ow = PROFILES[profile_id]["openwrt"]
    need_and = PROFILES[profile_id]["android_root"]
    if any((tools_dir / pack / TOOL_PACK_UNPACKING_MARK).exists() for pack in ("openwrt-base", "android-pkgs")):
        return False  # unpacking broke off: whatever is there may be cut short
    if need_ow:
        ow = tools_dir / "openwrt-base"
        for fname in (
            "Image-6.12.94-u30pro-p1.wrapped",
            "initramfs-f50pro-generic.cpio.lz4",
            "openwrt-f50pro-25.12.6-base-rootfs.ext4",
        ):
            if not (ow / fname).is_file():
                return False
    if need_and and not (tools_dir / "android-pkgs" / "Magisk-canary-28103.apk").is_file():
        return False
    return True


def _partition_backup(args: argparse.Namespace, backup: Path, build: Path, *, execute: bool) -> tuple[Path, dict | None]:
    size = rp.request(args)
    pending = rp.pending(build)
    if size == "keep":
        if pending:
            raise ValueError(rp.NEXT_STEP)
        return backup, None
    plan = rp.plan_repartition(backup, build, size=size, profile=args.profile)
    if pending and pending["digest"] != plan.get("plan_sha256"):
        raise ValueError("分区计划与中断记录不同。" + rp.NEXT_STEP)
    if not plan["userdata_will_be_erased"]:
        return backup, plan
    if execute:
        if getattr(args, "resume", False):
            # Only a previously *completed*, verified BROM run can resume provisioning.
            if pending:
                raise ValueError(rp.NEXT_STEP)
        else:
            rp.require_approval(args, plan)
        if (not getattr(args, "reuse_backup", False) or not getattr(args, "expected_plan_sha256", None)
                or getattr(args, "allow_dirty_target", False)):
            raise ValueError("改分区必须复用完整备份，并分别批准分区和普通刷机计划，不能跳过写前检查")
        return rp.prepared_path(build, plan), plan
    return rp.prepare(backup, build, plan), plan


def run_offline_plan(args: argparse.Namespace) -> dict[str, Any]:
    """Generate an inspect/build/flash dry-run plan 100% offline with zero device or network mutations."""
    rp.request(args)
    packages = oa.from_args(args)
    work_dir = _rel(args.work_dir)
    backup_dir = _rel(args.backup_dir) if getattr(args, "backup_dir", None) else (work_dir / "backup")
    out_dir = work_dir / "build"

    report: dict[str, Any] = {
        "mode": "offline_plan_dry_run",
        "profile": args.profile,
        "network_downloads": [],
        "device_read_ops": [],
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
    }

    if not (backup_dir / "partition_list.xml").is_file():
        if packages:
            report["optional_addons"] = oa.preview(packages, args.profile)
        report["status"] = "BACKUP_REQUIRED"
        report["backup"] = {
            "checks_passed": False,
            "backup_dir": str(backup_dir),
            "reason": "No verified local BROM backup found; offline planning never triggers WebUI REBOOT_DEVICE or spd_dump.",
        }
        report["next_action"] = (
            f"Run `kit.py backup --output-dir {backup_dir} --authorize-device-reboot` first, "
            "or pass `--backup-dir <verified_backup_dir>`."
        )
        write_json(work_dir / "auto_dry_run_report.json", report)
        return report

    tools_dir = _rel(args.tools_dir)
    cache_dir = _rel(args.cache_dir)
    local_rel = _rel(args.local_release_dir) if getattr(args, "local_release_dir", None) else None
    if _has_local_build_assets(tools_dir, args.profile) and local_rel is None:
        report["fetch_assets"] = {
            "status": "local_tools_present",
            "offline_only": True,
            "network_downloads": [],
            "tools_dir": str(tools_dir),
        }
    else:
        try:
            report["fetch_assets"] = fetch_and_extract(
                include_openclash=getattr(args, "openclash", False),
                host_platform=getattr(args, "host_platform", "auto"),
                profile=args.profile,
                cache_dir=cache_dir,
                tools_dir=tools_dir,
                local_release_dir=local_rel,
                offline_only=True,
            )
        except FileNotFoundError as exc:
            report["status"] = "OFFLINE_ASSETS_REQUIRED"
            report["fetch_assets"] = {
                "status": "missing_offline_assets",
                "offline_only": True,
                "network_downloads": [],
                "error": str(exc),
            }
            report["next_action"] = (
                f"Download/extract release assets first (`kit.py fetch-assets --profile {args.profile}`) "
                "or provide cached archives via `--local-release-dir`."
            )
            write_json(work_dir / "auto_dry_run_report.json", report)
            return report

    # Only the run that made a backup may write its manifest: signing it later would approve whatever is there by then.
    report["backup"] = verify_backup_dir(backup_dir, require_complete_table=True, require_existing_manifest=True)
    with _workspace_locked(out_dir):
        backup_dir, partition = _partition_backup(args, backup_dir, out_dir, execute=False)
        if partition:
            report["repartition"] = partition
        report["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
        flashed, _ = _flashed_plan(args, out_dir, backup_dir)
        if flashed is None:
            _keep_unfinished_plan(args, out_dir, backup_dir)
        plan = flashed or build_profile(
            backup_dir=backup_dir,
            profile_id=args.profile,
            out_dir=out_dir,
            tools_dir=tools_dir,
            adb_pubkey_path=getattr(args, "adb_pubkey", None),
            usb_mode=getattr(args, "usb_mode", None),
        )
    report["already_flashed"] = flashed is not None
    from common import sha256_file as _sha256_plan_file

    plan_file = out_dir / "flash_plan.json"
    a_stage = plan.get("android_a_stage") or {}
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or ("b" if android_slot == "a" else "a"))
    tos_key = str(a_stage.get("trustos_part") or f"trustos_{android_slot}")
    ib_key = str(a_stage.get("init_boot_part") or f"init_boot_{android_slot}")
    report["build"] = {
        "kit_protocol_version": KIT_PROTOCOL_VERSION,
        "profile": plan["profile"],
        "android_slot": android_slot,
        "openwrt_slot": openwrt_slot,
        "android_usb_mode": (a_stage or plan.get("magisk_runtime") or {}).get("usb_mode"),
        "initramfs_retargeted_for_slot_a": bool(plan.get("initramfs_retargeted_for_slot_a", False)),
        "l_agdsp_zeroed_for_openwrt": bool(plan.get("l_agdsp_zeroed_for_openwrt", False)),
        "slot_layout_verification_note": plan.get("slot_layout_verification_note"),
        "total_brom_write_bytes": plan["total_brom_write_bytes"],
        "flash_plan": str(plan_file),
        "plan_sha256": _sha256_plan_file(plan_file),
        "unit_identity_sha256": (plan.get("device_identity") or plan.get("target_identity") or {}).get("unit_identity_sha256"),
        "board_id": (plan.get("device_identity") or {}).get("board_id"),
        "android_a_stage": {
            "apply_from_openwrt": bool(a_stage.get("apply_from_openwrt")),
            "android_slot": android_slot,
            "trustos_part": tos_key,
            "init_boot_part": ib_key,
            f"{tos_key}_bytes": int((a_stage.get(tos_key) or {}).get("size_bytes") or 0),
            f"{ib_key}_bytes": int((a_stage.get(ib_key) or {}).get("size_bytes") or 0),
            "trustos_a_bytes": int((a_stage.get("trustos_a") or a_stage.get(tos_key) or {}).get("size_bytes") or 0),
            "init_boot_a_bytes": int((a_stage.get("init_boot_a") or a_stage.get(ib_key) or {}).get("size_bytes") or 0),
        }
        if a_stage
        else None,
    }
    if packages:
        if not flashed:
            oa.check_base(packages, tools_dir)
        report["optional_addons"] = oa.preview(packages, args.profile, report["build"]["plan_sha256"])
    report["flash"] = execute_flash(
        out_dir / "flash_plan.json",
        tools_dir=tools_dir,
        execute=False,
    )
    report["status"] = "DRY_RUN_READY"
    report["next_action"] = "Review flash_plan.json, then run explicit --execute with authorization to write device flash."
    if partition and partition["userdata_will_be_erased"]:
        report["next_action"] = partition["summary_zh"] + " 分区和普通刷机计划必须分别确认。"
    if report["flash"].get("resume_only"):
        report["next_action"] = "保留原计划，使用 --reuse-backup --resume 和原计划的 --expected-plan-sha256 继续。"
        if report["flash"].get("resume_init_boot_sha256"):
            report["next_action"] += (
                "若安卓尚未写入，需确认新版回退脚本对应的镜像，并加上 --expected-resume-init-boot-sha256 "
                + report["flash"]["resume_init_boot_sha256"]
            )
    write_json(work_dir / "auto_dry_run_report.json", report)
    return report


def _probe_hint(verify: dict[str, Any]) -> dict[str, str] | None:
    """Say what is on the USB cable when neither system answered: every check fails then and none says why (#35)."""
    openwrt, android = verify.get("openwrt") or {}, verify.get("android") or {}
    if openwrt.get("reachable") or openwrt.get("auth_failed") or android.get("reachable"):
        return None
    usb = spd_candidate_usb_devices()
    if usb is None:
        return None
    if not usb:
        # A refused SSH host key means OpenWrt did answer, over Wi-Fi.
        if "host key" in str(openwrt.get("error") or "").lower().replace("_", " "):
            return None
        return {
            "code": "PROBE_NO_DEVICE",
            "message": "电脑的 USB 上没有发现 F50 Pro，也连不上 OpenWrt。请检查数据线和 USB 口，等设备完全开机后再体检。",
        }
    # 19D2:1405 and the like are other ZTE devices, e.g. a refresh unit.
    if all(vid == 0x19D2 and _is_f50_usb_vid_pid(f"{vid:04x}", f"{pid:04x}") for vid, pid in usb):
        return {
            "code": "PROBE_ANDROID_WITHOUT_ADB",
            "message": (
                "设备现在运行的是安卓，电脑没有连上刷好的系统，所以各项都不通过。体检检查的是刷机完成后的系统，"
                "还没正式刷入（只做过备份或干跑预览）时出现这个结果是正常的。"
            ),
        }
    return None


def run_online_probe(args: argparse.Namespace) -> dict[str, Any]:
    """Read-only non-reboot online device/host inspection (SSH, ADB, HTTP LuCI, host route audit)."""
    cred_p = _rel(args.credentials_file) if args.credentials_file else None
    auth_ctx = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_p,
        host=args.openwrt_host,
        ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
    )
    read_ops = ["host_route_audit", "openwrt_ssh_readonly", "openwrt_luci_http_get"]
    if args.profile is None or PROFILES[args.profile]["android_root"]:
        read_ops.append("android_adb_readonly")
    backup_check = None
    if args.backup_dir:
        backup_check = verify_backup_dir(_rel(args.backup_dir), require_complete_table=True, require_existing_manifest=True)
        read_ops.append("local_backup_sha256_verify")

    verify_rep = verify_environment(
        openwrt_host=args.openwrt_host,
        auth_context=auth_ctx,
        credentials_file=cred_p,
        profile_id=args.profile,
        expected_active_os=args.expected_active_os,
        tools_dir=args.tools_dir,
        check_openclash=args.openclash,
        serial=args.adb_serial,
        out_path=_rel(args.out) if args.out else None,
        plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
    )
    return {
        "mode": "online_readonly_probe",
        "network_downloads": [],
        "device_read_ops": read_ops,
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
        "backup_verify": backup_check,
        "verify": verify_rep,
    }


@contextlib.contextmanager
def _workspace_locked(out_dir: Path) -> Iterator[None]:
    """Images and plan must not be replaced under a flash that another process is running from the same directory."""
    locks = _acquire_workspace_locks([out_dir])
    try:
        yield
    finally:
        for lk in reversed(locks):
            lk.release()


def _plan_digest(plan_path: Path) -> str:
    """Take it under the lock that the plan was built or checked under: every later step has to use that very plan."""
    from common import sha256_file

    return sha256_file(plan_path)


def _refuse_other_request(
    args: argparse.Namespace, plan: dict[str, Any], backup_dir: Path, *, fill_defaults: bool = False
) -> None:
    """The plan on disk has to be the one that this command line asks for.

    An option left out matches any plan, unless a plan is about to be built: then its default counts (``fill_defaults``).
    """
    from build_images import validate_adb_pubkey
    from common import sha256_file

    if plan["profile"] != args.profile:
        raise ValueError(f"现有的计划是方案 {plan['profile']}，这次选的是 {args.profile} / the plan is for another profile")
    if plan["backup_sha256sums_sha256"] != sha256_file(backup_dir / "SHA256SUMS.txt"):
        raise ValueError("现有的计划用的不是这份备份 / the plan was built from another backup")
    if not PROFILES[args.profile]["android_root"]:
        return  # these two options mean nothing to the other profile
    stage = plan.get("android_a_stage") or plan.get("magisk_runtime") or {}
    usb_mode, pubkey = getattr(args, "usb_mode", None), getattr(args, "adb_pubkey", None)
    if fill_defaults:
        usb_mode = usb_mode or PROFILES[args.profile]["default_usb_mode"]
        pubkey = pubkey or Path.home() / ".android" / "adbkey.pub"
    if usb_mode and usb_mode != stage.get("usb_mode"):
        raise ValueError(f"--usb-mode 和现有的计划不一样（计划里是 {stage.get('usb_mode')}）/ the plan has another USB mode")
    if pubkey and validate_adb_pubkey(pubkey)[1] != stage.get("adb_pubkey_sha256"):
        raise ValueError("--adb-pubkey 和现有的计划不一样 / the plan has another ADB key")


def _keep_unfinished_plan(args: argparse.Namespace, out_dir: Path, backup_dir: Path) -> None:
    """Call before building a plan: refuse to replace one that is flashed while the steps after it are still to be done.

    With other options than last time the new plan would be refused by the changed device anyway, and nothing could
    continue the finished flash any more. A new backup, or a run that went through to the end, is a fresh start.
    """
    from common import sha256_file

    try:
        plan, plan_sha = read_json(out_dir / "flash_plan.json"), sha256_file(out_dir / "flash_plan.json")
        if plan["backup_sha256sums_sha256"] != sha256_file(backup_dir / "SHA256SUMS.txt"):
            return
        check_flash_on_record(out_dir / "flash-run", plan_sha)
    except FlashRecordConflict:
        raise
    except (OSError, ValueError, KeyError, TypeError):
        return
    try:
        finished = read_json(out_dir.parent / "auto_execution_report.json")
        if finished["flash"]["plan_sha256"] == plan_sha and finished["verify"]["overall_status"] == "PASS":
            return
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        _refuse_other_request(args, plan, backup_dir)
        validate_plan_safety(plan, recorded_plan=(out_dir / "flash_plan.json", plan_sha))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ValueError(
            "这个工作目录里的分区上次已经写好，但后面的步骤还没有做完。重新生成计划就没法接着做了，所以原来的计划没有改动，"
            f"也没有写入设备。原因：{exc}。要接着做，请改回上次的选项、放回缺少的文件；要换方案，请换一个新的空目录，重新备份并生成预览 / "
            "the flashed plan was kept: use the options of the finished flash, or take a fresh backup into a new directory."
        ) from exc


def _flashed_plan(
    args: argparse.Namespace, out_dir: Path, backup_dir: Path, *, required: bool = False
) -> tuple[dict[str, Any] | None, LegacyTimerResume | None]:
    """The verified flashed plan and any deterministic Android supplements for it.

    Building it again could change it (a newer kit, or a rollback token that is used up), and then the finished flash
    would not be recognised: the only thing left would be to write everything again, which the changed device refuses.
    ``required`` (--resume) refuses instead of returning None: whoever asked to continue did not ask for a new flash.
    """
    from common import sha256_file

    plan_path = out_dir / "flash_plan.json"
    try:
        plan, plan_sha = read_json(plan_path), sha256_file(plan_path)
        _refuse_other_request(args, plan, backup_dir)
        check_flash_on_record(out_dir / "flash-run", plan_sha)
        legacy = validate_plan_safety(plan, recorded_plan=(plan_path, plan_sha))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        if required:
            raise ValueError(
                f"不能接着做，这次没有写入设备。请保留原计划和备份，核对上次的选项和刷写记录，避免重复刷写。原因：{exc} "
                "/ cannot resume and nothing was written. Keep the original plan and backup and check the flash records."
            ) from exc
        if isinstance(exc, FlashRecordConflict):
            raise
        return None, None
    if legacy and getattr(args, "execute", False) and not required:
        raise ValueError("旧计划的 BROM 写入已完成。请保留原计划，使用 --reuse-backup --resume 继续。")
    return plan, legacy


def _rollback_token(plan: dict[str, Any], out_dir: Path) -> tuple[str, bool]:
    """The token of the Android fallback timer in this plan, and whether a finished set-up has used it up."""
    stage = plan.get("android_a_stage")
    token = str(stage.get("rollback_token") or "") if isinstance(stage, dict) else ""
    try:
        used = (out_dir / ".rollback_token_disarmed").read_text(encoding="utf-8").split()
    except FileNotFoundError:
        used = []
    return token, bool(token) and token in used


def _finished_flash(run_dir: Path) -> dict[str, Any]:
    """The record of the flash that --resume continues. From here on the partitions are never written again.

    Without a confirmed reset the device may still sit in download mode. The next step then waits for it in vain and
    nothing is lost. It is not probed here: the PC may have no address on its USB network before that next step.
    """
    rec = read_json(run_dir / "flash_result.json")
    if rec.get("reset_sent") is not True:
        print(
            "[INFO] 分区上次已经写好，但没有确认设备已经重启。如果设备还没有开机，请先拔掉 USB 线，断电 5 秒以上再插回 / "
            "The partitions are written, but the reset was not confirmed: power-cycle the device if it has not started yet.",
            file=sys.stderr,
            flush=True,
        )
    return {**rec, "resumed_from_verified_flash": True}


def _unsafe_to_restart(out_dir: Path, backup_dir: Path) -> bool:
    """Use the fresh backup even when there is no previous write record."""
    try:
        misc = parse_boot_control((backup_dir / "misc").read_bytes())
        active = preferred_slot(misc)
        if active is None or not backup_allows_reset(backup_dir):
            return True
    except (OSError, ValueError, RuntimeError):
        return True  # cannot tell: then the user decides when it is powered on again
    unfinished = unfinished_partitions(out_dir / "flash-run")
    if not unfinished:
        return False
    os_name = "android" if active == recorded_android_slot(out_dir) else "openwrt"
    return bool(unfinished_in_slot(unfinished, active, os_name))


def _saved_openwrt_auth(args: argparse.Namespace, *dirs: Path) -> AuthContext:
    """The password this kit set on the device: without it, a set-up OpenWrt cannot be rebooted into download mode."""
    cred = _rel(args.credentials_file) if getattr(args, "credentials_file", None) else None
    return resolve_auth_context(
        explicit_password=getattr(args, "root_password", None),
        credentials_file=cred or next((p for d in dirs if (p := d / "openwrt-credentials.json").is_file()), None),
        host=args.openwrt_host,
        ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
    )


def _saved_host_key(hk_file: Path) -> str | None:
    try:
        rec = read_json(hk_file)
    except (OSError, ValueError):
        return None
    return str(rec["ssh_host_key_sha256"]) if isinstance(rec, dict) and rec.get("ssh_host_key_sha256") else None


def _check_resumed_openwrt_settings(args: argparse.Namespace, report: dict[str, Any], out_dir: Path) -> None:
    """A matching flash plan does not cover options applied later over SSH."""
    conflicts = []
    for key in ("wifi_ssid", "zonename", "timezone"):
        requested = getattr(args, key, None)
        if requested is not None and requested != report.get(key):
            conflicts.append("--" + key.replace("_", "-"))
    usb = report.get("usb_net_plan")
    mode = getattr(args, "usb_net_mode", "auto")
    final = report.get("final_usb_net_mode", report.get("usb_mode"))
    # Reports from older builds could copy a requested mode without a live measurement.
    if mode not in ("auto", "preserve") and (final != mode or report.get("usb_mode_verified") is not True):
        conflicts.append("--usb-net-mode")
    if getattr(args, "usb_net_persist", False) and (
        report.get("usb_persistence_verified") is not True
        or not isinstance(usb, dict) or usb.get("permanent") is not True
        or final not in ("ecm", "ncm", "rndis") or usb.get("final_usb_net_mode") != final
    ):
        conflicts.append("--usb-net-persist")
    if getattr(args, "openclash", False):
        installed = report.get("openclash")
        size = installed.get("core_bytes") if isinstance(installed, dict) else None
        if type(size) is not int or size <= 0:
            conflicts.append("--openclash")

    wifi = getattr(args, "wifi_password", None)
    root = getattr(args, "root_password", None)
    generate = getattr(args, "generate_password", False) and not root
    if wifi or root or generate:
        # Only the completed credentials in this workspace count. Never follow a path from the report.
        path = out_dir / "openwrt-credentials.json"
        try:
            saved = read_json(path) if path.is_file() and not has_link_or_reparse_in_ancestry(path) else {}
        except (OSError, ValueError, RecursionError):
            saved = {}
        if not isinstance(saved, dict):
            saved = {}
        if wifi and (saved.get("wifi_password") != wifi or saved.get("wifi_ssid") != report.get("wifi_ssid")):
            conflicts.append("--wifi-password")
        saved_root = saved.get("password")
        if root and saved_root != root:
            conflicts.append("--root-password")
        if generate and (report.get("password_updated") is not True or not isinstance(saved_root, str) or not saved_root):
            conflicts.append("--generate-password")
    if conflicts:
        raise ValueError(
            "设备已进入安卓，无法确认上次 OpenWrt 配置符合本次选项（" + "、".join(conflicts) + "）。"
            "请沿用上次的设置完成续跑。需要修改时，请在返回 OpenWrt 后使用原计划运行 provision-openwrt。"
        )


def _resumed_inside_android(
    args: argparse.Namespace, steps: dict[str, Any], plan: dict[str, Any], out_dir: Path, tools_dir: Path,
    *, legacy: LegacyTimerResume | None = None,
) -> dict[str, Any] | None:
    """Route a verified Android restart. An unbound old report cannot certify OpenWrt setup."""
    done, flashed = out_dir / "openwrt_provision_report.json", out_dir / "flash-run" / "flash_result.json"
    if (
        steps.get("brom_session_mode") != "resumed_after_verified_flash"
        or not (PROFILES[args.profile]["openwrt"] and PROFILES[args.profile]["android_root"])
    ):
        return None
    legacy_resume = legacy is not None and legacy.init_boot is not None
    retired = False
    try:
        if legacy_resume and not done.exists():
            # An interruption after returning to OpenWrt can occur after the
            # old report was retired. Use it for defaults only, never to skip SSH.
            done = max(out_dir.glob("openwrt_provision_report.replaced-*.json"), default=done)
            retired = True
        if (not done.is_file() or has_link_or_reparse_in_ancestry(done)
                or done.stat().st_mtime_ns < flashed.stat().st_mtime_ns):
            return None
        report = read_json(done)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(report, dict) or report.get("status") != "OPENWRT_PROVISIONED":
        return None
    proof = report.get("device_identity_verified")
    unit = (plan.get("device_identity") or {}).get("unit_identity_sha256")
    digest = (steps.get("flash") or {}).get("plan_sha256")
    unbound = legacy_resume and "plan_sha256" not in report
    if (not digest or (not unbound and report.get("plan_sha256") != digest) or not unit
            or not isinstance(proof, dict) or proof.get("verified") is not True
            or proof.get("unit_identity_sha256") != unit):
        return None
    if unbound or retired:
        # These defaults remain valid after returning to OpenWrt. Do not
        # forward passwords, paths or arbitrary report fields to the worker.
        for key in ("wifi_ssid", "zonename", "timezone"):
            if hasattr(args, key) or key not in report:
                continue
            value = report[key]
            if not isinstance(value, str) or not value.strip() or not value.isprintable():
                raise ValueError(f"旧版 OpenWrt 报告中的 {key} 无效，请显式指定 --{key.replace('_', '-')}")
            if key == "wifi_ssid":
                validate_openwrt_wifi_ssid(value)
            setattr(args, key, value)
        if retired:
            return None
    evidence = _detect_completed_slot_stage(
        resolve_tool("adb", tools_dir), plan, serial=args.adb_serial, android_slot=str(plan.get("android_slot") or "a").lower(),
        legacy=legacy,
    )
    if evidence and unbound:
        if getattr(args, "stay_android", False):
            raise ValueError(
                "旧版 OpenWrt 报告缺少计划摘要。请允许自动返回 OpenWrt 完成核验。"
                "若只需继续安卓配置，请使用 provision-android 和原计划摘要。"
            )
        return {**evidence, "defer_openwrt": True}
    if evidence:
        _check_resumed_openwrt_settings(args, report, out_dir)
    return evidence


def _backup_webui_password(args: argparse.Namespace) -> str | None:
    """Offer hidden input only for an authorized, interactive Mac backup."""
    if (args.webui_password is not None or not getattr(args, "confirm_mu3356", False)
            or args.secrets_stdin or sys.stdin is None or not sys.stdin.isatty()
            or detect_host_platform() != "macos"):
        return args.webui_password
    import getpass
    import warnings

    # Never let getpass fall back to echoing the password on the terminal.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(
            "仅在已连接这台 MU3356 的原厂后台时输入后台密码以自动重启，其他情况按回车跳过："
        )


def _check_addon_plan(args, path: Path, digest: str) -> dict:
    from common import sha256_file

    if path.name != "flash_plan.json" or _plan_digest(path) != digest:
        raise ValueError("扩展安装要求核对原 flash_plan.json 和批准的计划摘要")
    plan = read_json(path)
    if plan["profile"] != args.profile or _plan_digest(path) != digest:
        raise ValueError("扩展与刷写计划不一致")
    run = path.parent / "flash-run"
    check_flash_on_record(run, digest)
    if unfinished_partitions(run):
        raise ValueError("有未完成的分区写入，禁止导入扩展")
    validate_plan_safety(plan, recorded_plan=(path, digest))
    backup = Path(plan["backup_dir"])
    verify_backup_dir(backup, require_complete_table=True, require_existing_manifest=True)
    if sha256_file(backup / "SHA256SUMS.txt") != plan["backup_sha256sums_sha256"]:
        raise ValueError("备份摘要与原计划不一致")
    return plan


def _install_addons(args, packages, path: Path, digest: str, auth=None) -> dict:
    folder = path.parent
    output = _rel(args.out_dir) if getattr(args, "out_dir", None) else folder
    with _workspace_locked(folder):
        plan = _check_addon_plan(args, path, digest)
        ctx = auth or _saved_openwrt_auth(args, output, folder)
        pin = ctx.ssh_host_key_sha256 or _saved_host_key(output / "openwrt-host-key.json")
        if not pin:
            raise ValueError("扩展导入要求已固定的 SSH 主机密钥")
        ssh = po.wait_for_openwrt_ssh(
            ctx.host, passwords=ctx.candidate_passwords(), expected_plan=plan, pinned_host_key=pin,
            auto_recover_broken_ncm_serial=False, isolate_host=not args.no_host_isolate,
            target_iface=args.target_iface,
        )
        try:
            po.verify_openwrt_target_identity(ssh, plan)
            po._verify_openwrt_runtime_slot(po._probe_remote_identity_and_usb_mode(ssh, require_linux_slot=True), plan)
            if not po._detect_modular_openwrt(ssh)["is_modular"]:
                raise RuntimeError("当前底包缺少模块商店")
            return oa.install(ssh, packages, folder / "optional-addons.json", args.profile, digest, plan["openwrt_slot"])
        finally:
            ssh.close()


def _addon_request(args, packages) -> tuple[Path, str]:
    digest = normalize_sha256(args.expected_plan_sha256)
    if not packages or not args.plan or not digest:
        raise ValueError("导入扩展需要 --addon、--plan 和 --expected-plan-sha256")
    oa.check_approval(args, packages, digest)
    return _rel(args.plan), digest


def run_auto(args: argparse.Namespace) -> dict[str, Any]:
    """Execute offline dry-run plan by default, or authorized live end-to-end provisioning when --execute is set."""
    rp.request(args)
    if not args.execute:
        return run_offline_plan(args)

    packages = oa.from_args(args)
    if packages:
        oa.check_approval(args, packages, normalize_sha256(getattr(args, "expected_plan_sha256", None)) or "")
    work_dir = _rel(args.work_dir)
    backup_dir = _rel(args.backup_dir) if getattr(args, "backup_dir", None) else (work_dir / "backup")
    out_dir = work_dir / "build"
    tools_dir = _rel(args.tools_dir)
    cache_dir = _rel(args.cache_dir)

    if PROFILES[args.profile]["openwrt"]:
        # Bad input must stop the run before the device is rebooted or written, not after flashing.
        validate_usb_net_request(getattr(args, "usb_net_mode", "auto"), getattr(args, "usb_net_persist", False))
        validate_openwrt_wifi_password(getattr(args, "wifi_password", None))
        validate_openwrt_wifi_ssid(getattr(args, "wifi_ssid", None))
    expected_image_sha256 = normalize_sha256(getattr(args, "expected_resume_init_boot_sha256", None))
    if expected_image_sha256 and not (getattr(args, "resume", False) and normalize_sha256(getattr(args, "expected_plan_sha256", None))):
        raise ValueError("--expected-resume-init-boot-sha256 requires --resume and --expected-plan-sha256")
    if getattr(args, "expected_plan_sha256", None) and not args.reuse_backup:
        raise ValueError(
            "--expected-plan-sha256 requires --reuse-backup so execution binds to the approved offline dry-run plan."
        )
    if getattr(args, "resume", False) and not args.reuse_backup:
        raise ValueError(
            "--resume 要和 --reuse-backup 一起用，这次没有操作设备。少了它就会重新备份并重刷全部分区 / "
            "--resume requires --reuse-backup: without it everything would be backed up and flashed again."
        )
    if args.reuse_backup:
        if not (backup_dir / "partition_list.xml").is_file() or not (backup_dir / "SHA256SUMS.txt").is_file():
            raise FileNotFoundError(
                f"--reuse-backup requested, but no integrity-anchored backup (partition_list.xml + SHA256SUMS.txt) "
                f"was found in {backup_dir}. Refusing to fall back to live BROM reboot/backup or re-stamp missing checksums."
            )

    source_backup = backup_dir
    backup_dir, partition = _partition_backup(args, source_backup, out_dir, execute=True)
    resize = bool(partition and partition["userdata_will_be_erased"])
    if partition and not args.reuse_backup:
        raise ValueError("选择分区大小时请先备份和预览，并使用 --reuse-backup")
    fetch_res = fetch_and_extract(
        include_openclash=args.openclash,
        host_platform=args.host_platform,
        profile=args.profile,
        cache_dir=cache_dir,
        tools_dir=tools_dir,
        local_release_dir=_rel(args.local_release_dir) if getattr(args, "local_release_dir", None) else None,
        offline_only=bool(getattr(args, "offline_only", False)),
    )
    if packages and not getattr(args, "resume", False):
        oa.check_base(packages, tools_dir)
    # Run strict preflight AFTER fetch_and_extract so fresh checkouts can download spd_dump/adb first.
    assert_preflight_ready(
        operation="auto",
        tools_dir=tools_dir,
        profile=args.profile,
        adb_pubkey=args.adb_pubkey,
    )
    if PROFILES[args.profile]["openwrt"] and not getattr(args, "skip_openwrt_updater", False):
        publisher = _assert_openwrt_updater_pubkey_ready()
        if packages:
            oa.check_updater(publisher)
    steps: dict[str, Any] = {
        "mode": "live_execute",
        "fetch_assets": fetch_res,
        "network_downloads": list(fetch_res.get("network_downloads", [])),
        "device_read_ops": [],
        "device_mutations": [],
        "device_mutated": False,
        "device_rebooted": False,
        "host_network_mutated": False,
    }

    cred_file = out_dir / "openwrt-credentials.json"
    hk_file = out_dir / "openwrt-host-key.json"
    pre_auth_ctx = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_file if cred_file.is_file() else None,
        host=args.openwrt_host,
        ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None) or _saved_host_key(hk_file),
    )
    expected_plan_sha = normalize_sha256(getattr(args, "expected_plan_sha256", None))
    legacy = None

    if args.reuse_backup:
        steps["brom_session_mode"] = "reused_backup"
        steps["backup"] = verify_backup_dir(backup_dir, require_complete_table=True, require_existing_manifest=True)
        steps["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
        plan_path = out_dir / "flash_plan.json"
        approved_rollback_token: str | None = None
        resume, allow_dirty = bool(getattr(args, "resume", False)), bool(getattr(args, "allow_dirty_target", False))
        if expected_plan_sha:
            from common import sha256_file as _sha256_plan_pre

            if not plan_path.is_file():
                raise ValueError(
                    f"Approved dry-run flash_plan.json missing ({plan_path}); re-run offline plan preview before executing."
                )
            pre_plan_sha = _sha256_plan_pre(plan_path)
            if pre_plan_sha != expected_plan_sha:
                raise ValueError(
                    f"Approved dry-run flash_plan.json SHA-256 mismatch: {pre_plan_sha} != {expected_plan_sha}. "
                    "Re-run offline plan preview before executing."
                )
            approved = read_json(plan_path)
            _refuse_other_request(args, approved, backup_dir)
            token, used_up = _rollback_token(approved, out_dir)
            approved_rollback_token = None if used_up else token or None
        with _workspace_locked(out_dir):
            # A plan that was flashed before is never built again by accident: that would replace the plan on disk, and
            # with it the record that everything is written. Writing it once more takes the approval of exactly this plan.
            flashed = None
            if resume or expected_plan_sha or not allow_dirty:
                flashed, legacy = _flashed_plan(args, out_dir, backup_dir, required=resume)
                if resize and resume and flashed is None:
                    raise ValueError("分区刷机尚未核验完成。" + rp.NEXT_STEP)
            resume_image_sha256 = legacy.digest if legacy else None
            if expected_image_sha256 and expected_image_sha256 != resume_image_sha256:
                raise ValueError("Approved resume init_boot SHA-256 mismatch. Repeat the offline preview.")
            if flashed and not resume and (not expected_plan_sha or _rollback_token(flashed, out_dir)[1]):
                raise ValueError(
                    "这份计划上次已经全部写完并核对通过，这次没有写入设备。要接着完成后面的步骤，请加 --resume（图形版选「是」）；"
                    "要全部重刷，请换一个新的空目录，重新备份并生成预览 / this plan is completely flashed already: continue with "
                    "--resume, or take a fresh backup into a new directory to flash everything again."
                )
            if flashed is None and expected_plan_sha:  # another plan would replace the approved one, only to be refused
                _refuse_other_request(args, approved, backup_dir, fill_defaults=True)
            elif flashed is None and not allow_dirty:
                _keep_unfinished_plan(args, out_dir, backup_dir)
            plan = flashed or build_profile(
                backup_dir=backup_dir,
                profile_id=args.profile,
                out_dir=out_dir,
                tools_dir=tools_dir,
                adb_pubkey_path=args.adb_pubkey,
                usb_mode=args.usb_mode,
                rollback_token=approved_rollback_token,
            )
            plan_sha = _plan_digest(plan_path)
        if expected_plan_sha and plan_sha != expected_plan_sha:
            raise ValueError(
                f"Approved dry-run flash_plan.json SHA-256 mismatch: {plan_sha} != {expected_plan_sha}. "
                "Re-run offline plan preview before executing."
            )
        steps["build"] = {
            "profile": plan["profile"],
            "total_brom_write_bytes": plan["total_brom_write_bytes"],
            "flash_plan": str(plan_path),
        }
        if flashed is not None and resume:
            steps["brom_session_mode"] = "resumed_after_verified_flash"
            steps["flash"] = _finished_flash(out_dir / "flash-run")
            if resume_image_sha256:
                steps["flash"]["resume_init_boot_sha256"] = resume_image_sha256
        else:
            steps["flash"] = execute_flash(
                plan_path,
                tools_dir=tools_dir,
                webui_password=args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                auth_context=pre_auth_ctx,
                adb_serial=args.adb_serial,
                execute=True,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                allow_dirty_target=allow_dirty,
                expected_plan_sha256=plan_sha,
                **({"resize_request": (args, source_backup)} if resize else {}),
            )
    else:
        refuse_profile_over_interrupted_write(
            out_dir, args.profile, allow_dirty_target=bool(getattr(args, "allow_dirty_target", False))
        )
        steps["brom_session_mode"] = "single_session_no_mid_reboot"
        backup_rep, brom_sess = run_brom_backup_session(
            backup_dir,
            out_dir / "flash-run",
            tools_dir=tools_dir,
            webui_password=_backup_webui_password(args),
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=pre_auth_ctx,
            adb_serial=args.adb_serial,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            authorize_device_reboot=bool(args.execute or getattr(args, "authorize_device_reboot", False)),
        )
        steps["backup"] = backup_rep
        steps["device_read_ops"].append("brom_r_all")
        steps["device_rebooted"] = bool(backup_rep.get("device_rebooted", False))
        steps["device_mutations"].extend(backup_rep.get("device_mutations", []))
        entered_flash = False
        try:
            # The FDL2 session stays open across this offline inspect + build: pulse its throttled keepalive.
            with heartbeat_scope(session_heartbeat(brom_sess)), _workspace_locked(out_dir):
                steps["inspect"] = inspect_backup_dir(backup_dir, out_dir / "hardware_facts.json")
                plan = build_profile(
                    backup_dir=backup_dir,
                    profile_id=args.profile,
                    out_dir=out_dir,
                    tools_dir=tools_dir,
                    adb_pubkey_path=args.adb_pubkey,
                    usb_mode=args.usb_mode,
                )
                plan_sha = _plan_digest(out_dir / "flash_plan.json")
            steps["build"] = {
                "profile": plan["profile"],
                "total_brom_write_bytes": plan["total_brom_write_bytes"],
                "flash_plan": str(out_dir / "flash_plan.json"),
            }
            entered_flash = True
            steps["flash"] = execute_flash(
                out_dir / "flash_plan.json",
                tools_dir=tools_dir,
                webui_password=args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                auth_context=pre_auth_ctx,
                adb_serial=args.adb_serial,
                execute=True,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                active_session=brom_sess,
                allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
                expected_plan_sha256=plan_sha,
            )
        except BaseException:  # Ctrl+C as well: do not leave the device in download mode
            restart = True
            if entered_flash:
                poll_fn = getattr(getattr(brom_sess, "proc", None), "poll", None)
                if not callable(poll_fn) or poll_fn() is not None:
                    raise
                # execute_flash closes the session itself once it has used it; still open means it refused before.
                restart = not getattr(brom_sess, "_closed", True)
            if restart and _unsafe_to_restart(out_dir, backup_dir):
                restart = False
                print(
                    "[WARN] 未能确认下次启动目标有效且已写完整，未发送重启命令。请保持连接并先做只读核查。 / "
                    "Not restarted: the next boot target is unknown, damaged or still half written.",
                    file=sys.stderr,
                    flush=True,
                )
            brom_sess.close(reboot=restart)
            raise

    # On resume the flash result is historical evidence only.
    if partition:
        steps["repartition"] = steps["flash"].get("repartition", partition)
    if steps["brom_session_mode"] != "resumed_after_verified_flash":
        steps["device_mutated"] = bool(steps["flash"].get("device_mutated", True))
        reset_sent = bool(steps["flash"].get("reset_sent", True))
        steps["device_rebooted"] = reset_sent
        steps["device_mutations"].append("brom_flash_and_reset" if reset_sent else "brom_flash_without_confirmed_reset")
        if not reset_sent:
            raise RuntimeError(
                "Flash writes and readback succeeded, but BROM reset was not confirmed sent "
                f"(close_warning={steps['flash'].get('close_warning')!r}); power-cycle/reset the device before provisioning."
            )

    # Read again: writing a new root filesystem retires the SSH host key recorded for the old one.
    pre_auth_ctx = resolve_auth_context(
        explicit_password=args.root_password,
        credentials_file=cred_file if cred_file.is_file() else None,
        host=args.openwrt_host,
        ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None) or _saved_host_key(hk_file),
    )
    profile = PROFILES[args.profile]
    args = argparse.Namespace(**vars(args))  # Keep recovered defaults local to this run.
    in_android = _resumed_inside_android(args, steps, plan, out_dir, tools_dir, legacy=legacy)

    def setup_openwrt() -> None:
        steps["provision_openwrt"] = provision_openwrt(
            profile_id=args.profile,
            openwrt_host=args.openwrt_host,
            wifi_ssid=getattr(args, "wifi_ssid", "F50Pro-OpenWrt"),
            wifi_password=args.wifi_password,
            root_password=args.root_password,
            generate_password=args.generate_password,
            zonename=getattr(args, "zonename", "Asia/Shanghai"),
            timezone=getattr(args, "timezone", "CST-8"),
            tools_dir=tools_dir,
            cache_dir=cache_dir,
            include_openclash=args.openclash,
            isolate_host=not args.no_host_isolate,
            out_dir=out_dir,
            usb_net_mode=getattr(args, "usb_net_mode", "auto"),
            usb_net_persist=getattr(args, "usb_net_persist", False),
            target_iface=getattr(args, "target_iface", None),
            auth_context=pre_auth_ctx,
            credentials_file=cred_file,
            plan_path=out_dir / "flash_plan.json",
            skip_openwrt_updater=bool(getattr(args, "skip_openwrt_updater", False)),
            ssh_host_key_sha256=pre_auth_ctx.ssh_host_key_sha256,
        )
        steps["device_mutations"].append("provision_openwrt_ssh")
        steps["device_mutated"] = True
        if steps["provision_openwrt"].get("device_rebooted") is True:
            steps["device_rebooted"] = True
        if not args.no_host_isolate:
            steps["host_network_mutated"] = True

    def current_auth() -> AuthContext:
        eff_hk_pin = getattr(args, "ssh_host_key_sha256", None) or pre_auth_ctx.ssh_host_key_sha256 or _saved_host_key(hk_file)
        ctx = resolve_auth_context(
            explicit_password=args.root_password,
            credentials_file=cred_file if cred_file.is_file() else None,
            host=args.openwrt_host,
            ssh_host_key_sha256=eff_hk_pin,
        )
        steps["auth_context"] = ctx.to_public_metadata()
        return ctx

    defer_openwrt = bool(in_android and in_android.get("defer_openwrt"))
    if in_android is not None and not defer_openwrt:
        steps["provision_openwrt"] = {"status": "already_done", "device_now_in": in_android["slot"]}
    elif profile["openwrt"] and not defer_openwrt:
        setup_openwrt()
    auth_ctx = current_auth()

    if profile["android_root"]:
        steps["provision_android"] = provision_android(
            plan_path=out_dir / "flash_plan.json",
            tools_dir=tools_dir,
            openwrt_host=args.openwrt_host,
            auth_context=auth_ctx,
            credentials_file=cred_file,
            isolate_host=not args.no_host_isolate,
            return_to_openwrt=not args.stay_android,
            expected_usb_net_mode="auto" if defer_openwrt else getattr(args, "usb_net_mode", "auto"),
            usb_net_persist=not defer_openwrt and getattr(args, "usb_net_persist", False),
            serial=args.adb_serial,
            target_iface=getattr(args, "target_iface", None),
            ssh_host_key_sha256=auth_ctx.ssh_host_key_sha256,
            expected_plan_sha256=plan_sha,
            expected_resume_init_boot_sha256=expected_image_sha256,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
        )
        steps["device_mutations"].append("provision_android_adb")
        steps["device_mutated"] = True
        if (steps["provision_android"].get("cold_reboot_ports_verified") is True
                or steps["provision_android"].get("returned_to_openwrt") is True):
            steps["device_rebooted"] = True
        if not args.no_host_isolate:
            steps["host_network_mutated"] = True
        if defer_openwrt:
            if steps["provision_android"].get("returned_to_openwrt") is not True:
                raise RuntimeError("未确认安卓已返回原设备的 OpenWrt，已停止后续配置。")
            setup_openwrt()
            auth_ctx = current_auth()

    expected_os = "auto"
    if profile["openwrt"] and (not profile["android_root"] or not args.stay_android):
        expected_os = "openwrt"
    elif profile["android_root"]:
        expected_os = "android"

    steps["device_read_ops"].append("verify_e2e_readonly")
    steps["verify"] = verify_environment(
        openwrt_host=args.openwrt_host,
        auth_context=auth_ctx,
        credentials_file=cred_file,
        profile_id=args.profile,
        expected_active_os=expected_os,
        expected_usb_net_mode=getattr(args, "usb_net_mode", "auto") if expected_os == "openwrt" else "auto",
        tools_dir=tools_dir,
        check_openclash=args.openclash,
        serial=args.adb_serial,
        out_path=work_dir / "final_verify_report.json",
        plan_path=out_dir / "flash_plan.json",
    )
    if packages:
        if steps["verify"].get("overall_status") != "PASS":
            write_json(work_dir / "auto_execution_report.json", steps)
            raise RuntimeError("基础系统验收未通过，未导入可选扩展")
        steps["optional_addons"] = _install_addons(args, packages, out_dir / "flash_plan.json", plan_sha, auth_ctx)
        if steps["optional_addons"]["imported"]:
            steps["device_mutated"] = True
            steps["device_mutations"].append("import_signed_addons")
    write_json(work_dir / "auto_execution_report.json", steps)
    return steps


def _add_openwrt_login(p: argparse.ArgumentParser) -> None:
    """To restart a device that runs OpenWrt into download mode; in a new directory there is no saved password."""
    p.add_argument("--root-password")
    p.add_argument("--credentials-file", type=Path, help="openwrt-credentials.json of the session that set up this OpenWrt")
    p.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")


def _partition_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--openwrt-size", type=rp.size_arg, default="keep", metavar="keep|4|8|12|16|2..24|stock",
                        help="方案 3 的 OpenWrt 容量（整数 GiB），默认保持当前，stock 恢复 2 GiB 原厂布局。"+rp.WARNING)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kit.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Check host tools, Python deps, ADB pubkey, and routes")
    p_pre.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pre.add_argument("--adb-pubkey", type=Path)
    p_pre.add_argument("--operation", default="all")
    p_pre.add_argument("--profile", choices=list(PROFILES))
    p_pre.add_argument("--strict", action="store_true", help="Exit non-zero if required modules or tools are missing")

    p_fetch = sub.add_parser("fetch-assets", help="Download and SHA-256 verify selectable Release packs")
    p_fetch.add_argument("--no-openclash", action="store_true")
    p_fetch.add_argument("--host-platform", default="auto", help="auto|win64|linux-x64|linux-arm64|macos|android-arm64|all|none")
    p_fetch.add_argument("--profile", default="all", choices=sorted(PROFILE_PACK_MAP))
    p_fetch.add_argument("--packs", nargs="+", help="Explicit pack keys to fetch")
    p_fetch.add_argument("--list-packs", action="store_true")
    p_fetch.add_argument("--interactive", action="store_true")
    p_fetch.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    p_fetch.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_fetch.add_argument("--local-release-dir", type=Path)
    p_fetch.add_argument("--offline-only", action="store_true")

    p_usb = sub.add_parser("android-usb", help="Read or set USB networking on a provisioned F50 Pro Android slot")
    p_usb.add_argument("action", choices=("status", "on", "off"))
    p_usb.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_usb.add_argument("--execute", action="store_true", help="Confirm saving a new Android USB setting")

    p_bak = sub.add_parser("backup", help="Perform read-only full BROM dump and verify SHA-256 + XML")
    p_bak.add_argument("--output-dir", type=Path, required=True)
    p_bak.add_argument("--verify-only", action="store_true")
    p_bak.add_argument("--authorize-device-reboot", action="store_true", help="Explicitly authorize entering SPRD4:AutoD and rebooting the target device")
    p_bak.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_bak.add_argument("--webui-password")
    p_bak.add_argument("--webui-host", default="auto")
    p_bak.add_argument("--openwrt-host", default="192.168.77.1")
    _add_openwrt_login(p_bak)
    p_bak.add_argument("--adb-serial")
    p_bak.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_bak.add_argument("--usb-dev")
    p_bak.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_pl = sub.add_parser("plan", help="Offline build and dry-run plan (zero device/network mutations)")
    oa.add_options(p_pl)
    p_pl.add_argument("--profile", required=True, choices=list(PROFILES))
    p_pl.add_argument("--work-dir", type=Path, default=Path("build/device-session"))
    p_pl.add_argument("--backup-dir", type=Path)
    p_pl.add_argument("--host-platform", default="auto")
    p_pl.add_argument("--openclash", action="store_true")
    p_pl.add_argument("--adb-pubkey", type=Path)
    p_pl.add_argument("--usb-mode")
    _partition_option(p_pl)
    p_pl.add_argument("--local-release-dir", type=Path)
    p_pl.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pl.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)

    p_pr = sub.add_parser("probe", help="Read-only non-reboot live probe of OpenWrt/Android and host routes")
    p_pr.add_argument("--openwrt-host", default="192.168.77.1")
    p_pr.add_argument("--root-password")
    p_pr.add_argument("--credentials-file", type=Path)
    p_pr.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_pr.add_argument("--profile", choices=list(PROFILES))
    p_pr.add_argument("--expected-active-os", default="auto", choices=["auto", "openwrt", "android"])
    p_pr.add_argument("--openclash", action="store_true")
    p_pr.add_argument("--adb-serial")
    p_pr.add_argument("--plan", type=Path, help="Optional flash_plan.json to bind expected Android/OpenWrt A/B slot layout")
    p_pr.add_argument("--backup-dir", type=Path)
    p_pr.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_pr.add_argument("--out", type=Path)
    p_pr.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_ins = sub.add_parser("inspect", help="Inspect verified BROM backup and detect board_id / trustos offset")
    p_ins.add_argument("--backup-dir", type=Path, required=True)
    p_ins.add_argument("--out", type=Path)

    p_bld = sub.add_parser("build", help="Build offline pure-Python images and flash_plan.json")
    p_bld.add_argument("--backup-dir", type=Path, required=True)
    p_bld.add_argument("--profile", required=True, choices=list(PROFILES))
    p_bld.add_argument("--out-dir", type=Path, required=True)
    p_bld.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_bld.add_argument("--adb-pubkey", type=Path)
    p_bld.add_argument("--usb-mode")

    p_fl = sub.add_parser("flash", help="Dry-run or execute verified flash_plan.json via BROM")
    p_fl.add_argument("--plan", type=Path, required=True)
    p_fl.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_fl.add_argument("--webui-password")
    p_fl.add_argument("--webui-host", default="auto")
    p_fl.add_argument("--openwrt-host", default="192.168.77.1")
    _add_openwrt_login(p_fl)
    p_fl.add_argument("--adb-serial")
    p_fl.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_fl.add_argument("--usb-dev")
    p_fl.add_argument("--allow-dirty-target", action="store_true", help="Allow flashing over partitions that differ from backup baseline")
    p_fl.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_fl.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_fl.add_argument("--execute", action="store_true")

    p_rb = sub.add_parser("rollback-a", help="Controlled, identity- & readback-verified switch of misc+2048 back to the plan's stock Android slot")
    p_rb.add_argument("--plan", type=Path, required=True)
    p_rb.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_rb.add_argument("--webui-password")
    p_rb.add_argument("--webui-host", default="auto")
    p_rb.add_argument("--openwrt-host", default="192.168.77.1")
    _add_openwrt_login(p_rb)
    p_rb.add_argument("--adb-serial")
    p_rb.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_rb.add_argument("--usb-dev")
    p_rb.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match preview digest")
    p_rb.add_argument("--expected-rollback-sha256", help="Require the previewed misc_rollback_<slot>.bin SHA-256")
    p_rb.add_argument("--allow-unexpected-misc", action="store_true", help="Explicit override if live misc+2048 is not the expected OpenWrt layout")
    p_rb.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_rb.add_argument("--execute", action="store_true")

    p_rs = sub.add_parser(
        "rescue-slot",
        help="Read-only boot-slot triage. Writing misc+2048 requires a verified full backup of this device.",
    )
    p_rs.add_argument("--work-dir", type=Path, required=True, help="Session build directory (rescue-run/ is created inside)")
    p_rs.add_argument("--backup-dir", type=Path, help="Full BROM backup directory (default: session/backup)")
    p_rs.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_rs.add_argument("--target", choices=list(RESCUE_TARGETS), default="auto")
    p_rs.add_argument("--mode", choices=list(RESCUE_MODES), default="auto")
    p_rs.add_argument("--webui-password")
    p_rs.add_argument("--webui-host", default="auto")
    p_rs.add_argument("--openwrt-host", default="192.168.77.1")
    p_rs.add_argument("--root-password")
    p_rs.add_argument(
        "--credentials-file",
        type=Path,
        help="openwrt-credentials.json (defaults to <work-dir>/openwrt-credentials.json or <work-dir>/build/... when present)",
    )
    p_rs.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_rs.add_argument("--adb-serial")
    p_rs.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_rs.add_argument("--usb-dev")
    p_rs.add_argument("--expected-preview-sha256", help="Require rescue_preview.json digest from the read-only preview")
    p_rs.add_argument("--expected-bcab-sha256", help="Require the approved 32-byte target BCAB digest from the preview")
    p_rs.add_argument("--no-reset-after-preview", action="store_true", help="Leave the unit in download mode after the read-only preview")
    p_rs.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_rs.add_argument("--execute", action="store_true")

    p_rc = sub.add_parser(
        "reconcile-state",
        help="Inspect (and optionally clear) interrupted flash/rollback/rescue write locks",
    )
    p_rc.add_argument("--session-dir", type=Path, required=True)
    p_rc.add_argument("--clear-locks", action="store_true")
    p_rc.add_argument("--expected-report-sha256", help="Require the report_sha256 from a prior read-only check")
    p_rc.add_argument("--acknowledge-partial-write", action="store_true", help="Explicitly acknowledge a detected partial write")

    sub.add_parser("print-addon-mount-check", help="只打印设备端的只读挂载检查脚本，不连接设备")
    p_components = sub.add_parser("check-addon-components", help="只读比对本地证据中的扩展管理器和商店摘要")
    p_components.add_argument("--evidence", type=Path, required=True, help="含 manager 与 store 的 JSON 文件")
    p_check = sub.add_parser("check-addon-archives", help="离线核对扩展归档摘要和外签，不解包或生成安装批准")
    p_check.add_argument("--addon-dir", type=Path, required=True)
    p_check.add_argument("--addon", action="append", required=True, metavar="ID")

    p_add = sub.add_parser("addons", help="核验本地扩展，或向已完成刷写的模块商店导入，默认仅离线预览")
    oa.add_options(p_add)
    _add_openwrt_login(p_add)
    p_add.add_argument("--profile", default="2-dual-stock-openwrt", choices=list(PROFILES))
    p_add.add_argument("--plan", type=Path)
    p_add.add_argument("--expected-plan-sha256")
    p_add.add_argument("--openwrt-host", default="192.168.77.1")
    p_add.add_argument("--no-host-isolate", action="store_true")
    p_add.add_argument("--target-iface")
    p_add.add_argument("--secrets-stdin", action="store_true")
    p_add.add_argument("--execute", action="store_true")

    p_ow = sub.add_parser("provision-openwrt", help="Provision the flashed OpenWrt slot")
    oa.add_options(p_ow)
    p_ow.add_argument("--expected-plan-sha256")
    p_ow.add_argument("--profile", required=True, choices=[k for k, v in PROFILES.items() if v["openwrt"]])
    p_ow.add_argument("--openwrt-host", default="192.168.77.1")
    p_ow.add_argument("--wifi-ssid", default="F50Pro-OpenWrt")
    p_ow.add_argument("--wifi-password")
    p_ow.add_argument("--root-password")
    p_ow.add_argument("--generate-password", action="store_true")
    p_ow.add_argument("--openclash", action="store_true")
    p_ow.add_argument("--no-host-isolate", action="store_true")
    p_ow.add_argument("--no-reboot", action="store_true")
    p_ow.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_ow.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    p_ow.add_argument("--out-dir", type=Path)
    p_ow.add_argument("--plan", type=Path, required=True, help="Verified flash_plan.json to bind backup manifest and target unit identity")
    p_ow.add_argument("--credentials-file", type=Path, help="Optional openwrt-credentials.json for retries after password rotation")
    p_ow.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    p_ow.add_argument("--usb-net-persist", action="store_true")
    p_ow.add_argument("--target-iface")
    p_ow.add_argument("--zonename", default="Asia/Shanghai")
    p_ow.add_argument("--timezone", default="CST-8")
    p_ow.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_ow.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_ow.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")

    p_an = sub.add_parser("provision-android", help="Provision Magisk + UFI-TOOLS on the Android slot")
    p_an.add_argument("--plan", type=Path, required=True)
    p_an.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_an.add_argument("--openwrt-host", default="192.168.77.1")
    p_an.add_argument("--root-password")
    p_an.add_argument("--credentials-file", type=Path)
    p_an.add_argument("--no-host-isolate", action="store_true")
    p_an.add_argument("--stay-android", action="store_true")
    p_an.add_argument("--adb-serial")
    p_an.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_an.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_an.add_argument("--expected-resume-init-boot-sha256", help="Approve the previewed Profile 3 timer upgrade for an unfinished Android stage")
    p_an.add_argument("--allow-dirty-target", action="store_true", help="Allow overwriting Android slot partitions that differ from backup baseline after snapshotting live preimage")
    p_an.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_vf = sub.add_parser("verify", help="Verify host route isolation and live device services")
    p_vf.add_argument("--openwrt-host", default="192.168.77.1")
    p_vf.add_argument("--root-password")
    p_vf.add_argument("--credentials-file", type=Path)
    p_vf.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_vf.add_argument("--profile", choices=list(PROFILES))
    p_vf.add_argument("--expected-active-os", default="auto", choices=["auto", "openwrt", "android"])
    p_vf.add_argument("--expected-openwrt-slot", choices=["a", "b", "_a", "_b"])
    p_vf.add_argument("--expected-android-slot", choices=["a", "b", "_a", "_b"])
    p_vf.add_argument("--openclash", action="store_true")
    p_vf.add_argument("--adb-serial")
    p_vf.add_argument("--plan", type=Path, help="Optional flash_plan.json to bind expected Android/OpenWrt A/B slot layout")
    p_vf.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_vf.add_argument("--out", type=Path)
    p_vf.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")

    p_au = sub.add_parser("auto", help="Full turnkey workflow (safe dry-run unless --execute is passed)")
    oa.add_options(p_au)
    p_au.add_argument("--profile", required=True, choices=list(PROFILES))
    p_au.add_argument("--work-dir", type=Path, default=Path("build/device-session"))
    p_au.add_argument("--backup-dir", type=Path)
    p_au.add_argument("--reuse-backup", action="store_true")
    _partition_option(p_au)
    p_au.add_argument("--accept-android-reset", action="store_true", help=rp.WARNING)
    p_au.add_argument("--confirm-android-reset", help="单独输入「清空安卓数据」")
    p_au.add_argument("--expected-repartition-plan-sha256", help="分区预览的完整 SHA-256")
    p_au.add_argument("--resume", action="store_true", help="With --reuse-backup, skip BROM flash when flash_result.json already verified this exact plan")
    p_au.add_argument("--allow-dirty-target", action="store_true", help="Allow BROM flashing over partitions that differ from backup baseline")
    p_au.add_argument("--host-platform", default="auto")
    p_au.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    p_au.add_argument("--usb-dev")
    p_au.add_argument("--adb-serial")
    p_au.add_argument("--webui-password")
    p_au.add_argument("--webui-host", default="auto")
    p_au.add_argument("--openwrt-host", default="192.168.77.1")
    # Apply defaults in setup_openwrt only. Omitted options preserve the previous setup on Android resume.
    p_au.add_argument("--wifi-ssid", default=argparse.SUPPRESS)
    p_au.add_argument("--wifi-password")
    p_au.add_argument("--root-password")
    p_au.add_argument("--generate-password", action="store_true")
    p_au.add_argument("--openclash", action="store_true")
    p_au.add_argument("--adb-pubkey", type=Path)
    p_au.add_argument("--usb-mode")
    p_au.add_argument("--no-host-isolate", action="store_true")
    p_au.add_argument("--stay-android", action="store_true")
    p_au.add_argument("--usb-net-mode", default="auto", choices=list(VALID_USB_NET_MODES))
    p_au.add_argument("--usb-net-persist", action="store_true")
    p_au.add_argument("--target-iface")
    p_au.add_argument("--zonename", default=argparse.SUPPRESS)
    p_au.add_argument("--timezone", default=argparse.SUPPRESS)
    p_au.add_argument("--authorize-device-reboot", action="store_true")
    p_au.add_argument("--local-release-dir", type=Path)
    p_au.add_argument("--offline-only", action="store_true", help="Forbid network downloads when fetching release packs")
    p_au.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    p_au.add_argument("--expected-resume-init-boot-sha256", help="Approve the previewed Profile 3 timer upgrade for an unfinished Android stage")
    p_au.add_argument("--ssh-host-key-sha256", help="Pinned SSH server host key SHA-256 hex digest")
    p_au.add_argument("--secrets-stdin", action="store_true", help="Read JSON credentials from stdin instead of argv")
    p_au.add_argument("--execute", action="store_true")
    p_au.add_argument("--skip-openwrt-updater", action="store_true", help="Skip installing OpenWrt in-device patch updater")
    p_au.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    p_au.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    for p_spd in (p_bak, p_fl, p_rb, p_rs, p_au):
        p_spd.add_argument(
            "--confirm-mu3356",
            action="store_true",
            help=CONFIRM_MU3356_HELP,
        )
    return parser


def _apply_model_confirmation(args: argparse.Namespace) -> None:
    apply_model_confirmation(bool(getattr(args, "confirm_mu3356", False)))


def _merge_stdin_secrets(args: argparse.Namespace) -> None:
    """Load credentials from stdin JSON without exposing secrets in OS process argv."""
    if not getattr(args, "secrets_stdin", False):
        return
    raw = sys.stdin.read()
    if not raw.strip():
        raise ValueError("--secrets-stdin did not receive a JSON object; operation cancelled")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("--secrets-stdin expects a JSON object")
    for key in ("webui_password", "wifi_password", "root_password"):
        val = payload.get(key)
        if val is not None and hasattr(args, key):
            setattr(args, key, str(val))


# A sleeping PC drops the USB link, possibly in the middle of a write.
_LONG_DEVICE_COMMANDS = ("backup", "flash", "rollback-a", "rescue-slot", "provision-openwrt", "provision-android", "auto")


def _keep_computer_awake() -> None:
    """No automatic sleep until this process ends. Closing the lid or shutting down still works."""
    try:
        if sys.platform == "win32":
            import ctypes

            ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
        elif sys.platform == "darwin":
            subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _merge_stdin_secrets(args)
    _apply_model_confirmation(args)
    cmd = args.command
    _FAILURE_CONTEXT.update(
        command=cmd,
        profile=getattr(args, "profile", None) or "",
        args=args,
    )
    if cmd in _LONG_DEVICE_COMMANDS:
        _keep_computer_awake()
    exit_code = 0
    if hasattr(args, "tools_dir") and args.tools_dir is not None:
        args.tools_dir = _rel(args.tools_dir)
    if hasattr(args, "cache_dir") and args.cache_dir is not None:
        args.cache_dir = _rel(args.cache_dir)
    if cmd == "preflight":
        out = run_preflight(
            tools_dir=args.tools_dir,
            adb_pubkey=args.adb_pubkey,
            operation=args.operation,
            profile=args.profile,
        )
        if args.strict and not out["ready"]:
            exit_code = 1
    elif cmd == "fetch-assets":
        manifest = read_verified_json(MANIFEST_PATH)
        if args.list_packs:
            out = {
                "release_tag": manifest["release_tag"],
                "detected_platform": detect_host_platform(),
                "packs": list_available_packs(manifest),
            }
        else:
            host_plat = args.host_platform
            prof = args.profile
            inc_oc = not args.no_openclash
            if args.interactive:
                host_plat, prof, inc_oc = interactive_select(manifest)
            lrd = _rel(args.local_release_dir) if args.local_release_dir else None
            out = fetch_and_extract(
                include_openclash=inc_oc,
                host_platform=host_plat,
                profile=prof,
                explicit_packs=args.packs,
                cache_dir=args.cache_dir,
                tools_dir=args.tools_dir,
                local_release_dir=lrd,
                offline_only=args.offline_only,
            )
    elif cmd == "backup":
        odir = _rel(args.output_dir)
        if args.verify_only:
            out = verify_backup_dir(odir, require_complete_table=True, require_existing_manifest=True)
        else:
            assert_preflight_ready(operation="backup", tools_dir=args.tools_dir)
            out = run_brom_backup(
                odir,
                tools_dir=args.tools_dir,
                webui_password=_backup_webui_password(args) if args.authorize_device_reboot else args.webui_password,
                webui_host=args.webui_host,
                openwrt_host=args.openwrt_host,
                auth_context=_saved_openwrt_auth(args, odir.parent / "build"),
                adb_serial=args.adb_serial,
                spd_mode=args.spd_mode,
                usb_dev=args.usb_dev,
                authorize_device_reboot=args.authorize_device_reboot,
            )
    elif cmd == "plan":
        out = run_offline_plan(args)
    elif cmd == "probe":
        assert_preflight_ready(operation="probe", tools_dir=args.tools_dir, profile=args.profile)
        out = run_online_probe(args)
        if out.get("verify", {}).get("overall_status") != "PASS":
            exit_code = 1
            hint = _probe_hint(out.get("verify", {}))
            if hint is not None:
                out["hint"] = hint
    elif cmd == "inspect":
        out = inspect_backup_dir(_rel(args.backup_dir), _rel(args.out) if args.out else None)
    elif cmd == "build":
        bld_out, bld_backup = _rel(args.out_dir), _rel(args.backup_dir)
        with _workspace_locked(bld_out):
            out, _ = _flashed_plan(args, bld_out, bld_backup)
            if out is None:
                _keep_unfinished_plan(args, bld_out, bld_backup)
            out = out or build_profile(
                backup_dir=bld_backup,
                profile_id=args.profile,
                out_dir=bld_out,
                tools_dir=args.tools_dir,
                adb_pubkey_path=args.adb_pubkey,
                usb_mode=args.usb_mode,
            )
    elif cmd == "flash":
        plan_p = _rel(args.plan)
        exp_fl_sha = normalize_sha256(getattr(args, "expected_plan_sha256", None))
        if args.execute and not exp_fl_sha:
            raise ValueError(
                "`kit.py flash --execute` requires `--expected-plan-sha256` from an approved offline dry-run preview."
            )
        if exp_fl_sha:
            from common import sha256_file as _sha256_plan

            actual_sha = _sha256_plan(plan_p)
            if actual_sha != exp_fl_sha:
                raise ValueError(
                    f"Approved flash_plan.json SHA-256 mismatch: {actual_sha} != {exp_fl_sha}"
                )
        if args.execute:
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        out = execute_flash(
            plan_p,
            tools_dir=args.tools_dir,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=_saved_openwrt_auth(args, plan_p.parent),
            adb_serial=args.adb_serial,
            execute=args.execute,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
            expected_plan_sha256=exp_fl_sha,
        )
        if args.execute and out.get("reset_sent") is not True:
            exit_code = 1
    elif cmd == "rollback-a":
        exp_rb_plan_sha = str(getattr(args, "expected_plan_sha256", None) or "").strip().lower()
        exp_rb_sha = str(getattr(args, "expected_rollback_sha256", None) or "").strip().lower()
        if args.execute:
            if not exp_rb_plan_sha or not exp_rb_sha:
                raise ValueError(
                    "`kit.py rollback-a --execute` requires both `--expected-plan-sha256` and "
                    "`--expected-rollback-sha256` from an approved offline dry-run preview."
                )
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        out = execute_rollback_a(
            _rel(args.plan),
            tools_dir=args.tools_dir,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=_saved_openwrt_auth(args, _rel(args.plan).parent),
            adb_serial=args.adb_serial,
            execute=args.execute,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            allow_unexpected_misc=bool(getattr(args, "allow_unexpected_misc", False)),
            expected_plan_sha256=exp_rb_plan_sha or None,
            expected_rollback_sha256=exp_rb_sha or None,
        )
        if args.execute and (out.get("status") != "ROLLBACK_A_VERIFIED" or out.get("reset_sent") is not True):
            exit_code = 1
    elif cmd == "rescue-slot":
        rs_work = _rel(args.work_dir)
        exp_prev_sha = str(getattr(args, "expected_preview_sha256", None) or "").strip().lower()
        exp_bcab_sha = str(getattr(args, "expected_bcab_sha256", None) or "").strip().lower()
        if args.execute:
            if args.target == "auto":
                raise ValueError("`kit.py rescue-slot --execute` requires an explicit --target (a / b / android / openwrt).")
            if not exp_prev_sha or not exp_bcab_sha:
                raise ValueError(
                    "`kit.py rescue-slot --execute` requires both `--expected-preview-sha256` and "
                    "`--expected-bcab-sha256` from an approved read-only preview."
                )
            assert_preflight_ready(operation="flash", tools_dir=args.tools_dir)
        else:
            # Same host requirements as the read-only backup (spd_dump only; no ADB key needed).
            assert_preflight_ready(operation="backup", tools_dir=args.tools_dir)
        out = execute_rescue_slot(
            rs_work,
            backup_dir=_rel(args.backup_dir) if args.backup_dir else None,
            tools_dir=args.tools_dir,
            target=args.target,
            mode=args.mode,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            auth_context=_saved_openwrt_auth(args, rs_work, rs_work / "build"),
            adb_serial=args.adb_serial,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            execute=args.execute,
            expected_preview_sha256=exp_prev_sha or None,
            expected_bcab_sha256=exp_bcab_sha or None,
            reset_after_preview=not args.no_reset_after_preview,
        )
        if args.execute and (out.get("status") != "RESCUE_SLOT_VERIFIED" or out.get("reset_sent") is not True):
            exit_code = 1
    elif cmd == "reconcile-state":
        rc_dir = _rel(args.session_dir)
        exp_rep_sha = str(getattr(args, "expected_report_sha256", None) or "").strip().lower()
        if args.clear_locks and not exp_rep_sha:
            preview_rep = reconcile_workspace_state(rc_dir)
            if preview_rep.get("locks_found") or preview_rep.get("status") != "clean":
                raise ValueError(
                    "`kit.py reconcile-state --clear-locks` requires `--expected-report-sha256` from a prior read-only check "
                    f"(current status={preview_rep.get('status')}, locks={preview_rep.get('locks_found')})."
                )
        out = reconcile_workspace_state(
            rc_dir,
            clear_locks=args.clear_locks,
            expected_report_sha256=exp_rep_sha or None,
            acknowledge_partial_write=args.acknowledge_partial_write,
        )
    elif cmd == "print-addon-mount-check":
        print(oa.mount_check_script())
        return 0
    elif cmd == "check-addon-components":
        out = oa.check_component_file(_rel(args.evidence))
        if out["code"] != "ADDON_COMPONENTS_MATCHED":
            exit_code = 1
    elif cmd == "check-addon-archives":
        out = oa.check_archives(args.addon_dir, args.addon)
    elif cmd == "addons":
        packages = oa.from_args(args)
        if args.execute:
            path, digest = _addon_request(args, packages)
            assert_preflight_ready(operation="addons", profile=args.profile)
            _keep_computer_awake()
            out = _install_addons(args, packages, path, digest)
        else:
            digest = _plan_digest(_rel(args.plan)) if args.plan else ""
            if args.plan and read_json(_rel(args.plan))["profile"] != args.profile:
                raise ValueError("扩展预览与计划方案不一致")
            out = dict(oa.preview(packages, args.profile, digest), plan_sha256=digest)
            if not packages:
                out["catalog"] = {k: v._asdict() for k, v in oa.CATALOG.items()}
    elif cmd == "provision-openwrt":
        packages = oa.from_args(args)
        if packages:
            path, digest = _addon_request(args, packages)
            oa.check_updater(_assert_openwrt_updater_pubkey_ready())
            _check_addon_plan(args, path, digest)
        assert_preflight_ready(operation="provision-openwrt", tools_dir=args.tools_dir, profile=args.profile)
        out = provision_openwrt(
            profile_id=args.profile,
            openwrt_host=args.openwrt_host,
            wifi_ssid=args.wifi_ssid,
            wifi_password=args.wifi_password,
            root_password=args.root_password,
            generate_password=args.generate_password,
            zonename=getattr(args, "zonename", "Asia/Shanghai"),
            timezone=getattr(args, "timezone", "CST-8"),
            tools_dir=args.tools_dir,
            cache_dir=args.cache_dir,
            include_openclash=args.openclash,
            isolate_host=not args.no_host_isolate,
            out_dir=_rel(args.out_dir) if args.out_dir else None,
            reboot_after=not args.no_reboot,
            usb_net_mode=args.usb_net_mode,
            usb_net_persist=args.usb_net_persist,
            target_iface=args.target_iface,
            plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
            credentials_file=_rel(args.credentials_file) if getattr(args, "credentials_file", None) else None,
            skip_openwrt_updater=bool(getattr(args, "skip_openwrt_updater", False)),
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
        )
        if packages:
            out["optional_addons"] = _install_addons(args, packages, path, digest)
    elif cmd == "android-usb":
        from android_usb import configure

        out = configure(args.action, args.tools_dir, execute=args.execute)
    elif cmd == "provision-android":
        exp_pa_sha = normalize_sha256(getattr(args, "expected_plan_sha256", None))
        if not exp_pa_sha:
            raise ValueError(
                "`kit.py provision-android` requires `--expected-plan-sha256` from an approved offline dry-run preview."
            )
        plan_path = _rel(args.plan)
        plan_prof = read_json(plan_path).get("profile") if plan_path.is_file() else None
        assert_preflight_ready(operation="provision-android", tools_dir=args.tools_dir, profile=plan_prof)
        cred_p = _rel(args.credentials_file) if args.credentials_file else None
        out = provision_android(
            plan_path=plan_path,
            tools_dir=args.tools_dir,
            openwrt_host=args.openwrt_host,
            root_password=args.root_password,
            credentials_file=cred_p,
            isolate_host=not args.no_host_isolate,
            return_to_openwrt=not args.stay_android,
            serial=args.adb_serial,
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
            expected_plan_sha256=exp_pa_sha,
            expected_resume_init_boot_sha256=args.expected_resume_init_boot_sha256,
            allow_dirty_target=bool(getattr(args, "allow_dirty_target", False)),
        )
    elif cmd == "verify":
        assert_preflight_ready(
            operation="verify", tools_dir=args.tools_dir, profile=args.profile,
            expected_active_os=args.expected_active_os,
        )
        cred_p = _rel(args.credentials_file) if args.credentials_file else None
        auth_ctx = resolve_auth_context(
            explicit_password=args.root_password,
            credentials_file=cred_p,
            host=args.openwrt_host,
            ssh_host_key_sha256=getattr(args, "ssh_host_key_sha256", None),
        )
        out = verify_environment(
            openwrt_host=args.openwrt_host,
            auth_context=auth_ctx,
            credentials_file=cred_p,
            profile_id=args.profile,
            expected_active_os=args.expected_active_os,
            tools_dir=args.tools_dir,
            check_openclash=args.openclash,
            serial=args.adb_serial,
            out_path=_rel(args.out) if args.out else None,
            plan_path=_rel(args.plan) if getattr(args, "plan", None) else None,
            expected_openwrt_slot=getattr(args, "expected_openwrt_slot", None),
            expected_android_slot=getattr(args, "expected_android_slot", None),
        )
        if out.get("overall_status") != "PASS":
            exit_code = 1
    elif cmd == "auto":
        out = run_auto(args)
        if "verify" in out and out["verify"].get("overall_status") != "PASS":
            exit_code = 1
    else:
        raise ValueError(f"Unsupported command {cmd}")

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return exit_code


def _print_failure_report(exc: Exception) -> None:
    """Show the scrubbed report a command-line user can submit by hand. Nothing is uploaded."""
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from gui.issue_report import build_issue_report, describe_failure, failure_location, format_cli_hint

        failure = describe_failure(
            step=f"kit.py {_FAILURE_CONTEXT['command']}",
            error_type=type(exc).__name__,
            message=str(exc),
            where=failure_location(exc),
            profile=_FAILURE_CONTEXT["profile"],
            secrets=_failure_secrets(_FAILURE_CONTEXT["args"]),
            redact_paths=[REPO_ROOT, Path.cwd()],
        )
        version = str(read_json(MANIFEST_PATH).get("release_tag") or "")
        print(format_cli_hint(build_issue_report(failure, kit_version=version, source="命令行版")), file=sys.stderr)
    except Exception:
        pass  # The original traceback above matters more than this hint.


# Stops the model check makes on purpose (MU3353 / MU5353 brick in download mode), explained like the GUI does.
_MODEL_STOP_CODES = ("MODEL_UNVERIFIED", "SEVERAL_USB_DEVICES", "UNSUPPORTED_DEVICE_MODEL")


def _is_model_stop(exc: BaseException | None) -> bool:
    from brom_backup import UnsupportedDeviceModel

    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, UnsupportedDeviceModel):
            return True
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return False


def _print_model_stop(exc: BaseException) -> str:
    """Explain a model-check stop in Chinese. Returns the diagnosis code, or "" for any other failure.

    Decided by exception type: a plain `find port failed` may also mention a model, and its traceback must survive.
    """
    if not _is_model_stop(exc):
        return ""
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from gui.diagnostics import diagnose_failure

        diag = diagnose_failure(str(exc))
    except Exception:
        return ""
    code = str(diag.get("code") or "")
    if code not in _MODEL_STOP_CODES:
        return ""
    steps = "\n".join(f"{i}. {step}" for i, step in enumerate(diag.get("steps") or [], 1))
    print(f"{exc}\n\n===== {diag['title']} =====\n{diag['cause']}\n{steps}", file=sys.stderr)
    return code


def _report_cli_failure(exc: Exception) -> None:
    """After a failed command: explain a model stop, else show the traceback; offer a report unless it is #23's case."""
    code = _print_model_stop(exc)
    if code in ("MODEL_UNVERIFIED", "SEVERAL_USB_DEVICES"):
        return  # The kit worked as intended; the user only has to check the label or unplug a device (#23).
    if not code:
        traceback.print_exception(type(exc), exc, exc.__traceback__)
    # A model that answers but is not MU3356 is worth telling the developer about, as the diagnosis asks.
    _print_failure_report(exc)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as cli_exc:
        # The GUI reads the original exception from its worker and offers its own report dialog.
        if os.environ.get("F50PRO_GUI_WORKER") == "1" or getattr(sys, "frozen", False):
            raise
        _report_cli_failure(cli_exc)
        raise SystemExit(1) from None
