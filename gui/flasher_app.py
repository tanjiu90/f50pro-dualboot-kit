"""Beginner-friendly Windows GUI wizard + trust-gated isolated `--run-kit` worker for F50 Pro Dual-Boot Kit."""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import datetime
import hashlib
import importlib
import importlib.abc
import importlib.machinery
import io
import json
import os
import queue
import re
import runpy
import secrets as _secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
from pathlib import Path
from typing import Any, Callable

# Ensure active code root (patched or bundled) uses lexical origin when frozen/authenticated to avoid post-auth disk resolution.
_USE_LEXICAL_ORIGIN = bool(getattr(sys, "frozen", False) or getattr(sys, "_f50_verified_runtime_root", None) is not None)
_THIS_FILE = Path(os.path.normpath(os.path.abspath(__file__))) if _USE_LEXICAL_ORIGIN else Path(__file__).resolve()
_CODE_ROOT = _THIS_FILE.parents[1]
_BUNDLE_ROOT = (
    Path(os.path.normpath(os.path.abspath(os.fspath(getattr(sys, "_f50_verified_bundled_root")))))
    if (getattr(sys, "frozen", False) and getattr(sys, "_f50_verified_bundled_root", None) is not None)
    else Path(os.environ.get("F50PRO_BUNDLED_ROOT") or getattr(sys, "_MEIPASS", _CODE_ROOT)).resolve()
)
if not any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path):
    if str(_CODE_ROOT) in sys.path:
        sys.path.remove(str(_CODE_ROOT))
    sys.path.insert(0, str(_CODE_ROOT))

from gui.diagnostics import (  # noqa: E402
    _import_brom_webui_helpers,
    _kill_process_tree,
    _popen_process_group_kwargs,
    build_sanitized_diagnostic_report,
    check_disk_space,
    check_native_tool_path_compat,
    detect_usb_device_state,
    diagnose_failure,
    discover_stock_webui_host,
    ensure_adb_pubkey,
    extract_last_json_object,
    inspect_unisoc_drivers,
    install_unisoc_winusb_drivers,
    is_windows_admin,
    repair_usb_network_via_worker,
    sanitize_diagnostic_text,
    test_webui_password,
    verify_win64_adb_integrity,
    verify_win64_driver_installer_integrity,
)
from gui.github_updater import (  # noqa: E402
    PRESET_MIRRORS,
    download_and_verify_kit_release,
    fetch_latest_release_info,
    normalize_mirror_prefix,
    parse_semver,
    resolve_kit_version,
    verify_cached_kit_tree,
    verify_kit_compatibility,
)
from gui.issue_report import (  # noqa: E402
    ISSUES_URL,
    build_issue_report,
    build_issue_url,
    collect_host_facts,
    describe_failure,
    failed_check_names,
    failure_location,
    fetch_recent_issues,
    find_matching_issue,
    parse_worker_failure,
    sanitize_public_text,
)
from gui.patch_manager import (  # noqa: E402
    apply_online_patch_update,
    check_for_patch_update,
    clear_active_patch,
    confirm_boot_healthy,
    effective_min_tag,
    install_signed_patch_archive,
    read_active_patch,
    read_bad_patches,
    reset_boot_guard,
    resolve_patch_signing_pubkey,
    update_version_floor,
    write_active_patch,
)


def _verifier_pm():
    return sys.modules.get("_f50_shell_pm") or importlib.import_module("gui.patch_manager")


def _verifier_upd():
    return sys.modules.get("_f50_shell_upd") or importlib.import_module("gui.github_updater")


def _discard_interrupted_update(kit_store_dir: Path) -> None:
    """Give up a patch installation that start-up could not finish or undo; the bundled version is used again."""
    # Not in patch_manager: a hot patch runs with the installed program's older copy of that module.
    active, journal = kit_store_dir / "active_patch.json", kit_store_dir / ".activation_tx.json"
    with _verifier_upd()._cross_process_store_lock(kit_store_dir):
        if not os.path.lexists(journal):  # another window was installing, and has finished
            return
        for p in (active, journal):  # the journal last: while it exists, no patch is started
            if _path_is_link_or_reparse(p):
                raise OSError(f"Refusing symlink/reparse path: {p}")
            p.unlink(missing_ok=True)


_SAFE_ADMIN_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})
_ADMIN_ROOT_SDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
_ERROR_ALREADY_EXISTS = 183
# Must match scripts/provision_openwrt.py OPENWRT_RELEASE_PUBKEY_HEX.
_OPENWRT_RELEASE_PUBKEY_HEX = "26d1441d95296b9d457e36dc14027b51bdffa6b0200b9c25d9a9821e466ea058"


def _resolve_openwrt_updater_pubkey() -> bytes | None:
    """Resolve OpenWrt updater pubkey matching provision_openwrt.py in source mode without altering frozen shells."""
    pm = _verifier_pm()
    if getattr(sys, "frozen", False) or sys.modules.get("_f50_shell_pm") is not None:
        return pm.resolve_patch_signing_pubkey(None)
    return pm.resolve_patch_signing_pubkey(None, source_default=_OPENWRT_RELEASE_PUBKEY_HEX)


def _path_is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _has_reparse_in_ancestry(target: Path) -> bool:
    for mod_name in ("scripts.common", "common"):
        try:
            mod = __import__(mod_name, fromlist=["has_link_or_reparse_in_ancestry"])
            fn = getattr(mod, "has_link_or_reparse_in_ancestry", None)
            if callable(fn):
                return bool(fn(target, check_fn=_path_is_link_or_reparse))
        except ImportError:
            continue
    cur = Path(os.path.abspath(str(target)))
    chain: list[Path] = []
    while True:
        chain.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for comp in reversed(chain):
        if sys.platform == "darwin" and os.fspath(comp) in ("/tmp", "/var", "/etc"):
            try:
                if os.path.islink(comp) and os.readlink(comp) == f"private{comp}":
                    continue
            except OSError:
                pass
        if _path_is_link_or_reparse(comp):
            return True
    return False


def _format_slot_preview_note(prof: str, android_slot: str, openwrt_slot: str, bld: dict[str, Any]) -> str:
    """Render approved GUI slot layout and l_agdsp zero-wipe preview independently from operations."""
    if prof == "1-android-ufi":
        slot_note = f"仅对活动原厂安卓 _{android_slot} 槽执行 Root / UFI-TOOLS 写入（不触碰对面 _{openwrt_slot} 槽）"
    elif prof == "3-dual-full":
        slot_note = (
            f"一阶段 BROM 将 OpenWrt 写入对面 _{openwrt_slot} 槽（原厂安卓 _{android_slot} 槽暂不改） -> "
            f"二阶段待 OpenWrt 启动校验通过后再对安卓 _{android_slot} 槽写入 Root"
        )
    else:
        slot_note = f"原厂安卓 _{android_slot} 槽保持原样不改 -> OpenWrt 写入对面 _{openwrt_slot} 槽"
    has_agdsp_op = prof != "1-android-ufi" and any(
        isinstance(o, dict) and o.get("partition") == f"l_agdsp_{openwrt_slot}"
        for o in (bld.get("operations") or [])
    )
    if prof != "1-android-ufi" and openwrt_slot == "a":
        slot_note += "\n• ℹ️ 检测到本机 OTA 后安卓位于 _b 槽：已启用对称 B→A 映射、重打包 initramfs（已在 B28 实机冷启验证通过）；请仍妥善保存原厂备份。"
    if has_agdsp_op:
        slot_note += f"\n• ℹ️ 检测到原厂对面槽 l_agdsp_{openwrt_slot} 非空（常见于多次 OTA）：本次将自动全零清空以防 UEFI 预启安卓音频 DSP 卡死。"
    return slot_note


def _format_super_slot_note(super_slots: dict[str, Any] | None, android_slot: str) -> str:
    """Render super (liblp) dynamic-partition slot readiness for the dry-run preview (empty when unknown)."""
    if not isinstance(super_slots, dict) or not super_slots.get("present"):
        return ""
    if not super_slots.get("lp_parsed"):
        return "\n• ⛔ super 动态分区：备份中的 super 未能解析为 liblp 元数据，无法确认安卓槽可启动，已禁止构建或刷写。"
    slots = super_slots.get("slots") or {}
    parts: list[str] = []
    for s in ("a", "b"):
        meta = slots.get(s) or {}
        sys_mb = round(int(meta.get("system_bytes") or 0) / (1024 * 1024), 1)
        ven_mb = round(int(meta.get("vendor_bytes") or 0) / (1024 * 1024), 1)
        parts.append(f"_{s} system {sys_mb} MiB / vendor {ven_mb} MiB（{'可启动' if meta.get('bootable') else '空槽'}）")
    target_ok = bool((slots.get(android_slot) or {}).get("bootable"))
    verdict = (
        f"✅ 目标安卓 _{android_slot} 槽数据完整"
        if target_ok
        else f"⛔ 目标安卓 _{android_slot} 槽为空（0 字节），已拒绝刷入以防开机无限重启（疯狂跳 USB）"
    )
    return f"\n• super 动态分区：{'；'.join(parts)} -> {verdict}"


# Tab ④ fault repair center: (scenario key, user-facing symptom label). Order = display order.
FAULT_SCENARIOS: tuple[tuple[str, str], ...] = (
    ("usb_bootloop", "1. 疯狂跳 USB 连接 / 无限重启进不去系统（启动槽位急救 · 不重刷数据）"),
    ("usb_net", "2. 安卓 USB 网卡开关 / 电脑断网 / 打不开 192.168.77.1"),
    ("brom_driver", "3. BROM 等不到设备 / 设备管理器显示串口或感叹号（展锐 WinUSB 驱动修复）"),
    ("interrupted_lock", "4. 刷到一半断电或断线 / 提示“存在未完成写入锁”（中断核查与安全解锁）"),
    ("controlled_rollback", "5. 保留了原厂备份，做最严格校验回退（受控切回原厂安卓）"),
    ("health_probe", "6. 能进系统但不确定哪项异常（一键只读体检 + 导出脱敏诊断报告）"),
)

_RESCUE_OS_LABELS: dict[str, str] = {
    "openwrt": "OpenWrt",
    "android": "原厂安卓",
    "android_empty_super": "安卓（super 空槽）",
    "empty_or_unbootable": "空槽/不可启动",
}


def _rescue_target_choices(preview: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Turn a `rescue-slot` preview into GUI radio choices; unbootable slots are present but never selectable."""
    if not isinstance(preview, dict):
        return []
    choices: list[dict[str, Any]] = []
    for t in preview.get("targets") or []:
        if not isinstance(t, dict) or t.get("slot") not in ("a", "b") or len(str(t.get("bcab_sha256") or "")) != 64:
            continue
        choices.append(
            {
                "key": f"{t['slot']}:{t.get('mode')}:{str(t['bcab_sha256'])[:12]}",
                "label": str(t.get("label_zh") or f"槽位 _{t['slot']} · {_RESCUE_OS_LABELS.get(str(t.get('os')), t.get('os'))}（有效）"),
                "enabled": True,
                "recommended": bool(t.get("recommended")),
                "target": t,
            }
        )
    for u in preview.get("unbootable_slots") or []:
        if not isinstance(u, dict) or u.get("slot") not in ("a", "b"):
            continue
        choices.append(
            {
                "key": f"blocked:{u['slot']}",
                "label": f"槽位 _{u['slot']} · {_RESCUE_OS_LABELS.get(str(u.get('os')), u.get('os'))}（不可启动，已禁止选择）",
                "enabled": False,
                "recommended": False,
                "reason": str(u.get("reason") or ""),
                "target": None,
            }
        )
    return choices


def _format_rescue_slot_status(preview: dict[str, Any] | None) -> str:
    """Human-readable per-slot verdict for the read-only rescue preview."""
    if not isinstance(preview, dict):
        return "尚未检测：请先点击「① 只读检测当前槽位（不改数据）」。"
    slots = preview.get("slots") or {}
    misc = preview.get("misc") or {}
    if misc.get("bcab_valid"):
        cur = f"当前启动控制块指向 {misc.get('active_suffix') or '?'}"
    else:
        cur = "当前启动控制块已损坏（CRC/魔数无效），修复会写入全新的有效控制块"
    lines = [cur]
    if preview.get("reset_blocked"):
        lines.append("发现未完成的写入，未发送重启指令。请勿切换到未补写完整的系统。")
    for s in ("a", "b"):
        info = slots.get(s) or {}
        mark = "✅" if info.get("bootable") else "⛔"
        os_lbl = _RESCUE_OS_LABELS.get(str(info.get("os")), str(info.get("os")))
        lines.append(f"{mark} 槽位 _{s}：{os_lbl} —— {info.get('reason') or ''}")
    if not (preview.get("targets") or []):
        if any(str((slots.get(s) or {}).get("detected_role")).endswith("_write_unfinished") for s in ("a", "b")):
            lines.append("⛔ 没有任何可安全切入的槽位，已禁止修复；请先用原来的方案重新刷一次，把没写完的系统补写完整。")
        else:
            lines.append("⛔ 没有任何可安全切入的槽位，已禁止修复；请导出脱敏诊断报告求助。")
    return "\n".join(lines)


def _format_reconcile_summary(report: dict[str, Any] | None) -> str:
    if not isinstance(report, dict):
        return "尚未核查：请先点击「① 只读核查中断锁与写入状态」。"
    verdict = {
        "clean": "✅ 状态干净",
        "safe_to_clear": "🟡 可安全解锁",
        "partial_write_detected": "⛔ 检测到部分写入",
    }.get(str(report.get("status")), str(report.get("status")))
    if report.get("status") == "clean" and report.get("unfinished_partitions"):
        verdict = "🟡 有系统还没有补写完整"
    sha = str(report.get("report_sha256") or "")
    return f"{verdict}：{report.get('summary_zh') or ''}\n建议：{report.get('recommended_action') or ''}\n核查摘要：{sha[:16]}..."


def _unfinished_write(path: Path) -> bool:
    """The worker's record says that a write was sent and never completed. A damaged record counts as one."""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        return state.get("device_mutated") is True and not str(state.get("status")).endswith(("_VERIFIED", "_UNCONFIRMED"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError, AttributeError):
        return True


def _earlier_unfinished_attempt(intent_path: Path, state_path: Path) -> dict[Path, tuple[bytes, float]] | None:
    """The lock an earlier attempt left behind, with the record that belongs to it. None when there is no lock."""
    if not intent_path.is_file():
        return None
    return {p: (p.read_bytes(), p.stat().st_mtime) for p in (intent_path, state_path) if p.is_file()}


def _file_version(path: Path) -> tuple[bytes, int] | None:
    """Tells later whether a record was written again, without comparing it to a clock that may have been set back."""
    try:
        return path.read_bytes(), path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


class _WorkerNotStarted(RuntimeError):
    """The worker process could not be created, so nothing was sent to the device."""


def _write_lock_file_path(run_dir: Path) -> Path:
    """Derive a cross-process OS lock file OUTSIDE ``run_dir`` (never reusing ``.workspace.lock``)."""
    raw = Path(os.path.abspath(os.fspath(run_dir)))
    parent = raw.parent
    if parent != raw:
        parent.mkdir(parents=True, exist_ok=True)
    resolved = Path(os.path.realpath(os.fspath(raw)))
    key = os.path.normcase(os.fspath(resolved))
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    lock_parent = resolved.parent if resolved.parent != resolved else Path(tempfile.gettempdir())
    return lock_parent / f".f50pro-write-{digest}.lock"


class _WriteLock:
    """``active_write_intent.json`` of one write operation, backed by an OS file lock outside ``run_dir``."""

    def __init__(self, run_dir: Path, *, state: str, report: str, **details: Any) -> None:
        self._lock_fh: Any = None
        self._lock_path = _write_lock_file_path(run_dir)
        self._acquire_os_lock()
        try:
            run_dir.mkdir(parents=True, exist_ok=True)
            self.path = run_dir / "active_write_intent.json"
            self.state_path = run_dir / state
            self.report_path = run_dir / report
            if self.report_path.is_file():  # left by an earlier attempt
                try:
                    self.report_path.replace(self.report_path.with_suffix(".prev.json"))
                except OSError:
                    self.report_path.unlink(missing_ok=True)
            self._previous = _earlier_unfinished_attempt(self.path, self.state_path)
            records = (self.state_path, run_dir / "android_stage_state.json", run_dir / "openwrt_boot_flag_state.json")
            self._before = {p: _file_version(p) for p in records}
            attempt_id = datetime.datetime.now().strftime("%Y%m%d%H%M%S") + "-" + _secrets.token_hex(4)
            # write_recorded_first: see settle_failure. The locks of v1.4.0 could not promise that.
            self._record = {"attempt_id": attempt_id, **details, "started_epoch": time.time(), "write_recorded_first": True}
            self._write("in_progress")
        except BaseException:
            self._release_os_lock()
            raise

    def _acquire_os_lock(self) -> None:
        if _path_is_link_or_reparse(self._lock_path):
            raise OSError(f"Refusing symlink/reparse write lock file: {self._lock_path}")
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(os.fspath(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        fh = os.fdopen(fd, "r+b")
        try:
            fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            raise RuntimeError(
                f"另一个写入操作正在占用工作目录写锁，请等待其结束后再试：{self._lock_path}"
            ) from exc
        self._lock_fh = fh

    def _release_os_lock(self) -> None:
        fh = self._lock_fh
        if fh is None:
            return
        self._lock_fh = None
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                fh.close()
            except OSError:
                pass

    def close(self) -> None:
        """Release the OS lock handle without deleting the JSON intent record."""
        self._release_os_lock()

    def __del__(self) -> None:
        try:
            self._release_os_lock()
        except Exception:
            pass

    def _tmp_path(self, target: Path) -> Path:
        return target.with_name(f"{target.stem}.{self._record['attempt_id']}.tmp")

    def _owns_intent_file(self) -> bool:
        try:
            intent = json.loads(self.path.read_bytes())
        except (OSError, ValueError):
            return False
        return isinstance(intent, dict) and intent.get("attempt_id") == self._record["attempt_id"]

    def _write(self, state: str, **details: Any) -> None:
        # Replaced in one step: a full disk must not leave an empty file where an earlier lock was.
        tmp = self._tmp_path(self.path)
        try:
            tmp.write_text(json.dumps({**self._record, "state": state, **details}, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def failure_report(self) -> dict[str, Any] | None:
        try:
            report = json.loads(self.report_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            report = None
        if not isinstance(report, dict):
            report = None
        if self.state_path.name == "flash_state.json":
            # The Android stage and the OpenWrt boot flag have their own journals after BROM success.
            for name in ("android_stage_state.json", "openwrt_boot_flag_state.json"):
                path = self.state_path.with_name(name)
                if _unfinished_write(path):
                    return {**(report or {}), "slot_switched": None, "device_mutated": True}
            if report is None and _unfinished_write(self.state_path):
                return {"slot_switched": None, "device_mutated": True}
        return report

    def release(self) -> None:
        try:
            if self._owns_intent_file():
                self.path.unlink(missing_ok=True)
        finally:
            self._release_os_lock()

    def settle_failure(self, **details: Any) -> bool:
        """After a failed operation the lock stays, unless this attempt left no unfinished write on the device.

        The worker puts ``device_mutated: true`` on disk before its first write, so no record from this attempt means it
        stopped earlier (preflight, plan check). A write that was completed and read back needs no lock either. What an
        earlier attempt left behind goes back: this one did not repair it. Returns True when no lock is left.
        """

        try:
            if not self._owns_intent_file():
                return False
            return self._settle_records(**details)
        except (OSError, ValueError, AttributeError):
            # The device may have changed. Missing media or an unreadable record cannot prove otherwise.
            return False
        finally:
            self._release_os_lock()

    def _settle_records(self, **details: Any) -> bool:
        current = {p: _file_version(p) for p in self._before}
        if any(old is not None and current[p] is None for p, old in self._before.items()):
            return False
        touched = current != self._before
        # An unfinished write counts whoever left it: it is unresolved either way.
        unfinished = any(_unfinished_write(p) for p in self._before)
        written: list[str] = []  # what this attempt completed before it failed at a later step
        for path, old in self._before.items():
            if not unfinished and _file_version(path) not in (None, old):
                rec = json.loads(path.read_text(encoding="utf-8"))
                written += [str(rec.get("status"))] if rec.get("device_mutated") is not False else []
        wrote_nothing = not unfinished and not written
        if self._previous is not None and (wrote_nothing or not touched):
            # Both files: next to the old lock, this attempt's "nothing written" would pass for evidence about the old one.
            if self.state_path not in self._previous:
                self.state_path.unlink(missing_ok=True)
            for path in (self.state_path, self.path):  # restore the old intent only after its state
                if path in self._previous:
                    data, mtime = self._previous[path]
                    tmp = self._tmp_path(path)
                    try:
                        tmp.write_bytes(data)
                        os.utime(tmp, (mtime, mtime))
                        os.replace(tmp, path)
                    except BaseException:
                        try:
                            tmp.unlink(missing_ok=True)
                        except OSError:
                            pass
                        raise
            return False
        if not unfinished and all(status.endswith(("_VERIFIED", "_UNCONFIRMED")) for status in written):
            self.release()  # nothing is half written: the next attempt may go on from there
            return True
        self._write("failed_reconcile_required", **details)
        return False


def _partitions_already_written(session_dir: Path, plan_sha256: str) -> bool:
    """This very plan was written and read back; what is left is the set-up over the network (and the Android slot)."""
    run = session_dir / "build" / "flash-run"
    try:
        # flash_state.json is written first. The power may have gone before the other one; the worker restores it.
        for path in (run / "flash_state.json", *([run / "flash_result.json"] if (run / "flash_result.json").exists() else [])):
            rec = json.loads(path.read_text(encoding="utf-8"))
            if rec["status"] != "FLASH_AND_READBACK_VERIFIED" or rec["plan_sha256"] != plan_sha256:
                return False
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return True


def _saved_credentials(session_dir: Path) -> tuple[list[str], list[str]]:
    """Passwords and Wi-Fi names the kit generated or used for this device, so that no log or report shows them."""
    secrets: list[str] = []
    names: list[str] = []
    for name in ("openwrt-credentials.json", "openwrt-credentials.pending.json", "android-ttyd-credentials.json"):
        try:
            rec = json.loads((session_dir / "build" / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict):
            secrets += [str(rec[k]) for k in ("password", "wifi_password") if rec.get(k)]
            names += [str(rec["wifi_ssid"])] if rec.get("wifi_ssid") else []
    return secrets, names


def _abort_walk_error(exc: OSError) -> None:
    raise exc


def _has_reparse_in_subtree(root: Path) -> bool:
    if _path_is_link_or_reparse(root):
        return True
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_abort_walk_error):
            dp = Path(dirpath)
            for nm in list(dirnames) + list(filenames):
                if _path_is_link_or_reparse(dp / nm):
                    return True
    except OSError:
        return True
    return False


def _known_program_data_dir() -> Path:
    if sys.platform == "win32":
        try:
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            ole32 = ctypes.WinDLL("ole32", use_last_error=True)
            folder_id = uuid.UUID("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}").bytes_le
            shell32.SHGetKnownFolderPath.argtypes = [
                ctypes.c_char_p,
                wintypes.DWORD,
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.LPWSTR),
            ]
            shell32.SHGetKnownFolderPath.restype = ctypes.c_long
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            ole32.CoTaskMemFree.restype = None
            ptr = wintypes.LPWSTR()
            hr = shell32.SHGetKnownFolderPath(folder_id, 0, None, ctypes.byref(ptr))
            if hr == 0 and ptr.value:
                try:
                    return Path(ptr.value)
                finally:
                    ole32.CoTaskMemFree(ptr)
        except Exception:
            pass
        sys_drive = os.environ.get("SystemDrive") or "C:"
        return Path(f"{sys_drive}\\ProgramData")
    return Path("/var/lib")


def _verify_windows_admin_acl(path: Path, *, require_protected: bool = False) -> bool:
    if sys.platform != "win32" or _has_reparse_in_ancestry(path):
        return False
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _ACL_SIZE_INFO(ctypes.Structure):
            _fields_ = [
                ("AceCount", wintypes.DWORD),
                ("AclBytesInUse", wintypes.DWORD),
                ("AclBytesFree", wintypes.DWORD),
            ]

        class _ACE_HEADER(ctypes.Structure):
            _fields_ = [
                ("AceType", ctypes.c_ubyte),
                ("AceFlags", ctypes.c_ubyte),
                ("AceSize", wintypes.WORD),
            ]

        class _ACCESS_ALLOWED_ACE(ctypes.Structure):
            _fields_ = [
                ("Header", _ACE_HEADER),
                ("Mask", wintypes.DWORD),
                ("SidStart", wintypes.DWORD),
            ]

        advapi32.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorControl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.WORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
        advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
        advapi32.GetAclInformation.restype = wintypes.BOOL
        advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        advapi32.GetAce.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        def _sid_str(psid: int) -> str:
            out_ptr = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(out_ptr)):
                return ""
            try:
                return str(out_ptr.value or "")
            finally:
                kernel32.LocalFree(out_ptr)

        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        rc = advapi32.GetNamedSecurityInfoW(
            str(path), 1, 0x00000005, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd)
        )
        try:
            if rc != 0 or not owner.value or not dacl.value or not sd.value:
                return False
            if require_protected:
                ctrl = wintypes.WORD()
                rev = wintypes.DWORD()
                if not advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(ctrl), ctypes.byref(rev)):
                    return False
                if (ctrl.value & 0x1000) != 0x1000:  # SE_DACL_PROTECTED
                    return False
            if _sid_str(owner.value) not in _SAFE_ADMIN_SIDS:
                return False
            info = _ACL_SIZE_INFO()
            if not advapi32.GetAclInformation(dacl.value, ctypes.byref(info), ctypes.sizeof(info), 2):
                return False
            if info.AceCount < 1:
                return False
            for idx in range(info.AceCount):
                p_ace = ctypes.c_void_p()
                if not advapi32.GetAce(dacl.value, idx, ctypes.byref(p_ace)):
                    return False
                hdr = _ACE_HEADER.from_address(p_ace.value)
                if hdr.AceType != 0:
                    return False
                sid_ptr = p_ace.value + _ACCESS_ALLOWED_ACE.SidStart.offset
                if _sid_str(sid_ptr) not in _SAFE_ADMIN_SIDS:
                    return False
            return True
        finally:
            if sd.value:
                kernel32.LocalFree(sd)
    except Exception:
        return False


_DEFAULT_VERIFY_WINDOWS_ADMIN_ACL = _verify_windows_admin_acl


def _verify_windows_admin_root_acl(path: Path) -> bool:
    """Verify the trust root ACL, enforcing SE_DACL_PROTECTED on the root directory only."""
    fn = _verify_windows_admin_acl
    if fn is _DEFAULT_VERIFY_WINDOWS_ADMIN_ACL:
        return fn(path, require_protected=True)
    return bool(fn(path))


def _create_windows_admin_dir_atomic(path: Path, *, sddl: str | None = None) -> str:
    """Atomically create a directory with an initial protected SDDL via Win32 CreateDirectoryW."""
    if sys.platform != "win32" or _has_reparse_in_ancestry(path):
        return "failed"
    try:
        class _SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
        kernel32.CreateDirectoryW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        sd = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl or _ADMIN_ROOT_SDDL, 1, ctypes.byref(sd), None
        ):
            return "failed"
        try:
            sa = _SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
            sa.lpSecurityDescriptor = sd.value
            sa.bInheritHandle = False
            ctypes.set_last_error(0)
            if kernel32.CreateDirectoryW(str(path), ctypes.byref(sa)):
                return "created"
            if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
                return "exists"
            return "failed"
        finally:
            if sd.value:
                kernel32.LocalFree(sd)
    except Exception:
        return "failed"


def default_workspace_dir() -> Path:
    """User-facing workspace for backups & logs (beside exe when frozen, or %LOCALAPPDATA% outside Git repo in source mode)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "workspace"
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "F50Pro-Flasher"
    return Path.home() / ".f50pro-flasher"


def _windows_system_exe(rel_exe: str) -> str | None:
    """Resolve a Windows system helper strictly under kernel32!GetSystemDirectoryW (never bare PATH names)."""
    if sys.platform != "win32":
        return None
    raw = str(rel_exe or "").strip()
    if not raw or "\x00" in raw or any(ord(c) < 32 for c in raw):
        return None
    if raw.startswith(("/", "\\")) or (len(raw) >= 2 and raw[1] == ":"):
        return None
    parts = [p for p in raw.replace("/", "\\").split("\\") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
        kernel32.GetSystemDirectoryW.restype = wintypes.UINT
        cap = 260
        while True:
            buf = ctypes.create_unicode_buffer(cap)
            n = kernel32.GetSystemDirectoryW(buf, cap)
            if n == 0:
                return None
            if n < cap:
                sys_dir = Path(buf.value)
                break
            cap = int(n) + 1
        if not sys_dir.is_absolute() or _path_is_link_or_reparse(sys_dir) or not sys_dir.is_dir():
            return None
        cur = sys_dir
        for part in parts[:-1]:
            cur = cur / part
            if _path_is_link_or_reparse(cur) or not cur.is_dir():
                return None
        cand = cur / parts[-1]
        if _path_is_link_or_reparse(cand) or not cand.is_file():
            return None
        return str(cand)
    except Exception:
        return None


def _apply_windows_admin_root_sddl(path: Path) -> bool:
    """Atomically set owner=Administrators and protected SYSTEM+Administrators DACL via Win32 SDDL."""
    if sys.platform != "win32" or _has_reparse_in_ancestry(path):
        return False
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorOwner.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        sd = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            _ADMIN_ROOT_SDDL, 1, ctypes.byref(sd), None
        ):
            return False
        try:
            owner = ctypes.c_void_p()
            owner_def = wintypes.BOOL()
            dacl_pres = wintypes.BOOL()
            dacl = ctypes.c_void_p()
            dacl_def = wintypes.BOOL()
            if not advapi32.GetSecurityDescriptorOwner(sd, ctypes.byref(owner), ctypes.byref(owner_def)):
                return False
            if not advapi32.GetSecurityDescriptorDacl(sd, ctypes.byref(dacl_pres), ctypes.byref(dacl), ctypes.byref(dacl_def)):
                return False
            if not dacl_pres.value or not owner.value or not dacl.value:
                return False
            sec_info = 0x00000001 | 0x00000004 | 0x80000000
            rc = advapi32.SetNamedSecurityInfoW(str(path), 1, sec_info, owner.value, None, dacl.value, None)
            if rc != 0:
                icacls_exe = _windows_system_exe("icacls.exe")
                if icacls_exe is None:
                    return False
                subprocess.run(
                    [icacls_exe, str(path), "/setowner", "*S-1-5-32-544"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10.0,
                    **_no_window_kwargs(),
                )
                rc = advapi32.SetNamedSecurityInfoW(str(path), 1, sec_info, owner.value, None, dacl.value, None)
            return rc == 0
        finally:
            if sd.value:
                kernel32.LocalFree(sd)
    except Exception:
        return False


def _harden_admin_dir_acl(path: Path) -> bool:
    """Atomically create a protected root, or verify an existing trusted tree without taking ownership."""
    if sys.platform != "win32" or not is_windows_admin():
        return True
    try:
        if _has_reparse_in_ancestry(path):
            return False
        status = _create_windows_admin_dir_atomic(path)
        if status == "failed":
            return False
        if status == "exists":
            if not path.is_dir() or not _verify_windows_admin_root_acl(path):
                return False
        elif not _verify_windows_admin_root_acl(path):
            if not _apply_windows_admin_root_sddl(path):
                return False
        if _has_reparse_in_ancestry(path) or _has_reparse_in_subtree(path):
            return False
        if not path.is_dir() or not _verify_windows_admin_root_acl(path):
            return False
        try:
            for dirpath, dirnames, filenames in os.walk(path, followlinks=False, onerror=_abort_walk_error):
                dp = Path(dirpath)
                for nm in list(dirnames) + list(filenames):
                    node = dp / nm
                    if _path_is_link_or_reparse(node) or not _verify_windows_admin_acl(node):
                        return False
        except OSError:
            return False
        return True
    except Exception:
        return False


def default_trusted_runtime_dir() -> Path:
    """Protected directory for elevated executable tools & verified updated kits (fail-closed ACL check on Windows)."""
    if getattr(sys, "frozen", False) and sys.platform == "win32" and is_windows_admin():
        root = _known_program_data_dir() / "F50Pro-Flasher"
        for attempt in range(3):
            if attempt:  # files come and go: the session record of a window that is closing, a virus scanner
                time.sleep(1)
            if _harden_admin_dir_acl(root):
                return root
        raise RuntimeError(f"Failed hardening Administrator-only ACL on protected runtime directory: {root}")
    return default_workspace_dir()


def default_trusted_kit_store_dir() -> Path:
    env_override = os.environ.get("F50PRO_KIT_STORE_DIR", "").strip()
    if env_override and not getattr(sys, "frozen", False):
        return Path(env_override).resolve()
    return default_trusted_runtime_dir() / "trusted-kits"


def default_trusted_tools_dir() -> Path:
    return default_trusted_runtime_dir() / "runtime-tools"


def bundled_kit_root() -> Path:
    """Return immutable bundled offline fallback kit root (never falls back to active mutable patch code)."""
    if getattr(sys, "frozen", False):
        mem_root = getattr(sys, "_f50_verified_bundled_root", None)
        if mem_root is not None:
            return Path(os.path.normpath(os.path.abspath(os.fspath(mem_root))))
    return _BUNDLE_ROOT


def _ensure_worker_streams() -> None:
    """Guarantee usable UTF-8 stdin/stdout/stderr even when launched from a PyInstaller `--windowed` executable."""
    if sys.stdin is not None and hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if sys.stdout is None:
        sys.stdout = io.TextIOWrapper(open(os.devnull, "wb"), encoding="utf-8", errors="replace")
    elif hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass
    if sys.stderr is None:
        sys.stderr = io.TextIOWrapper(open(os.devnull, "wb"), encoding="utf-8", errors="replace")
    elif hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass


def _load_gui_prefs(workspace_dir: Path) -> dict[str, Any]:
    """Load non-secret UI preferences (update check toggle & download mirror)."""
    cfg_p = workspace_dir / "gui-settings.json"
    if not cfg_p.is_file():
        return {}
    try:
        raw = json.loads(cfg_p.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def _save_gui_prefs(workspace_dir: Path, data: dict[str, Any]) -> None:
    cfg_p = workspace_dir / "gui-settings.json"
    try:
        cfg_p.parent.mkdir(parents=True, exist_ok=True)
        cfg_p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except Exception:
        pass


def _matches_parent_session_pin(trusted_store: Path, *, req_root: Path, src_sha256: str) -> bool:
    try:
        ppid = os.getppid()
    except Exception:
        return False
    p = trusted_store / ".active_sessions" / f"{ppid}.json"
    if _path_is_link_or_reparse(p) or not p.is_file():
        return False
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(rec, dict):
            return False
        pid_val = rec.get("pid")
        return (
            type(pid_val) is int
            and pid_val == ppid
            and Path(str(rec.get("kit_root") or "")).resolve() == req_root.resolve()
            and str(rec.get("src_sha256") or "").strip().lower() == src_sha256.lower()
        )
    except (OSError, ValueError, TypeError, OverflowError):
        return False


def _resolve_allowed_worker_kit_meta(kit_root: Path) -> dict[str, str] | None:
    """Resolve and verify worker kit root; return {'tag', 'src_sha256', 'kind'} or None if untrusted."""
    if os.environ.get("F50PRO_KIT_STORE_DISABLED") == "1":
        return None
    upd = _verifier_upd()
    if getattr(sys, "frozen", False):
        mem_root = getattr(sys, "_f50_verified_bundled_root", None)
        if mem_root is not None:
            mem_root_p = Path(os.path.normpath(os.path.abspath(os.fspath(mem_root))))
            arg_norm_p = Path(os.path.normpath(os.path.abspath(os.fspath(kit_root))))
            arg_norm = os.path.normcase(str(arg_norm_p))
            if arg_norm == os.path.normcase(str(mem_root_p)):
                if _path_is_link_or_reparse(kit_root) or _has_reparse_in_ancestry(arg_norm_p):
                    return None
                try:
                    default_trusted_kit_store_dir()
                except Exception:
                    return None
                return {"tag": upd.resolve_kit_version(mem_root_p), "src_sha256": "", "kind": "bundled"}
    resolved = kit_root.resolve()
    bundled_resolved = bundled_kit_root().resolve()
    bundled_ver = upd.resolve_kit_version(bundled_kit_root())
    if resolved == bundled_resolved:
        if _path_is_link_or_reparse(kit_root) or _has_reparse_in_ancestry(Path(os.path.normpath(os.path.abspath(os.fspath(kit_root))))):
            return None
        if getattr(sys, "frozen", False):
            try:
                default_trusted_kit_store_dir()
            except Exception:
                return None
        return {"tag": bundled_ver, "src_sha256": "", "kind": "bundled"}
    pm = _verifier_pm()
    # Keyless builds NEVER execute worker scripts from mutable patch store caches.
    if pm.resolve_patch_signing_pubkey(None) is None:
        return None
    env_active = os.environ.get("F50PRO_ACTIVE_PATCH_ROOT", "").strip()
    env_sha = os.environ.get("F50PRO_ACTIVE_PATCH_SHA256", "").strip().lower()
    if env_active and resolved != Path(env_active).resolve():
        return None
    try:
        trusted_store = default_trusted_kit_store_dir().resolve()
    except Exception:
        return None
    if _path_is_link_or_reparse(trusted_store):
        return None
    try:
        resolved.relative_to(trusted_store)
    except ValueError:
        return None
    for cand_tag_dir in (resolved, resolved.parent):
        if cand_tag_dir.parent == trusted_store:
            cand_tag = cand_tag_dir.name.split("@", 1)[0]
            active = pm.read_active_patch(trusted_store)
            active_sha = str(active.get("src_sha256") or "").strip().lower() if isinstance(active, dict) else ""
            same_session = bool(
                env_active
                and len(env_sha) == 64
                and _matches_parent_session_pin(trusted_store, req_root=resolved, src_sha256=env_sha)
            )
            if same_session:
                expected_arc_sha = env_sha
                min_tag = bundled_ver
            else:
                expected_cache = pm.patch_generation_key(cand_tag, active_sha)
                if (
                    not active
                    or active.get("tag") != cand_tag
                    or (active.get("cache_dir") or expected_cache) != cand_tag_dir.name
                    or len(active_sha) != 64
                ):
                    return None
                if env_active and (len(env_sha) != 64 or env_sha != active_sha):
                    return None
                expected_arc_sha = active_sha
                min_tag = pm.effective_min_tag(trusted_store, bundled_ver)
            if pm.is_patch_quarantined(trusted_store, cand_tag, src_sha256=expected_arc_sha):
                return None
            verified = upd.verify_cached_kit_tree(
                cand_tag_dir,
                expected_src_sha256=expected_arc_sha,
                min_tag=min_tag,
                require_ed25519=True,
                include_verified_blobs=True,
            )
            if verified is not None and Path(verified["kit_root"]).resolve() == resolved:
                return {
                    "tag": str(verified["tag"]),
                    "src_sha256": str(verified["src_sha256"]).lower(),
                    "kind": "patched",
                    "verified_blobs": verified.get("verified_blobs"),
                }
    return None


def _is_allowed_worker_kit_root(kit_root: Path) -> bool:
    """Allow worker execution ONLY from immutable bundled_kit_root OR the active Ed25519-signed generation+digest pin."""
    return _resolve_allowed_worker_kit_meta(kit_root) is not None


def _snapshot_worker_runtime_assets(kit_root: Path) -> dict[str, bytes]:
    resolved = kit_root.resolve()
    if _path_is_link_or_reparse(resolved):
        raise RuntimeError(f"Refusing symlink/reparse worker root: {resolved}")
    blobs: dict[str, bytes] = {}
    for top in ("gui", "scripts", "assets", "docs"):
        sub = resolved / top
        if not sub.exists():
            continue
        if _path_is_link_or_reparse(sub) or not sub.is_dir():
            raise RuntimeError(f"Refusing symlink/reparse worker asset dir: {sub}")
        for item in sorted(sub.rglob("*")):
            if _path_is_link_or_reparse(item):
                raise RuntimeError(f"Refusing symlink/reparse worker asset: {item}")
            if item.is_file():
                blobs[item.relative_to(resolved).as_posix()] = item.read_bytes()
    return blobs


_OPTIONAL_ADDONS = {
    "Stage 3": ("dae-proxy", "vpn-mesh", "bt-extras", "usb-peripherals", "storage-pro", "hw-lab"),
    "Stage 2": ("task-scheduler", "terminal-qos", "bt-pan", "nfc-writer", "nas-share",
                "net-toolkit", "adguardhome", "frpc", "cloudflared"),
}

_GUI_DISABLED_ADDONS: dict[str, str] = {
    "frpc": "本轮真实 FRP 仅用命令行归档核对（kit.py check-addon-archives），不在 GUI 中勾选",
    "storage-pro": "storage-pro 暂停实机启用/升级/停用/回退，不在 GUI 中勾选",
}


_SIZE_OPTIONS = ("保持当前大小", "4 GiB", "8 GiB", "12 GiB", "16 GiB", "自定义", "恢复为 2 GiB 原厂布局")
_PARTITION_PHRASE = "清空安卓数据"


def _size_choice(profile: str, choice: str, custom: str) -> str:
    if profile != "3-dual-full" or choice == _SIZE_OPTIONS[0]:
        return "keep"
    if choice == _SIZE_OPTIONS[-1]:
        return "stock"
    if choice == "自定义":
        return custom.strip() if re.fullmatch("[2-9]|1[0-9]|2[0-4]", custom.strip()) else ""
    return choice.split()[0] if choice in _SIZE_OPTIONS[1:5] else ""


def _partition_approval(cfg: dict, parsed: dict) -> dict:
    size = cfg.get("openwrt_size", "keep")
    if size == "keep":
        return {}
    plan = parsed.get("repartition") or {}
    if plan.get("size") != size:
        raise ValueError("分区预览与当前选择不符，请重新预览")
    if plan.get("status") == "already_repartitioned" and plan.get("userdata_will_be_erased") is False:
        return plan
    if (plan.get("userdata_will_be_erased") is not True or not plan.get("partition_table")
            or not re.fullmatch("[0-9a-f]{64}", str(plan.get("plan_sha256", "")))):
        raise ValueError("分区预览不完整，不能执行")
    return plan


def _repartition_cli_args(cfg: dict, approved: dict | None = None, *, confirmed: bool = False, resume: bool = False) -> list[str]:
    size = cfg.get("openwrt_size", "keep")
    if approved is not None and size != approved.get("openwrt_size", "keep"):
        raise ValueError("分区选项已变化，请重新预览")
    if size == "keep":
        return []
    if cfg["profile"] != "3-dual-full" or not re.fullmatch("stock|[2-9]|1[0-9]|2[0-4]", size):
        raise ValueError("方案 3 可自定义 2～24 GiB，请输入整数")
    args = ["--openwrt-size", size]
    if approved is not None:
        plan = _partition_approval(cfg, {"repartition": approved.get("partition")})
        if plan.get("userdata_will_be_erased") and not resume:
            if not confirmed:
                raise ValueError("必须单独确认清空安卓数据")
            args += ["--accept-android-reset", "--confirm-android-reset", _PARTITION_PHRASE,
                     "--expected-repartition-plan-sha256", plan["plan_sha256"]]
    return args


def _partition_panel(parent, plan: dict, palette: dict, *, approve: bool, done):
    """One shared table for the read-only preview and separate data-loss confirmation."""
    import tkinter as tk
    from tkinter import ttk

    bg, card = palette["bg"], palette["card"]
    base = ("Microsoft YaHei UI", 10)
    bold = (*base, "bold")
    root = tk.Frame(parent, bg=bg, padx=22, pady=16)
    root.pack(fill="both", expand=True)
    def label(container, text, *, color="text", font=base, **options):
        return tk.Label(container, text=text, fg=palette[color], bg=container.cget("bg"), font=font,
                        anchor="w", justify="left", **options)

    title = "确认清空安卓数据" if approve else "分区预览"
    label(root, title, font=("Microsoft YaHei UI", 15, "bold")).pack(anchor="w")
    capacity = plan["total_usable_mib"]
    rows = plan["partition_table"]
    caption = f"方案 3   ·   可分配空间 {capacity:,} MiB   ·   共 {len(rows)} 个分区"
    label(root, caption, color="muted").pack(anchor="w", pady=(2, 12))
    stats = tk.Frame(root, bg=card, padx=14, pady=8)
    stats.pack(fill="x")
    by_name = {r["partition"]: r for r in rows}
    for i, (key, caption) in enumerate((("fulldumpdb", "OpenWrt"), ("super", "安卓系统"), ("userdata", "安卓剩余空间"))):
        row = by_name[key]
        stats.columnconfigure(i, weight=1, uniform="metrics")
        label(stats, caption, color="muted").grid(row=0, column=i, sticky="w")
        label(stats, f"{row['before_mib']:,} → {row['after_mib']:,} MiB", font=bold).grid(row=1, column=i, sticky="w")
    actions = tk.Frame(root, bg=bg)
    actions.pack(side="bottom", fill="x", pady=(12, 0))
    if approve:
        agree = tk.BooleanVar(master=root, value=False)
        typed = tk.StringVar(master=root)
        confirm = tk.Button(actions, text="确认清空并继续", font=bold, bg=palette["err_fg"], fg=card,
                            disabledforeground=palette["muted"], relief="flat", padx=14, pady=6,
                            state="disabled", command=lambda: done(True) if valid() else None)
        confirm.pack(side="right")
        ttk.Button(actions, text="取消", command=lambda: done(False)).pack(side="right", padx=12)
        checks = tk.Frame(root, bg=bg)
        checks.pack(side="bottom", fill="x", pady=(10, 0))
        tk.Checkbutton(checks, variable=agree, text="我已另行备份，接受安卓恢复出厂", font=base, bg=bg,
                       activebackground=bg, fg=palette["text"]).pack(anchor="w")
        label(checks, "输入“清空安卓数据”以确认").pack(side="left", pady=5)
        ttk.Entry(checks, textvariable=typed, width=23, font=base).pack(side="left", padx=10)
        def valid():
            return agree.get() and typed.get() == _PARTITION_PHRASE
        def enable(*_):
            confirm.configure(state="normal" if valid() else "disabled", bg=palette["err_fg"] if valid() else palette["border"])
        agree.trace_add("write", enable)
        typed.trace_add("write", enable)
        enable()
    else:
        label(actions, "仅预览，尚未写入设备", color="muted").pack(side="left")
        ttk.Button(actions, text="关闭", command=lambda: done(False)).pack(side="right")

    warning = tk.Frame(root, bg=palette["err_bg"], padx=12, pady=8)
    warning.pack(side="bottom", fill="x", pady=(12, 0))
    label(warning, "安卓将恢复出厂，应用和数据全部清空", color="err_fg", font=bold).pack(anchor="w")
    label(warning, "工具备份不包含安卓应用和个人数据。请先另行备份，原 OpenWrt 分区也将重建。",
          color="err_fg", wraplength=640).pack(anchor="w")
    label(root, "分区明细（MiB）", font=bold).pack(anchor="w", pady=(12, 5))
    box = tk.Frame(root, bg=card)
    box.pack(expand=True, fill="both")
    style = ttk.Style(root)
    style.configure("Partition.Treeview", rowheight=29, font=base, background=card, foreground=palette["text"],
                    borderwidth=0, fieldbackground=card)
    style.configure("Partition.Treeview.Heading", font=bold)
    tree = ttk.Treeview(box, columns=("index","name","old","new","change"), show="headings", height=8,
                        style="Partition.Treeview", selectmode="browse")
    scroll = ttk.Scrollbar(box, command=tree.yview)
    tree.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)
    for name, caption, width, anchor in (("index","序号",55,"center"),("name","分区",195,"w"),
                                         ("old","当前",100,"e"),("new","调整后",100,"e"),("change","变化",150,"center")):
        tree.heading(name, text=caption, anchor=anchor)
        tree.column(name, width=width, minwidth=42, anchor=anchor)
    tree.tag_configure("changed", background=palette["info_bg"], foreground=palette["info_fg"], font=bold)
    for row in rows:
        changed = row["before_mib"] != row["after_mib"]
        action = "调整大小并移动" if changed and row["moves"] else "调整大小" if changed else "移动" if row["moves"] else "不变"
        tree.insert("", "end", values=(row["index"],row["partition"],f"{row['before_mib']:,}",
                    f"{row['after_mib']:,}",action), tags=("changed",) if changed else ())
    tree.yview_moveto(max(0, by_name["super"]["index"] - 2) / len(rows))
    return tree


def _partition_dialog(owner, plan, palette, *, approve):
    import tkinter as tk
    dialog = tk.Toplevel(owner)
    dialog.withdraw()
    dialog.title("F50 Pro · 分区调整")
    dialog.transient(owner)
    result = False
    def done(value):
        nonlocal result
        result = value
        dialog.destroy()
    dialog.protocol("WM_DELETE_WINDOW", lambda: done(False))
    dialog.bind("<Escape>", lambda _event: done(False))
    _partition_panel(dialog, plan, palette, approve=approve, done=done)
    w, h = min(840, dialog.winfo_screenwidth()-40), min(790, dialog.winfo_screenheight()-90)
    dialog.geometry(f"{w}x{h}+{(dialog.winfo_screenwidth()-w)//2}+{(dialog.winfo_screenheight()-h)//2}")
    dialog.deiconify()
    dialog.grab_set()
    owner.wait_window(dialog)
    return result


def _android_usb_mode(profile: str, enabled: bool | None = None) -> str | None:
    if profile == "2-dual-stock-openwrt":
        return None
    if enabled is None:
        enabled = profile == "1-android-ufi"
    if not enabled:
        return "charging,adb"
    return "rndis,serial_smd,diag,adb" if profile == "1-android-ufi" else "rndis,adb"


def _android_usb_args(cfg: dict, approved: dict | None = None) -> list[str]:
    mode = cfg["android_usb_mode"]
    if approved is not None and approved.get("android_usb_mode") != mode:
        raise ValueError("安卓 USB 网卡设置已更改，请重新预览")
    return ["--usb-mode", mode] if mode else []


def _addon_args(cfg: dict, approved: dict | None = None) -> list[str]:
    names = cfg.get("addons") or []
    if approved is not None and (approved.get("addons", []) != names
                                 or approved.get("addon_dir", "") != cfg.get("addon_dir", "")):
        raise ValueError("扩展选择已更改，请重新预览")
    if not names:
        return []
    blocked = [name for name in dict.fromkeys(names) if name in _GUI_DISABLED_ADDONS]
    if blocked:
        detail = "；".join(f"{name}（{_GUI_DISABLED_ADDONS[name]}）" for name in blocked)
        raise ValueError(f"GUI 已禁止选择以下扩展，防止旧配置绕过：{detail}")
    if cfg["profile"] not in ("2-dual-stock-openwrt", "3-dual-full") or not cfg.get("addon_dir"):
        raise ValueError("可选扩展需要方案 2 或 3 和本地签名包目录")
    args = ["--addon-dir", cfg["addon_dir"]]
    for name in names:
        args.extend(["--addon", name])
    if approved is not None:
        if not approved.get("addons_sha256"):
            raise ValueError("扩展缺少预览摘要")
        args.extend(["--expected-addons-sha256", approved["addons_sha256"]])
    return args


def _addon_approval(cfg: dict, parsed: dict) -> dict:
    names = cfg.get("addons") or []
    if not names:
        return {}
    preview = parsed.get("optional_addons") or {}
    expected = []
    for name in names:
        if name in ("bt-pan", "bt-extras") and "bluetooth" not in expected:
            expected.append("bluetooth")
        expected.append(name)
    rows = preview.get("packages") or []
    digest = str(preview.get("addons_sha256") or "")
    if ([r["id"] for r in rows] != expected or preview.get("activation_requested") is not False
            or preview.get("install_only") is not True or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)):
        raise ValueError("预览未确认扩展包、依赖或摘要，请核对工具版本")
    note = "仅导入商店，不启用或注册菜单。运行时兼容性待核验。\n" + "、".join(expected) + "\n"
    for row in rows:
        if row.get("requirements"):
            note += f"{row['id']} {row['version']} {row['requirements']}\n"
        if not row["legacy_store_supported"]:
            note += f"{row['id']} 超过旧商店解包上限\n"
    if any(row["stage"] == 3 for row in rows):
        note += "Stage 3 候选包要求已匹配的 268 模块内核。不会换内核。\n"
    elif "bluetooth" in expected:
        note += "蓝牙需要 256 或 268 模块。不会换内核。\n"
    return dict(addons=names, addon_dir=cfg["addon_dir"], addons_sha256=digest, addon_note=note)


_WORKER_KIT_SCRIPT_MODULES = frozenset(
    {
        "brom_backup",
        "build_images",
        "common",
        "fetch_assets",
        "flash_images",
        "host_network",
        "inspect_backup",
        "optional_addons",
        "kit",
        "android_usb",
        "provision_android",
        "provision_openwrt",
        "rescue_tools",
        "repartition_tools",
        "verify_e2e",
    }
)


def _worker_bare_script_names(blobs: dict[str, bytes] | None) -> set[str]:
    names = set(_WORKER_KIT_SCRIPT_MODULES)
    if isinstance(blobs, dict):
        for rel_k in blobs:
            if rel_k.startswith("scripts/") and rel_k.endswith(".py"):
                stem = rel_k[len("scripts/") : -3]
                if stem and "/" not in stem and stem != "__init__":
                    names.add(stem)
    return names


class _WorkerVerifiedMemoryLoader(importlib.abc.Loader):
    def __init__(self, source_bytes: bytes, origin: str, *, is_package: bool = False) -> None:
        self._source_bytes = source_bytes
        self._origin = origin
        self._is_package = is_package

    def create_module(self, spec: Any) -> Any:
        return None

    def exec_module(self, module: Any) -> None:
        module.__file__ = self._origin
        if self._is_package:
            module.__path__ = [str(Path(self._origin).parent)]
        code_obj = compile(self._source_bytes, self._origin, "exec")
        exec(code_obj, module.__dict__)


class _WorkerVerifiedMemoryFinder(importlib.abc.MetaPathFinder):
    _f50_verified_mem_finder = True

    def __init__(self, kit_root: Path, blobs: dict[str, bytes], *, allow_scripts_bare: bool = True) -> None:
        self._root = Path(os.path.normpath(os.path.abspath(os.fspath(kit_root))))
        self._blobs = blobs
        self._allow_scripts_bare = allow_scripts_bare
        self._has_gui_blobs = any(k.startswith("gui/") for k in blobs)
        self._strict_gui = bool(self._has_gui_blobs or getattr(sys, "frozen", False))

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
        del path, target
        if fullname == "gui" or fullname.startswith("gui."):
            if not self._strict_gui:
                return None
            rel_base = fullname.replace(".", "/")
            pkg_rel = f"{rel_base}/__init__.py"
            mod_rel = f"{rel_base}.py"
            if pkg_rel in self._blobs:
                origin = str(self._root / pkg_rel)
                spec = importlib.machinery.ModuleSpec(
                    fullname,
                    _WorkerVerifiedMemoryLoader(self._blobs[pkg_rel], origin, is_package=True),
                    origin=origin,
                    is_package=True,
                )
                spec.submodule_search_locations = [str(Path(origin).parent)]
                return spec
            if mod_rel in self._blobs:
                origin = str(self._root / mod_rel)
                return importlib.machinery.ModuleSpec(
                    fullname,
                    _WorkerVerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
                    origin=origin,
                )
            if fullname == "gui" and self._has_gui_blobs:
                spec = importlib.machinery.ModuleSpec(fullname, loader=None, is_package=True)
                spec.submodule_search_locations = [str(self._root / "gui")]
                return spec
            raise ModuleNotFoundError(f"Unverified gui module blocked: {fullname}")

        if fullname == "scripts":
            pkg_rel = "scripts/__init__.py"
            if pkg_rel in self._blobs:
                origin = str(self._root / pkg_rel)
                spec = importlib.machinery.ModuleSpec(
                    fullname,
                    _WorkerVerifiedMemoryLoader(self._blobs[pkg_rel], origin, is_package=True),
                    origin=origin,
                    is_package=True,
                )
                spec.submodule_search_locations = [str(self._root / "scripts")]
                return spec
            spec = importlib.machinery.ModuleSpec(fullname, loader=None, is_package=True)
            spec.submodule_search_locations = [str(self._root / "scripts")]
            return spec

        if fullname.startswith("scripts."):
            mod_rel = fullname.replace(".", "/") + ".py"
            if mod_rel in self._blobs:
                origin = str(self._root / mod_rel)
                return importlib.machinery.ModuleSpec(
                    fullname,
                    _WorkerVerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
                    origin=origin,
                )
            raise ModuleNotFoundError(f"Unverified scripts module blocked: {fullname}")

        if "." not in fullname:
            if self._allow_scripts_bare:
                mod_rel = f"scripts/{fullname}.py"
                if mod_rel in self._blobs:
                    origin = str(self._root / mod_rel)
                    return importlib.machinery.ModuleSpec(
                        fullname,
                        _WorkerVerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
                        origin=origin,
                    )
                if fullname in _WORKER_KIT_SCRIPT_MODULES:
                    raise ModuleNotFoundError(f"Unverified scripts module blocked: {fullname}")
            elif fullname in _WORKER_KIT_SCRIPT_MODULES:
                raise ModuleNotFoundError(f"Bare script module blocked while allow_scripts_bare=False: {fullname}")
        return None


def _install_worker_memory_finder(
    kit_root: Path,
    blobs: dict[str, bytes],
    *,
    allow_scripts_bare: bool = True,
) -> None:
    sys.meta_path[:] = [f for f in sys.meta_path if not getattr(f, "_f50_verified_mem_finder", False)]
    sys.meta_path.insert(0, _WorkerVerifiedMemoryFinder(kit_root, blobs, allow_scripts_bare=allow_scripts_bare))


def _emit_worker_error(err_type: str, message: str, where: str = "") -> None:
    safe_msg = sanitize_diagnostic_text(message)
    # The envelope feeds the public report: scrub the original text, not the already shortened log line.
    envelope = json.dumps(
        {"worker_error": True, "error_type": err_type, "message": sanitize_public_text(message), "where": where}, ensure_ascii=False
    )
    print(f"[ERR] {err_type}: {safe_msg}", file=sys.stderr, flush=True)
    print(envelope, file=sys.stderr, flush=True)


def _dispatch_embedded_script(mode_flag: str, argv: list[str]) -> int:
    """Execute kit.py or host_network.py ONLY from a trust-verified kit root; NEVER escape uncaught exceptions to runw.exe."""
    _ensure_worker_streams()
    if len(argv) < 2:
        _emit_worker_error("UsageError", f"Usage: {mode_flag} <kit_root> [script args...]")
        return 2
    raw_kit_arg = Path(argv[1])
    is_frozen = bool(getattr(sys, "frozen", False))
    mem_root_raw = getattr(sys, "_f50_verified_bundled_root", None) if is_frozen else None

    def _lex_path(p: Path | str) -> Path:
        return Path(os.path.normpath(os.path.abspath(os.fspath(p))))

    arg_lex = _lex_path(raw_kit_arg)
    arg_lex_key = os.path.normcase(str(arg_lex))
    boot_auth = getattr(sys, "_f50_bootstrap_worker_auth", None)
    use_boot_auth = False
    ba_store_pinned: Path | None = None
    if isinstance(boot_auth, dict):
        ba_root = boot_auth.get("kit_root")
        ba_store = boot_auth.get("store_dir")
        ba_blobs = boot_auth.get("verified_blobs")
        if (
            ba_root is not None
            and ba_store is not None
            and isinstance(ba_blobs, dict)
            and bool(ba_blobs)
            and getattr(sys, "_f50_verified_runtime_root", None) == ba_root
            and getattr(sys, "_f50_verified_runtime_blobs", None) is ba_blobs
            and os.path.normcase(str(_lex_path(ba_root))) == arg_lex_key
        ):
            ba_store_cand = _lex_path(ba_store)
            if not _path_is_link_or_reparse(ba_store_cand):
                try:
                    arg_lex.relative_to(ba_store_cand)
                    ba_store_pinned = ba_store_cand
                    use_boot_auth = True
                except ValueError:
                    use_boot_auth = False
        if not use_boot_auth:
            _emit_worker_error("UntrustedKitRoot", "Worker kit_root does not match bootstrap-authenticated patched generation.")
            return 2

    if use_boot_auth:
        kit_root = arg_lex
        is_bundled = False
    else:
        b_lex_key = os.path.normcase(str(_lex_path(bundled_kit_root())))
        env_active = os.environ.get("F50PRO_ACTIVE_PATCH_ROOT", "").strip()
        env_sha = os.environ.get("F50PRO_ACTIVE_PATCH_SHA256", "").strip().lower()
        env_wants_patched = bool(
            env_sha
            or (env_active and os.path.normcase(str(_lex_path(env_active))) != b_lex_key)
        )
        if mem_root_raw is not None:
            mem_root_p = _lex_path(mem_root_raw)
            if arg_lex_key == os.path.normcase(str(mem_root_p)):
                if env_wants_patched or _path_is_link_or_reparse(raw_kit_arg) or _has_reparse_in_ancestry(arg_lex):
                    _emit_worker_error("UntrustedKitRoot", "Refusing bundled worker fallback under patched or aliased root.")
                    return 2
                kit_root = mem_root_p
                is_bundled = True
            else:
                kit_root = raw_kit_arg.resolve()
                bundled_res = bundled_kit_root().resolve()
                if kit_root == bundled_res:
                    _emit_worker_error("UntrustedKitRoot", "Refusing bundled worker fallback for aliased or patched root.")
                    return 2
                is_bundled = False
        else:
            kit_root = raw_kit_arg.resolve()
            bundled_res = bundled_kit_root().resolve()
            if kit_root == bundled_res:
                if arg_lex_key != b_lex_key or env_wants_patched or _path_is_link_or_reparse(raw_kit_arg) or _has_reparse_in_ancestry(arg_lex):
                    _emit_worker_error("UntrustedKitRoot", "Refusing bundled worker fallback for patched or aliased root.")
                    return 2
                is_bundled = True
            else:
                is_bundled = False
    script_name = "kit.py" if mode_flag == "--run-kit" else "host_network.py"
    script_path = kit_root / "scripts" / script_name
    scripts_dir = str(kit_root / "scripts")
    script_bytes: bytes | None = None

    installed_mem_finder = False
    created_pin: Path | None = None
    active_bare_scripts: set[str] = set(_WORKER_KIT_SCRIPT_MODULES)
    try:
        prev_cwd: str | None = os.getcwd()
    except OSError:
        prev_cwd = None
    prev_argv = list(sys.argv)
    prev_sys_path = list(sys.path)
    prev_bc = sys.dont_write_bytecode
    prev_mem_finders = [f for f in sys.meta_path if getattr(f, "_f50_verified_mem_finder", False)]
    saved_sibling_mods: dict[str, Any] = {}
    popped_gui = False
    has_rt_prev = hasattr(sys, "_f50_verified_runtime_root")
    prev_rt_root = getattr(sys, "_f50_verified_runtime_root", None)
    prev_rt_blobs = getattr(sys, "_f50_verified_runtime_blobs", None)
    try:
        if is_bundled:
            if not _is_allowed_worker_kit_root(kit_root):
                _emit_worker_error("UntrustedKitRoot", "Refusing to execute elevated worker from untrusted or unverified kit root.")
                return 2
            if is_frozen:
                mem_blobs = getattr(sys, "_f50_verified_bundled_blobs", None)
                mem_root = getattr(sys, "_f50_verified_bundled_root", None)
                installer = getattr(sys, "_f50_install_verified_memory_finder", None)
                mem_rel = f"scripts/{script_name}"
                if (
                    not isinstance(mem_blobs, dict)
                    or mem_root is None
                    or os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(mem_root))))
                    != os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(kit_root))))
                    or mem_rel not in mem_blobs
                    or not callable(installer)
                ):
                    _emit_worker_error("UntrustedKitRoot", "Refusing frozen worker execution without authenticated RAM bundle.")
                    return 2
                active_bare_scripts = _worker_bare_script_names(mem_blobs)
                pop_names = [
                    *active_bare_scripts,
                    "scripts",
                    *[k for k in list(sys.modules) if k == "scripts" or k.startswith("scripts.")],
                    "gui",
                    *[k for k in list(sys.modules) if k.startswith("gui.")],
                ]
                popped_gui = True
                for mod_name in pop_names:
                    if mod_name not in saved_sibling_mods:
                        saved_sibling_mods[mod_name] = sys.modules.get(mod_name)
                    sys.modules.pop(mod_name, None)
                script_bytes = mem_blobs[mem_rel]
                installer(kit_root, mem_blobs, allow_scripts_bare=True)
                installed_mem_finder = True
            else:
                if _path_is_link_or_reparse(script_path) or not script_path.is_file():
                    _emit_worker_error("FileNotFoundError", f"Script not found: {script_name}")
                    return 2
                if scripts_dir in sys.path:
                    sys.path.remove(scripts_dir)
                sys.path.insert(0, scripts_dir)
        else:
            if os.environ.get("F50PRO_KIT_STORE_DISABLED") == "1":
                _emit_worker_error("UntrustedKitRoot", "Refusing to execute elevated worker while protected store is disabled.")
                return 2
            rt_blobs: Any = None
            try:
                trusted_store = ba_store_pinned if use_boot_auth and ba_store_pinned is not None else default_trusted_kit_store_dir().resolve()
                if _path_is_link_or_reparse(trusted_store):
                    raise RuntimeError("Trusted store dir is a reparse point")
                kit_root.relative_to(trusted_store)
            except Exception:
                _emit_worker_error("UntrustedKitRoot", "Refusing to execute elevated worker from untrusted or unverified kit root.")
                return 2

            if use_boot_auth:
                assert isinstance(boot_auth, dict)
                rt_blobs = boot_auth["verified_blobs"]
            else:
                upd = _verifier_upd()
                with upd._cross_process_store_lock(trusted_store):
                    meta = _resolve_allowed_worker_kit_meta(kit_root)
                    if meta is None:
                        _emit_worker_error("UntrustedKitRoot", "Refusing to execute elevated worker from untrusted or unverified kit root.")
                        return 2
                    if _path_is_link_or_reparse(script_path) or not script_path.is_file():
                        _emit_worker_error("FileNotFoundError", f"Script not found: {script_name}")
                        return 2
                    sess_dir = trusted_store / ".active_sessions"
                    sess_dir.mkdir(parents=True, exist_ok=True)
                    if _path_is_link_or_reparse(sess_dir):
                        _emit_worker_error("UntrustedKitRoot", "Trusted store .active_sessions is a reparse point.")
                        return 2
                    pin_p = sess_dir / f"{os.getpid()}.json"
                    if _path_is_link_or_reparse(pin_p):
                        _emit_worker_error("UntrustedKitRoot", "Worker session pin is a reparse point.")
                        return 2
                    need_pin = not pin_p.is_file()
                    if not need_pin:
                        try:
                            cur_pin = json.loads(pin_p.read_text(encoding="utf-8"))
                            need_pin = not (
                                isinstance(cur_pin, dict)
                                and cur_pin.get("pid") == os.getpid()
                                and Path(str(cur_pin.get("kit_root") or "")).resolve() == kit_root
                                and str(cur_pin.get("src_sha256") or "").lower() == meta["src_sha256"]
                            )
                        except Exception:
                            need_pin = True
                    if need_pin:
                        tmp_pin = pin_p.with_name(f".{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
                        tmp_pin.write_text(
                            json.dumps(
                                {
                                    "pid": os.getpid(),
                                    "tag": meta["tag"],
                                    "kit_root": str(kit_root),
                                    "src_sha256": meta["src_sha256"],
                                },
                                indent=2,
                            )
                            + "\n",
                            encoding="utf-8",
                        )
                        os.replace(tmp_pin, pin_p)
                        created_pin = pin_p
                    rt_blobs = meta.get("verified_blobs")

            if not isinstance(rt_blobs, dict) or not rt_blobs:
                _emit_worker_error("UntrustedKitRoot", "Patched worker archive-verified RAM snapshot missing.")
                return 2
            mem_rel = f"scripts/{script_name}"
            if mem_rel not in rt_blobs:
                _emit_worker_error("FileNotFoundError", f"Script not found in verified snapshot: {script_name}")
                return 2
            sys._f50_verified_runtime_root = kit_root  # type: ignore[attr-defined]
            sys._f50_verified_runtime_blobs = rt_blobs  # type: ignore[attr-defined]
            script_bytes = rt_blobs[mem_rel]
            active_bare_scripts = _worker_bare_script_names(rt_blobs)
            pop_names = [
                *active_bare_scripts,
                "scripts",
                *[k for k in list(sys.modules) if k == "scripts" or k.startswith("scripts.")],
            ]
            popped_gui = bool(is_frozen or any(k.startswith("gui/") for k in rt_blobs))
            if popped_gui:
                pop_names.extend(["gui", *[k for k in list(sys.modules) if k.startswith("gui.")]])
            for mod_name in pop_names:
                if mod_name not in saved_sibling_mods:
                    saved_sibling_mods[mod_name] = sys.modules.get(mod_name)
                sys.modules.pop(mod_name, None)
            installer = getattr(sys, "_f50_install_verified_memory_finder", None)
            if callable(installer):
                installer(kit_root, rt_blobs, allow_scripts_bare=True)
            else:
                _install_worker_memory_finder(kit_root, rt_blobs, allow_scripts_bare=True)
            installed_mem_finder = True
            sys.dont_write_bytecode = True

        if script_bytes is not None:
            if not _path_is_link_or_reparse(kit_root) and kit_root.is_dir():
                os.chdir(str(kit_root))
        else:
            os.chdir(str(kit_root))
        sys.argv = [str(script_path), *argv[2:]]
        if script_bytes is None:
            if getattr(sys, "frozen", False):
                _emit_worker_error("UntrustedKitRoot", "Refusing path-based execution in frozen worker runtime.")
                return 2
            runpy.run_path(str(script_path), run_name="__main__")
        else:
            code_obj = compile(script_bytes, str(script_path), "exec")
            glb: dict[str, Any] = {
                "__name__": "__main__",
                "__file__": str(script_path),
                "__package__": None,
            }
            exec(code_obj, glb, glb)
        return 0
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            if code != 0:
                _emit_worker_error("UsageError" if code == 2 else "SystemExit", f"Worker exited with status {code}")
            return code
        _emit_worker_error("SystemExit", str(code))
        return 1
    except BaseException as exc:
        _emit_worker_error(type(exc).__name__, str(exc), failure_location(exc))
        return 1
    finally:
        if prev_cwd is not None:
            try:
                os.chdir(prev_cwd)
            except OSError:
                pass
        sys.argv = prev_argv
        sys.path[:] = prev_sys_path
        if not is_frozen:
            sys.dont_write_bytecode = prev_bc
        if installed_mem_finder:
            for mod_name in list(sys.modules):
                if (
                    mod_name in active_bare_scripts
                    or mod_name == "scripts"
                    or mod_name.startswith("scripts.")
                    or (popped_gui and (mod_name == "gui" or mod_name.startswith("gui.")))
                ):
                    sys.modules.pop(mod_name, None)
        for mod_name, prev_mod in saved_sibling_mods.items():
            if prev_mod is None:
                sys.modules.pop(mod_name, None)
            else:
                sys.modules[mod_name] = prev_mod
        if installed_mem_finder:
            sys.meta_path[:] = [f for f in sys.meta_path if not getattr(f, "_f50_verified_mem_finder", False)]
            for mf in reversed(prev_mem_finders):
                sys.meta_path.insert(0, mf)
        if has_rt_prev:
            sys._f50_verified_runtime_root = prev_rt_root  # type: ignore[attr-defined]
            sys._f50_verified_runtime_blobs = prev_rt_blobs  # type: ignore[attr-defined]
        else:
            for attr in ("_f50_verified_runtime_root", "_f50_verified_runtime_blobs"):
                if hasattr(sys, attr):
                    delattr(sys, attr)
        if created_pin is not None:
            try:
                created_pin.unlink(missing_ok=True)
            except OSError:
                pass
        for stream in (sys.stdout, sys.stderr):
            if stream is not None:
                try:
                    stream.flush()
                except Exception:
                    pass


def build_worker_command(mode_flag: str, kit_root: Path, script_args: list[str]) -> list[str]:
    """Build subprocess argv invoking this app's embedded Python runtime in isolated worker mode."""
    if getattr(sys, "frozen", False):
        return [sys.executable, mode_flag, str(kit_root), *script_args]
    b_root = bundled_kit_root()
    boot_py = b_root / "gui_bootstrap.py"
    if boot_py.is_file() and not _path_is_link_or_reparse(boot_py):
        return [sys.executable, "-B", str(boot_py), mode_flag, str(kit_root), *script_args]
    raise RuntimeError(f"Immutable bundled worker bootstrap missing or untrusted: {boot_py}")


def _no_window_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def _enable_windows_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class _DiagnosedTaskError(RuntimeError):
    """Error carrying an already-classified diagnosis so outer catch never overwrites it."""

    def __init__(self, message: str, diag: dict[str, Any]) -> None:
        super().__init__(message)
        self.diag = diag


def launch_gui(*, smoke_test: bool = False, _test_hook: Callable[[Any], None] | None = None) -> int:
    """Run the Tk GUI. ``_test_hook`` (smoke mode only) receives the constructed app for in-process UI tests."""
    _enable_windows_dpi_awareness()

    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, scrolledtext, ttk
    except ImportError as exc:
        raise ModuleNotFoundError(
            "这个 Python 没有图形界面组件 tkinter，打不开图形版。Windows：重新运行 Python 安装程序，选 Modify，勾选 "
            "tcl/tk and IDLE；Linux：安装 python3-tk。也可以直接用 Release 里的 F50Pro-Flasher.exe，或改用命令行版 / "
            "this Python has no tkinter (Tcl/Tk)",
            name="tkinter",
        ) from exc

    PALETTE = {
        "bg": "#F5F7FB",
        "card": "#FFFFFF",
        "border": "#DCE3EE",
        "header": "#162033",
        "header_fg": "#F8FAFC",
        "text": "#1E293B",
        "muted": "#5B6B82",
        "ok_bg": "#ECFDF5",
        "ok_fg": "#047857",
        "warn_bg": "#FFFBEB",
        "warn_fg": "#B45309",
        "err_bg": "#FEF2F2",
        "err_fg": "#B91C1C",
        "info_bg": "#EFF6FF",
        "info_fg": "#1D4ED8",
    }

    PROFILES_UI: list[tuple[str, str, str]] = [
        (
            "3-dual-full",
            "⭐ 方案 3：双系统全功能（最推荐）",
            "当前原厂活动安卓槽（Magisk Root + UFI-TOOLS + 防劫持）+ 对面空闲槽 OpenWrt 25.12.6（自动适配 _a/_b · 6 核心内置模块 + 按分区容量扩容 + Wi-Fi 中继 + 5 秒按键切换 + 非全新设备重刷）",
        ),
        (
            "2-dual-stock-openwrt",
            "方案 2：原厂安卓零改动 + OpenWrt",
            "当前原厂活动安卓槽 100% 保持原厂不动；OpenWrt 25.12.6 装在对面空闲槽（自动适配 _a/_b · 6 核心内置模块 · 支持非全新设备重刷 · 长按 5 秒回原厂安卓）",
        ),
        (
            "1-android-ufi",
            "方案 1：仅安卓 Root + UFI-TOOLS",
            "只给当前原厂活动安卓槽刷入 Magisk 28103 与 UFI-TOOLS 高级管理后台（自动适配 _a/_b · :2333 / 网页终端 :1146），不装 OpenWrt",
        ),
    ]

    class ScrollableTab(ttk.Frame):
        """Scrollable container ensuring controls never clip at 125%/150%/200% DPI or 1366x768 screens."""

        def __init__(self, parent: tk.Widget) -> None:
            super().__init__(parent)
            self.canvas = tk.Canvas(self, bg=PALETTE["bg"], highlightthickness=0, borderwidth=0)
            self.vbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
            self.body = tk.Frame(self.canvas, bg=PALETTE["bg"], padx=10, pady=10)
            self._win_id = self.canvas.create_window((0, 0), window=self.body, anchor="nw")
            self.canvas.configure(yscrollcommand=self.vbar.set)
            self.canvas.pack(side="left", fill="both", expand=True)
            self.vbar.pack(side="right", fill="y")
            self.body.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
            self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._win_id, width=e.width))

    class F50ProFlasherApp:
        def __init__(self, root: tk.Tk, *, smoke_test: bool = False) -> None:
            self.root = root
            self._smoke_test = smoke_test
            self.root.title("中兴 F50 Pro (MU3356) 一键双系统刷机助手")
            self.root.geometry("980x760")
            self.root.minsize(760, 560)
            self.root.configure(bg=PALETTE["bg"])

            self.workspace_dir = default_workspace_dir()
            self._trusted_runtime_available = True
            self._trusted_runtime_error = ""
            if os.environ.get("F50PRO_KIT_STORE_DISABLED") == "1":
                self._trusted_runtime_available = False
                self._trusted_runtime_error = "admin_programdata_hardening_failed"
                self.kit_store_dir: Path | None = None
                self.tools_dir: Path | None = None
            else:
                try:
                    self.kit_store_dir = default_trusted_kit_store_dir()
                    self.tools_dir = default_trusted_tools_dir()
                except Exception as exc:
                    self._trusted_runtime_available = False
                    self._trusted_runtime_error = str(exc)
                    self.kit_store_dir = None
                    self.tools_dir = None
            self.cache_dir = self.workspace_dir / "bundle-cache"
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)  # below workspace_dir
            except OSError as exc:
                if not getattr(sys, "_f50_no_workspace_shown", False):  # the built-in version is started next, and fails the same way
                    sys._f50_no_workspace_shown = True  # type: ignore[attr-defined]
                    messagebox.showerror(
                        "不能在这里运行",
                        f"没法在程序所在的位置建立工作文件夹：\n{self.workspace_dir}\n{exc}\n\n"
                        "请把整个程序文件夹移到有写入权限、剩余空间足够的磁盘（例如 D:\\F50Pro-Flasher），再重新打开。",
                    )
                raise

            # Security rule (P0-1): anchor to bundled root unless verified patch was activated via bootstrap/cache.
            if getattr(sys, "frozen", False) and getattr(sys, "_f50_verified_bundled_root", None) is not None:
                b_root = bundled_kit_root()
            else:
                b_root = bundled_kit_root().resolve()
            self.bundled_kit_version: str = resolve_kit_version(b_root)
            self.active_kit_root: Path = b_root
            self.active_kit_version: str = self.bundled_kit_version
            self.active_kit_sha256: str = ""
            env_active = os.environ.get("F50PRO_ACTIVE_PATCH_ROOT", "").strip()
            env_sha = os.environ.get("F50PRO_ACTIVE_PATCH_SHA256", "").strip().lower()
            code_root_cmp = _CODE_ROOT if _USE_LEXICAL_ORIGIN else _CODE_ROOT.resolve()
            rt_vroot = getattr(sys, "_f50_verified_runtime_root", None)
            b_lex_cmp = os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(b_root))))
            rt_lex_cmp = (
                os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(rt_vroot))))
                if rt_vroot is not None
                else ""
            )
            if env_active:
                try:
                    env_lex = Path(os.path.normpath(os.path.abspath(env_active)))
                    env_lex_cmp = os.path.normcase(str(env_lex))
                    if env_lex_cmp == b_lex_cmp:
                        pass
                    elif rt_lex_cmp and env_lex_cmp == rt_lex_cmp:
                        # This window already runs the code the launcher verified. Reading the disk again here could
                        # only split the window from its workers, and each worker checks the patch before it runs.
                        self.active_kit_root = env_lex
                        self.active_kit_version = (
                            (os.environ.get("F50PRO_ACTIVE_PATCH_TAG") or "").strip()
                            or resolve_kit_version(env_lex, prefer_cache_marker=True)
                        )
                        if len(env_sha) == 64:
                            self.active_kit_sha256 = env_sha
                        elif self.kit_store_dir is not None:
                            ap_rec = _verifier_pm().read_active_patch(self.kit_store_dir)
                            self.active_kit_sha256 = str((ap_rec or {}).get("src_sha256") or "").strip().lower()
                    else:
                        cand_active = Path(env_active).resolve()
                        if cand_active != b_root and _is_allowed_worker_kit_root(cand_active):
                            self.active_kit_root = cand_active
                            self.active_kit_version = (
                                (os.environ.get("F50PRO_ACTIVE_PATCH_TAG") or "").strip()
                                or resolve_kit_version(cand_active, prefer_cache_marker=True)
                            )
                            if len(env_sha) == 64:
                                self.active_kit_sha256 = env_sha
                            elif self.kit_store_dir is not None:
                                ap_rec = _verifier_pm().read_active_patch(self.kit_store_dir)
                                self.active_kit_sha256 = str((ap_rec or {}).get("src_sha256") or "").strip().lower()
                except Exception:
                    pass
            elif code_root_cmp != b_root and _is_allowed_worker_kit_root(code_root_cmp):
                self.active_kit_root = code_root_cmp
                self.active_kit_version = resolve_kit_version(self.active_kit_root, prefer_cache_marker=True)
                if self.kit_store_dir is not None:
                    ap_rec = _verifier_pm().read_active_patch(self.kit_store_dir)
                    self.active_kit_sha256 = str((ap_rec or {}).get("src_sha256") or "").strip().lower()

            # Single thread-safe UI event queue: workers NEVER touch Tk widgets or Tk vars directly!
            self.ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
            self.full_log_lines: list[str] = []
            self.busy = False
            self.active_proc: subprocess.Popen[str] | None = None
            self._active_cancel_event: threading.Event | None = None
            self.active_is_flash = False
            self.last_diag: dict[str, Any] | None = None
            self._failed_worker_output = ""
            self._last_failure: dict[str, Any] | None = None
            self._report_running = False
            self._mu3356_ask_each_time = False  # the model could not be read once, so ask before every operation
            self._op_model_confirmed = False  # valid for the running operation only
            self.last_usb_state: dict[str, Any] = {"state": "unknown", "query_ok": True, "present_modes": [], "label": "正在检测 USB 设备...", "issues": []}
            self._last_drv_store: dict[str, Any] | None = None
            self._radar_running = False
            self._update_check_running = False
            self._update_check_seq = 0
            self._pending_update_info: dict[str, Any] | None = None
            self._closing = False
            self._approved_plan: dict[str, Any] | None = None
            self._dynamic_wrap_labels: list[tuple[tk.Label, int]] = []

            prefs = _load_gui_prefs(self.workspace_dir)
            valid_mirrors = {m[0] for m in PRESET_MIRRORS}
            saved_mirror = prefs.get("mirror_choice")
            init_mirror = saved_mirror if isinstance(saved_mirror, str) and saved_mirror in valid_mirrors else PRESET_MIRRORS[0][0]

            # Form variables (read/written ONLY on the main Tk thread)
            self.mirror_choice_var = tk.StringVar(value=init_mirror)
            self._offline_event = threading.Event()
            if self._is_offline_mode():
                self._offline_event.set()
            self.custom_mirror_var = tk.StringVar(value="")
            self.auto_check_updates_var = tk.BooleanVar(value=bool(prefs.get("auto_check_updates", True)))
            self.profile_var = tk.StringVar(value="3-dual-full")
            # Keep the user's choice separate for each profile. Profile 1 defaults to RNDIS.
            self._usb_by_profile = {
                pid: tk.BooleanVar(value=_android_usb_mode(pid) not in (None, "charging,adb"))
                for pid, _, _ in PROFILES_UI
            }
            self.android_usb_var = self._usb_by_profile[self.profile_var.get()]
            self.size_var = tk.StringVar(value=_SIZE_OPTIONS[0])
            self.custom_size_var = tk.StringVar(value="8")
            self.openclash_var = tk.BooleanVar(value=True)
            self.addon_dir_var = tk.StringVar(value="")
            self.addon_vars = {name: tk.BooleanVar(value=False) for ids in _OPTIONAL_ADDONS.values() for name in ids}
            for var in [self.addon_dir_var, *self.addon_vars.values()]:
                var.trace_add("write", lambda *_: self._invalidate_approved_plan())
            self.webui_host_var = tk.StringVar(value="auto")
            self._detected_webui_host = ""
            self._webui_host_edit_seq = 0
            self._webui_pw_test_seq = 0
            self._setting_webui_host_prog = False
            self.webui_host_var.trace_add("write", self._on_webui_host_var_changed)
            self.webui_pw_var = tk.StringVar(value="")
            self.wifi_ssid_var = tk.StringVar(value="F50Pro-OpenWrt")
            self._wifi_ssid_edited = False
            self.wifi_ssid_var.trace_add("write", lambda *_: setattr(self, "_wifi_ssid_edited", True))
            self.auto_wifi_pw_var = tk.BooleanVar(value=True)
            self.wifi_pw_var = tk.StringVar(value="")
            self.gen_root_pw_var = tk.BooleanVar(value=True)
            self.custom_root_pw_var = tk.StringVar(value="")
            self.session_dir_var = tk.StringVar(value=str(self.workspace_dir / "my-f50pro"))
            self.session_dir_var.trace_add("write", lambda *_: self._invalidate_approved_plan())
            self.status_step_var = tk.StringVar(value="就绪：请先点击「一键拉取并完成全部体检」")

            self._setup_styles()
            self._build_ui()
            if not self._trusted_runtime_available:
                self.status_step_var.set("受限只读模式：不能刷机，处理办法见「④ 故障修复与急救中心」顶部的说明")
                self.log_ui(
                    f"[WARN] ProgramData 安全运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已以受限只读模式启动，禁止写入补丁缓存或从外部目录执行提权工具。",
                    "WARN",
                )
            if not self._smoke_test:
                self._drain_ui_queue()
                self._refresh_env_cards_async()
                self._schedule_usb_radar()
                self.root.after(1500, self._confirm_startup_patch_healthy)
                self.root.after(1200, self._maybe_auto_check_updates)
            self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        def _snapshot_config(self, *, strict: bool = True) -> dict[str, Any]:
            """Freeze all Tk form values into an immutable plain dict on the main thread before spawning a worker.

            ``strict=False`` is for reports: an address the user mistyped must not stop them from reporting the failure.
            """
            label = self.mirror_choice_var.get()
            preset_val = ""
            for name, val in PRESET_MIRRORS:
                if name == label:
                    preset_val = val
                    break
            offline = preset_val == "__OFFLINE__"
            if offline:
                mirror_prefix = "__OFFLINE__"
            else:
                custom = self.custom_mirror_var.get().strip()
                try:
                    mirror_prefix = normalize_mirror_prefix(custom) if custom else preset_val
                except ValueError:
                    if strict:
                        raise
                    mirror_prefix = preset_val

            webui_host_raw = self.webui_host_var.get().strip() or "auto"
            _, normalize_webui_host, _, _, _, _ = _import_brom_webui_helpers()

            # Validate early, then pass raw validated input so bare IP (e.g. 192.168.10.1) keeps :8080 -> :80 fallback.
            try:
                normalize_webui_host(webui_host_raw)
            except ValueError:
                if strict:
                    raise
                webui_host_raw = "auto"
            webui_host = webui_host_raw
            webui_pw = self.webui_pw_var.get()  # Preserve exact password characters (no .strip())
            wifi_pw = self.wifi_pw_var.get()
            custom_root_pw = self.custom_root_pw_var.get()
            wifi_ssid = self.wifi_ssid_var.get().strip() or "F50Pro-OpenWrt"
            session_dir = Path(self.session_dir_var.get())
            saved_secrets, saved_ssids = _saved_credentials(session_dir)
            secrets = list(dict.fromkeys(s for s in (webui_pw, wifi_pw, custom_root_pw, *saved_secrets) if s))
            return {
                "mirror_prefix": mirror_prefix,
                "offline": offline,
                "profile": self.profile_var.get(),
                "android_usb_mode": _android_usb_mode(self.profile_var.get(), self.android_usb_var.get()),
                "openwrt_size": _size_choice(self.profile_var.get(), self.size_var.get(), self.custom_size_var.get()),
                "openclash": bool(self.openclash_var.get()),
                "addons": [name for name, var in self.addon_vars.items() if var.get()],
                "addon_dir": self.addon_dir_var.get().strip() if any(v.get() for v in self.addon_vars.values()) else "",
                "webui_host": webui_host,
                "webui_pw": webui_pw,
                "wifi_ssid": wifi_ssid,
                "wifi_ssid_edited": self._wifi_ssid_edited,
                "auto_wifi_pw": bool(self.auto_wifi_pw_var.get()),
                "wifi_pw": wifi_pw,
                "gen_root_pw": bool(self.gen_root_pw_var.get()),
                "custom_root_pw": custom_root_pw,
                "session_dir": session_dir,
                "saved_ssids": saved_ssids,
                "kit_root": self.active_kit_root,
                "kit_version": self.active_kit_version,
                "bundled_kit_version": self.bundled_kit_version,
                "tools_dir": self.tools_dir,
                "cache_dir": self.cache_dir,
                "secrets": secrets,
            }

        def _setup_styles(self) -> None:
            style = ttk.Style(self.root)
            try:
                style.theme_use("vista" if sys.platform == "win32" else "clam")
            except Exception:
                pass
            base_font = ("Microsoft YaHei UI", 10)
            style.configure(".", font=base_font, background=PALETTE["bg"], foreground=PALETTE["text"])
            style.configure("TFrame", background=PALETTE["bg"])
            style.configure("Card.TFrame", background=PALETTE["card"])
            style.configure("TLabel", background=PALETTE["bg"], foreground=PALETTE["text"])
            style.configure("Card.TLabel", background=PALETTE["card"], foreground=PALETTE["text"])
            style.configure("Muted.TLabel", background=PALETTE["card"], foreground=PALETTE["muted"], font=("Microsoft YaHei UI", 9))
            style.configure("Title.TLabel", background=PALETTE["card"], foreground=PALETTE["text"], font=("Microsoft YaHei UI", 11, "bold"))
            style.configure("TNotebook", background=PALETTE["bg"])
            style.configure("TNotebook.Tab", padding=(12, 6), font=("Microsoft YaHei UI", 10, "bold"))
            style.configure("Primary.TButton", font=("Microsoft YaHei UI", 10, "bold"), padding=(14, 7))
            style.configure("Action.TButton", font=("Microsoft YaHei UI", 9, "bold"), padding=(10, 5))
            style.configure("Card.TRadiobutton", background=PALETTE["card"], foreground=PALETTE["text"], font=("Microsoft YaHei UI", 10, "bold"))
            style.configure("Card.TCheckbutton", background=PALETTE["card"], foreground=PALETTE["text"], font=("Microsoft YaHei UI", 10))

        def _make_card(self, parent: tk.Widget, padding: int = 12) -> tk.Frame:
            outer = tk.Frame(parent, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
            inner = tk.Frame(outer, bg=PALETTE["card"], padx=padding, pady=padding)
            inner.pack(fill="both", expand=True)
            outer.inner = inner  # type: ignore[attr-defined]
            return outer

        def _build_ui(self) -> None:
            # --- Top dark banner ---
            hdr = tk.Frame(self.root, bg=PALETTE["header"], padx=16, pady=10)
            hdr.pack(fill="x")

            left_h = tk.Frame(hdr, bg=PALETTE["header"])
            left_h.pack(side="left", fill="x", expand=True)
            tk.Label(
                left_h,
                text="中兴 F50 Pro (MU3356) 一键双系统刷机助手",
                bg=PALETTE["header"],
                fg=PALETTE["header_fg"],
                font=("Microsoft YaHei UI", 13, "bold"),
            ).pack(anchor="w")
            tk.Label(
                left_h,
                text="只支持 MU3356（已实测 B15/B28）· OpenWrt 25.12.6 · 官方验签与热更新",
                bg=PALETTE["header"],
                fg="#94A3B8",
                font=("Microsoft YaHei UI", 9),
            ).pack(anchor="w", pady=(2, 0))

            right_h = tk.Frame(hdr, bg=PALETTE["header"])
            # Packed before the title: Tk takes missing space from whatever is packed last.
            right_h.pack(side="right", before=left_h)
            self.update_check_btn = ttk.Button(
                right_h,
                text="检查更新",
                style="Action.TButton",
                command=lambda: self._action_check_updates(manual=True),
            )
            self.update_check_btn.pack(side="left", padx=(0, 8))
            self.kit_ver_badge = tk.Label(
                right_h,
                text=f"工具脚本: {self.active_kit_version}",
                bg="#1E3A8A",
                fg="#DBEAFE",
                font=("Microsoft YaHei UI", 9, "bold"),
                padx=10,
                pady=4,
            )
            self.kit_ver_badge.pack(side="left", padx=(0, 8))

            admin_ok = is_windows_admin()
            self.admin_badge = tk.Label(
                right_h,
                text="管理员权限: 已就绪" if admin_ok else "警告: 非管理员运行",
                bg=PALETTE["ok_bg"] if admin_ok else PALETTE["err_bg"],
                fg=PALETTE["ok_fg"] if admin_ok else PALETTE["err_fg"],
                font=("Microsoft YaHei UI", 9, "bold"),
                padx=10,
                pady=4,
            )
            self.admin_badge.pack(side="left")

            # --- Live USB Radar Bar ---
            radar_wrap = tk.Frame(self.root, bg=PALETTE["info_bg"], highlightbackground="#BFDBFE", highlightthickness=1, padx=14, pady=8)
            radar_wrap.pack(fill="x", padx=12, pady=(8, 4))
            self.radar_wrap = radar_wrap

            radar_left = tk.Frame(radar_wrap, bg=PALETTE["info_bg"])
            radar_left.pack(side="left", fill="x", expand=True)
            self.radar_left = radar_left
            self.radar_title_lbl = tk.Label(
                radar_left,
                text="● 正在扫描 USB 设备...",
                bg=PALETTE["info_bg"],
                fg=PALETTE["info_fg"],
                font=("Microsoft YaHei UI", 10, "bold"),
                anchor="w",
            )
            self.radar_title_lbl.pack(fill="x")
            self.radar_hint_lbl = tk.Label(
                radar_left,
                text="请用数据线把 F50 Pro 直连电脑主板 USB 口（无需手动进刷机模式）",
                bg=PALETTE["info_bg"],
                fg=PALETTE["text"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
                justify="left",
                wraplength=680,
            )
            self.radar_hint_lbl.pack(fill="x", pady=(2, 0))
            self._dynamic_wrap_labels.append((self.radar_hint_lbl, 260))

            radar_btns = tk.Frame(radar_wrap, bg=PALETTE["info_bg"])
            radar_btns.pack(side="right", padx=(8, 0))
            self.radar_btns = radar_btns
            ttk.Button(radar_btns, text="刷新设备", style="Action.TButton", command=self._trigger_radar_now).pack(side="left", padx=(0, 6))
            # Packed dynamically ONLY when driver store is missing 4D00/4D03 or live USB reports a driver issue
            self.radar_drv_btn = ttk.Button(radar_btns, text="一键修驱动", style="Action.TButton", command=self._action_install_drivers)

            # --- New Patch Notification Banner (shown dynamically above nb on update available) ---
            self.update_banner_frame = tk.Frame(self.root, bg=PALETTE["info_bg"], highlightbackground="#60A5FA", highlightthickness=1, padx=12, pady=8)
            upd_left = tk.Frame(self.update_banner_frame, bg=PALETTE["info_bg"])
            upd_left.pack(side="left", fill="x", expand=True)
            self.update_title_lbl = tk.Label(
                upd_left, text="", bg=PALETTE["info_bg"], fg=PALETTE["info_fg"], font=("Microsoft YaHei UI", 10, "bold"), anchor="w"
            )
            self.update_title_lbl.pack(fill="x")
            self.update_body_lbl = tk.Label(
                upd_left, text="", bg=PALETTE["info_bg"], fg=PALETTE["text"], font=("Microsoft YaHei UI", 9), justify="left", anchor="w", wraplength=660
            )
            self.update_body_lbl.pack(fill="x", pady=(2, 0))
            self._dynamic_wrap_labels.append((self.update_body_lbl, 280))
            upd_btns = tk.Frame(self.update_banner_frame, bg=PALETTE["info_bg"])
            upd_btns.pack(side="right", padx=(8, 0))
            self.update_apply_btn = ttk.Button(upd_btns, text="一键下载并热更新", style="Primary.TButton", command=self._action_apply_pending_update)
            self.update_apply_btn.pack(side="left", padx=(0, 6))
            ttk.Button(upd_btns, text="查看详情", command=self._action_show_update_details).pack(side="left", padx=(0, 6))
            ttk.Button(upd_btns, text="稍后提醒", command=self._hide_update_banner).pack(side="left")

            # --- Bottom Progress & Live Log Console (packed BEFORE nb so it is never pushed off-screen!) ---
            bottom = tk.Frame(self.root, bg=PALETTE["bg"], padx=12, pady=6)
            bottom.pack(side="bottom", fill="x", pady=(0, 4))
            self.bottom_frame = bottom

            prog_row = tk.Frame(bottom, bg=PALETTE["bg"])
            prog_row.pack(fill="x", pady=(0, 4))
            tk.Label(prog_row, textvariable=self.status_step_var, bg=PALETTE["bg"], fg=PALETTE["text"], font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
            self.stop_btn = ttk.Button(prog_row, text="停止当前任务", command=self._action_stop_task, state="disabled")
            self.stop_btn.pack(side="right", padx=(6, 0))
            ttk.Button(prog_row, text="反馈问题", command=self._action_report_issue).pack(side="right", padx=(6, 0))
            ttk.Button(prog_row, text="导出脱敏报告", command=self._action_export_diag).pack(side="right", padx=(6, 0))
            ttk.Button(prog_row, text="清空日志", command=self._clear_log).pack(side="right")

            self.progress = ttk.Progressbar(bottom, mode="indeterminate")
            self.progress.pack(fill="x", pady=(0, 6))

            self.log_box = scrolledtext.ScrolledText(
                bottom,
                height=7,
                font=("Consolas", 9),
                bg="#0F172A",
                fg="#E2E8F0",
                insertbackground="#E2E8F0",
                relief="flat",
                padx=8,
                pady=6,
            )
            self.log_box.pack(fill="both", expand=True)
            self.log_box.tag_config("OK", foreground="#34D399")
            self.log_box.tag_config("WARN", foreground="#FBBF24")
            self.log_box.tag_config("ERR", foreground="#F87171")
            self.log_box.tag_config("INFO", foreground="#93C5FD")
            self.log_box.configure(state="disabled")

            # --- Smart Auto-Troubleshooter Banner (shown dynamically above bottom_frame on error) ---
            self.diag_frame = tk.Frame(self.root, bg=PALETTE["err_bg"], highlightbackground="#FCA5A5", highlightthickness=1, padx=12, pady=8)
            self.diag_title_lbl = tk.Label(
                self.diag_frame, text="", bg=PALETTE["err_bg"], fg=PALETTE["err_fg"], font=("Microsoft YaHei UI", 10, "bold"), anchor="w"
            )
            self.diag_title_lbl.pack(fill="x")
            self.diag_body_lbl = tk.Label(
                self.diag_frame, text="", bg=PALETTE["err_bg"], fg=PALETTE["text"], font=("Microsoft YaHei UI", 9), justify="left", anchor="w", wraplength=760
            )
            self.diag_body_lbl.pack(fill="x", pady=(2, 6))
            self._dynamic_wrap_labels.append((self.diag_body_lbl, 60))
            diag_btn_row = tk.Frame(self.diag_frame, bg=PALETTE["err_bg"])
            diag_btn_row.pack(fill="x")
            self.diag_fix_btn = ttk.Button(diag_btn_row, text="一键自动修复", style="Primary.TButton", command=self._run_diag_fix)
            self.diag_fix_btn.pack(side="left", padx=(0, 8))
            self.diag_export_btn = ttk.Button(diag_btn_row, text="导出脱敏诊断报告", style="Action.TButton", command=self._action_export_diag)
            self.diag_export_btn.pack(side="left", padx=(0, 8))
            self.diag_report_btn = ttk.Button(diag_btn_row, text="反馈问题", style="Action.TButton", command=self._action_report_issue)
            self.diag_report_btn.pack(side="left", padx=(0, 8))
            ttk.Button(diag_btn_row, text="关闭提示", command=self._hide_diag_banner).pack(side="right")

            # --- Main Notebook (4 Scrollable Guided Tabs) ---
            self.nb = ttk.Notebook(self.root)
            self.nb.pack(side="top", fill="both", expand=True, padx=12, pady=4)

            self.tab_env = ScrollableTab(self.nb)
            self.tab_cfg = ScrollableTab(self.nb)
            self.tab_run = ScrollableTab(self.nb)
            self.tab_tools = ScrollableTab(self.nb)

            self.nb.add(self.tab_env, text=" ① 环境体检与自动拉取 ")
            self.nb.add(self.tab_cfg, text=" ② 方案与密码设置 ")
            self.nb.add(self.tab_run, text=" ③ 备份、预览与一键刷机 ")
            self.nb.add(self.tab_tools, text=" ④ 故障修复与急救中心 ")

            self._build_tab_env()
            self._build_tab_cfg()
            self._build_tab_run()
            self._build_tab_tools()

            self.root.bind("<Configure>", self._on_root_resize)

        def _on_root_resize(self, event: Any) -> None:
            if event.widget is self.root and event.width > 400:
                for lbl, margin in self._dynamic_wrap_labels:
                    try:
                        lbl.configure(wraplength=max(320, event.width - margin))
                    except Exception:
                        pass

        def _for_this_session_dir(self, show: Callable[[Any], None]) -> Callable[[Any], None]:
            """Show a check result only while the directory it was made for is still the selected one."""
            started_with = self.session_dir_var.get()

            def on_success(result: Any) -> None:
                if self.session_dir_var.get() == started_with:
                    show(result)
                else:
                    self.log_ui("[WARN] 检测期间更换了工作目录，这次的结果已作废，请重新检测。", "WARN")

            return on_success

        def _is_offline_mode(self) -> bool:
            for name, val in PRESET_MIRRORS:
                if name == self.mirror_choice_var.get():
                    return val == "__OFFLINE__"
            return False

        def _on_mirror_choice_changed(self, _event: Any = None) -> None:
            is_off = self._is_offline_mode()
            self._update_check_seq += 1
            if is_off:
                self._offline_event.set()
            else:
                self._offline_event.clear()
            if hasattr(self, "custom_mirror_entry"):
                self.custom_mirror_entry.configure(state="disabled" if (is_off or self.busy) else "normal")
            if is_off:
                self._pending_update_info = None
                self._hide_update_banner()
            self._persist_gui_prefs()

        def _persist_gui_prefs(self) -> None:
            _save_gui_prefs(
                self.workspace_dir,
                {
                    "auto_check_updates": bool(self.auto_check_updates_var.get()),
                    "mirror_choice": self.mirror_choice_var.get(),
                },
            )

        def _build_tab_env(self) -> None:
            pad = self.tab_env.body

            c1 = self._make_card(pad)
            c1.pack(fill="x", pady=(0, 10))
            ttk.Label(c1.inner, text="1. GitHub 拉取源（摘要直连官方 GitHub 校验并检查协议兼容与 25.12.6 公共策略）", style="Title.TLabel").pack(anchor="w")

            row1 = tk.Frame(c1.inner, bg=PALETTE["card"])
            row1.pack(fill="x", pady=(8, 4))
            ttk.Label(row1, text="下载线路：", style="Card.TLabel").pack(side="left")
            cb = ttk.Combobox(
                row1,
                textvariable=self.mirror_choice_var,
                values=[m[0] for m in PRESET_MIRRORS],
                state="readonly",
                width=34,
            )
            self.mirror_combo = cb
            cb.pack(side="left", padx=(4, 12))
            cb.bind("<<ComboboxSelected>>", self._on_mirror_choice_changed)
            ttk.Label(row1, text="自定义 HTTPS 镜像（离线模式自动禁用）：", style="Card.TLabel").pack(side="left")
            self.custom_mirror_entry = ttk.Entry(row1, textvariable=self.custom_mirror_var, width=22)
            self.custom_mirror_entry.configure(state="disabled" if self._is_offline_mode() else "normal")
            self.custom_mirror_entry.pack(side="left", fill="x", expand=True, padx=(4, 0))

            row1b = tk.Frame(c1.inner, bg=PALETTE["card"])
            row1b.pack(fill="x", pady=(4, 0))
            ttk.Label(
                row1b,
                text=f"离线包缓存目录：{self.cache_dir}",
                style="Muted.TLabel",
            ).pack(side="left")
            ttk.Button(row1b, text="打开缓存目录", command=lambda: self._open_folder(self.cache_dir)).pack(side="right")

            row1c = tk.Frame(c1.inner, bg=PALETTE["card"])
            row1c.pack(fill="x", pady=(6, 0))
            ttk.Checkbutton(
                row1c,
                text="启动时自动检查 GitHub 补丁更新（发现新补丁显示提醒）",
                variable=self.auto_check_updates_var,
                style="Card.TCheckbutton",
                command=self._persist_gui_prefs,
            ).pack(side="left")
            self.btn_revert_patch = ttk.Button(row1c, text="回退内置基线", command=self._action_revert_patch)
            self._refresh_revert_button()
            self.btn_revert_patch.pack(side="right")
            ttk.Button(
                row1c,
                text="导入离线补丁 (.f50patch)",
                command=self._action_import_offline_patch,
            ).pack(side="right", padx=(0, 6))
            ttk.Button(
                row1c,
                text="立即检查更新",
                style="Action.TButton",
                command=lambda: self._action_check_updates(manual=True),
            ).pack(side="right", padx=(0, 6))

            c2 = self._make_card(pad)
            c2.pack(fill="x", pady=(0, 10))
            ttk.Label(c2.inner, text="2. 电脑环境自动体检（工具与驱动安装前逐字节校验官方压缩包哈希）", style="Title.TLabel").pack(anchor="w", pady=(0, 6))

            self.env_labels: dict[str, tk.Label] = {}
            checks = [
                ("admin", "管理员权限"),
                ("path", "目录路径字符兼容性"),
                ("disk", "磁盘剩余空间 (需 >= 15 GiB)"),
                ("kit", "刷机脚本与受保护工具包"),
                ("driver", "展锐 WinUSB 驱动 (1782:4D00 & 4D03)"),
                ("adbkey", "本机 ADB RSA 密钥 (adbkey.pub)"),
            ]
            for key, name in checks:
                r = tk.Frame(c2.inner, bg=PALETTE["card"])
                r.pack(fill="x", pady=3)
                tk.Label(r, text=f"• {name}：", bg=PALETTE["card"], fg=PALETTE["text"], width=32, anchor="w", font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
                lbl = tk.Label(r, text="检测中...", bg=PALETTE["card"], fg=PALETTE["muted"], anchor="w", font=("Microsoft YaHei UI", 9))
                lbl.pack(side="left", fill="x", expand=True)
                self.env_labels[key] = lbl

            act = tk.Frame(pad, bg=PALETTE["bg"])
            act.pack(fill="x", pady=(4, 0))
            self.btn_prepare = ttk.Button(
                act,
                text="🚀 一键拉取并完成全部体检（推荐点这里）",
                style="Primary.TButton",
                command=self._action_full_prepare,
            )
            self.btn_prepare.pack(side="left", padx=(0, 8))
            ttk.Button(act, text="刷新体检", style="Action.TButton", command=self._refresh_env_cards_async).pack(side="left", padx=(0, 8))
            ttk.Button(act, text="下一步：选方案 →", style="Action.TButton", command=lambda: self.nb.select(self.tab_cfg)).pack(side="right")

        def _build_tab_cfg(self) -> None:
            pad = self.tab_cfg.body

            c1 = self._make_card(pad)
            c1.pack(fill="x", pady=(0, 10))
            ttk.Label(c1.inner, text="1. 选择刷机方案（3 选 1）", style="Title.TLabel").pack(anchor="w", pady=(0, 6))
            for pid, title, desc in PROFILES_UI:
                rb = ttk.Radiobutton(c1.inner, text=title, value=pid, variable=self.profile_var, style="Card.TRadiobutton", command=self._invalidate_approved_plan)
                rb.pack(anchor="w", pady=(2, 0))
                ttk.Label(c1.inner, text="    " + desc, style="Muted.TLabel").pack(anchor="w", pady=(0, 4))

            resize = tk.Frame(c1.inner, bg=PALETTE["card"])
            options = tk.Frame(resize, bg=PALETTE["card"])
            options.pack(fill="x")
            ttk.Label(options, text="OpenWrt 分区大小", style="Card.TLabel").pack(side="left", padx=(0, 12))
            ttk.Combobox(options, textvariable=self.size_var, values=_SIZE_OPTIONS,
                         state="readonly", width=25).pack(side="left")
            amount = ttk.Spinbox(options, from_=2, to=24, width=5, textvariable=self.custom_size_var)
            units = ttk.Label(options, text="GiB（2～24）", style="Muted.TLabel")
            hint = tk.Label(resize, bg=PALETTE["card"], anchor="w", justify="left", wraplength=690)
            hint.pack(fill="x", pady=(4, 0))
            self.android_usb_check = ttk.Checkbutton(
                c1.inner, variable=self.android_usb_var, style="Card.TCheckbutton",
                text="开启安卓 USB 网卡（RNDIS）",
            )
            self.android_usb_check.pack(anchor="w", pady=(4, 0))
            self.android_usb_hint = ttk.Label(c1.inner, style="Muted.TLabel")
            self.android_usb_hint.pack(anchor="w")

            def refresh_size(*_args: object) -> None:
                resize.pack_forget()
                if self.profile_var.get() == "3-dual-full":
                    resize.pack(fill="x", pady=(8, 4), before=self.android_usb_check)
                amount.pack_forget()
                units.pack_forget()
                if self.size_var.get() == "自定义":
                    amount.pack(side="left", padx=8)
                    units.pack(side="left")
                keep = self.size_var.get() == _SIZE_OPTIONS[0]
                hint.configure(text="沿用当前容量，重刷不调整分区表。" if keep else
                               "更改大小会清空安卓应用和数据，工具备份不包含这些数据。请先另行备份。",
                               fg=PALETTE["muted" if keep else "err_fg"])

            def size_changed(*_args: object) -> None:
                self._invalidate_approved_plan()
                refresh_size()

            self.size_var.trace_add("write", size_changed)
            self.custom_size_var.trace_add("write", lambda *_: self._invalidate_approved_plan())
            self.profile_var.trace_add("write", size_changed)
            refresh_size()

            def refresh_usb_option(*_args: object) -> None:
                profile = self.profile_var.get()
                stock = profile == "2-dual-stock-openwrt"
                self.android_usb_var = self._usb_by_profile[profile]
                self.android_usb_check.configure(variable=self.android_usb_var)
                self.android_usb_check.state(["disabled"] if stock else ["!disabled"])
                note = "电脑可能使用 SIM 流量。" if self.android_usb_var.get() else "仅保留充电和 ADB。"
                self.android_usb_hint.configure(text="方案 2 保留原厂安卓的 USB 设置。" if stock else
                                                note + "「④ 故障修复」中已保存的选择优先。")

            for option in self._usb_by_profile.values():
                option.trace_add("write", lambda *_: self._invalidate_approved_plan())
                option.trace_add("write", refresh_usb_option)
            self.profile_var.trace_add("write", refresh_usb_option)
            refresh_usb_option()
            ttk.Checkbutton(
                c1.inner,
                text="同时安装干净离线 OpenClash（仅含空模板，不含任何个人节点与订阅，方案 2 / 3 生效）",
                variable=self.openclash_var,
                style="Card.TCheckbutton",
                command=self._invalidate_approved_plan,
            ).pack(anchor="w", pady=(4, 0))

            panel = tk.Frame(c1.inner, bg=PALETTE["card"])

            def toggle_addons() -> None:
                if panel.winfo_manager():
                    panel.pack_forget()
                else:
                    panel.pack(fill="x", pady=4)

            def choose_addons() -> None:
                path = filedialog.askdirectory(title="选择本地签名扩展目录", mustexist=True)
                if path:
                    self.addon_dir_var.set(path)

            ttk.Button(c1.inner, text="展开或收起离线扩展选择（默认全关）",
                       command=toggle_addons).pack(anchor="w", pady=4)
            ttk.Label(panel, text="仅方案 2 / 3，收起保留勾选。导入后不启用。蓝牙自动补依赖，Stage 3 需 268 模块。",
                      style="Muted.TLabel").pack(anchor="w")
            ttk.Label(panel, text="已存包缺版本下限会停止整批。仅当报告列出可另选的新包时才可分批。",
                      style="Muted.TLabel").pack(anchor="w")
            location = tk.Frame(panel, bg=PALETTE["card"])
            location.pack(fill="x", pady=4)
            ttk.Button(location, text="签名包目录", command=choose_addons).pack(side="left")
            ttk.Entry(location, textvariable=self.addon_dir_var).pack(side="left", fill="x", expand=True)
            self.addon_checkbuttons: dict[str, ttk.Checkbutton] = {}
            for stage, ids in _OPTIONAL_ADDONS.items():
                group = ttk.LabelFrame(panel, text=stage)
                group.pack(fill="x", pady=2)
                for i, name in enumerate(ids):
                    disabled = name in _GUI_DISABLED_ADDONS
                    cb = ttk.Checkbutton(
                        group,
                        text=f"{name}（已禁选）" if disabled else name,
                        variable=self.addon_vars[name],
                        style="Card.TCheckbutton",
                        state="disabled" if disabled else "normal",
                    )
                    cb.grid(row=i // 3, column=i % 3, sticky="w", padx=8)
                    self.addon_checkbuttons[name] = cb
            disabled_lines = "\n".join(f"• {name}（已禁选）：{reason}" for name, reason in _GUI_DISABLED_ADDONS.items())
            self.addon_disabled_note_lbl = ttk.Label(panel, text=disabled_lines, style="Muted.TLabel")
            self.addon_disabled_note_lbl.pack(anchor="w", pady=(2, 0))

            c2 = self._make_card(pad)
            c2.pack(fill="x", pady=(0, 10))
            ttk.Label(c2.inner, text="2. 密码与备份路径设置（凭据全程经匿名管道传递，杜绝公共弱默认 Wi-Fi 密码）", style="Title.TLabel").pack(anchor="w", pady=(0, 8))

            r0 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r0.pack(fill="x", pady=4)
            ttk.Label(r0, text="原厂后台地址 (留空或 auto 自动识别)：", style="Card.TLabel", width=30).pack(side="left")
            self.webui_host_entry = ttk.Entry(r0, textvariable=self.webui_host_var, width=24)
            self.webui_host_entry.pack(side="left", padx=(0, 8))
            ttk.Button(r0, text="自动探测 IP", style="Action.TButton", command=self._action_detect_webui_host).pack(side="left", padx=(0, 6))
            self.webui_host_status = tk.Label(r0, text="自动识别修改后的原厂 IP（如 192.168.10.1）", bg=PALETTE["card"], fg=PALETTE["muted"], font=("Microsoft YaHei UI", 9))
            self.webui_host_status.pack(side="left")

            r1 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r1.pack(fill="x", pady=4)
            ttk.Label(r1, text="原厂后台管理员密码：", style="Card.TLabel", width=30).pack(side="left")
            self.webui_pw_entry = ttk.Entry(r1, textvariable=self.webui_pw_var, show="*", width=24)
            self.webui_pw_entry.pack(side="left", padx=(0, 8))
            ttk.Button(r1, text="立即验证密码（不重启）", style="Action.TButton", command=self._action_test_webui_pw).pack(side="left", padx=(0, 6))
            self.webui_pw_status = tk.Label(r1, text="机身背面贴纸密码或已改密码", bg=PALETTE["card"], fg=PALETTE["muted"], font=("Microsoft YaHei UI", 9))
            self.webui_pw_status.pack(side="left")

            r2 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r2.pack(fill="x", pady=4)
            ttk.Label(r2, text="OpenWrt 热点名称 (SSID)：", style="Card.TLabel", width=30).pack(side="left")
            ttk.Entry(r2, textvariable=self.wifi_ssid_var, width=22).pack(side="left", padx=(0, 12))
            ttk.Checkbutton(
                r2,
                text="自动生成本机唯一 16 位 Wi-Fi 密码（推荐）",
                variable=self.auto_wifi_pw_var,
                style="Card.TCheckbutton",
                command=self._toggle_wifi_pw_entry,
            ).pack(side="left")
            self.wifi_pw_entry = ttk.Entry(r2, textvariable=self.wifi_pw_var, show="*", width=18, state="disabled")
            self.wifi_pw_entry.pack(side="right")

            r3 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r3.pack(fill="x", pady=4)
            ttk.Checkbutton(
                r3,
                text="自动生成高强度随机 OpenWrt 管理员 (root) 密码（推荐，刷完保存在本机凭据文件）",
                variable=self.gen_root_pw_var,
                style="Card.TCheckbutton",
                command=self._toggle_root_pw_entry,
            ).pack(side="left")
            self.custom_root_pw_entry = ttk.Entry(r3, textvariable=self.custom_root_pw_var, show="*", width=18, state="disabled")
            self.custom_root_pw_entry.pack(side="right")

            r4 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r4.pack(fill="x", pady=4)
            ttk.Label(r4, text="本机备份与工作目录 (需 >= 15GB)：", style="Card.TLabel", width=30).pack(side="left")
            ttk.Entry(r4, textvariable=self.session_dir_var, width=40).pack(side="left", fill="x", expand=True, padx=(0, 8))
            ttk.Button(r4, text="选择目录...", command=self._choose_session_dir).pack(side="left")

            nav = tk.Frame(pad, bg=PALETTE["bg"])
            nav.pack(fill="x", pady=(4, 0))
            ttk.Button(nav, text="← 上一步", command=lambda: self.nb.select(self.tab_env)).pack(side="left")
            ttk.Button(nav, text="下一步：备份与刷机 →", style="Primary.TButton", command=lambda: self.nb.select(self.tab_run)).pack(side="right")

        def _build_tab_run(self) -> None:
            pad = self.tab_run.body

            warn = tk.Frame(pad, bg=PALETTE["warn_bg"], highlightbackground="#FCD34D", highlightthickness=1, padx=12, pady=8)
            warn.pack(fill="x", pady=(0, 10))
            warn_lbl = tk.Label(
                warn,
                text="安全红线：必须依次完成「① 只读备份 -> ② 离线干跑预览（绑定本机设备指纹与计划哈希）-> ③ 正式刷入」。刷写期间窗口会自动锁定，严禁拔线或断电！",
                bg=PALETTE["warn_bg"],
                fg=PALETTE["warn_fg"],
                font=("Microsoft YaHei UI", 9, "bold"),
                anchor="w",
                justify="left",
                wraplength=760,
            )
            warn_lbl.pack(fill="x")
            self._dynamic_wrap_labels.append((warn_lbl, 90))

            c1 = self._make_card(pad)
            c1.pack(fill="x", pady=(0, 8))
            r1 = tk.Frame(c1.inner, bg=PALETTE["card"])
            r1.pack(fill="x")
            left1 = tk.Frame(r1, bg=PALETTE["card"])
            left1.pack(side="left", fill="x", expand=True)
            ttk.Label(left1, text="步骤 A：只读备份原厂启动槽及刷写目标（约 2~5 分钟）", style="Title.TLabel").pack(anchor="w")
            d1 = tk.Label(
                left1,
                text="读取并校验本机原厂启动槽和刷写目标。常规备份可能缺少 userdata、cache、blackbox 和 eMMC boot1。",
                bg=PALETTE["card"],
                fg=PALETTE["muted"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
                justify="left",
                wraplength=600,
            )
            d1.pack(anchor="w", fill="x")
            self._dynamic_wrap_labels.append((d1, 340))
            ttk.Button(r1, text="打开备份目录", command=lambda: self._open_folder(Path(self.session_dir_var.get()) / "backup")).pack(side="right", padx=(6, 0))
            ttk.Button(r1, text="① 只读备份原厂分区", style="Action.TButton", command=self._action_backup_only).pack(side="right")

            c2 = self._make_card(pad)
            c2.pack(fill="x", pady=(0, 8))
            r2 = tk.Frame(c2.inner, bg=PALETTE["card"])
            r2.pack(fill="x")
            left2 = tk.Frame(r2, bg=PALETTE["card"])
            left2.pack(side="left", fill="x", expand=True)
            ttk.Label(left2, text="步骤 B：100% 离线干跑预览与安全审批（必做门禁）", style="Title.TLabel").pack(anchor="w")
            self.plan_badge_lbl = tk.Label(
                left2,
                text="尚未生成已批准的离线写入计划（完成步骤 B 后才能解锁步骤 C）",
                bg=PALETTE["card"],
                fg=PALETTE["warn_fg"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
                justify="left",
                wraplength=600,
            )
            self.plan_badge_lbl.pack(anchor="w", fill="x")
            self._dynamic_wrap_labels.append((self.plan_badge_lbl, 290))
            ttk.Button(r2, text="② 生成并核对干跑预览", style="Action.TButton", command=self._action_dry_run_plan).pack(side="right")

            c3 = self._make_card(pad)
            c3.pack(fill="x", pady=(0, 8))
            r3 = tk.Frame(c3.inner, bg=PALETTE["card"])
            r3.pack(fill="x")
            left3 = tk.Frame(r3, bg=PALETTE["card"])
            left3.pack(side="left", fill="x", expand=True)
            ttk.Label(left3, text="步骤 C：按已批准计划正式刷入与自动配网（约 5~10 分钟）", style="Title.TLabel").pack(anchor="w")
            d3 = tk.Label(
                left3,
                text="严格绑定步骤 B 的 flash_plan.json 摘要与本机设备指纹（方案 3 含二阶段写入活动安卓槽），逐分区读回核对并保持防断网隔离。",
                bg=PALETTE["card"],
                fg=PALETTE["muted"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
                justify="left",
                wraplength=600,
            )
            d3.pack(anchor="w", fill="x")
            self._dynamic_wrap_labels.append((d3, 290))
            degraded_init_state = "normal" if self._trusted_runtime_available else "disabled"
            self.btn_execute = ttk.Button(r3, text="🚀 ③ 开始正式刷入", style="Primary.TButton", command=self._action_execute_auto, state=degraded_init_state)
            self.btn_execute.pack(side="right")

            c4 = self._make_card(pad, padding=10)
            c4.pack(fill="x")
            r4 = tk.Frame(c4.inner, bg=PALETTE["card"])
            r4.pack(fill="x")
            ttk.Label(r4, text="刷完快捷入口：", style="Title.TLabel").pack(side="left", padx=(0, 10))
            ttk.Button(r4, text="打开 OpenWrt 后台 (192.168.77.1)", command=lambda: webbrowser.open("http://192.168.77.1")).pack(side="left", padx=(0, 6))
            ttk.Button(r4, text="查看本机凭据文件", command=self._action_show_credentials).pack(side="left", padx=(0, 6))
            ttk.Button(r4, text="打开工作目录", command=lambda: self._open_folder(Path(self.session_dir_var.get()))).pack(side="left")

        def _fault_desc(self, parent: tk.Widget, text: str, *, fg: str | None = None, margin: int = 110) -> tk.Label:
            lbl = tk.Label(
                parent,
                text=text,
                bg=PALETTE["card"],
                fg=fg or PALETTE["muted"],
                font=("Microsoft YaHei UI", 9),
                anchor="w",
                justify="left",
                wraplength=740,
            )
            lbl.pack(anchor="w", fill="x", pady=(0, 6))
            self._dynamic_wrap_labels.append((lbl, margin))
            return lbl

        def _build_tab_tools(self) -> None:
            """Tab ④: pick the observed symptom (card 1), then follow the matching guided repair (card 2)."""
            pad = self.tab_tools.body
            degraded_state = "normal" if self._trusted_runtime_available else "disabled"
            self._rescue_preview: dict[str, Any] | None = None
            self._reconcile_preview: dict[str, Any] | None = None
            self._rescue_choice_map: dict[str, dict[str, Any]] = {}
            self._rescue_target_widgets: list[tuple[Any, dict[str, Any]]] = []
            self.fault_scenario_var = tk.StringVar(value="usb_bootloop")
            self.rescue_target_var = tk.StringVar(value="")

            if not self._trusted_runtime_available:
                warn = tk.Frame(pad, bg=PALETTE["warn_bg"], highlightbackground="#FCD34D", highlightthickness=1, padx=12, pady=8)
                warn.pack(fill="x", pady=(0, 10))
                tk.Label(
                    warn,
                    text=(
                        "受限只读模式：程序的保护文件夹没有通过安全检查，刷机和修复按钮已停用，只能导出诊断报告。\n"
                        "请这样处理：① 关闭其他刷机助手窗口；② 在杀毒软件里信任本程序和 C:\\ProgramData\\F50Pro-Flasher；"
                        "③ 重启电脑，再打开本程序。"
                    ),
                    bg=PALETTE["warn_bg"],
                    fg=PALETTE["warn_fg"],
                    font=("Microsoft YaHei UI", 9, "bold"),
                    anchor="w",
                    justify="left",
                ).pack(fill="x")

            # --- Card 1: symptom selector ---
            c1 = self._make_card(pad)
            c1.pack(fill="x", pady=(0, 10))
            ttk.Label(
                c1.inner, text="选择遇到的问题（点击对应故障现象，只做必要修复，尽量不动数据）", style="Title.TLabel"
            ).pack(anchor="w", pady=(0, 6))
            self.fault_radio_buttons: dict[str, Any] = {}
            for key, label in FAULT_SCENARIOS:
                rb = ttk.Radiobutton(
                    c1.inner,
                    text=label,
                    value=key,
                    variable=self.fault_scenario_var,
                    command=self._on_fault_scenario_changed,
                    style="Card.TRadiobutton",
                )
                rb.pack(anchor="w", pady=1)
                self.fault_radio_buttons[key] = rb

            # --- Card 2: dynamic guided repair ---
            c2 = self._make_card(pad)
            c2.pack(fill="x", pady=(0, 10))
            ttk.Label(c2.inner, text="修复向导", style="Title.TLabel").pack(anchor="w", pady=(0, 6))
            self.fault_detail_container = tk.Frame(c2.inner, bg=PALETTE["card"])
            self.fault_detail_container.pack(fill="x")
            self.fault_frames: dict[str, tk.Frame] = {}
            for key, _label in FAULT_SCENARIOS:
                self.fault_frames[key] = tk.Frame(self.fault_detail_container, bg=PALETTE["card"])

            # 1. USB bootloop -> backup-bound boot slot rescue
            f1 = self.fault_frames["usb_bootloop"]
            self._fault_desc(
                f1,
                "适用：刷机后或切换系统后设备反复重启、电脑上 USB 设备不停地出现又消失。\n"
                "只读检测无需备份。执行修复必须有本机完整备份（工作目录下的 backup），只改 misc+2048 共 32 字节的启动控制块。\n"
                "步骤：① 只读检测 —— 设备会在下一次重启经过下载口时被自动抓住，读取分区头和本机身份分区来判断 _a / _b 哪个能启动；"
                "② 从列表中选择标记为「有效」的槽位再执行修复（空槽/不可启动的槽位无法选择）。",
            )
            r1 = tk.Frame(f1, bg=PALETTE["card"])
            r1.pack(fill="x", pady=(0, 6))
            self.btn_rescue_probe = ttk.Button(
                r1, text="① 只读检测当前槽位（不改数据）", style="Action.TButton", command=self._action_rescue_probe, state=degraded_state
            )
            self.btn_rescue_probe.pack(side="left", padx=(0, 8))
            self.btn_rescue_execute = ttk.Button(
                r1, text="② 执行槽位修复（仅写 32 字节）", style="Primary.TButton", command=self._action_rescue_execute, state="disabled"
            )
            self.btn_rescue_execute.pack(side="left")
            self.rescue_status_lbl = self._fault_desc(f1, _format_rescue_slot_status(None), fg=PALETTE["text"])
            self.rescue_targets_frame = tk.Frame(f1, bg=PALETTE["card"])
            self.rescue_targets_frame.pack(fill="x")

            # 2. Host lost network / cannot open 192.168.77.1
            f2 = self.fault_frames["usb_net"]
            self._fault_desc(
                f2,
                "安卓 USB 网卡（RNDIS）　仅限方案 1、3。先切回安卓，再用数据线连接已获 ADB 授权的电脑。"
                "方案 2 保留原厂设置。切换时 USB 会短暂断开。",
            )
            controls = tk.Frame(f2, bg=PALETTE["card"])
            controls.pack(fill="x")
            self.android_usb_buttons = {}
            for action, label in (("status", "读取状态"), ("on", "开启安卓 USB 网卡"), ("off", "关闭并保留 ADB")):
                btn = ttk.Button(controls, text=label, state=degraded_state,
                                 command=lambda value=action: self._action_android_usb(value))
                btn.pack(side="left", padx=(0, 8))
                self.android_usb_buttons[action] = btn
            self._fault_desc(
                f2,
                "适用：插上 F50 Pro 后电脑整体断网，或浏览器打不开 192.168.77.1 / 原厂后台。\n"
                "修复会把设备 USB 网卡改成静态管理地址（不抢电脑默认路由），并核验路由与连通性；拔掉设备后可一键恢复原网卡快照。",
            )
            r2 = tk.Frame(f2, bg=PALETTE["card"])
            r2.pack(fill="x")
            self.btn_repair_usb_net = ttk.Button(
                r2, text="修复 USB 网卡 + 防断网隔离", style="Action.TButton", command=self._action_repair_usb_net, state=degraded_state
            )
            self.btn_repair_usb_net.pack(side="left", padx=(0, 8))
            self.btn_restore_host_net = ttk.Button(
                r2, text="拔线后恢复原网卡快照", command=self._action_restore_host_net, state=degraded_state
            )
            self.btn_restore_host_net.pack(side="left")

            # 3. BROM never shows up / serial driver
            f3 = self.fault_frames["brom_driver"]
            self._fault_desc(
                f3,
                "适用：一直停在 Waiting for boot_diag、提示 find port failed，或设备管理器里出现 SPRD U2S Diag 串口 / 黄色感叹号。\n"
                "修复会校验驱动安装包后以 --force --all 预装 1782:4D00 与 1782:4D03 的 WinUSB 驱动并核验入库。",
            )
            r3 = tk.Frame(f3, bg=PALETTE["card"])
            r3.pack(fill="x")
            self.btn_install_drivers = ttk.Button(
                r3, text="重装展锐 WinUSB 驱动 (--force --all)", style="Action.TButton", command=self._action_install_drivers, state=degraded_state
            )
            self.btn_install_drivers.pack(side="left")

            # 4. Interrupted write / leftover lock
            f4 = self.fault_frames["interrupted_lock"]
            self._fault_desc(
                f4,
                "适用：刷机、回退或急救途中断电/拔线/关闭了程序，再次操作时提示存在未闭环写入锁。\n"
                "① 只读核查会检查 flash-run / rollback-run / rescue-run 中的写入锁与状态记录，判断设备是否可能被部分写入；"
                "② 只有核查结果一致时才允许解锁（检测到部分写入时会建议先做「1. 启动槽位急救」）。",
            )
            r4 = tk.Frame(f4, bg=PALETTE["card"])
            r4.pack(fill="x", pady=(0, 6))
            self.btn_reconcile_check = ttk.Button(
                r4, text="① 只读核查中断锁与写入状态", style="Action.TButton", command=self._action_reconcile_check, state=degraded_state
            )
            self.btn_reconcile_check.pack(side="left", padx=(0, 8))
            self.btn_reconcile_clear = ttk.Button(
                r4, text="② 按核查结果安全解锁", command=self._action_reconcile_clear, state="disabled"
            )
            self.btn_reconcile_clear.pack(side="left")
            self.reconcile_status_lbl = self._fault_desc(f4, _format_reconcile_summary(None), fg=PALETTE["text"])

            # 5. Strict controlled rollback with stock backup
            f5 = self.fault_frames["controlled_rollback"]
            self._fault_desc(
                f5,
                "适用：保留了本工具做的原厂全量备份与 flash_plan.json，希望以最严格的校验切回原厂安卓。\n"
                "平时切回原厂安卓只需长按机身按键 5 秒；若进不去系统，「受控切回原厂安卓」会按本机备份槽位（_a 或 OTA 后的 _b）绑定预览哈希，"
                "在同一 SPRD4 会话内校验备份、GPT、设备身份、写前槽位与读回 SHA-256 后再重启。",
            )
            r5 = tk.Frame(f5, bg=PALETTE["card"])
            r5.pack(fill="x")
            self.btn_rollback_a = ttk.Button(
                r5, text="受控切回原厂安卓", style="Action.TButton", command=self._action_rollback_a, state=degraded_state
            )
            self.btn_rollback_a.pack(side="left")

            # 6. Health probe + sanitized report
            f6 = self.fault_frames["health_probe"]
            self._fault_desc(
                f6,
                "适用：能进系统，但不确定双系统、电脑隔离或网络哪一项有问题。\n"
                "一键只读体检不会修改设备；需要求助时导出脱敏诊断报告（自动隐藏密码、设备标识与隐私路径）。",
            )
            r6 = tk.Frame(f6, bg=PALETTE["card"])
            r6.pack(fill="x")
            self.btn_probe = ttk.Button(
                r6, text="一键只读体检 (probe)", style="Action.TButton", command=self._action_probe, state=degraded_state
            )
            self.btn_probe.pack(side="left", padx=(0, 8))
            self.btn_export_diag_tools = ttk.Button(r6, text="导出脱敏诊断报告 (.txt)", command=self._action_export_diag)
            self.btn_export_diag_tools.pack(side="left")

            # Always-available sanitized export (also works in degraded read-only mode)
            c3 = self._make_card(pad, padding=10)
            c3.pack(fill="x")
            r7 = tk.Frame(c3.inner, bg=PALETTE["card"])
            r7.pack(fill="x")
            ttk.Label(r7, text="任何问题都可以：", style="Title.TLabel").pack(side="left", padx=(0, 10))
            ttk.Button(r7, text="导出脱敏诊断报告 (.txt)", command=self._action_export_diag).pack(side="left")

            self._on_fault_scenario_changed()

        def _on_fault_scenario_changed(self) -> None:
            key = self.fault_scenario_var.get()
            if key not in self.fault_frames:
                key = FAULT_SCENARIOS[0][0]
                self.fault_scenario_var.set(key)
            for k, frame in self.fault_frames.items():
                if k != key:
                    frame.pack_forget()
            if not self.fault_frames[key].winfo_manager():
                self.fault_frames[key].pack(fill="x")

        def _open_fault_center(self, scenario: str) -> None:
            """Jump to Tab ④ and show the guided repair for one symptom scenario."""
            if scenario not in self.fault_frames:
                scenario = FAULT_SCENARIOS[0][0]
            self.nb.select(self.tab_tools)
            self.fault_scenario_var.set(scenario)
            self._on_fault_scenario_changed()

        # ------------------------------------------------------------------
        # Thread-safe UI Queue & Logging
        # ------------------------------------------------------------------
        def _post_ui(self, event_type: str, payload: Any = None) -> None:
            if not self._closing:
                self.ui_queue.put((event_type, payload))

        def log_from_worker(
            self,
            msg: str,
            tag: str = "",
            *,
            secrets: list[str] | None = None,
            extra_redact_paths: list[str | Path] | None = None,
        ) -> None:
            clean = sanitize_diagnostic_text(msg, secrets=secrets, extra_redact_paths=extra_redact_paths)
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            self._post_ui("log", (f"[{ts}] {clean}", tag))

        def log_ui(self, msg: str, tag: str = "") -> None:
            secrets = [s for s in (self.webui_pw_var.get(), self.wifi_pw_var.get(), self.custom_root_pw_var.get()) if s]
            self.log_from_worker(msg, tag, secrets=secrets, extra_redact_paths=[self.workspace_dir, self.session_dir_var.get()])

        def _drain_ui_queue(self) -> None:
            if self._closing:
                return
            for _ in range(120):
                try:
                    ev, payload = self.ui_queue.get_nowait()
                except queue.Empty:
                    break
                if ev == "log":
                    line, tag = payload
                    self.full_log_lines.append(line)
                    if len(self.full_log_lines) > 3000:
                        self.full_log_lines = self.full_log_lines[-2000:]
                    self.log_box.configure(state="normal")
                    if tag:
                        self.log_box.insert("end", line + "\n", tag)
                    else:
                        low = line.lower()
                        auto_tag = ""
                        if "[ok]" in low or '"overall_status": "pass"' in low or '"checks_passed": true' in low:
                            auto_tag = "OK"
                        elif "[err]" in low or "error" in low or "failed" in low or "traceback" in low:
                            auto_tag = "ERR"
                        elif "[warn]" in low or "waiting for" in low:
                            auto_tag = "WARN"
                        self.log_box.insert("end", line + "\n", auto_tag)
                    self.log_box.see("end")
                    self.log_box.configure(state="disabled")
                elif ev == "call":
                    try:
                        payload()
                    except Exception as exc:
                        err_msg = sanitize_diagnostic_text(
                            f"[ERR] UI 回调执行异常：{type(exc).__name__}: {exc}",
                            secrets=[
                                s
                                for s in (self.webui_pw_var.get(), self.wifi_pw_var.get(), self.custom_root_pw_var.get())
                                if s
                            ],
                            extra_redact_paths=[self.workspace_dir, self.session_dir_var.get()],
                        )
                        try:
                            print(err_msg, file=sys.stderr, flush=True)
                        except Exception:
                            pass
                        ts = datetime.datetime.now().strftime("%H:%M:%S")
                        formatted = f"[{ts}] {err_msg}"
                        self.full_log_lines.append(formatted)
                        try:
                            self.log_box.configure(state="normal")
                            self.log_box.insert("end", formatted + "\n", "ERR")
                            self.log_box.see("end")
                            self.log_box.configure(state="disabled")
                        except Exception:
                            pass
            self.root.after(60, self._drain_ui_queue)

        def _clear_log(self) -> None:
            self.full_log_lines.clear()
            self.log_box.configure(state="normal")
            self.log_box.delete("1.0", "end")
            self.log_box.configure(state="disabled")

        def _invalidate_approved_plan(self) -> None:
            self._approved_plan = None
            if hasattr(self, "rescue_targets_frame"):
                self._apply_rescue_preview(None)
            if hasattr(self, "reconcile_status_lbl"):
                self._apply_reconcile_preview(None)
            if hasattr(self, "plan_badge_lbl"):
                self.plan_badge_lbl.configure(
                    text="参数已变更：请重新运行「② 生成并核对干跑预览」以绑定新计划摘要",
                    fg=PALETTE["warn_fg"],
                )

        def _set_busy(self, is_busy: bool, step_text: str = "", *, is_flash: bool = False) -> None:
            self.busy = is_busy
            self.active_is_flash = is_flash if is_busy else False
            if step_text:
                self.status_step_var.set(step_text)
            if hasattr(self, "mirror_combo"):
                self.mirror_combo.configure(state="disabled" if is_busy else "readonly")
            if hasattr(self, "custom_mirror_entry"):
                self.custom_mirror_entry.configure(state="disabled" if (is_busy or self._is_offline_mode()) else "normal")
            if is_busy:
                self.progress.start(12)
                if self.active_is_flash:
                    self.stop_btn.configure(text="刷写中禁止中断", state="disabled")
                else:
                    self.stop_btn.configure(text="停止当前任务", state="normal")
            else:
                self.progress.stop()
                self.stop_btn.configure(text="停止当前任务", state="disabled")

        def _show_diag_banner(self, diag: dict[str, Any]) -> None:
            self.last_diag = diag
            self.diag_title_lbl.configure(text=f"自动排查诊断：{diag['title']}")
            steps_txt = "\n".join(f"  {i}. {s}" for i, s in enumerate(diag.get("steps") or [], 1))
            self.diag_body_lbl.configure(text=f"原因：{diag['cause']}\n建议操作：\n{steps_txt}")
            # The banner always has a fixed [导出脱敏诊断报告] button: hide the fix button when it would duplicate it.
            fix_action = diag.get("fix_action")
            fix_label = (diag.get("fix_label") or "").strip()
            if fix_action in ("export_diag", "export_report", None) or fix_label == "导出脱敏诊断报告":
                self.diag_fix_btn.pack_forget()
            else:
                self.diag_fix_btn.configure(text=diag.get("fix_label") or "一键修复")
                self.diag_fix_btn.pack(side="left", padx=(0, 8), before=self.diag_export_btn)
            self.diag_frame.pack_forget()
            self.diag_frame.pack(side="bottom", fill="x", padx=12, pady=(4, 2), before=self.nb)

        def _hide_diag_banner(self) -> None:
            self.diag_frame.pack_forget()

        def _run_diag_fix(self) -> None:
            if not self.last_diag:
                return
            action = self.last_diag.get("fix_action")
            self._hide_diag_banner()
            if action == "install_drivers":
                self._action_install_drivers()
            elif action == "focus_webui_password":
                self.nb.select(self.tab_cfg)
                self.webui_pw_entry.focus_set()
            elif action == "confirm_mu3356":
                self._confirm_mu3356()
            elif action == "refresh_radar":
                self._trigger_radar_now()
            elif action == "repair_usb_network":
                self._action_repair_usb_net()
            elif action == "generate_adb_key":
                self._action_generate_adb_key()
            elif action == "switch_mirror" and self._is_offline_mode():
                self.nb.select(self.tab_env)
                messagebox.showinfo("当前是离线模式", "离线模式不会联网。需要下载时，请先把上面的「下载线路」改成其他选项，再点「一键拉取并完成全部体检」。")
            elif action == "switch_mirror":
                self.custom_mirror_var.set("")
                cur = self.mirror_choice_var.get()
                if cur == PRESET_MIRRORS[1][0]:
                    self.mirror_choice_var.set(PRESET_MIRRORS[2][0])
                else:
                    self.mirror_choice_var.set(PRESET_MIRRORS[1][0])
                self._on_mirror_choice_changed()
                self.nb.select(self.tab_env)
                self.log_ui(f"[INFO] 已自动切换大包下载加速镜像为：{self.mirror_choice_var.get()}，准备重试。", "INFO")
                self._action_full_prepare()
            elif action == "open_fault_interrupted_lock":
                self._open_fault_center("interrupted_lock")
            elif action == "open_fault_usb_bootloop":
                self._open_fault_center("usb_bootloop")
            elif action == "new_workdir":
                base = Path(self.session_dir_var.get())
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                new_dir = base.parent / f"my-f50pro-{stamp}"
                self.session_dir_var.set(str(new_dir))
                self.log_ui("[OK] 已切换至全新独立设备工作目录。", "OK")
                self.nb.select(self.tab_run)
            else:
                self._action_export_diag()

        def _ask_label_is_mu3356(self) -> bool:
            return bool(messagebox.askyesno(
                "确认设备型号",
                "请看机身标签上的型号。\n\n"
                "只有标签写的是 MU3356 才能继续。MU3353 / MU5353（焕新版）进入刷机模式会直接变砖，请选「否」并拔掉设备。\n\n"
                "现在连接的这台设备，标签上的型号是 MU3356 吗？",
                icon="warning",
                default="no",
            ))

        def _confirm_mu3356(self) -> None:
            # Asked when the operation starts, not here: another device may be plugged in before that.
            self._mu3356_ask_each_time = True
            messagebox.showinfo(
                "对照标签确认型号",
                "请重新点击刚才的操作。开始之前会请你对照机身标签确认型号，每次操作都会问一遍，确认是 MU3356 才会继续。",
            )

        def _take_model_confirmation(self) -> bool | None:
            """Ask for the label of the device plugged in now. None means the user said it is not an MU3356."""
            # OpenWrt cannot report the model, so do not let the operation fail first. Its USB id proves nothing either:
            # other Linux gadgets use 1D6B:0104 too.
            only_openwrt = list(self.last_usb_state.get("present_modes") or []) == ["openwrt"]
            if self._mu3356_ask_each_time or only_openwrt:
                return True if self._ask_label_is_mu3356() else None
            return False

        def _worker_env_from_cfg(self, cfg: dict[str, Any]) -> dict[str, str]:
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["F50PRO_GUI_WORKER"] = "1"
            if self._op_model_confirmed:
                env["F50PRO_CONFIRMED_MODEL"] = "MU3356"
            else:
                env.pop("F50PRO_CONFIRMED_MODEL", None)
            env["F50PRO_ACTIVE_PATCH_ROOT"] = str(cfg["kit_root"])
            env["F50PRO_ACTIVE_PATCH_TAG"] = str(cfg["kit_version"])
            if cfg["kit_root"] != bundled_kit_root().resolve() and self.active_kit_sha256:
                env["F50PRO_ACTIVE_PATCH_SHA256"] = self.active_kit_sha256
            else:
                env.pop("F50PRO_ACTIVE_PATCH_SHA256", None)
            mirror = cfg["mirror_prefix"]
            if mirror and mirror != "__OFFLINE__":
                env["F50PRO_GITHUB_MIRROR"] = mirror
            else:
                env.pop("F50PRO_GITHUB_MIRROR", None)
            return env

        def _toggle_root_pw_entry(self) -> None:
            self.custom_root_pw_entry.configure(state="disabled" if self.gen_root_pw_var.get() else "normal")

        def _toggle_wifi_pw_entry(self) -> None:
            self.wifi_pw_entry.configure(state="disabled" if self.auto_wifi_pw_var.get() else "normal")

        def _choose_session_dir(self) -> None:
            chosen = filedialog.askdirectory(initialdir=str(self.workspace_dir), title="选择备份与工作目录（建议纯英文路径且预留 >= 15 GiB）")
            if chosen:
                chosen_p = Path(chosen)
                if _has_reparse_in_ancestry(chosen_p):
                    messagebox.showerror("不安全的工作目录", f"不能用链接或 OneDrive 等云同步文件夹作为工作目录，请选本地磁盘上的普通文件夹，例如 D:\\F50Pro：\n{chosen_p}")
                    return
                self.session_dir_var.set(chosen)
                self._refresh_env_cards_async()

        def _open_folder(self, path: Path) -> None:
            try:
                path.mkdir(parents=True, exist_ok=True)
                if sys.platform == "win32":
                    os.startfile(str(path))  # type: ignore[attr-defined]
                else:
                    webbrowser.open(path.as_uri())
            except Exception as exc:
                messagebox.showerror("无法打开文件夹", str(exc))

        # ------------------------------------------------------------------
        # Live USB Radar
        # ------------------------------------------------------------------
        def _schedule_usb_radar(self) -> None:
            if self._closing:
                return
            if not self.busy and not self._radar_running:
                self._trigger_radar_now()
            self.root.after(2800, self._schedule_usb_radar)

        def _trigger_radar_now(self) -> None:
            if self._radar_running:
                return
            self._radar_running = True
            cur_webui_host = self.webui_host_var.get().strip() or "auto"
            host_seq = self._webui_host_edit_seq

            def worker() -> None:
                try:
                    info = detect_usb_device_state(probe_network=True, webui_host=cur_webui_host)
                except Exception as exc:
                    info = {"state": "query_error", "query_ok": False, "present_modes": [], "label": f"USB 检测异常: {exc}", "issues": []}
                finally:
                    self._radar_running = False
                self._post_ui("call", lambda: self._apply_usb_radar(info, host_seq=host_seq))

            threading.Thread(target=worker, daemon=True).start()

        def _apply_usb_radar(self, info: dict[str, Any], *, host_seq: int | None = None) -> None:
            self.last_usb_state = info
            state = info.get("state")
            issues = info.get("issues") or []
            det_host = str(info.get("webui_host") or "")
            if det_host and (host_seq is None or self._webui_host_edit_seq == host_seq):
                self._detected_webui_host = det_host
                if hasattr(self, "webui_host_status"):
                    cur_val = self.webui_host_var.get().strip().lower()
                    if cur_val in ("", "auto"):
                        self.webui_host_status.configure(text=f"✓ 已自动识别：{det_host}", fg=PALETTE["ok_fg"])
                    else:
                        self.webui_host_status.configure(text=f"当前使用：{det_host}", fg=PALETTE["ok_fg"])
            has_err = any(i.get("severity") == "error" for i in issues)
            wrong_model = any(i.get("code") == "WRONG_DEVICE_MODEL" for i in issues)

            if wrong_model or has_err or not info.get("query_ok", True):
                bg, fg, border = PALETTE["err_bg"], PALETTE["err_fg"], "#FCA5A5"
            elif state in ("stock_android", "openwrt", "brom") and not issues:
                bg, fg, border = PALETTE["ok_bg"], PALETTE["ok_fg"], "#6EE7B7"
            elif state == "disconnected":
                bg, fg, border = PALETTE["warn_bg"], PALETTE["warn_fg"], "#FCD34D"
            else:
                bg, fg, border = PALETTE["info_bg"], PALETTE["info_fg"], "#BFDBFE"

            for w in (self.radar_wrap, self.radar_left, self.radar_btns):
                w.configure(bg=bg)
            self.radar_wrap.configure(highlightbackground=border)
            self.radar_title_lbl.configure(text=f"● {info.get('label', '')}", bg=bg, fg=fg)
            if issues:
                self.radar_hint_lbl.configure(text=issues[0].get("message", ""), bg=bg, fg=PALETTE["text"])
            elif state == "stock_android":
                self.radar_hint_lbl.configure(text="原厂后台在线（仅作状态提示；实际身份由备份与刷写前 GPT/指纹双重核验锁定）。", bg=bg, fg=PALETTE["text"])
            elif state == "openwrt":
                self.radar_hint_lbl.configure(text="OpenWrt 在线，可打开 http://192.168.77.1 或在「④ 故障修复与急救中心」中一键只读体检。", bg=bg, fg=PALETTE["text"])
            elif state == "brom":
                self.radar_hint_lbl.configure(text="已处于展锐刷机口且全部接口均绑定 WinUSB，可执行受控操作。", bg=bg, fg=PALETTE["text"])

            self.btn_execute.configure(state="disabled" if (wrong_model or not self._trusted_runtime_available) else "normal")
            self._update_radar_driver_btn()

        def _update_radar_driver_btn(self) -> None:
            if not self._trusted_runtime_available:
                if self.radar_drv_btn.winfo_manager():
                    self.radar_drv_btn.pack_forget()
                return
            drv = self._last_drv_store
            drv_bad = drv is not None and (not drv.get("installed") or bool(drv.get("conflicting_serial_infs")))
            usb_bad = any(
                i.get("code") == "BROM_DRIVER_NOT_WINUSB" for i in (self.last_usb_state.get("issues") or [])
            )
            if drv_bad or usb_bad:
                if self.radar_drv_btn.winfo_manager() != "pack":
                    self.radar_drv_btn.pack(side="left")
            elif self.radar_drv_btn.winfo_manager():
                self.radar_drv_btn.pack_forget()

        # ------------------------------------------------------------------
        # Environment Cards Refresh
        # ------------------------------------------------------------------
        def _refresh_env_cards_async(self) -> None:
            session_dir = Path(self.session_dir_var.get())
            tools_dir = self.tools_dir
            kit_ver = self.active_kit_version
            trusted_ok = self._trusted_runtime_available
            trusted_err = self._trusted_runtime_error

            def worker() -> None:
                admin = is_windows_admin()
                p_sess = check_native_tool_path_compat(session_dir)
                if not trusted_ok or tools_dir is None:
                    p_tools = {"ok": False, "reason": f"受保护目录 ACL 校验未通过 ({trusted_err or 'ProgramData'})"}
                    spd_ok = False
                else:
                    p_tools = check_native_tool_path_compat(tools_dir)
                    spd_ok = (tools_dir / "host-tools-win64" / "spd_dump_251" / "spd_dump.exe").is_file()
                path_ok = p_tools["ok"] and p_sess["ok"]
                path_msg = "通过" if path_ok else (p_tools.get("reason") or p_sess.get("reason") or "路径不兼容")
                disk = check_disk_space(session_dir)
                drv = inspect_unisoc_drivers()
                adb_pub = (Path.home() / ".android" / "adbkey.pub").is_file()
                self._post_ui("call", lambda: self._render_env_cards(admin, path_ok, path_msg, disk, drv, adb_pub, spd_ok, kit_ver))

            threading.Thread(target=worker, daemon=True).start()

        def _render_env_cards(
            self,
            admin: bool,
            path_ok: bool,
            path_msg: str,
            disk: dict[str, Any],
            drv: dict[str, Any],
            adb_pub: bool,
            spd_ok: bool,
            kit_ver: str,
        ) -> None:
            self._last_drv_store = drv
            self.kit_ver_badge.configure(text=f"工具脚本: {kit_ver}")
            self.env_labels["admin"].configure(
                text="通过（已获得管理员权限）" if admin else "未通过：请关闭程序并右键「以管理员身份运行」",
                fg=PALETTE["ok_fg"] if admin else PALETTE["err_fg"],
            )
            self.env_labels["path"].configure(
                text="通过（底层工具路径兼容）" if path_ok else path_msg,
                fg=PALETTE["ok_fg"] if path_ok else PALETTE["err_fg"],
            )
            self.env_labels["disk"].configure(
                text=f"{'通过' if disk['ok'] else '空间不足'}：当前剩余 {disk['free_gb']} GiB",
                fg=PALETTE["ok_fg"] if disk["ok"] else PALETTE["err_fg"],
            )
            self.env_labels["kit"].configure(
                text=(
                    f"已就绪（{kit_ver}，Windows 工具包已就位）"
                    if spd_ok
                    else f"待拉取（内置不可变基线 {kit_ver}，点击下方一键拉取并体检）"
                ),
                fg=PALETTE["ok_fg"] if spd_ok else PALETTE["warn_fg"],
            )
            conflicts = drv.get("conflicting_serial_infs") or []
            if drv.get("installed") and not conflicts:
                drv_txt, drv_fg = f"已核验入库（4D00 & 4D03 WinUSB，共 {len(drv.get('winusb_infs') or [])} 个 INF）", PALETTE["ok_fg"]
            elif drv.get("installed") and conflicts:
                drv_txt = f"WinUSB 已入库，但检测到 {len(conflicts)} 个旧串口驱动可能冲突，若抓口超时请用 Zadig 替换"
                drv_fg = PALETTE["warn_fg"]
            else:
                drv_txt = f"未完整入库（4D00={drv.get('has_4d00_winusb')}, 4D03={drv.get('has_4d03_winusb')}；点击一键体检将认证预装）"
                drv_fg = PALETTE["warn_fg"]
            self.env_labels["driver"].configure(text=drv_txt, fg=drv_fg)
            self.env_labels["adbkey"].configure(
                text="已就绪 (~/.android/adbkey.pub)" if adb_pub else "尚未生成（点击一键体检将自动生成）",
                fg=PALETTE["ok_fg"] if adb_pub else PALETTE["warn_fg"],
            )
            self._update_radar_driver_btn()

        # ------------------------------------------------------------------
        # Subprocess Worker Runner (stdin pipe secrets + bounded timeout watchdog)
        # ------------------------------------------------------------------
        def _run_subprocess_streaming(
            self,
            cmd: list[str],
            *,
            cfg: dict[str, Any],
            stdin_secrets: dict[str, str] | None = None,
            timeout_sec: float | None = 300.0,
        ) -> tuple[int, str]:
            out_lines: list[str] = []
            out_lock = threading.Lock()
            cancel_ev = cfg.get("cancel_event") or threading.Event()
            if cancel_ev.is_set():
                raise _WorkerNotStarted("任务已取消，后续步骤未执行。")
            use_stdin = stdin_secrets is not None
            redact_paths = [p for p in (self.workspace_dir, cfg["session_dir"], cfg["tools_dir"], cfg["cache_dir"]) if p is not None]
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE if use_stdin else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=self._worker_env_from_cfg(cfg),
                    **_popen_process_group_kwargs(),
                )
            except Exception as exc:
                raise _WorkerNotStarted(f"没能启动工作进程，这次没有操作设备。可能是杀毒软件拦截，请把本程序加入信任后重试：{exc}") from exc
            self.active_proc = proc
            timed_out = threading.Event()
            self._active_cancel_event = cancel_ev
            timer: threading.Timer | None = None
            reader_thread: threading.Thread | None = None

            if timeout_sec is not None:
                def _watchdog() -> None:
                    timed_out.set()
                    _kill_process_tree(proc)

                timer = threading.Timer(timeout_sec, _watchdog)
                timer.daemon = True
                timer.start()

            def _drain_stdout() -> None:
                if proc.stdout is None:
                    return
                try:
                    for raw in proc.stdout:
                        line = raw.rstrip("\r\n")
                        with out_lock:
                            out_lines.append(line)
                        self.log_from_worker(line, secrets=cfg["secrets"], extra_redact_paths=redact_paths)
                except (ValueError, OSError):
                    pass

            if proc.stdout is not None:
                reader_thread = threading.Thread(target=_drain_stdout, daemon=True)
                reader_thread.start()

            rc = -1
            try:
                if use_stdin and proc.stdin is not None:
                    try:
                        proc.stdin.write(json.dumps(stdin_secrets, ensure_ascii=False))
                    except OSError:
                        # Windows also reports EINVAL if the worker already exited. Always reap it below.
                        pass
                    finally:
                        try:
                            proc.stdin.close()
                        except Exception:
                            pass

                deadline = (time.monotonic() + timeout_sec) if timeout_sec is not None else None
                while True:
                    if cancel_ev.is_set() or timed_out.is_set():
                        _kill_process_tree(proc)
                        try:
                            rc = proc.wait(timeout=1.0)
                        except Exception:
                            rc = -15
                        break
                    step_to = 0.25
                    if deadline is not None:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            timed_out.set()
                            _kill_process_tree(proc)
                            try:
                                rc = proc.wait(timeout=1.0)
                            except Exception:
                                rc = -15
                            break
                        step_to = min(0.25, rem)
                    try:
                        rc = proc.wait(timeout=step_to)
                        break
                    except subprocess.TimeoutExpired:
                        continue

                if reader_thread is not None:
                    reader_thread.join(timeout=1.0)
                    if reader_thread.is_alive():
                        _kill_process_tree(proc)
                        reader_thread.join(timeout=0.5)
            finally:
                if timer is not None:
                    timer.cancel()
                if proc.stdout is not None and (reader_thread is None or not reader_thread.is_alive()):
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                self.active_proc = None
                self._active_cancel_event = None

            with out_lock:
                combined = "\n".join(out_lines)
            if timed_out.is_set():
                msg = f"[ERR] Non-flash worker subprocess timed out after {int(timeout_sec or 0)}s and was terminated."
                combined = f"{combined}\n{msg}" if combined else msg
                self._failed_worker_output = combined
                return 124, combined
            self._failed_worker_output = combined if rc != 0 else ""
            if cancel_ev.is_set():
                return (rc if isinstance(rc, int) and rc != 0 else -15), combined
            return rc, combined

        def _run_write_worker(self, cfg: dict[str, Any], args: list[str], secrets: dict[str, str], lock: _WriteLock) -> tuple[int, str]:
            """Run a kit command that writes to the device.

            Security rule (P0): NEVER attach a blind GUI kill-timer to an active write! The worker enforces phase-aware
            per-command timeouts itself and persists its state safely.
            """
            try:
                command = build_worker_command("--run-kit", cfg["kit_root"], args)
            except Exception:
                lock.settle_failure()
                raise
            try:
                return self._run_subprocess_streaming(command, cfg=cfg, stdin_secrets=secrets, timeout_sec=None)
            except _WorkerNotStarted:
                lock.settle_failure()
                raise

        def _set_active_proc(self, proc: subprocess.Popen[str] | None) -> None:
            self.active_proc = proc

        def _launch_bg_task(
            self,
            title: str,
            fn: Callable[[dict[str, Any]], Any],
            *,
            is_flash: bool = False,
            uses_spd_dump: bool = False,
            on_success: Callable[[Any], None] | None = None,
        ) -> None:
            if self.busy:
                messagebox.showwarning("任务进行中", "当前已有任务在执行，请等待完成。")
                return
            try:
                cfg = self._snapshot_config()
            except Exception as exc:
                messagebox.showerror("配置无效", str(exc))
                return
            confirmed = self._take_model_confirmation() if uses_spd_dump else False
            if confirmed is None:
                return
            self._op_model_confirmed = confirmed
            self._task_cancel = cfg["cancel_event"] = threading.Event()
            self._hide_diag_banner()
            self._failed_worker_output = ""
            self._set_busy(True, title, is_flash=is_flash)
            self.log_ui(f"[INFO] ▶ {title}", "INFO")

            def wrapper() -> None:
                succeeded = False
                result: Any = None
                redact_paths = [p for p in (self.workspace_dir, cfg["session_dir"], cfg["tools_dir"], cfg["cache_dir"]) if p is not None]
                try:
                    result = fn(cfg)
                    succeeded = True
                except _DiagnosedTaskError as dexc:
                    self._add_new_credentials(cfg)
                    self.log_from_worker(f"[ERR] {dexc}", "ERR", secrets=cfg["secrets"], extra_redact_paths=redact_paths)
                    diag = dexc.diag
                    self._record_failure(title, cfg, dexc, diag)
                    self._post_ui("call", lambda: self._show_diag_banner(diag))
                except Exception as exc:
                    self._add_new_credentials(cfg)
                    err_text = str(exc)
                    self.log_from_worker(f"[ERR] {err_text}", "ERR", secrets=cfg["secrets"], extra_redact_paths=redact_paths)
                    diag = diagnose_failure(err_text)
                    self._record_failure(title, cfg, exc, diag)
                    self._post_ui("call", lambda: self._show_diag_banner(diag))
                finally:
                    def finish() -> None:
                        self._op_model_confirmed = False
                        self._set_busy(False, "就绪")
                        self._refresh_env_cards_async()
                        if not succeeded and hasattr(self, "btn_revert_patch"):
                            self._refresh_revert_button()
                        if succeeded and on_success is not None:
                            on_success(result)

                    self._post_ui("call", finish)

            threading.Thread(target=wrapper, daemon=True).start()

        @staticmethod
        def _add_new_credentials(cfg: dict[str, Any]) -> None:
            """The failed task may have generated passwords after ``cfg`` was taken from the form."""
            secrets, ssids = _saved_credentials(Path(cfg["session_dir"]))
            cfg["secrets"] = list(dict.fromkeys([*cfg["secrets"], *secrets]))
            cfg["saved_ssids"] = list(dict.fromkeys([*cfg["saved_ssids"], *ssids]))

        def _public_scrub_args(self, cfg: dict[str, Any]) -> dict[str, Any]:
            """Values from the form that must never reach a public report."""
            ssids = [s for s in dict.fromkeys((cfg["wifi_ssid"], *cfg["saved_ssids"])) if s != "F50Pro-OpenWrt"]
            return {
                "secrets": [*cfg["secrets"], *ssids],
                "redact_paths": [p for p in (self.workspace_dir, cfg["session_dir"], cfg["tools_dir"], cfg["cache_dir"]) if p is not None],
            }

        def _record_failure(self, title: str, cfg: dict[str, Any], exc: Exception, diag: dict[str, Any]) -> None:
            """Remember the scrubbed cause of the failed task for the issue dialog and the exported report."""
            try:
                output = self._failed_worker_output
                worker = parse_worker_failure(output)
                if worker and worker["error_type"] not in ("SystemExit", "UsageError"):
                    cause = worker
                else:
                    # The worker ended without an exception (timeout, failed check): pair the summary with its last line.
                    tail = [ln.strip() for ln in output.splitlines() if ln.strip() and not ln.strip().startswith(("{", "}"))][-1:]
                    summary = str(exc).split("\n")[0] if output else str(exc)
                    cause = {"error_type": type(exc).__name__, "message": "\n".join([summary, *tail]), "where": failure_location(exc)}
                self._last_failure = describe_failure(
                    step=title,
                    profile=cfg["profile"],
                    diagnosis_code=str(diag.get("code") or ""),
                    failed_checks=failed_check_names(output),
                    **cause,
                    **self._public_scrub_args(cfg),
                )
            except Exception as rec_exc:
                self.log_from_worker(f"[WARN] 未能记录失败详情：{type(rec_exc).__name__}", "WARN")

        def _action_report_issue(self) -> None:
            """Collect a scrubbed report, look for updates and duplicates, then let the user review it."""
            if self.active_is_flash:
                messagebox.showwarning("任务进行中", "正在写入设备，请等待完成后再反馈。")
                return
            failure = self._last_failure
            if failure is None:
                if self._is_offline_mode():
                    messagebox.showinfo("当前是离线模式", "暂无报错记录。请联网后再打开反馈页面。")
                    return
                if messagebox.askyesno("还没有报错记录", "这次打开程序后还没有任务失败，没有可以自动填写的内容。\n要打开问题页面手动填写吗？"):
                    webbrowser.open(ISSUES_URL)
                return
            if self._report_running:
                return
            cfg = self._snapshot_config(strict=False)
            self._report_running = True
            self.log_ui("[INFO] ▶ 正在整理反馈内容（不会自动上传）...", "INFO")
            offline = bool(cfg["offline"] or self._offline_event.is_set())

            def worker() -> None:
                match: dict[str, Any] | None = None
                newer_tag = ""
                checked = False
                try:
                    facts = collect_host_facts(cfg["session_dir"])
                except Exception as exc:
                    facts = {"环境": f"采集失败 {type(exc).__name__}"}
                if not offline:
                    try:
                        match = find_matching_issue(failure, fetch_recent_issues())
                        checked = True
                    except Exception as exc:
                        self.log_from_worker(f"[WARN] 无法连接 GitHub 查询重复问题：{type(exc).__name__}", "WARN")
                    try:
                        tag = fetch_latest_release_info(timeout=8.0)["tag"]
                        latest, current = parse_semver(tag), parse_semver(cfg["kit_version"])
                        newer_tag = tag if latest and current and latest > current else ""
                    except Exception as exc:
                        self.log_from_worker(f"[WARN] 无法查询最新版本：{type(exc).__name__}", "WARN")
                report = build_issue_report(failure, kit_version=cfg["kit_version"], source="图形版", host_facts=facts)

                def show() -> None:
                    self._report_running = False
                    self._show_report_dialog(report, match=match, newer_tag=newer_tag, checked=checked, offline=offline)

                self._post_ui("call", show)

            threading.Thread(target=worker, daemon=True).start()

        def _show_report_dialog(
            self, report: dict[str, str], *, match: dict[str, Any] | None, newer_tag: str, checked: bool, offline: bool
        ) -> tk.Toplevel:
            """Show exactly what would become public. The user edits it and submits in the browser."""
            dlg = tk.Toplevel(self.root, bg=PALETTE["bg"], padx=14, pady=12)
            dlg.title("反馈问题")
            dlg.geometry("760x620")
            dlg.minsize(620, 480)
            dlg.transient(self.root)

            same_open = bool(match and match["kind"] == "same" and match["open"])
            notices: list[tuple[str, str]] = []
            if newer_tag:
                notices.append(("warn", f"有新版本 {newer_tag}，这个问题可能已经修好。建议先关闭本窗口，点「检查更新」后再试一次。"))
            if same_open:
                notices.append(("info", f"已经有人反馈过同样的问题：#{match['number']} {match['title']}"))
            elif match and match["kind"] == "same":
                notices.append(("info", f"同样的问题以前反馈过，已经关闭：#{match['number']} {match['title']}"))
            elif match:
                notices.append(("info", f"可能是同一个问题：#{match['number']} {match['title']}"))
            if offline:
                notices.append(("warn", "当前是离线模式，不能打开网页。可以先复制内容，联网后再提交。"))
            elif not checked:
                notices.append(("warn", "没能连上 GitHub，不确定是否有人反馈过。"))

            tk.Label(
                dlg,
                text="下面就是会公开的全部内容，可以修改。密码、序列号和本机路径已自动隐藏，提交前请再看一遍。",
                bg=PALETTE["bg"], fg=PALETTE["text"], font=("Microsoft YaHei UI", 9), justify="left", anchor="w", wraplength=720,
            ).pack(fill="x", pady=(0, 6))
            for kind, text in notices:
                tk.Label(
                    dlg, text=text, bg=PALETTE[f"{kind}_bg"], fg=PALETTE[f"{kind}_fg"], font=("Microsoft YaHei UI", 9, "bold"),
                    justify="left", anchor="w", wraplength=700, padx=10, pady=6,
                ).pack(fill="x", pady=(0, 6))

            # Buttons first, so that a small window never hides them.
            btn_row = tk.Frame(dlg, bg=PALETTE["bg"])
            btn_row.pack(side="bottom", fill="x", pady=(10, 0))
            tk.Label(
                dlg, text="需要 GitHub 账号。没有账号的话，点「复制内容」发到交流群也可以。",
                bg=PALETTE["bg"], fg=PALETTE["muted"], font=("Microsoft YaHei UI", 9), anchor="w",
            ).pack(side="bottom", fill="x", pady=(8, 0))

            title_var = tk.StringVar(value=report["title"])
            ttk.Entry(dlg, textvariable=title_var, font=("Microsoft YaHei UI", 10)).pack(fill="x", pady=(0, 6))
            body_box = scrolledtext.ScrolledText(dlg, height=10, font=("Microsoft YaHei UI", 9), wrap="word", relief="solid", borderwidth=1, padx=8, pady=6)
            body_box.insert("1.0", report["body"])
            body_box.pack(fill="both", expand=True)

            def final_text() -> tuple[str, str]:
                """Scrub again: the user may have pasted private values while editing."""
                scrub = self._public_scrub_args(self._snapshot_config(strict=False))
                title = sanitize_public_text(title_var.get(), **scrub).strip()
                body = sanitize_public_text(body_box.get("1.0", "end-1c"), **scrub)
                title_var.set(title)
                body_box.delete("1.0", "end")
                body_box.insert("1.0", body)
                return title, body

            def copy_text(title: str, body: str) -> None:
                self.root.clipboard_clear()
                self.root.clipboard_append(f"{title}\n\n{body}")

            def open_page(url: str) -> None:
                if not webbrowser.open(url):
                    messagebox.showinfo("没能打开浏览器", f"内容已复制。请自己打开下面的网址，粘贴后提交：\n{ISSUES_URL}", parent=dlg)

            def on_copy() -> None:
                copy_text(*final_text())
                messagebox.showinfo("已复制", "反馈内容已复制，可以直接粘贴。", parent=dlg)

            def on_new() -> None:
                title, body = final_text()
                copy_text(title, body)
                url = build_issue_url(title, body)
                if url is None:
                    url = build_issue_url(title[:120], "（请删掉这一行，按 Ctrl+V 粘贴反馈内容）") or f"{ISSUES_URL}/new"
                    messagebox.showinfo("内容较长", "内容太长，没法自动填好，已经帮你复制。\n网页打开后，请在正文里按 Ctrl+V 粘贴。", parent=dlg)
                open_page(url)

            def on_existing() -> None:
                copy_text(*final_text())
                messagebox.showinfo("已复制", "网页打开后，如果有新的情况，可以在评论里按 Ctrl+V 粘贴反馈内容。", parent=dlg)
                open_page(match["url"])

            state = "disabled" if offline else "normal"
            ttk.Button(btn_row, text="取消", command=dlg.destroy).pack(side="right")
            ttk.Button(btn_row, text="复制内容", command=on_copy).pack(side="right", padx=(0, 8))
            if match:
                ttk.Button(
                    btn_row, text=f"查看已有问题 #{match['number']}", style="Primary.TButton" if same_open else "Action.TButton", command=on_existing, state=state
                ).pack(side="left", padx=(0, 8))
            ttk.Button(
                btn_row, text="仍然新建" if same_open else "打开 GitHub 提交", style="Action.TButton" if same_open else "Primary.TButton", command=on_new, state=state
            ).pack(side="left")
            return dlg

        def _action_stop_task(self) -> None:
            if self.active_is_flash:
                messagebox.showerror("禁止中断", "当前处于写入/校验阶段，禁止强行停止！")
                return
            if self.busy and getattr(self, "_task_cancel", None) is not None:
                self._task_cancel.set()
            cancel_ev = getattr(self, "_active_cancel_event", None)
            if cancel_ev is not None:
                cancel_ev.set()
            proc = self.active_proc
            if not proc:
                return
            try:
                threading.Thread(target=_kill_process_tree, args=(proc,), daemon=True).start()
                self.log_ui("[WARN] 用户已终止当前非写入任务。", "WARN")
            except Exception as exc:
                self.log_ui(f"[ERR] 停止进程失败：{exc}", "ERR")

        # ------------------------------------------------------------------
        # User Actions
        # ------------------------------------------------------------------
        def _action_full_prepare(self) -> None:
            def task(cfg: dict[str, Any]) -> None:
                if not self._trusted_runtime_available or cfg["tools_dir"] is None:
                    raise RuntimeError(f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），拒绝执行外部工具或写入补丁存储区。")
                for p in (cfg["tools_dir"], cfg["session_dir"]):
                    compat = check_native_tool_path_compat(p)
                    if not compat["ok"]:
                        raise RuntimeError(compat["reason"])

                if not is_windows_admin():
                    self.log_from_worker("[WARN] 当前非管理员权限，安装驱动和网卡隔离可能失败，建议右键以管理员身份运行！", "WARN")

                disk = check_disk_space(cfg["session_dir"])
                if not disk["ok"]:
                    raise RuntimeError(f"磁盘剩余空间不足：仅剩 {disk['free_gb']} GiB，至少需要 15 GiB。")

                pm = _verifier_pm()
                kit_root = cfg["kit_root"]
                kit_ver = cfg["kit_version"]

                # 1. Check for signed Ed25519 hot-patch updates; keyless mode stays strictly on the bundled baseline.
                if cfg["offline"] or self._offline_event.is_set():
                    self.log_from_worker(f"[INFO] 离线模式：使用当前已校验脚本（{kit_ver}）。", "INFO")
                elif self.kit_store_dir is None or os.environ.get("F50PRO_KIT_STORE_DISABLED") == "1":
                    self.log_from_worker(f"[WARN] 安全存储区受限，跳过在线补丁检查，继续使用当前脚本（{kit_ver}）。", "WARN")
                elif pm.resolve_patch_signing_pubkey() is None:
                    self.log_from_worker(
                        f"[INFO] 当前为无公钥基线构建，仅运行内置已校验脚本（{kit_ver}；如需获取新版本请前往 GitHub 下载官方安装包）。",
                        "INFO",
                    )
                else:
                    eff_min = pm.effective_min_tag(self.kit_store_dir, cfg["bundled_kit_version"], cfg["kit_version"])
                    self.log_from_worker("直连官方/镜像检查最新 Ed25519 签名热补丁...", "INFO")
                    try:
                        chk = pm.check_for_patch_update(
                            cfg["kit_version"],
                            mirror_prefix=cfg["mirror_prefix"],
                        )
                        if self._crashed_here_before(pm, chk):
                            self.log_from_worker(
                                f"[WARN] 补丁 {chk.get('latest_version')} 曾在本机启动失败，已跳过，继续使用当前版本（{kit_ver}）。想再试一次请点「检查更新」。",
                                "WARN",
                            )
                        elif chk.get("update_available") and chk.get("update_kind") == "hot_patch":
                            dl = pm.apply_online_patch_update(
                                chk,
                                kit_store_dir=self.kit_store_dir,
                                mirror_prefix=cfg["mirror_prefix"],
                                min_tag=eff_min,
                                log_cb=lambda m: self.log_from_worker(m, secrets=cfg["secrets"]),
                            )
                            new_tag = str(dl["tag"])
                            # Keep the running process pinned to its active generation until restart.
                            self._post_ui(
                                "call",
                                lambda nt=new_tag: self._mark_pending_restart_badge(nt),
                            )
                            self.log_from_worker(
                                f"[OK] 新签名补丁 {new_tag} 已验签落盘，将在重启助手后激活生效；本次体检继续使用当前一代（{kit_ver}）。",
                                "OK",
                            )
                        else:
                            self.log_from_worker(f"[OK] 当前脚本已满足最新签名状态（{kit_ver}）。", "OK")
                    except Exception as exc:
                        self.log_from_worker(
                            f"[WARN] 未切换签名热补丁，将继续使用当前已校验脚本（{kit_ver}）：{exc}",
                            "WARN",
                        )

                # 2. Fetch & SHA-256 verify required win64 tools + selected firmware packs (binds executables directly to zip!)
                args = [
                    "fetch-assets",
                    "--host-platform",
                    "win64",
                    "--profile",
                    cfg["profile"],
                    "--cache-dir",
                    str(cfg["cache_dir"]),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                ]
                if not cfg["openclash"]:
                    args.append("--no-openclash")
                if cfg["offline"]:
                    args.append("--offline-only")
                self.log_from_worker(f"校验并准备 Windows 工具包与固件包（方案：{cfg['profile']}）...", "INFO")
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", kit_root, args), cfg=cfg, timeout_sec=600.0
                )
                if rc != 0:
                    raise RuntimeError(f"资源包拉取或校验失败（exit={rc}）：\n{out[-1200:]}")

                # 3. Verify BOTH Driver Store AND live BROM USB binding; install via manifest-authenticated exe if needed
                drv = inspect_unisoc_drivers()
                live_usb = detect_usb_device_state(probe_network=False)
                live_brom_conflict = (not live_usb.get("query_ok", True)) or any(
                    i.get("code") == "BROM_DRIVER_NOT_WINUSB" for i in (live_usb.get("issues") or [])
                )
                if drv.get("installed") and not live_brom_conflict:
                    self.log_from_worker("[OK] 展锐 WinUSB 驱动（1782:4D00 & 4D03）已入库且无实机冲突绑定。", "OK")
                else:
                    res = install_unisoc_winusb_drivers(
                        cfg["tools_dir"],
                        manifest_path=kit_root / "assets" / "release-manifest.json",
                        cache_dir=cfg["cache_dir"],
                        log_cb=lambda m: self.log_from_worker(m),
                        on_proc=self._set_active_proc,
                    )
                    if not res.get("ok"):
                        raise RuntimeError(res.get("error") or f"展锐 WinUSB 驱动安装未通过核验：{res.get('output', '')}")
                    self.log_from_worker("[OK] 展锐 WinUSB 驱动（1782:4D00 & 4D03）已认证预装并复核通过！", "OK")

                # 4. Auto-generate ADB RSA keypair (only after strict manifest-zip verification of adb.exe)
                adb_res = ensure_adb_pubkey(
                    cfg["tools_dir"],
                    manifest_path=kit_root / "assets" / "release-manifest.json",
                    cache_dir=cfg["cache_dir"],
                )
                if not adb_res.get("ok"):
                    raise RuntimeError(str(adb_res.get("error")))
                self.log_from_worker("[OK] 本机 ADB RSA 公钥 (~/.android/adbkey.pub) 已就绪。", "OK")

                # 5. Strict preflight verification
                pf_args = [
                    "preflight",
                    "--strict",
                    "--operation",
                    "auto",
                    "--profile",
                    cfg["profile"],
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                ]
                rc_pf, out_pf = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", kit_root, pf_args), cfg=cfg, timeout_sec=120.0
                )
                if rc_pf != 0:
                    raise RuntimeError(f"环境预检未通过（exit={rc_pf}）：\n{out_pf[-1200:]}")
                self.log_from_worker("[OK] 全部环境体检通过！请核对方案和密码后依次执行备份 -> 干跑预览 -> 正式刷入。", "OK")
                self._post_ui(
                    "call",
                    lambda kv=kit_ver: messagebox.showinfo("环境准备完成", f"环境已全部通过校验！（脚本版本：{kv}）\n请切换到「② 方案与密码设置」确认参数。"),
                )

            self._launch_bg_task("正在拉取校验并完成全部环境体检...", task)

        def _refresh_revert_button(self) -> None:
            """It also clears an update that was cut off and blocks every later one."""
            patched = Path(self.active_kit_root).resolve() != bundled_kit_root().resolve()
            stuck = self.kit_store_dir is not None and os.path.lexists(self.kit_store_dir / ".activation_tx.json")
            self.btn_revert_patch.configure(state="normal" if patched or stuck else "disabled")

        def _set_active_kit(self, kit_root: Path, kit_ver: str) -> None:
            changed = Path(kit_root) != Path(self.active_kit_root)
            self.active_kit_root = kit_root
            self.active_kit_version = kit_ver
            self.kit_ver_badge.configure(text=f"工具脚本: {kit_ver}")
            if hasattr(self, "btn_revert_patch"):
                self._refresh_revert_button()
            self._invalidate_approved_plan()
            if changed:
                self._update_check_seq += 1
                self._pending_update_info = None
                self._hide_update_banner()

        def _mark_pending_restart_badge(self, target_label: str) -> None:
            self._update_check_seq += 1
            self._pending_update_info = None
            self._hide_update_banner()
            self._invalidate_approved_plan()
            self.kit_ver_badge.configure(text=f"工具脚本: {self.active_kit_version} (待重启→{target_label})")
            self.btn_revert_patch.configure(state="disabled" if target_label.startswith("基线 ") else "normal")

        def _confirm_startup_patch_healthy(self) -> None:
            try:
                if self.kit_store_dir is not None and self.active_kit_root.resolve() != bundled_kit_root().resolve():
                    _verifier_pm().confirm_boot_healthy(
                        self.kit_store_dir,
                        self.active_kit_version,
                        src_sha256=self.active_kit_sha256,
                    )
            except Exception:
                pass

        def _maybe_auto_check_updates(self) -> None:
            if self._closing or self.busy or not self.auto_check_updates_var.get():
                return
            if self._is_offline_mode():
                return
            self._action_check_updates(manual=False)

        def _show_update_banner(self, info: dict[str, Any]) -> None:
            self._pending_update_info = info
            cur_v = str(info.get("current_version") or self.active_kit_version)
            new_v = str(info.get("latest_version") or "")
            kind = info.get("update_kind")
            ch_lbl = "Ed25519 签名补丁" if info.get("trust_channel") == "ed25519_signed_patch" else "GitHub 官方源直连"
            if kind == "full_installer":
                self.update_title_lbl.configure(text=f"🔔 发现新版完整程序 {new_v}（当前：{cur_v}，运行壳已升级）")
                self.update_apply_btn.configure(text="前往 GitHub 下载新版")
            else:
                self.update_title_lbl.configure(text=f"🔔 发现新版本补丁 {new_v}（当前：{cur_v} · {ch_lbl}）")
                self.update_apply_btn.configure(text="一键下载并热更新（重启生效）")
            raw_log = str(info.get("changelog") or "").strip().splitlines()
            preview = " / ".join(ln.strip() for ln in raw_log[:2] if ln.strip()) or "包含问题修复与兼容增强，点击查看详情或立即应用。"
            sz_kb = round(int(info.get("archive_size") or 0) / 1024, 1)
            sz_note = f"（约 {sz_kb} KB）" if sz_kb > 0 else ""
            self.update_body_lbl.configure(text=f"{preview}{sz_note}")
            self.update_banner_frame.pack_forget()
            self.update_banner_frame.pack(side="top", fill="x", padx=12, pady=(2, 2), before=self.nb)

        def _hide_update_banner(self) -> None:
            self.update_banner_frame.pack_forget()

        def _action_show_update_details(self) -> None:
            info = self._pending_update_info
            if not info:
                return
            msg = (
                f"当前版本：{info.get('current_version')}\n"
                f"最新版本：{info.get('latest_version')}\n"
                f"可信通道：{info.get('trust_channel')}\n"
                f"更新类型：{info.get('update_kind')}\n\n"
                f"更新说明：\n{info.get('changelog') or '(无)'}\n\n"
                f"发布页面：{info.get('release_url') or ''}"
            )
            messagebox.showinfo("补丁更新详情", msg)

        def _action_check_updates(self, *, manual: bool = True) -> None:
            if self._update_check_running:
                return
            if self.active_is_flash:
                return
            try:
                cfg = self._snapshot_config()
            except Exception as exc:
                if manual:
                    messagebox.showerror("配置无效", str(exc))
                return
            if cfg["offline"]:
                if manual:
                    messagebox.showinfo("离线模式", "当前选择了「仅离线本地模式」，如需在线检查请切换为直连或国内 HTTPS 镜像，或使用「导入离线补丁 (.f50patch)」。")
                return

            self._update_check_running = True
            check_seq = self._update_check_seq
            if manual:
                self.log_ui("[INFO] ▶ 正在检查 GitHub 补丁更新...", "INFO")

            def worker() -> None:
                try:
                    if cfg["offline"] or self._offline_event.is_set():
                        return
                    pm = _verifier_pm()
                    res = pm.check_for_patch_update(
                        cfg["kit_version"],
                        mirror_prefix=cfg["mirror_prefix"],
                    )

                    def _apply_ui_result() -> None:
                        if self._closing or self._update_check_seq != check_seq or self._is_offline_mode():
                            return
                        if res.get("update_available") and (manual or not self._crashed_here_before(pm, res)):
                            self._show_update_banner(res)
                        else:
                            self._hide_update_banner()
                            if manual:
                                messagebox.showinfo(
                                    "已是最新版本",
                                    f"当前使用版本：{res['current_version']}\n远端最新版本：{res['latest_version']}\n暂无需下载补丁。",
                                )

                    if res.get("update_available"):
                        self.log_from_worker(
                            f"[INFO] 发现新版本补丁 {res['latest_version']}（当前 {res['current_version']} · {res['trust_channel']}）",
                            "INFO",
                        )
                    elif manual:
                        self.log_from_worker(
                            f"[OK] 当前已是最新版本（{res['current_version']}，远端最新：{res['latest_version']}）。",
                            "OK",
                        )
                    self._post_ui("call", _apply_ui_result)
                except Exception as exc:
                    if manual:
                        err_txt = str(exc)
                        self.log_from_worker(f"[WARN] 检查补丁更新失败：{err_txt}", "WARN", secrets=cfg["secrets"])

                        def _show_err() -> None:
                            if self._closing or self._update_check_seq != check_seq or self._is_offline_mode():
                                return
                            messagebox.showwarning("检查更新失败", err_txt)

                        self._post_ui("call", _show_err)
                finally:
                    self._update_check_running = False

            threading.Thread(target=worker, daemon=True).start()

        def _crashed_here_before(self, pm: Any, check: dict[str, Any]) -> bool:
            """This exact patch was quarantined after it failed to start. Only the user may ask for it again."""
            sha = str((check.get("download_info") or {}).get("archive_sha256") or "")
            return self.kit_store_dir is not None and pm.is_patch_quarantined(
                self.kit_store_dir, str(check.get("latest_version") or ""), src_sha256=sha
            )

        def _action_apply_pending_update(self) -> None:
            if self.active_is_flash or self.busy:
                messagebox.showwarning("任务进行中", "当前正在执行任务，无法同时应用补丁。")
                return
            if not self._trusted_runtime_available or self.kit_store_dir is None:
                messagebox.showerror("受保护存储区不可用", f"安全存储区 ACL 校验未通过（{self._trusted_runtime_error}），拒绝写入热补丁。")
                return
            try:
                cfg_now = self._snapshot_config()
            except Exception as exc:
                messagebox.showerror("配置无效", str(exc))
                return
            if cfg_now["offline"] or self._offline_event.is_set():
                self._hide_update_banner()
                messagebox.showinfo("离线模式", "当前处于「仅离线本地模式」，已阻止联网下载或打开外部链接；如需热更新请切换在线通道或导入离线 .f50patch。")
                return
            info = self._pending_update_info
            if not info or not info.get("update_available"):
                messagebox.showinfo("无可用更新", "请先点击「检查更新」。")
                return
            if info.get("update_kind") == "full_installer":
                url = str(info.get("release_url") or "")
                if url:
                    webbrowser.open(url)
                messagebox.showinfo("需要完整版安装包", f"版本 {info.get('latest_version')} 请从官方发布页下载完整签名安装包：\n{url}")
                return

            store_dir = self.kit_store_dir

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                if cfg["offline"] or self._offline_event.is_set():
                    raise RuntimeError("离线模式下已禁止在线下载补丁。")
                pm = _verifier_pm()
                mirror = cfg["mirror_prefix"]
                eff_min = pm.effective_min_tag(store_dir, cfg["bundled_kit_version"], cfg["kit_version"])
                return pm.apply_online_patch_update(
                    info,
                    kit_store_dir=store_dir,
                    mirror_prefix=mirror,
                    min_tag=eff_min,
                    log_cb=lambda m: self.log_from_worker(m, secrets=cfg["secrets"]),
                )

            def on_ok(res: dict[str, Any]) -> None:
                self._mark_pending_restart_badge(str(res["tag"]))
                if messagebox.askyesno(
                    "补丁更新已就绪",
                    f"已通过 Ed25519 验签并安装补丁 {res['tag']}。\n\n为保证界面与工作进程版本严格一致，请立即重启刷机助手使其生效。",
                ):
                    self._restart_self()

            self._launch_bg_task(f"正在下载并校验补丁 {info.get('latest_version')}...", task, on_success=on_ok)

        def _action_import_offline_patch(self) -> None:
            if self.active_is_flash or self.busy:
                messagebox.showwarning("任务进行中", "当前正在执行任务，无法同时导入补丁。")
                return
            if not self._trusted_runtime_available or self.kit_store_dir is None:
                messagebox.showerror("受保护存储区不可用", f"安全存储区 ACL 校验未通过（{self._trusted_runtime_error}），拒绝导入离线补丁。")
                return
            pm = _verifier_pm()
            if pm.resolve_patch_signing_pubkey() is None:
                messagebox.showwarning(
                    "未配置签名公钥",
                    "当前运行环境未内置发布者 Ed25519 公钥，出于安全红线禁止导入未验签的离线 .f50patch 文件。",
                )
                return
            picked = filedialog.askopenfilename(
                initialdir=str(self.workspace_dir),
                title="选择离线签名补丁包 (.f50patch)",
                filetypes=[("F50Pro 签名补丁包", "*.f50patch"), ("All files", "*.*")],
            )
            if not picked:
                return
            patch_path = Path(picked)
            store_dir = self.kit_store_dir

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                eff_min = pm.effective_min_tag(store_dir, cfg["bundled_kit_version"], cfg["kit_version"])
                return pm.install_signed_patch_archive(
                    patch_path,
                    kit_store_dir=store_dir,
                    min_tag=eff_min,
                    log_cb=lambda m: self.log_from_worker(m, secrets=cfg["secrets"]),
                )

            def on_ok(res: dict[str, Any]) -> None:
                self._mark_pending_restart_badge(str(res["tag"]))
                if messagebox.askyesno(
                    "离线补丁安装成功",
                    f"已验签并安装离线补丁 {res['tag']}。\n\n是否立即重启程序使新版生效？",
                ):
                    self._restart_self()

            self._launch_bg_task(f"正在验签并导入离线补丁 {patch_path.name}...", task, on_success=on_ok)

        def _action_revert_patch(self) -> None:
            if self.active_is_flash or self.busy:
                messagebox.showwarning("任务进行中", "当前正在执行任务，请等待完成后再回退。")
                return
            if not self._trusted_runtime_available or self.kit_store_dir is None:
                messagebox.showerror("受保护存储区不可用", f"安全存储区 ACL 校验未通过（{self._trusted_runtime_error}）。")
                return
            pm = _verifier_pm()
            if os.path.lexists(self.kit_store_dir / ".activation_tx.json"):
                if not messagebox.askyesno(
                    "上次更新没有完成",
                    f"上次安装补丁时中断了，留下的记录会挡住以后的更新。\n\n要清除它，并恢复使用软件内置版本 ({self.bundled_kit_version}) 吗？之后可以重新检查更新。",
                ):
                    return
                try:
                    _discard_interrupted_update(self.kit_store_dir)
                except OSError as exc:
                    messagebox.showerror("暂时清除不了", f"文件可能被杀毒软件占用，请稍后再试，或重启电脑后再试：\n{exc}")
                    return
                self.log_ui("[OK] 已清除中断的更新记录，重启软件后可以重新检查更新。", "OK")
                if messagebox.askyesno("已清除", "是否立即重启软件？"):
                    self._restart_self()
                return
            active_now = pm.read_active_patch(self.kit_store_dir)
            if active_now is None:
                messagebox.showinfo("未激活热补丁", f"当前未检测到激活的热补丁，客户端将继续使用内置基线版本 ({self.bundled_kit_version})。")
                return
            shown_tag = str(active_now.get("tag") or "")
            shown_sha = str(active_now.get("src_sha256") or "").strip().lower()
            sha_note = f" [{shown_sha[:8]}]" if shown_sha else ""
            if not messagebox.askyesno(
                "回退内置基线",
                f"确定清除当前激活的补丁 ({shown_tag}{sha_note}) 并恢复使用软件内置基线版本 ({self.bundled_kit_version}) 吗？",
            ):
                return
            if not pm.clear_active_patch(
                self.kit_store_dir,
                expected_tag=shown_tag,
                expected_src_sha256=shown_sha,
            ):
                messagebox.showwarning(
                    "激活状态已变更",
                    "检测到当前激活的补丁已变更为其他版本/代次，本次未清除最新激活记录，请重新确认。",
                )
                return
            self._mark_pending_restart_badge(f"基线 {self.bundled_kit_version}")
            self.log_ui(f"[OK] 已取消激活热补丁，重启后将使用内置基线版本 {self.bundled_kit_version}。", "OK")
            if messagebox.askyesno("已切换回内置基线", "是否立即重启软件使内置基线完整生效？"):
                self._restart_self()

        def _restart_self(self) -> None:
            try:
                if getattr(sys, "frozen", False):
                    cmd = [sys.executable]
                else:
                    boot = bundled_kit_root() / "gui_bootstrap.py"
                    is_patched_proc = bool(
                        _CODE_ROOT != bundled_kit_root()
                        or getattr(sys, "_f50_verified_runtime_root", None) is not None
                    )
                    if boot.is_file() and not _path_is_link_or_reparse(boot):
                        cmd = [sys.executable, str(boot)]
                    elif is_patched_proc:
                        raise RuntimeError(f"Immutable bundled bootstrap missing or untrusted: {boot}")
                    else:
                        cmd = [sys.executable, str(_THIS_FILE)]
                subprocess.Popen(cmd, close_fds=(sys.platform != "win32"))
            except Exception as exc:
                messagebox.showerror("重启失败", f"请手动关闭后重新打开软件：\n{exc}")
                return
            self._closing = True
            self.root.destroy()

        def _action_install_drivers(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行提权驱动安装器。")
                return
            def task(cfg: dict[str, Any]) -> None:
                if not self._trusted_runtime_available or cfg["tools_dir"] is None:
                    raise RuntimeError(f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），拒绝从外部目录执行提权驱动安装器。")
                if not is_windows_admin():
                    raise RuntimeError("需要管理员权限才能安装 Windows 驱动，请关闭程序并右键「以管理员身份运行」。")
                manifest_p = cfg["kit_root"] / "assets" / "release-manifest.json"
                # Fast-path: if extracted qmk_driver_installer.exe & unisoc_drivers.txt already pass
                # manifest-zip SHA-256 verification locally, skip blocking network fetch-assets!
                pre_integrity = verify_win64_driver_installer_integrity(
                    cfg["tools_dir"],
                    manifest_path=manifest_p,
                    cache_dir=cfg["cache_dir"],
                )
                if pre_integrity.get("ok"):
                    self.log_from_worker("[OK] 本地 host_tools_win64 驱动安装包已通过官方 SHA-256 校验，直接执行安装。", "OK")
                else:
                    # Security rule (New P0-1): ALWAYS re-authenticate host_tools_win64 pack via fetch-assets & manifest zip
                    # BEFORE launching elevated qmk_driver_installer.exe (never trust an unverified local file!).
                    self.log_from_worker(
                        "[INFO] 本地未命中已校验的 host_tools_win64，正在拉取并认证驱动安装包（若直连 GitHub 较慢，可点右侧「停止当前任务」并在 ① 切换国内加速镜像）...",
                        "INFO",
                    )
                    args = [
                        "fetch-assets",
                        "--host-platform",
                        "win64",
                        "--profile",
                        "none",
                        "--packs",
                        "host_tools_win64",
                        "--cache-dir",
                        str(cfg["cache_dir"]),
                        "--tools-dir",
                        str(cfg["tools_dir"]),
                    ]
                    if cfg["offline"]:
                        args.append("--offline-only")
                    rc, out = self._run_subprocess_streaming(
                        build_worker_command("--run-kit", cfg["kit_root"], args), cfg=cfg, timeout_sec=300.0
                    )
                    if rc != 0:
                        raise RuntimeError(f"认证驱动工具包失败：\n{out[-1000:]}")
                res = install_unisoc_winusb_drivers(
                    cfg["tools_dir"],
                    manifest_path=manifest_p,
                    cache_dir=cfg["cache_dir"],
                    log_cb=lambda m: self.log_from_worker(m),
                    on_proc=self._set_active_proc,
                )
                if not res.get("ok"):
                    raise RuntimeError(res.get("error") or f"驱动安装未通过核验：\n{res.get('output', '')}")
                self.log_from_worker("[OK] 展锐 BROM (1782:4D00) 与 Boot Diag (1782:4D03) WinUSB 驱动已认证入库且无实机冲突！", "OK")
                self._post_ui("call", lambda: messagebox.showinfo("驱动安装成功", "已核验 1782:4D00 与 1782:4D03 WinUSB 驱动均已入库且无实机冲突！"))

            self._launch_bg_task("正在认证并安装展锐 WinUSB 驱动 (--force --all)...", task)

        def _action_generate_adb_key(self) -> None:
            def task(cfg: dict[str, Any]) -> None:
                if not self._trusted_runtime_available or cfg["tools_dir"] is None:
                    raise RuntimeError(f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），拒绝操作工具目录。")
                manifest_p = cfg["kit_root"] / "assets" / "release-manifest.json"
                pub = Path.home() / ".android" / "adbkey.pub"
                if not pub.is_file() and not verify_win64_adb_integrity(
                    cfg["tools_dir"], manifest_path=manifest_p, cache_dir=cfg["cache_dir"]
                ).get("ok"):
                    args = [
                        "fetch-assets",
                        "--host-platform",
                        "win64",
                        "--profile",
                        "none",
                        "--packs",
                        "host_tools_win64",
                        "--cache-dir",
                        str(cfg["cache_dir"]),
                        "--tools-dir",
                        str(cfg["tools_dir"]),
                    ]
                    if cfg["offline"]:
                        args.append("--offline-only")
                    rc, out = self._run_subprocess_streaming(
                        build_worker_command("--run-kit", cfg["kit_root"], args), cfg=cfg, timeout_sec=300.0
                    )
                    if rc != 0:
                        raise RuntimeError(f"认证并准备 adb 工具包失败：\n{out[-1000:]}")
                res = ensure_adb_pubkey(
                    cfg["tools_dir"],
                    manifest_path=manifest_p,
                    cache_dir=cfg["cache_dir"],
                )
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error")))
                self.log_from_worker("[OK] 本机 ADB RSA 公钥 (~/.android/adbkey.pub) 已就绪。", "OK")

            self._launch_bg_task("正在生成 ADB RSA 密钥...", task)

        def _on_webui_host_var_changed(self, *_args: Any) -> None:
            if not self._setting_webui_host_prog:
                self._webui_host_edit_seq += 1

        def _action_detect_webui_host(self) -> None:
            start_seq = self._webui_host_edit_seq
            self.webui_host_status.configure(text="正在探测 VID_19D2 网卡网关...", fg=PALETTE["info_fg"])

            def worker() -> None:
                res = discover_stock_webui_host(timeout=1.4)

                def finish() -> None:
                    host = str(res.get("host") or "")
                    src = str(res.get("source") or "")
                    if res.get("found") and host:
                        self._detected_webui_host = host
                        if self._webui_host_edit_seq == start_seq:
                            self._setting_webui_host_prog = True
                            try:
                                self.webui_host_var.set(host)
                            finally:
                                self._setting_webui_host_prog = False
                            self.webui_host_status.configure(text=f"✓ 已自动识别并填入：{host}", fg=PALETTE["ok_fg"])
                            self.log_ui(f"[OK] 自动探测到原厂 F50 Pro 管理后台：{host}（来源：{src}）", "OK")
                        else:
                            self.log_ui(
                                f"[INFO] 自动探测完成（{host}），因你在探测期间已手动修改地址，保留你的当前输入未覆盖。",
                                "INFO",
                            )
                    else:
                        if self._webui_host_edit_seq == start_seq:
                            if res.get("reason") == "ambiguous_multiple_devices":
                                self.webui_host_status.configure(text="检测到多台中兴设备，请手动填入目标 IP", fg=PALETTE["warn_fg"])
                            else:
                                self.webui_host_status.configure(text=f"未连上（候选 {host}），可手填实际 IP", fg=PALETTE["warn_fg"])
                        self.log_ui(
                            f"[WARN] 自动探测未连上原厂后台（{res.get('detail') or '已尝试：' + ', '.join(res.get('candidates_tried') or [])}）。"
                            "若已修改后台 IP 且电脑未设为 DHCP，请直接手动输入如 192.168.10.1:8080。",
                            "WARN",
                        )

                self._post_ui("call", finish)

            threading.Thread(target=worker, daemon=True).start()

        def _action_test_webui_pw(self) -> None:
            pw = self.webui_pw_var.get()
            host = self.webui_host_var.get().strip() or "auto"
            self._webui_pw_test_seq += 1
            req_seq = self._webui_pw_test_seq
            req_host_seq = self._webui_host_edit_seq
            self.webui_pw_status.configure(text="验证中...", fg=PALETTE["info_fg"])

            def worker() -> None:
                res = test_webui_password(pw, host=host)

                def finish() -> None:
                    if req_seq != self._webui_pw_test_seq or self._webui_host_edit_seq != req_host_seq:
                        return
                    resolved = str(res.get("resolved_host") or "")
                    if res.get("ok"):
                        if resolved and self.webui_host_var.get().strip().lower() in ("", "auto"):
                            self._detected_webui_host = resolved
                            self.webui_host_status.configure(text=f"✓ 已自动识别：{resolved}", fg=PALETTE["ok_fg"])
                        self.webui_pw_status.configure(text="✓ 密码验证通过", fg=PALETTE["ok_fg"])
                        self.log_ui(f"[OK] {res['message']}", "OK")
                    else:
                        self.webui_pw_status.configure(text="✗ 验证失败", fg=PALETTE["err_fg"])
                        self.log_ui(f"[ERR] {res['message']}", "ERR")
                        messagebox.showwarning("原厂后台密码校验未通过", res["message"])

                self._post_ui("call", finish)

            threading.Thread(target=worker, daemon=True).start()

        def _validate_common_form(self, *, require_wifi: bool = False) -> bool:
            if any(i.get("code") == "WRONG_DEVICE_MODEL" for i in (self.last_usb_state.get("issues") or [])):
                messagebox.showerror("危险拦截", "检测到型号不是 MU3356，已禁止操作！MU3353 / MU5353（焕新版）进入刷机模式会变砖。")
                return False
            if not self._trusted_runtime_available or self.tools_dir is None:
                messagebox.showerror("受保护运行目录不可用", f"安全存储区 ACL 校验未通过（{self._trusted_runtime_error}），已禁用刷机与外部工具执行。")
                return False
            for p in (self.tools_dir, Path(self.session_dir_var.get())):
                compat = check_native_tool_path_compat(p)
                if not compat["ok"]:
                    messagebox.showerror("路径兼容性问题", compat["reason"])
                    return False
            if require_wifi and self.profile_var.get() in ("2-dual-stock-openwrt", "3-dual-full"):
                ssid = self.wifi_ssid_var.get().strip()
                if len(ssid.encode("utf-8")) > 32 or not ssid.isprintable():
                    messagebox.showwarning("Wi-Fi 名称不能用", "OpenWrt 的 Wi-Fi 名称最多 32 个字节（一个汉字占 3 个字节），也不能有换行等特殊字符。")
                    self.nb.select(self.tab_cfg)
                    return False
                if not self.auto_wifi_pw_var.get():
                    wpw = self.wifi_pw_var.get()
                    if not (8 <= len(wpw) <= 63) or any(not (32 <= ord(c) <= 126) for c in wpw):
                        messagebox.showwarning(
                            "必须设置有效唯一 Wi-Fi 密码",
                            "为避免暴露公开默认密码，请勾选「自动生成本机唯一 16 位 Wi-Fi 密码」，或填写 8~63 位标准可见 ASCII 字符的自定义热点密码。",
                        )
                        self.nb.select(self.tab_cfg)
                        return False
                if not self.gen_root_pw_var.get() and self.custom_root_pw_var.get() == "":
                    messagebox.showwarning("缺少 root 密码", "请勾选「自动生成高强度随机密码」，或填写自定义 OpenWrt 管理员密码。")
                    self.nb.select(self.tab_cfg)
                    return False
            return True

        def _refuse_while_busy(self) -> bool:
            if self.busy:
                messagebox.showwarning("任务进行中", "当前已有任务在执行，请等待完成。")
            return self.busy

        def _action_backup_only(self) -> None:
            if self._refuse_while_busy() or not self._validate_common_form():
                return
            session_dir = Path(self.session_dir_var.get())
            if not self._check_reconcile_write_intent(session_dir):
                return
            # Reconciliation can clear a lock while retaining unfinished partitions for a repair flash.
            kept = session_dir / "build" / "flash-run" / "unfinished_partitions.json"
            try:
                unfinished = json.loads(kept.read_text(encoding="utf-8"))["partitions"] != []
            except FileNotFoundError:
                unfinished = False
            except (OSError, ValueError, TypeError, KeyError):
                unfinished = True
            if unfinished:
                messagebox.showerror("上一次写入没有完成", "普通备份会自动重启。请先在原工作目录核查并补写完整，切勿断电。")
                return
            backup_dir = session_dir / "backup"
            if backup_dir.exists() and any(backup_dir.iterdir()):
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                new_session = session_dir.parent / f"my-f50pro-{stamp}"
                if not messagebox.askyesno(
                    "原目录已有备份",
                    f"当前目录已有旧备份。\n为保护旧备份不被覆盖，是否自动切换到新目录：\n{new_session}\n并重新备份？",
                ):
                    return
                session_dir = new_session
            if self.webui_pw_var.get() == "":
                if not messagebox.askyesno(
                    "未填原厂后台密码",
                    "请先核对标签，只连接一台 MU3356。MU3353 / MU5353（焕新版）进入下载模式会变砖。\n"
                    "看到「等待原 USB 端口」时不要重启。程序会先尝试自动重启。\n"
                    "只有日志明确提示「请保持 USB 连接，现在从这台设备的后台手动重启一次」时，"
                    "才从这台设备的后台重启一次。不要拔插或恢复出厂设置。\n是否继续？",
                ):
                    self.nb.select(self.tab_cfg)
                    return

            if session_dir != Path(self.session_dir_var.get()):
                self.session_dir_var.set(str(session_dir))

            def task(cfg: dict[str, Any]) -> None:
                bdir = cfg["session_dir"] / "backup"
                args = [
                    "backup",
                    "--output-dir",
                    str(bdir),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--webui-host",
                    cfg["webui_host"],
                    "--authorize-device-reboot",
                ]
                secrets_payload: dict[str, str] | None = None
                if cfg["webui_pw"] != "":
                    args.append("--secrets-stdin")
                    secrets_payload = {"webui_password": cfg["webui_pw"]}
                self.log_from_worker("准备备份原厂分区（约 2~5 分钟）。请保持 USB 连接，等待程序提示。", "INFO")
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], args),
                    cfg=cfg,
                    stdin_secrets=secrets_payload,
                    # A full 24 GiB layout can exceed the old 30-minute cap. The worker has a size-based timeout.
                    timeout_sec=5400.0,
                )
                if rc != 0:
                    raise RuntimeError(f"原厂分区备份失败（exit={rc}）：\n{out[-1500:]}")
                report = json.loads((bdir / "verification_report.json").read_text(encoding="utf-8"))
                coverage = report.get("backup_coverage") or {}
                if not report.get("checks_passed") or not coverage.get("flashed_targets_and_boot_slots_covered"):
                    raise RuntimeError("备份报告未确认启动槽和刷写目标的覆盖。")
                full = coverage.get("full_emmc_including_userdata_and_boot1_covered") is True
                scope = "整盘覆盖已确认。" if full else "已校验启动槽和刷写目标。userdata、cache、blackbox 和 eMMC boot1 可能缺失，无法用于整盘恢复。"
                self.log_from_worker(f"[OK] 原厂分区备份已校验。{scope}", "OK")
                self._post_ui(
                    "call",
                    lambda d=bdir, msg=scope: messagebox.showinfo("原厂分区备份已校验", f"{msg}\n路径：{d}\n下一步请点击「② 生成并核对干跑预览」。"),
                )

            self._launch_bg_task("正在备份原厂分区（切勿拔线）...", task, uses_spd_dump=True)

        def _action_dry_run_plan(self) -> None:
            if not self._validate_common_form():
                return

            def task(cfg: dict[str, Any]) -> None:
                prof = cfg["profile"]
                args = [
                    "plan",
                    "--profile",
                    prof,
                    "--work-dir",
                    str(cfg["session_dir"]),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--cache-dir",
                    str(cfg["cache_dir"]),
                ]
                if cfg["openclash"] and prof in ("2-dual-stock-openwrt", "3-dual-full"):
                    args.append("--openclash")
                args.extend(_android_usb_args(cfg))
                args.extend(_repartition_cli_args(cfg))
                args.extend(_addon_args(cfg))
                self.log_from_worker("正在执行 100% 离线干跑预览（不接触设备、不联网）...", "INFO")
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], args), cfg=cfg,
                    # Keep also verifies the full device backup, which can now exceed 24 GiB.
                    timeout_sec=1800.0 if cfg.get("openwrt_size", "keep") == "keep" else None,
                )
                if rc != 0:
                    raise RuntimeError(f"干跑预览失败（exit={rc}）：\n{out[-1500:]}")
                parsed = extract_last_json_object(out) or {}
                st = parsed.get("status")
                if st == "BACKUP_REQUIRED":
                    self._post_ui(
                        "call",
                        lambda: messagebox.showinfo("需先完成步骤 A（只读备份）", "当前工作目录尚无已校验的原厂备份。\n请先点击「① 只读备份原厂分区」，再生成干跑预览。"),
                    )
                    return
                if st == "OFFLINE_ASSETS_REQUIRED":
                    raise RuntimeError("缺少所需离线资源包，请先在「① 环境体检」中点击「一键拉取并完成全部体检」。")
                if st != "DRY_RUN_READY":
                    raise RuntimeError(f"干跑预览返回非预期状态：{st}")

                bld = parsed.get("build") or {}
                fl = parsed.get("flash") or {}
                ins = parsed.get("inspect") or {}
                plan_sha = str(bld.get("plan_sha256") or "")
                unit_sha = str(bld.get("unit_identity_sha256") or "")
                if len(plan_sha) != 64:
                    raise RuntimeError("干跑结果缺少有效 flash_plan.json SHA-256 摘要，无法授权。")
                ops = fl.get("operations") or []
                op_lines = "\n".join(
                    f"  - {o.get('op')} {o.get('partition')} ({round(int(o.get('size_bytes') or 0) / (1024 * 1024), 2)} MiB)"
                    for o in ops
                )
                a_stage = bld.get("android_a_stage") or {}
                android_slot = str(bld.get("android_slot") or "a")
                openwrt_slot = str(bld.get("openwrt_slot") or ("b" if android_slot == "a" else "a"))
                a_stage_txt = ""
                if a_stage.get("apply_from_openwrt"):
                    t_part = str(a_stage.get("trustos_part") or f"trustos_{android_slot}")
                    i_part = str(a_stage.get("init_boot_part") or f"init_boot_{android_slot}")
                    t_mb = round(int(a_stage.get(f"{t_part}_bytes") or a_stage.get("trustos_a_bytes") or 0) / (1024 * 1024), 2)
                    i_mb = round(int(a_stage.get(f"{i_part}_bytes") or a_stage.get("init_boot_a_bytes") or 0) / (1024 * 1024), 2)
                    a_stage_txt = f"\n• 方案 3 二阶段安卓 _{android_slot} 写入（OpenWrt 启动后经读回核验写入）：{t_part} ({t_mb} MiB)、{i_part} ({i_mb} MiB)"
                usb = cfg["android_usb_mode"]
                if usb != bld.get("android_usb_mode"):
                    raise RuntimeError("安卓 USB 模式与计划不一致，请按已有计划选择网卡开关后重新预览。")
                slot_note = _format_slot_preview_note(prof, android_slot, openwrt_slot, fl)
                usb_note = "保留原厂设置" if not usb else ("开启（RNDIS，电脑可能使用 SIM 流量）" if "rndis" in usb else "关闭（仅充电和 ADB）")
                slot_note += f"\n• 安卓 USB 网卡默认值　{usb_note}"
                slot_note += _format_super_slot_note(ins.get("super_slots"), android_slot)
                board_note = str(bld.get("board_id") or "离线阶段未读取（OpenWrt 连机后实时核验：实机已验证 B28=6 / B15=1；B16 (部分已知 board_id=1) 及其他变体请以连机核验为准）")
                write_mb = round(int(bld.get("total_brom_write_bytes") or 0) / (1024 * 1024), 2)
                tos_active = ins.get("trustos_active") or ins.get("trustos_a") or {}
                resume_only = fl.get("resume_only") is True
                resume_sha = str(fl.get("resume_init_boot_sha256") or "")
                if resume_only and (not parsed.get("already_flashed") or fl.get("plan_sha256") != plan_sha):
                    raise RuntimeError("旧计划缺少一致的刷写记录，请保留现场并重新核对。")
                if resume_only and prof == "3-dual-full" and (len(resume_sha) != 64 or any(c not in "0123456789abcdef" for c in resume_sha)):
                    raise RuntimeError("旧计划预览缺少新版安卓镜像摘要，无法授权。")
                approved = {
                    **_addon_approval(cfg, parsed),
                    "android_usb_mode": usb,
                    "openwrt_size": cfg.get("openwrt_size", "keep"),
                    "partition": _partition_approval(cfg, parsed),
                    "profile": prof,
                    "session_dir": str(cfg["session_dir"]),
                    "openclash": cfg["openclash"],
                    "kit_root": str(cfg["kit_root"]),
                    "plan_sha256": plan_sha,
                    "resume_only": resume_only,
                    "resume_init_boot_sha256": resume_sha,
                    "unit_identity_sha256": unit_sha,
                    "android_slot": android_slot,
                    "openwrt_slot": openwrt_slot,
                    "slot_note": slot_note,
                    "board_note": board_note,
                    "android_a_stage_summary": a_stage_txt,
                    "trustos_offset": tos_active.get("patch_code_offset"),
                    "write_mb": write_mb,
                    "operations": ops,
                }
                summary = (
                    f"离线干跑预览通过（可安全进入步骤 C）\n\n"
                    f"• 刷机方案：{prof}\n"
                    f"• 槽位布局：{slot_note}\n"
                    f"• 主板变体 (board_id)：{board_note}\n"
                    f"• 本机指纹摘要：{unit_sha[:16]}...\n"
                    f"• 计划哈希 (plan_sha256)：{plan_sha[:16]}...\n"
                    f"• TrustOS 补丁偏移：{approved['trustos_offset']}\n"
                    f"• BROM 一阶段写入总量：{write_mb} MiB（受保护分区写入数：0）\n"
                    f"• BROM 写入分区清单：\n{op_lines or '  (无 BROM 写入)'}"
                    f"{a_stage_txt}\n"
                )
                summary += approved.get("addon_note", "")
                partition = approved["partition"]
                if partition:
                    summary += "\n" + partition["summary_zh"]
                    if partition.get("userdata_will_be_erased"):
                        summary = summary.replace("受保护分区写入数：0", "常规刷机清单，不含另行确认的分区调整")
                if resume_only:
                    summary += "\n旧计划仅可续跑。上面的 BROM 操作已经完成，不会再次执行。\n"
                    if resume_sha:
                        summary += f"若安卓镜像尚未写入，将使用新版回退脚本。init_boot SHA-256 为\n{resume_sha}\n"
                def apply_approval() -> None:
                    if not self._matches_selection(approved):
                        self.log_ui("[WARN] 预览期间更换了方案或目录，请重新预览。", "WARN")
                        return
                    self.log_ui(f"[OK] 离线干跑预览通过：plan_sha256={plan_sha[:16]}...（已绑定批准计划）", "OK")
                    self._approved_plan = approved
                    self.plan_badge_lbl.configure(
                        text=f"✓ 已通过干跑预览（plan_sha256={plan_sha[:12]}... · 设备指纹={unit_sha[:12]}... · 共 {len(ops)} 项 BROM 操作）",
                        fg=PALETTE["ok_fg"],
                    )
                    messagebox.showinfo("离线干跑预览通过", summary)
                    if partition.get("userdata_will_be_erased"):
                        _partition_dialog(self.root, partition, PALETTE, approve=False)

                self._post_ui("call", apply_approval)

            self._launch_bg_task("正在生成并核对离线干跑预览...", task)

        def _check_reconcile_write_intent(self, session_dir: Path, *, repair: bool = False) -> bool:
            """Stop a new flash while an earlier write did not finish. The locks are only ever cleared by the fault center.

            ``repair`` operations (rollback, slot rescue) are how an unfinished write gets fixed: they may
            continue after a confirmation, and the locks stay until the fault center has checked them.
            """
            if self._refuse_while_busy():
                return False
            pending: list[tuple[Path, str, dict[str, Any]]] = []
            bases = (session_dir / "build", session_dir)  # up to v1.4.1 the command line kept rescue-run next to build
            for ip in (base / sub / "active_write_intent.json" for base in bases for sub in ("flash-run", "rollback-run", "rescue-run")):
                if not ip.is_file():
                    continue
                try:
                    rec = json.loads(ip.read_text(encoding="utf-8"))
                except Exception:
                    rec = {"state": "unknown"}
                pending.append((ip, ip.parent.name, rec))
            # The command line leaves no lock, only its record.
            records = [
                f"{sub}/{name}"
                for sub, name in (
                    ("flash-run", "flash_state.json"),
                    ("flash-run", "android_stage_state.json"),
                    ("flash-run", "openwrt_boot_flag_state.json"),
                    ("rollback-run", "rollback_state.json"),
                    ("rescue-run", "rescue_state.json"),
                )
                if any(_unfinished_write(base / sub / name) for base in bases)
            ]
            if not pending and not records:
                return True
            items_txt = "\n".join([
                *(
                    f"• {sub}/active_write_intent.json（操作：{rec.get('operation', sub)} · 状态：{rec.get('state', 'unknown')} · 会话：{rec.get('attempt_id', '')}）"
                    for _, sub, rec in pending
                ),
                *(f"• {name}（写入没有完成的记录）" for name in records),
            ])
            msg = (
                "检测到上一次写入没有正常结束：\n\n"
                f"{items_txt}\n\n"
            )
            if repair:
                return bool(
                    messagebox.askyesno(
                        "上一次写入没有完成",
                        msg + "这次操作可以用来修复它，会先重新核对设备再写入。修好后请到"
                        "「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」核查，还有写入锁时在那里解锁。\n继续吗？",
                        icon="warning",
                    )
                )
            if messagebox.askyesno(
                "上一次写入没有完成",
                msg + "为避免在写了一半的设备上继续刷，需要先做只读核查，再按核查结果解锁。\n现在打开核查页面吗？",
                icon="warning",
            ):
                self._open_fault_center("interrupted_lock")
            return False

        def _matches_selection(self, plan: dict[str, Any]) -> bool:
            return (
                plan.get("profile") == self.profile_var.get()
                and plan.get("android_usb_mode") == _android_usb_mode(self.profile_var.get(), self.android_usb_var.get())
                and plan.get("openwrt_size", "keep") == _size_choice(self.profile_var.get(), self.size_var.get(), self.custom_size_var.get())
                and plan.get("session_dir") == str(Path(self.session_dir_var.get()))
                and plan.get("openclash") == bool(self.openclash_var.get())
                and plan.get("addons", []) == [n for n, v in self.addon_vars.items() if v.get()]
                and (not plan.get("addons") or plan.get("addon_dir") == self.addon_dir_var.get().strip())
                and plan.get("kit_root") == str(self.active_kit_root)
            )

        def _action_execute_auto(self) -> None:
            if not self._validate_common_form(require_wifi=True):
                return
            if not self._check_reconcile_write_intent(Path(self.session_dir_var.get())):
                return
            cur_session = str(Path(self.session_dir_var.get()))
            cur_prof = self.profile_var.get()
            cur_oc = bool(self.openclash_var.get())
            ap = self._approved_plan
            if not ap or not self._matches_selection(ap):
                messagebox.showwarning(
                    "必须先通过离线干跑预览",
                    "安全门禁要求：正式刷入前必须针对当前方案、工作目录与脚本版本完成「① 只读备份」和「② 生成并核对干跑预览」。",
                )
                return

            ops = ap.get("operations") or []
            op_names = ", ".join(str(o.get("partition")) for o in ops) or "(仅配网)"
            a_stage_note = ap.get("android_a_stage_summary") or ""
            addon_note = ap.get("addon_note", "")
            confirm_msg = (
                f"{addon_note}"
                f"即将按已批准的干跑计划正式刷入，请核对最终绑定信息：\n\n"
                f"• 刷机方案：{cur_prof}\n"
                f"• 槽位布局：{ap.get('slot_note', '自动按本机备份槽位映射')}\n"
                f"• 主板变体：{ap.get('board_note', 'MU3356')}\n"
                f"• 离线 OpenClash：{'是' if (cur_oc and cur_prof != '1-android-ufi') else '否'}\n"
                f"• 本机指纹摘要：{ap['unit_identity_sha256'][:16]}...\n"
                f"• 批准计划哈希：{ap['plan_sha256'][:16]}...\n"
                f"• BROM 一阶段写入分区：{op_names}（总计 {ap['write_mb']} MiB，受保护分区 = 0）"
                f"{a_stage_note}\n\n"
                f"⚠️ 刷机期间窗口将自动锁定防止误关闭，绝对不要拔掉 USB 线或断电！\n确认正式执行吗？"
            )
            approved_sha = str(ap["plan_sha256"])
            resume = False
            resume_sha = ap.get("resume_init_boot_sha256")
            if ap.get("resume_only"):
                if not _partitions_already_written(Path(cur_session), approved_sha):
                    messagebox.showwarning("无法续跑", "刷写记录与预览不一致。请保留备份和原计划，核对刷写记录。")
                    return
                note = (
                    "若安卓镜像尚未写入，将使用含新版回退脚本的 init_boot。已经写好的镜像会跳过。\n"
                    f"请核对并批准这份镜像的 SHA-256\n{resume_sha}\n\n"
                ) if resume_sha else ""
                if not messagebox.askyesno(
                    "继续完成旧计划",
                    f"{addon_note}"
                    f"方案 {cur_prof} 的 BROM 写入和读回校验已经完成，不会重刷。\n\n{note}"
                    "请保持 USB 连接和供电。确认继续吗？", icon="warning",
                ):
                    return
                resume = True
            elif _partitions_already_written(Path(cur_session), approved_sha):
                rest, system = {
                    "1-android-ufi": ("安卓的 Root 和 UFI-TOOLS 设置", "安卓"),
                    "3-dual-full": ("OpenWrt 的设置和安卓部分", " OpenWrt"),
                }.get(cur_prof, ("OpenWrt 的设置", " OpenWrt"))
                choice = messagebox.askyesnocancel(
                    "分区上次已经写好",
                    f"{addon_note}"
                    f"上次已经按这份计划写完全部分区并核对通过，只差后面的步骤（{rest}）。\n\n"
                    f"选「是」：接着完成后面的步骤，不重写分区（推荐）。设备要先开机进入{system}。\n"
                    "选「否」：重新写入全部分区。设备开过机后，通常要先用新的空目录重新备份才能重写。\n\n"
                    "⚠️ 过程中不要拔掉 USB 线或断电。",
                )
                if choice is None:
                    return
                resume = bool(choice)
            partition = ap.get("partition") or {}
            confirmed = False
            if partition.get("userdata_will_be_erased") and not resume:
                confirmed = _partition_dialog(self.root, partition, PALETTE, approve=True)
                if not confirmed or not self._matches_selection(ap):
                    return
                confirm_msg = partition["summary_zh"] + "\n\n" + confirm_msg.replace("受保护分区 = 0", "不含已单独确认的分区调整")
            if not resume and not messagebox.askyesno("正式刷机最终审批确认", confirm_msg, icon="warning"):
                return

            def task(cfg: dict[str, Any]) -> None:
                prof = cfg["profile"]
                args = [
                    "auto",
                    "--profile",
                    prof,
                    "--work-dir",
                    str(cfg["session_dir"]),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--cache-dir",
                    str(cfg["cache_dir"]),
                    "--webui-host",
                    cfg["webui_host"],
                    "--reuse-backup",
                    "--expected-plan-sha256",
                    approved_sha,
                    "--secrets-stdin",
                    "--execute",
                ]
                if resume:
                    args.append("--resume")
                    if resume_sha:
                        args.extend(["--expected-resume-init-boot-sha256", resume_sha])
                if cfg["offline"]:
                    args.append("--offline-only")
                args.extend(_android_usb_args(cfg, ap))
                args.extend(_repartition_cli_args(cfg, ap, confirmed=confirmed, resume=resume))
                args.extend(_addon_args(cfg, ap))
                secrets_payload: dict[str, str] = {}
                if cfg["webui_pw"] != "":
                    secrets_payload["webui_password"] = cfg["webui_pw"]
                if prof in ("2-dual-stock-openwrt", "3-dual-full"):
                    if not resume or cfg["wifi_ssid_edited"]:
                        args += ["--wifi-ssid", cfg["wifi_ssid"]]
                    # The worker can reuse a pending key if the previous run stopped after configuring Wi-Fi.
                    if not cfg["auto_wifi_pw"]:
                        secrets_payload["wifi_password"] = cfg["wifi_pw"]
                        cfg["secrets"] = [*cfg["secrets"], cfg["wifi_pw"]]
                    if cfg["gen_root_pw"]:
                        args.append("--generate-password")
                    else:
                        secrets_payload["root_password"] = cfg["custom_root_pw"]
                    if cfg["openclash"]:
                        args.append("--openclash")
                    # When importing, the verified worker must check its own
                    # publisher/key binding. Never silently opt out of that check.
                    if not cfg.get("addons") and _resolve_openwrt_updater_pubkey() is None:
                        args.append("--skip-openwrt-updater")
                        self.log_from_worker(
                            "[WARN] 当前构建未内置发布者 Ed25519 公钥，已自动附加 --skip-openwrt-updater，避免无签名公钥导致配网阻断。",
                            "WARN",
                        )

                # On disk BEFORE the worker starts.
                lock = _WriteLock(
                    cfg["session_dir"] / "build" / "flash-run",
                    state="flash_state.json", report="flash_failure_report.json", operation="auto_flash", plan_sha256=approved_sha,
                )
                try:
                    self.log_from_worker(
                        f"正式按已批准计划（plan_sha256={approved_sha[:12]}...）启动刷入与自动配网，窗口已锁定，切勿拔线...",
                        "INFO",
                    )
                    rc, out = self._run_write_worker(cfg, args, secrets_payload, lock)
                    if rc != 0:
                        fail_rep = lock.failure_report()
                        released = lock.settle_failure(rc=rc, has_failure_report=fail_rep is not None)
                        diag = diagnose_failure(out, failure_report=fail_rep)
                        if released and not diag["code"].startswith("ADDON_"):
                            done = _partitions_already_written(cfg["session_dir"], approved_sha)
                            self.log_from_worker(
                                "[INFO] 分区已经写好并核对通过。解决下面的问题后再点「③ 开始正式刷入」，可以接着做后面的步骤。"
                                if done
                                else "[INFO] 没有写到一半的分区，写入锁已自动解除。",
                                "INFO",
                            )
                        raise _DiagnosedTaskError(f"刷机流程中断（exit={rc}）：{diag['title']}", diag)

                    lock.release()
                finally:
                    lock.close()
                if cfg.get("addons"):
                    self.log_from_worker("[OK] 已核对扩展商店内容，保留原启用状态。详见 build/optional-addons.json。", "OK")
                self.log_from_worker("[OK] 恭喜！一键刷机、自动配网与端到端验收全部通过！", "OK")
                self._post_ui(
                    "call", lambda sdir=cfg["session_dir"], prof=cfg["profile"]: self._show_success_credentials_popup(sdir, prof)
                )

            self._launch_bg_task("正在按已批准计划刷入与配网（窗口已锁定，切勿拔线）...", task, is_flash=True, uses_spd_dump=True)

        def _show_success_credentials_popup(self, session_dir: Path, profile: str = "") -> None:
            ow_cred = session_dir / "build" / "openwrt-credentials.json"
            and_cred = session_dir / "build" / "android-ttyd-credentials.json"
            lines = ["刷机与自动配网已全部完成！"]
            if ow_cred.is_file():
                try:
                    data = json.loads(ow_cred.read_text(encoding="utf-8"))
                    lines.append(
                        f"\n• OpenWrt 管理地址：http://192.168.77.1"
                        f"\n• 用户名：root"
                        f"\n• 管理员密码：{data.get('password', '(见文件)')}"
                    )
                    if data.get("wifi_ssid"):
                        lines.append(f"• OpenWrt Wi-Fi 名称：{data['wifi_ssid']}")
                    if data.get("wifi_password"):
                        lines.append(f"• OpenWrt Wi-Fi 密码：{data['wifi_password']}")
                except Exception:
                    lines.append(f"\n• OpenWrt 凭据文件：{ow_cred}")
            if and_cred.is_file():
                lines.append(f"\n• 安卓网页终端口令文件：{and_cred}")
            switch_hint = {
                "3-dual-full": "\n• 切换系统：长按机身实体按键 5 秒以上再松手，即可在 OpenWrt 和安卓之间双向切换。",
                "2-dual-stock-openwrt": (
                    "\n• 切换系统：在 OpenWrt 里长按机身按键 5 秒可切到原厂安卓。原厂安卓没有按键切回功能，"
                    "回到 OpenWrt 需要用电脑重新激活 OpenWrt 槽（见 docs/profiles.md）。"
                ),
            }.get(profile)
            if switch_hint:
                lines.append(switch_hint)
            messagebox.showinfo("刷机全部完成", "\n".join(lines))

        def _action_show_credentials(self) -> None:
            session_dir = Path(self.session_dir_var.get())
            ow_cred = session_dir / "build" / "openwrt-credentials.json"
            and_cred = session_dir / "build" / "android-ttyd-credentials.json"
            msgs: list[str] = []
            if ow_cred.is_file():
                msgs.append(f"[OpenWrt 凭据文件]\n{ow_cred}\n{ow_cred.read_text(encoding='utf-8')}")
            if and_cred.is_file():
                msgs.append(f"[安卓 ttyd 口令文件]\n{and_cred}\n{and_cred.read_text(encoding='utf-8')}")
            if not msgs:
                messagebox.showinfo("暂无凭据文件", f"在 {session_dir / 'build'} 下尚未找到生成的凭据文件（需完成刷机配网后生成）。")
                return
            messagebox.showinfo("本机保存的设备登录凭据", "\n\n".join(msgs))

        def _action_probe(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），拒绝运行探针工作进程。")
                return

            def task(cfg: dict[str, Any]) -> None:
                if not self._trusted_runtime_available or cfg["tools_dir"] is None:
                    raise RuntimeError(f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），拒绝运行探针工作进程。")
                cred_file = cfg["session_dir"] / "build" / "openwrt-credentials.json"
                plan_file = cfg["session_dir"] / "build" / "flash_plan.json"
                args = ["probe", "--tools-dir", str(cfg["tools_dir"])]
                probe_profile = cfg["profile"]
                if plan_file.is_file():
                    args += ["--plan", str(plan_file)]
                    probe_profile = json.loads(plan_file.read_text(encoding="utf-8"))["profile"]
                else:
                    args += ["--profile", probe_profile]
                if cfg["openclash"] and probe_profile != "1-android-ufi":
                    args.append("--openclash")
                secrets_payload: dict[str, str] | None = None
                if cred_file.is_file():
                    args += ["--credentials-file", str(cred_file)]
                elif not cfg["gen_root_pw"] and cfg["custom_root_pw"] != "":
                    args.append("--secrets-stdin")
                    secrets_payload = {"root_password": cfg["custom_root_pw"]}
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], args),
                    cfg=cfg,
                    stdin_secrets=secrets_payload,
                    timeout_sec=180.0,
                )
                hint = (extract_last_json_object(out) or {}).get("hint")
                if rc != 0 and isinstance(hint, dict):
                    diag = diagnose_failure(str(hint.get("code") or ""))
                    raise _DiagnosedTaskError(f"只读巡检没有通过（exit={rc}）：{diag['title']}", diag)
                if rc != 0:
                    raise RuntimeError(f"只读巡检存在异常项（exit={rc}），请查看上方日志细节。")
                self.log_from_worker("[OK] 只读巡检 PASS：当前系统和宿主机路由检查通过。", "OK")

            self._launch_bg_task("正在执行刷后只读体检 (probe)...", task)

        def _action_android_usb(self, action: str) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", "受保护运行目录校验未通过，已禁用 ADB 操作。")
                return
            title = {"status": "读取安卓 USB 状态", "on": "开启安卓 USB 网卡", "off": "关闭安卓 USB 网卡"}[action]
            if action != "status" and not messagebox.askyesno(
                title,
                "将通过 ADB 在安卓端保存设置和开机脚本，无需重刷。USB 会短暂重连。\n"
                "开启网卡可能使电脑使用蜂窝流量。需要限制为管理用途时，请另选「防断网隔离」。\n"
                "请确保只连接一台 F50 Pro。是否继续？",
            ):
                return

            def task(cfg: dict[str, Any]) -> str:
                check = verify_win64_adb_integrity(
                    cfg["tools_dir"], manifest_path=cfg["kit_root"] / "assets" / "release-manifest.json",
                    cache_dir=cfg["cache_dir"],
                )
                if not check.get("ok"):
                    raise RuntimeError(check.get("error") or "ADB 校验失败，请先完成环境体检。")
                args = ["android-usb", action, "--tools-dir", str(cfg["tools_dir"])]
                if action != "status":
                    args.append("--execute")
                rc, output = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], args), cfg=cfg, timeout_sec=100.0
                )
                result = extract_last_json_object(output) or {}
                if rc or not isinstance(result.get("enabled"), bool):
                    raise RuntimeError("未能核验安卓 USB 网卡状态。请检查设备模式和 ADB 授权。\n" + output[-600:])
                state = "已开启" if result["enabled"] else "已关闭"
                if result["enabled"] and not result.get("lan_ready"):
                    state = "尚未接入安卓局域网"
                if result["busy"] or result["config"] != result["state"] or result["persist"] != result["state"]:
                    state = "切换中或配置未生效"
                saved = {"on": "开启", "off": "关闭", "default": "跟随刷机方案"}[result["saved"]]
                self._post_ui("call", self._trigger_radar_now)
                message = f"安卓 USB 网卡{state}\n当前模式　{result['state']}\n开机选择　{saved}"
                if result["enabled"]:
                    if result.get("lan_ready"):
                        message += "\n安卓网卡已接入局域网，尚未验证电脑能否上网。"
                    elif not result["busy"]:
                        message += "\n请重新选择「开启安卓 USB 网卡」，修复安卓端的网桥连接。"
                    pc = detect_usb_device_state(probe_network=False)
                    host_note = {
                        "disabled": "Windows 已禁用网卡（代码 22）。请在设备管理器中启用对应的 RNDIS 网卡。",
                        "error": "Windows 网卡驱动异常，请检查设备管理器。",
                        "present": "Windows 已识别网卡，尚未核验网络连通性。",
                    }.get(pc.get("android_rndis"), "尚未确认 Windows 识别到网卡，请稍后重新读取状态。")
                    message += "\n" + host_note
                elif result["saved"] == "on":
                    message += "\n已保存开启。旧版安卓启动完成约 50 秒后再应用，请稍后复查。"
                return message

            self._launch_bg_task(title, task, on_success=lambda msg: messagebox.showinfo(title, msg))

        def _action_repair_usb_net(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行修改宿主机网络的工作进程。")
                return

            def task(cfg: dict[str, Any]) -> None:
                self.log_from_worker("正在按当前设备模式执行隔离网卡修复与路由/连通性核验...", "INFO")
                snap = cfg["session_dir"] / "build" / "host_network_snapshot.json"
                snap.parent.mkdir(parents=True, exist_ok=True)
                res = repair_usb_network_via_worker(
                    run_host_net_fn=lambda sub: self._run_subprocess_streaming(
                        build_worker_command("--run-host-network", cfg["kit_root"], sub), cfg=cfg, timeout_sec=90.0
                    ),
                    snapshot_path=snap,
                    webui_host=cfg["webui_host"],
                )
                if not res.get("ok"):
                    raise RuntimeError(str(res.get("error") or "USB 网卡修复未通过核验"))
                self.log_from_worker(f"[OK] {res.get('message') or 'USB 网卡修复并完成防断网隔离复核。'}", "OK")
                self._post_ui("call", self._trigger_radar_now)

            self._launch_bg_task("正在扫描并修复 USB 网卡...", task)

        def _action_restore_host_net(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行恢复网卡配置的工作进程。")
                return
            session_dir = Path(self.session_dir_var.get())
            snap = session_dir / "build" / "host_network_snapshot.json"
            if not snap.is_file():
                messagebox.showinfo("未找到快照", f"未找到本次会话的网卡隔离快照：{snap}")
                return
            if not self.last_usb_state.get("query_ok", False) or self.last_usb_state.get("present_modes") or self.last_usb_state.get("state") != "disconnected":
                messagebox.showwarning(
                    "请先彻底拔掉 F50 Pro USB 线",
                    "安全拦截（fail-closed）：当前检测到 F50 Pro USB 设备仍在线（或 PnP 状态未确认）。\n"
                    "此时恢复原网卡 DHCP/网关/IPv6 快照可能导致宿主机默认路由泄露或断网，请先物理拔掉 USB 线、确认顶部雷达显示「未检测到 F50 Pro 设备」后再恢复。",
                )
                return

            def task(cfg: dict[str, Any]) -> None:
                live = detect_usb_device_state(probe_network=False)
                if not live.get("query_ok") or live.get("present_modes") or live.get("state") != "disconnected":
                    raise RuntimeError("安全拦截：F50 Pro USB 设备仍在线或 PnP 查询失败，拒绝恢复网卡快照。")
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-host-network", cfg["kit_root"], ["restore", "--snapshot", str(snap)]),
                    cfg=cfg,
                    timeout_sec=90.0,
                )
                rest_json = extract_last_json_object(out) or {}
                if rc != 0 or not rest_json.get("all_restored"):
                    raise RuntimeError(f"恢复快照未全部生效（exit={rc}, restored={rest_json.get('restored_count', 0)}, skipped={rest_json.get('skipped_count', 0)}）：\n{out[-800:]}")
                self.log_from_worker("[OK] 已安全恢复隔离前的原网卡配置快照。", "OK")

            self._launch_bg_task("正在恢复隔离前原网卡快照...", task)

        def _action_rollback_a(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行受控回退操作。")
                return
            if not self._validate_common_form():
                return
            session_dir = Path(self.session_dir_var.get())
            plan_path = session_dir / "build" / "flash_plan.json"
            if not plan_path.is_file():
                messagebox.showwarning("缺少已校验计划", f"未找到 {plan_path}（受控回退必须绑定本机备份与 flash_plan.json 身份指纹）。")
                return

            def dry_run_task(cfg: dict[str, Any]) -> dict[str, Any]:
                rc_d, out_d = self._run_subprocess_streaming(
                    build_worker_command(
                        "--run-kit",
                        cfg["kit_root"],
                        ["rollback-a", "--plan", str(plan_path), "--tools-dir", str(cfg["tools_dir"])],
                    ),
                    cfg=cfg,
                    timeout_sec=120.0,
                )
                if rc_d != 0:
                    raise RuntimeError(f"受控回退干跑校验未通过（exit={rc_d}）：\n{out_d[-1200:]}")
                info = extract_last_json_object(out_d) or {}
                if len(str(info.get("plan_sha256") or "")) != 64 or len(str(info.get("rollback_sha256") or "")) != 64:
                    raise RuntimeError("受控回退干跑结果缺少有效 plan_sha256 / rollback_sha256 摘要。")
                return info

            def ask_user_after_idle(info: dict[str, Any]) -> None:
                p_sha = str(info["plan_sha256"])
                r_sha = str(info["rollback_sha256"])
                t_slot = str(info.get("target_slot") or "_a")
                ok = messagebox.askyesno(
                    f"确认执行受控切回原厂安卓 ({t_slot})",
                    f"已通过受控回退干跑校验：\n\n"
                    f"• 目标分区：misc 偏移 2048（仅 32 字节 BCAB，目标槽位 {t_slot}）\n"
                    f"• 本机设备指纹：{str(info.get('unit_identity_sha256') or '')[:16]}...\n"
                    f"• 计划摘要 (plan_sha256)：{p_sha[:16]}...\n"
                    f"• 回退块摘要 (rollback_sha256)：{r_sha[:16]}...\n\n"
                    f"执行时会严格绑定上述摘要，在同一 SPRD4 会话内重新核验 GPT、本机身份、写前槽位状态与写后读回 SHA-256，校验通过才发送重启。\n"
                    f"期间窗口将锁定，切勿拔线。确认执行吗？",
                    icon="warning",
                )
                if ok:
                    self._execute_controlled_rollback(plan_path, expected_plan_sha=p_sha, expected_rollback_sha=r_sha)

            self._launch_bg_task("正在执行受控回退干跑校验...", dry_run_task, on_success=self._for_this_session_dir(ask_user_after_idle))

        def _execute_controlled_rollback(
            self,
            plan_path: Path,
            *,
            expected_plan_sha: str,
            expected_rollback_sha: str,
        ) -> None:
            if not self._check_reconcile_write_intent(plan_path.parents[1], repair=True):
                return

            def task(cfg: dict[str, Any]) -> None:
                args = [
                    "rollback-a",
                    "--plan",
                    str(plan_path),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--webui-host",
                    cfg["webui_host"],
                    "--expected-plan-sha256",
                    expected_plan_sha,
                    "--expected-rollback-sha256",
                    expected_rollback_sha,
                    "--secrets-stdin",
                    "--execute",
                ]
                secrets_payload: dict[str, str] = {}
                if cfg["webui_pw"] != "":
                    secrets_payload["webui_password"] = cfg["webui_pw"]

                lock = _WriteLock(
                    plan_path.parent / "rollback-run",
                    state="rollback_state.json", report="rollback_failure_report.json",
                    operation="rollback_a", plan_sha256=expected_plan_sha, rollback_sha256=expected_rollback_sha,
                )
                try:
                    rc, out = self._run_write_worker(cfg, args, secrets_payload, lock)
                    parsed = extract_last_json_object(out) or {}
                    if rc != 0 or parsed.get("status") != "ROLLBACK_A_VERIFIED" or parsed.get("reset_sent") is not True:
                        fail_rep = lock.failure_report()
                        if lock.settle_failure(rc=rc, status=parsed.get("status"), reset_sent=parsed.get("reset_sent")):
                            self.log_from_worker("[INFO] 没有写到一半的分区，写入锁已自动解除。", "INFO")
                        diag = diagnose_failure(out, failure_report=fail_rep)
                        raise _DiagnosedTaskError(
                            f"受控回退未完成或重启指令未确认（exit={rc}, status={parsed.get('status')}, reset_sent={parsed.get('reset_sent')}）：{diag['title']}",
                            diag,
                        )
                    lock.release()
                finally:
                    lock.close()
                self.log_from_worker("[OK] 已完成身份、写前槽位与读回校验并发送重启指令，请等待安卓启动。安卓 USB 网卡关闭时只显示 ADB。", "OK")
                self._post_ui(
                    "call",
                    lambda: messagebox.showinfo(
                        "受控回退指令已发送",
                        "已通过全部身份、写前状态与读回校验，并已确认发送重启指令（reset_sent=true）。\n"
                        "请等待安卓启动。若网卡关闭，可连接设备 Wi-Fi 访问后台，或到「④ 故障修复」开启安卓 USB 网卡。",
                    ),
                )

            self._launch_bg_task("正在执行受控切回原厂安卓（窗口已锁定，切勿拔线）...", task, is_flash=True, uses_spd_dump=True)

        # ------------------------------------------------------------------
        # Tab ④ Fault Repair & Rescue Center
        # ------------------------------------------------------------------
        def _validate_device_and_runtime(self) -> bool:
            """Device/runtime gates shared by rescue actions (no Wi-Fi / root-password requirements)."""
            if any(i.get("code") == "WRONG_DEVICE_MODEL" for i in (self.last_usb_state.get("issues") or [])):
                messagebox.showerror("危险拦截", "检测到型号不是 MU3356，已禁止操作！MU3353 / MU5353（焕新版）进入刷机模式会变砖。")
                return False
            if not self._trusted_runtime_available or self.tools_dir is None:
                messagebox.showerror(
                    "受限只读模式",
                    f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行修复类工作进程。",
                )
                return False
            for p in (self.tools_dir, Path(self.session_dir_var.get())):
                compat = check_native_tool_path_compat(p)
                if not compat["ok"]:
                    messagebox.showerror("路径兼容性问题", compat["reason"])
                    return False
            return True

        def _apply_rescue_preview(self, result: dict[str, Any] | None) -> None:
            """Render the read-only slot verdicts and (re)build the target radio list; unbootable slots stay disabled."""
            self._rescue_preview = result if isinstance(result, dict) else None
            for child in list(self.rescue_targets_frame.winfo_children()):
                child.destroy()
            self._rescue_target_widgets = []
            self._rescue_choice_map = {}
            self.rescue_status_lbl.configure(text=_format_rescue_slot_status(self._rescue_preview))
            choices = _rescue_target_choices(self._rescue_preview)
            default_key = ""
            for ch in choices:
                rb = ttk.Radiobutton(
                    self.rescue_targets_frame,
                    text=ch["label"],
                    value=ch["key"],
                    variable=self.rescue_target_var,
                    style="Card.TRadiobutton",
                    state="normal" if ch["enabled"] else "disabled",
                )
                rb.pack(anchor="w", pady=1)
                self._rescue_target_widgets.append((rb, ch))
                if ch["enabled"]:
                    self._rescue_choice_map[ch["key"]] = ch
                    desc = str((ch.get("target") or {}).get("description_zh") or "")
                    if desc:
                        tk.Label(
                            self.rescue_targets_frame,
                            text=f"      {desc}",
                            bg=PALETTE["card"],
                            fg=PALETTE["muted"],
                            font=("Microsoft YaHei UI", 8),
                            anchor="w",
                            justify="left",
                            wraplength=700,
                        ).pack(anchor="w", fill="x")
                    if ch.get("recommended") or not default_key:
                        default_key = ch["key"]
                else:
                    tk.Label(
                        self.rescue_targets_frame,
                        text=f"      ⛔ {ch.get('reason') or '不可启动'}",
                        bg=PALETTE["card"],
                        fg=PALETTE["err_fg"],
                        font=("Microsoft YaHei UI", 8),
                        anchor="w",
                        justify="left",
                        wraplength=700,
                    ).pack(anchor="w", fill="x")
            self.rescue_target_var.set(default_key)
            can_execute = bool(self._rescue_choice_map) and self._trusted_runtime_available
            self.btn_rescue_execute.configure(state="normal" if can_execute else "disabled")

        def _action_rescue_probe(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行槽位检测。")
                return
            if self._refuse_while_busy() or not self._validate_device_and_runtime():
                return
            self._apply_rescue_preview(None)

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                work = cfg["session_dir"] / "build"
                args = [
                    "rescue-slot",
                    "--work-dir",
                    str(work),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--webui-host",
                    cfg["webui_host"],
                ]
                cred = work / "openwrt-credentials.json"
                if cred.is_file():
                    args += ["--credentials-file", str(cred)]
                secrets_payload: dict[str, str] | None = None
                if cfg["webui_pw"] != "":
                    args.append("--secrets-stdin")
                    secrets_payload = {"webui_password": cfg["webui_pw"]}
                self.log_from_worker(
                    "开始只读检测启动槽位（只读取分区头和本机身份分区，不写任何数据）；设备在下一次重启经过下载口时会被自动抓住，请勿拔线...",
                    "INFO",
                )
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], args),
                    cfg=cfg,
                    stdin_secrets=secrets_payload,
                    timeout_sec=900.0,
                )
                parsed = extract_last_json_object(out) or {}
                if rc != 0 or parsed.get("status") != "RESCUE_PREVIEW_READY":
                    raise RuntimeError(f"只读槽位检测未完成（exit={rc}）：\n{out[-1500:]}")
                if len(str(parsed.get("preview_sha256") or "")) != 64:
                    raise RuntimeError("只读槽位检测结果缺少有效 preview_sha256 摘要，无法授权修复。")
                n_ok = len(parsed.get("targets") or [])
                self.log_from_worker(
                    f"[OK] 只读槽位检测完成：可安全切入的方案 {n_ok} 个（preview_sha256={str(parsed['preview_sha256'])[:12]}...）。",
                    "OK" if n_ok else "WARN",
                )
                return parsed

            self._launch_bg_task("正在只读检测启动槽位（不改数据）...", task, uses_spd_dump=True, on_success=self._for_this_session_dir(self._apply_rescue_preview))

        def _action_rescue_execute(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止执行槽位修复。")
                return
            prev = self._rescue_preview
            if not prev or len(str(prev.get("preview_sha256") or "")) != 64:
                messagebox.showwarning("请先只读检测", "请先点击「① 只读检测当前槽位（不改数据）」，再从列表中选择有效槽位。")
                return
            choice = self._rescue_choice_map.get(self.rescue_target_var.get())
            if not choice or not choice.get("enabled") or not isinstance(choice.get("target"), dict):
                messagebox.showwarning("请选择有效槽位", "请从列表中选择一个标记为「有效」的槽位（空槽/不可启动的槽位禁止切入）。")
                return
            if not self._validate_device_and_runtime():
                return
            session_dir = Path(self.session_dir_var.get())
            if not self._check_reconcile_write_intent(session_dir, repair=True):
                return
            tgt = dict(choice["target"])
            slot = str(tgt["slot"])
            mode = str(tgt.get("mode") or "auto")
            bcab_sha = str(tgt["bcab_sha256"])
            preview_sha = str(prev["preview_sha256"])
            os_lbl = _RESCUE_OS_LABELS.get(str(tgt.get("os")), str(tgt.get("os")))
            ok = messagebox.askyesno(
                f"确认执行启动槽位修复（_{slot} · {os_lbl}）",
                f"即将修复启动槽位：\n\n"
                f"• 目标：槽位 _{slot} · {os_lbl}\n"
                f"• 方式：{tgt.get('description_zh') or tgt.get('effective_mode')}\n"
                f"• 仅修改 misc+2048 共 32 字节，不动任何系统分区与用户数据\n"
                f"• 检测摘要 (preview_sha256)：{preview_sha[:16]}...\n"
                f"• 控制块摘要 (bcab_sha256)：{bcab_sha[:16]}...\n\n"
                f"先校验本机完整备份和分区表，再重新检测槽位、核对写前 misc 状态。写入后读回校验通过才发送重启。\n"
                f"期间窗口将锁定，切勿拔线。确认执行吗？",
                icon="warning",
            )
            if not ok:
                return

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                work = cfg["session_dir"] / "build"
                args = [
                    "rescue-slot",
                    "--work-dir",
                    str(work),
                    "--tools-dir",
                    str(cfg["tools_dir"]),
                    "--webui-host",
                    cfg["webui_host"],
                    "--target",
                    slot,
                    "--mode",
                    mode,
                    "--expected-preview-sha256",
                    preview_sha,
                    "--expected-bcab-sha256",
                    bcab_sha,
                    "--secrets-stdin",
                    "--execute",
                ]
                cred = work / "openwrt-credentials.json"
                if cred.is_file():
                    args += ["--credentials-file", str(cred)]
                secrets_payload: dict[str, str] = {}
                if cfg["webui_pw"] != "":
                    secrets_payload["webui_password"] = cfg["webui_pw"]

                lock = _WriteLock(
                    work / "rescue-run",
                    state="rescue_state.json", report="rescue_failure_report.json",
                    operation="rescue_slot", target_slot=slot, preview_sha256=preview_sha, bcab_sha256=bcab_sha,
                )
                try:
                    rc, out = self._run_write_worker(cfg, args, secrets_payload, lock)
                    parsed = extract_last_json_object(out) or {}
                    if rc != 0 or parsed.get("status") != "RESCUE_SLOT_VERIFIED" or parsed.get("reset_sent") is not True:
                        fail_rep = lock.failure_report()
                        if lock.settle_failure(rc=rc, status=parsed.get("status"), reset_sent=parsed.get("reset_sent")):
                            self.log_from_worker("[INFO] 没有写到一半的分区，写入锁已自动解除。", "INFO")
                        diag = diagnose_failure(out, failure_report=fail_rep)
                        raise _DiagnosedTaskError(
                            f"启动槽位修复未完成或重启指令未确认（exit={rc}, status={parsed.get('status')}, reset_sent={parsed.get('reset_sent')}）：{diag['title']}",
                            diag,
                        )
                    lock.release()
                finally:
                    lock.close()
                self.log_from_worker(
                    f"[OK] 槽位 _{slot} 修复完成（{parsed.get('method')}，仅 misc+2048 共 32 字节），已发送重启指令，请等待约 30 秒观察顶部雷达。",
                    "OK",
                )
                return parsed

            def on_done(res: dict[str, Any]) -> None:
                self._apply_rescue_preview(None)
                self.rescue_status_lbl.configure(
                    text=f"✅ 已切换到槽位 _{res.get('target_slot')}（{res.get('mode')}），设备正在重启；如仍异常请重新只读检测。"
                )
                messagebox.showinfo(
                    "启动槽位修复完成",
                    f"已通过写前核对与读回校验，并确认发送重启指令（reset_sent=true）。\n"
                    f"• 目标槽位：_{res.get('target_slot')} · {_RESCUE_OS_LABELS.get(str(res.get('target_os')), res.get('target_os'))}\n"
                    f"• 写入方式：{res.get('method')}（仅 misc+2048 共 32 字节）\n"
                    f"写前的 misc 已保存在 rescue-run/pre_rescue_misc.bin。请等待约 30 秒观察顶部 USB 雷达。",
                )

            self._launch_bg_task("正在执行启动槽位修复（仅写 32 字节，窗口已锁定，切勿拔线）...", task, is_flash=True, uses_spd_dump=True, on_success=on_done)

        def _apply_reconcile_preview(self, report: dict[str, Any] | None) -> None:
            self._reconcile_preview = report if isinstance(report, dict) else None
            self.reconcile_status_lbl.configure(text=_format_reconcile_summary(self._reconcile_preview))
            st = (self._reconcile_preview or {}).get("status")
            can_clear = (
                self._trusted_runtime_available
                and st in ("safe_to_clear", "partial_write_detected")
                and len(str((self._reconcile_preview or {}).get("report_sha256") or "")) == 64
            )
            self.btn_reconcile_clear.configure(state="normal" if can_clear else "disabled")

        def _action_reconcile_check(self) -> None:
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止运行核查工作进程。")
                return
            if self._refuse_while_busy():
                return
            self._apply_reconcile_preview(None)

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], ["reconcile-state", "--session-dir", str(cfg["session_dir"])]),
                    cfg=cfg,
                    timeout_sec=90.0,
                )
                parsed = extract_last_json_object(out) or {}
                if rc != 0 or parsed.get("status") not in ("clean", "safe_to_clear", "partial_write_detected"):
                    raise RuntimeError(f"中断锁核查失败（exit={rc}）：\n{out[-1200:]}")
                self.log_from_worker(f"[INFO] 中断锁核查结果：{parsed.get('status')} —— {parsed.get('summary_zh')}", "INFO")
                return parsed

            self._launch_bg_task("正在只读核查中断写入锁...", task, on_success=self._for_this_session_dir(self._apply_reconcile_preview))

        def _action_reconcile_clear(self) -> None:
            if self._refuse_while_busy():
                return
            if not self._trusted_runtime_available:
                messagebox.showerror("受限只读模式", f"受保护运行目录 ACL 校验未通过（{self._trusted_runtime_error}），已禁止解锁操作。")
                return
            rep = self._reconcile_preview
            if not rep or rep.get("status") == "clean":
                messagebox.showinfo("无需解锁", "请先点击「① 只读核查中断锁与写入状态」；当前没有需要解锁的写入锁。")
                return
            report_sha = str(rep.get("report_sha256") or "")
            if len(report_sha) != 64:
                messagebox.showwarning("核查结果无效", "核查结果缺少有效摘要，请重新执行只读核查。")
                return
            partial = rep.get("status") == "partial_write_detected"
            if partial:
                boot_slot = rep.get("recommended_fault_scenario") == "usb_bootloop"
                flash_again = bool(rep.get("unfinished_partitions"))  # unlocking comes first then, and flashing repairs it
                ok = messagebox.askyesno(
                    "⚠️ 检测到部分写入" if flash_again else "⚠️ 检测到部分写入，请先修复再解锁",
                    f"{rep.get('summary_zh')}\n\n{rep.get('recommended_action')}\n\n"
                    + ("现在解锁，并在解锁后马上按上面的建议补写完整吗？" if flash_again else "仍要确认「我已知晓设备可能被部分写入」并立即解锁吗？")
                    + ("（选「否」将打开启动槽位急救）" if boot_slot else ""),
                    icon="warning",
                    default="no",
                )
                if not ok:
                    if boot_slot:
                        self._open_fault_center("usb_bootloop")
                    return
            elif not messagebox.askyesno(
                "确认安全解锁",
                f"{rep.get('summary_zh')}\n\n核查摘要：{report_sha[:16]}...\n确认清除这些过期写入锁吗？（锁文件会改名归档，不会删除记录）",
            ):
                return
            args = ["reconcile-state", "--clear-locks", "--expected-report-sha256", report_sha]
            if partial:
                args.append("--acknowledge-partial-write")

            def task(cfg: dict[str, Any]) -> dict[str, Any]:
                rc, out = self._run_subprocess_streaming(
                    build_worker_command("--run-kit", cfg["kit_root"], [args[0], "--session-dir", str(cfg["session_dir"]), *args[1:]]),
                    cfg=cfg,
                    timeout_sec=90.0,
                )
                parsed = extract_last_json_object(out) or {}
                if rc != 0 or parsed.get("locks_cleared") is not True:
                    raise RuntimeError(f"解锁未完成（exit={rc}）：\n{out[-1200:]}")
                self.log_from_worker(f"[OK] 已安全解锁并归档：{', '.join(parsed.get('cleared_locks') or []) or '（无锁文件）'}", "OK")
                return parsed

            self._launch_bg_task("正在按核查结果安全解锁...", task, on_success=lambda _res: self._action_reconcile_check())

        def _action_export_diag(self) -> None:
            default_name = f"f50pro-diagnostic-{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}.txt"
            out_path = filedialog.asksaveasfilename(
                initialdir=str(self.workspace_dir),
                initialfile=default_name,
                defaultextension=".txt",
                filetypes=[("Text files", "*.txt")],
                title="保存脱敏诊断报告",
            )
            if not out_path:
                return
            cfg = self._snapshot_config(strict=False)
            log_snapshot = "\n".join(self.full_log_lines[-200:])
            diag_snap = dict(self.last_diag) if isinstance(self.last_diag, dict) else None
            failure_snap = dict(self._last_failure) if self._last_failure else None

            def worker() -> None:
                try:
                    report = build_sanitized_diagnostic_report(
                        kit_version=cfg["kit_version"],
                        workspace_dir=cfg["session_dir"],
                        log_tail=log_snapshot,
                        secrets=self._public_scrub_args(cfg)["secrets"],
                        last_diag=diag_snap,
                        failure=failure_snap,
                    )
                    Path(out_path).write_text(report, encoding="utf-8")
                    self.log_from_worker("[OK] 已导出脱敏诊断报告（含清理后的报错，不含完整日志）。", "OK")
                    self._post_ui("call", lambda: messagebox.showinfo("导出成功", f"脱敏诊断报告已保存：\n{out_path}\n包含环境信息和清理后的报错，不含完整日志，可直接用于排查。"))
                except Exception as exc:
                    self.log_from_worker(f"[ERR] 导出脱敏诊断报告失败：{exc}", "ERR", secrets=cfg["secrets"])
                    self._post_ui("call", lambda err=str(exc): messagebox.showerror("导出脱敏诊断报告失败", err))

            threading.Thread(target=worker, daemon=True).start()

        def _on_close(self) -> None:
            if self.active_is_flash:
                messagebox.showerror(
                    "禁止关闭窗口",
                    "当前正处于闪存写入/读回校验关键阶段，严禁强行关闭窗口或拔掉 USB 线！\n请等待本阶段完成或自动安全暂停后再关闭。",
                )
                return
            if self.busy:
                if not messagebox.askyesno("任务仍在运行", "当前有非写入任务正在执行，关闭窗口将终止它。确定退出吗？"):
                    return
                if self.active_proc:
                    try:
                        _kill_process_tree(self.active_proc)
                    except Exception:
                        pass
            self._confirm_startup_patch_healthy()
            self._closing = True
            self.root.destroy()

    root = tk.Tk()
    if smoke_test:
        root.withdraw()
    try:
        app = F50ProFlasherApp(root, smoke_test=smoke_test)
    except BaseException:
        root.destroy()  # the built-in version may open its own window next
        raise
    if smoke_test:
        if _test_hook is not None:
            try:
                _test_hook(app)
            except BaseException:
                app._closing = True
                root.destroy()
                raise
        for tab in (app.tab_env, app.tab_cfg, app.tab_run, app.tab_tools):
            app.nb.select(tab)
            root.update_idletasks()
        for key, _label in FAULT_SCENARIOS:
            app._open_fault_center(key)
            root.update_idletasks()
            packed = [k for k, fr in app.fault_frames.items() if fr.winfo_manager()]
            assert packed == [key], f"fault center must show exactly one scenario frame, got {packed}"
        app._open_fault_center("usb_bootloop")
        assert app.radar_drv_btn.winfo_manager() == "", "top-bar driver button must stay hidden when no driver error"
        app._show_update_banner(
            {
                "current_version": app.active_kit_version,
                "latest_version": "v9.9.9",
                "update_available": True,
                "update_kind": "hot_patch",
                "trust_channel": "ed25519_signed_patch",
                "changelog": "Smoke test update banner",
                "archive_size": 102400,
            }
        )
        app._show_diag_banner(diagnose_failure("No matching device found"))
        root.update_idletasks()
        slaves = root.pack_slaves()
        assert slaves.index(app.bottom_frame) < slaves.index(app.nb), "bottom_frame must pack before nb"
        assert slaves.index(app.diag_frame) < slaves.index(app.nb), "diag_frame must pack before nb"
        assert slaves.index(app.update_banner_frame) < slaves.index(app.nb), "update_banner_frame must pack before nb"
        non_nb_h = (
            app.bottom_frame.winfo_reqheight()
            + app.diag_frame.winfo_reqheight()
            + app.update_banner_frame.winfo_reqheight()
            + app.radar_wrap.winfo_reqheight()
        )
        assert non_nb_h < 680, f"banner + bottom height overflowed window: {non_nb_h}"
        app._hide_update_banner()
        app._hide_diag_banner()
        root.update()
        app._closing = True
        root.destroy()
        print("GUI_SMOKE_OK")
        return 0
    root.mainloop()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("--run-kit", "--run-host-network"):
        try:
            return _dispatch_embedded_script(args[0], args)
        except BaseException as exc:
            _ensure_worker_streams()
            _emit_worker_error(type(exc).__name__, str(exc))
            return 1
    if args and args[0] == "--smoke-gui":
        try:
            _ensure_worker_streams()
            return launch_gui(smoke_test=True)
        except BaseException as exc:
            _emit_worker_error(type(exc).__name__, str(exc))
            return 1
    return launch_gui(smoke_test=False)


if __name__ == "__main__":
    raise SystemExit(main())
