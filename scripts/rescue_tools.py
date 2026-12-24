"""Backup-less fault rescue tools for ZTE F50 Pro (MU3356): live slot triage, 32-byte BCAB slot rescue, write-lock reconciliation.

Designed for the "疯狂跳 USB 连接" (endless reboot / USB re-enumeration) failure mode, where the unit keeps
booting an empty or broken A/B slot and no verified backup / flash_plan.json is available.

Safety model:
- ``classify_live_slots`` reads ONLY lightweight partition heads (~1.03 MiB total) and the two small identity
  partitions (``ztecfg`` / ``persist``, 10 MiB) inside ONE SPRD4:AutoD session
  and writes nothing. Each slot is classified as OpenWrt, Android, or empty/unbootable; an Android slot whose
  ``super`` (liblp) system/vendor extents are empty is never offered as a target.
- ``execute_rescue_slot`` is two-phase. Phase 1 (read-only preview) persists ``rescue_preview.json`` with a
  canonical SHA-256. Phase 2 re-verifies that digest, re-classifies the LIVE device in a fresh session, recomputes
  the target BCAB, checks that the unit has the identity seen by the preview (digests of ``ztecfg`` / ``persist``) and
  the live ``misc`` preimage (only U-Boot tries/priority progression tolerated), then writes exactly 32 bytes at
  ``misc+2048`` and reads the full 4 KiB head back before sending reset. A preview without an identity never writes. No system, boot,
  rootfs, super or user data partition is ever written.
- ``reconcile_workspace_state`` inspects ``active_write_intent.json`` locks plus state / failure reports left by
  interrupted flash, rollback, rescue or Android-slot sessions and only clears locks against a matching report digest
  (and an explicit acknowledgement when a partial write is detected).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import struct
from pathlib import Path
from typing import Any

from brom_backup import CORE_PARTITIONS, open_sprd4_session, trigger_zte_webui_reboot, unlink_retrying
from common import (
    ANDROID_SLOT_WRITTEN,
    ANDROID_STAGE_STATE,
    BOOT_MAGIC,
    DEFAULT_TOOLS_DIR,
    IDENTITY_PARTITIONS,
    MISC_BC_OFFSET,
    VENDOR_BOOT_MAGIC,
    AuthContext,
    build_android_trial_bcab_with_openwrt_fallback,
    build_slot_bcab_block,
    has_link_or_reparse_in_ancestry,
    hash_identity_partition_bytes,
    is_link_or_reparse,
    opposite_slot,
    parse_boot_control,
    refuse_interrupted_android_stage,
    resolve_tool,
    sha256_bytes,
    write_json,
    write_left_unresolved,
)
from flash_images import (
    _SpdSession,
    _WorkspaceLock,
    _acquire_workspace_locks,
    _capture_exclusive_pre_overwrite_snapshot,
    _make_private_stage_dir,
    _probe_failure_diag,
)
from inspect_backup import inspect_super_slots

# Partitions that must exist in the live GPT before any rescue classification is attempted.
RESCUE_REQUIRED_PARTITIONS: tuple[str, ...] = (
    "misc",
    "super",
    "boot_a",
    "boot_b",
    "vendor_boot_a",
    "vendor_boot_b",
    "init_boot_a",
    "init_boot_b",
    "fulldumpdb",
)

HEAD_BYTES = 4096
SUPER_HEAD_BYTES = 1 << 20  # liblp geometry @4096/8192 + primary metadata @12288 fit easily in 1 MiB
MIN_ANDROID_INIT_BOOT_RAMDISK = 65536  # OpenWrt dummy init_boot ramdisks are far smaller than stock/Magisk ones
EXT4_MAGIC_OFFSET = 1024 + 0x38
EXT4_MAGIC = b"\x53\xef"
OPENWRT_CMDLINE_MARKERS: tuple[str, ...] = ("u30pro_sim_mux.layout=mu3356", "f50pro_external_power_only=1")
ANDROID_CMDLINE_MARKERS: tuple[str, ...] = ("androidboot", "bootconfig")

RESCUE_RUN_DIRNAME = "rescue-run"
RESCUE_PREVIEW_FILENAME = "rescue_preview.json"
RESCUE_PREVIEW_SCHEMA = "f50pro-rescue-preview/v1"
RECONCILE_SCHEMA = "f50pro-reconcile-report/v1"
RESCUE_MODES: tuple[str, ...] = ("auto", "permanent", "trial")
RESCUE_TARGETS: tuple[str, ...] = ("auto", "a", "b", "android", "openwrt")

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_OS_LABEL_ZH = {
    "openwrt": "OpenWrt",
    "android": "原厂安卓",
    "android_empty_super": "安卓（super 空槽）",
    "empty_or_unbootable": "空槽/不可启动",
}


# ----------------------------------------------------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------------------------------------------------
def _canonical_sha256(obj: Any) -> str:
    """Deterministic SHA-256 over UTF-8 JSON with sorted keys (stable across a JSON write/read round trip)."""
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def _json_roundtrip(obj: Any) -> Any:
    return json.loads(json.dumps(obj, ensure_ascii=False))


def _normalize_sha256_arg(value: str | None, name: str) -> str:
    raw = str(value or "").strip().lower()
    if not _SHA256_RE.fullmatch(raw):
        raise ValueError(f"{name} must be a 64-character hex SHA-256 digest from the approved read-only preview")
    return raw


def _assert_safe_path(path: Path, label: str) -> None:
    if has_link_or_reparse_in_ancestry(path, check_fn=is_link_or_reparse):
        raise ValueError(f"Refusing symlink/junction/reparse {label}: {path}")


def _write_bytes_checked(path: Path, data: bytes) -> None:
    if is_link_or_reparse(path) or is_link_or_reparse(path.parent):
        raise ValueError(f"Refusing symlink/junction/reparse output path: {path}")
    path.write_bytes(data)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _cleanup_head_files(work_dir: Path) -> None:
    """Remove temporary partition-head dumps so work_dir keeps only the GPT listing and JSON artifacts."""
    try:
        candidates = list(work_dir.glob("rescue_head_*.bin")) + [work_dir / "super_head.bin"]
    except OSError:
        return
    for p in candidates:
        try:
            if p.is_file() and not is_link_or_reparse(p):
                p.unlink()
        except OSError:
            pass


# ----------------------------------------------------------------------------------------------------------------------
# Partition-head parsers (pure, offline-testable)
# ----------------------------------------------------------------------------------------------------------------------
def parse_boot_head(buf: bytes) -> dict[str, Any]:
    """Parse an Android boot / init_boot v3+ header head (magic, header_version, kernel_size, ramdisk_size)."""
    info: dict[str, Any] = {
        "magic_ok": False,
        "header_version": None,
        "kernel_size": 0,
        "ramdisk_size": 0,
        "valid_v4": False,
    }
    if len(buf) < 44 or buf[:8] != BOOT_MAGIC:
        return info
    kernel_size, ramdisk_size = struct.unpack_from("<II", buf, 8)
    header_version = struct.unpack_from("<I", buf, 40)[0]
    info.update(
        magic_ok=True,
        header_version=header_version,
        kernel_size=kernel_size,
        ramdisk_size=ramdisk_size,
        valid_v4=header_version == 4,
    )
    return info


def parse_vendor_boot_head(buf: bytes) -> dict[str, Any]:
    """Parse a vendor_boot v4 header head and detect OpenWrt / Android cmdline markers (cmdline @28..2076)."""
    info: dict[str, Any] = {
        "magic_ok": False,
        "header_version": None,
        "valid_v4": False,
        "cmdline_bytes": 0,
        "openwrt_marker": False,
        "android_marker": False,
    }
    if len(buf) < 2076 or buf[:8] != VENDOR_BOOT_MAGIC:
        return info
    header_version = struct.unpack_from("<I", buf, 8)[0]
    cmdline = buf[28:2076].split(b"\x00", 1)[0].decode("ascii", "replace")
    low = cmdline.lower()
    info.update(
        magic_ok=True,
        header_version=header_version,
        valid_v4=header_version == 4,
        cmdline_bytes=len(cmdline),
        openwrt_marker=any(m in cmdline for m in OPENWRT_CMDLINE_MARKERS),
        android_marker=any(m in low for m in ANDROID_CMDLINE_MARKERS),
    )
    return info


def has_ext4_superblock(buf: bytes) -> bool:
    return len(buf) >= EXT4_MAGIC_OFFSET + 2 and buf[EXT4_MAGIC_OFFSET : EXT4_MAGIC_OFFSET + 2] == EXT4_MAGIC


def parse_misc_head(misc: bytes) -> dict[str, Any]:
    """Describe the live misc head; a corrupt / CRC-invalid BCAB is recorded, never raised."""
    info: dict[str, Any] = {
        "read_bytes": len(misc),
        "preimage_misc_sha256": sha256_bytes(misc),
        "preimage_bcab_hex": misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32].hex(),
        "preimage_bcab_sha256": sha256_bytes(misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]),
        "preimage_outside_bcab_sha256": sha256_bytes(misc[:MISC_BC_OFFSET] + misc[MISC_BC_OFFSET + 32 :]),
        "bcab_valid": False,
        "bcab_error": None,
        "bcab": None,
        "active_suffix": None,
    }
    try:
        bc = parse_boot_control(misc)
    except ValueError as exc:
        info["bcab_error"] = str(exc)
        return info
    info.update(bcab_valid=True, bcab=bc, active_suffix=bc.get("suffix"))
    return info


def classify_slot(
    slot: str,
    *,
    boot: dict[str, Any],
    vendor_boot: dict[str, Any],
    init_boot: dict[str, Any],
    super_slots: dict[str, Any],
    fulldumpdb_ext4_valid: bool,
) -> dict[str, Any]:
    """Classify one physical slot as openwrt / android / android_empty_super / empty_or_unbootable."""
    rec: dict[str, Any] = {
        "slot": slot,
        "os": "empty_or_unbootable",
        "bootable": False,
        "detected_role": "empty_or_unbootable",
        "reason": "",
        "heads": {"boot": boot, "vendor_boot": vendor_boot, "init_boot": init_boot},
    }
    boot_ok = bool(boot.get("valid_v4")) and int(boot.get("kernel_size") or 0) > 0
    vb_ok = bool(vendor_boot.get("valid_v4"))

    if boot_ok and int(boot.get("ramdisk_size") or 0) > 0 and vb_ok and vendor_boot.get("openwrt_marker"):
        if fulldumpdb_ext4_valid:
            rec.update(
                os="openwrt",
                bootable=True,
                detected_role="openwrt",
                reason=f"boot_{slot} / vendor_boot_{slot} 为有效 OpenWrt v4 镜像，fulldumpdb 根文件系统 (ext4) 完整。",
            )
        else:
            rec.update(
                detected_role="openwrt_missing_rootfs",
                reason=(
                    f"_{slot} 有 OpenWrt 启动镜像，但 fulldumpdb 中没有有效 ext4 根文件系统（缺少 0xEF53 魔数），"
                    "切入后无法挂载根分区，已禁止切入！"
                ),
            )
        return rec

    android_like = boot_ok and vb_ok and not vendor_boot.get("openwrt_marker")
    if android_like:
        ib_ok = bool(init_boot.get("valid_v4")) and int(init_boot.get("ramdisk_size") or 0) >= MIN_ANDROID_INIT_BOOT_RAMDISK
        if not ib_ok:
            rec.update(
                detected_role="android_init_boot_invalid",
                reason=(
                    f"_{slot} 的 boot/vendor_boot 像安卓，但 init_boot_{slot} 不是有效的原厂/Magisk 安卓 init_boot"
                    "（v4 头无效或 ramdisk 小于 64 KiB），切入会无法开机，已禁止切入！"
                ),
            )
            return rec
        if not super_slots.get("lp_parsed"):
            rec.update(
                detected_role="android_super_unverified",
                reason=(
                    "无法解析 super 动态分区 (liblp) 元数据，无法确认该槽 system/vendor 是否完整；"
                    "出于安全已禁止切入（切入空槽会疯狂跳 USB 连接）。"
                ),
            )
            return rec
        sl = (super_slots.get("slots") or {}).get(slot) or {}
        sys_b = int(sl.get("system_bytes") or 0)
        ven_b = int(sl.get("vendor_bytes") or 0)
        if not sl.get("bootable") or sys_b <= 0 or ven_b <= 0:
            rec.update(
                os="android_empty_super",
                detected_role="android_empty_super",
                reason=(
                    f"super 动态分区该槽为空（system_{slot}={sys_b} B / vendor_{slot}={ven_b} B），"
                    "切入会疯狂跳 USB 连接，已禁止切入！"
                ),
            )
            return rec
        rec.update(
            os="android",
            bootable=True,
            detected_role="android",
            reason=(
                f"boot/vendor_boot/init_boot_{slot} 均为有效安卓 v4 镜像，super 中 system_{slot} / vendor_{slot} 数据完整。"
            ),
        )
        return rec

    problems: list[str] = []
    if not boot.get("magic_ok"):
        problems.append(f"boot_{slot} 无 ANDROID! 头")
    elif not boot.get("valid_v4"):
        problems.append(f"boot_{slot} 头版本 {boot.get('header_version')} ≠ 4")
    elif int(boot.get("kernel_size") or 0) <= 0:
        problems.append(f"boot_{slot} 内核大小为 0")
    if not vendor_boot.get("magic_ok"):
        problems.append(f"vendor_boot_{slot} 无 VNDRBOOT 头")
    elif not vb_ok:
        problems.append(f"vendor_boot_{slot} 头版本 {vendor_boot.get('header_version')} ≠ 4")
    if vendor_boot.get("openwrt_marker") and int(boot.get("ramdisk_size") or 0) <= 0:
        problems.append(f"OpenWrt boot_{slot} ramdisk 为 0")
    rec["reason"] = f"_{slot} 不是可启动系统（{'；'.join(problems) or '启动镜像不完整'}），切入会无限重启，已禁止切入！"
    return rec


# ----------------------------------------------------------------------------------------------------------------------
# Live classification
# ----------------------------------------------------------------------------------------------------------------------
def _open_rescue_session(
    work_dir: Path,
    *,
    tools_dir: Path,
    spd_mode: str,
    usb_dev: str | None,
    webui_password: str | None,
    webui_host: str,
    openwrt_host: str,
    auth_context: AuthContext | None,
    adb_serial: str | None,
) -> Any:
    prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
    spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
    sess, _ = open_sprd4_session(
        spd_dump,
        work_dir,
        wait_sec=120,
        tools_dir=tools_dir,
        spd_mode=spd_mode,
        usb_dev=usb_dev,
        webui_password=webui_password,
        webui_host=webui_host,
        openwrt_host=openwrt_host,
        auth_context=auth_context,
        adb_serial=adb_serial,
        webui_timeout_sec=90.0,
        log_name="spd_dump_rescue.log",
        session_cls=_SpdSession,
        webui_trigger_fn=trigger_zte_webui_reboot,
    )
    return sess


def _read_head(sess: Any, part: str, want: int, capacity: int) -> bytes:
    size = want if capacity <= 0 else min(want, capacity)
    fname = f"rescue_head_{part}.bin"
    try:
        data = sess.read_part(part, size, fname)
    finally:
        try:
            sess.safe_unlink(fname)
        except Exception:
            pass
    if len(data) != size:
        raise RuntimeError(f"Short read on {part} head: {len(data)} != {size} B")
    return bytes(data)


def _read_unit_identity(sess: Any, table: dict[str, int], masks: dict[str, Any] | None = None) -> dict[str, Any]:
    """One-way digests of the per-unit partitions, so a preview made on one device cannot authorise another.

    ``masks`` are the volatile ztecfg value slots found by the preview; the execution hashes with the same ones.
    """
    out: dict[str, Any] = {}
    for part in IDENTITY_PARTITIONS:
        size = int(table.get(part) or 0)
        if size <= 0:
            continue
        raw = _read_head(sess, part, size, size)
        if not any(raw):
            continue
        digest, mask = hash_identity_partition_bytes(
            part, raw, volatile_mask=(masks or {}).get(part), auto_detect=masks is None
        )
        out[part] = {"size_bytes": size, "sha256": digest, **({"volatile_mask": mask} if mask is not None else {})}
    return out


def _classify_with_session(
    sess: Any, work_dir: Path, *, identity_masks: dict[str, Any] | None = None
) -> tuple[dict[str, Any], bytes]:
    """Run the zero-write head inspection inside an already-open session. Returns (report, raw_misc_head)."""
    table = dict(sess.table("live_partition_list.xml"))
    missing_req = [p for p in RESCUE_REQUIRED_PARTITIONS if p not in table]
    missing_core = sorted(p for p in CORE_PARTITIONS if p not in table)
    if missing_req or missing_core:
        raise RuntimeError(
            "实时分区表不是中兴 F50 Pro (MU3356) 布局，已拒绝急救 / Live GPT is not an F50 Pro MU3356 layout; "
            f"missing rescue partitions={missing_req}, missing f50pro markers={missing_core}"
        )
    misc_cap = int(table.get("misc") or 0)
    if 0 < misc_cap < MISC_BC_OFFSET + 32:
        raise RuntimeError(f"Live misc partition too small for BCAB: {misc_cap} B")

    heads: dict[str, bytes] = {}
    super_head_path = work_dir / "super_head.bin"
    try:
        for part in ("misc", "boot_a", "boot_b", "vendor_boot_a", "vendor_boot_b", "init_boot_a", "init_boot_b", "fulldumpdb"):
            heads[part] = _read_head(sess, part, HEAD_BYTES, int(table.get(part) or 0))
        super_head = _read_head(sess, "super", SUPER_HEAD_BYTES, int(table.get("super") or 0))
        _write_bytes_checked(super_head_path, super_head)
        super_slots = inspect_super_slots(super_head_path)
        unit_identity = _read_unit_identity(sess, table, identity_masks)
    finally:
        _cleanup_head_files(work_dir)

    misc = heads["misc"]
    misc_info = parse_misc_head(misc)
    ext4_ok = has_ext4_superblock(heads["fulldumpdb"])
    slots = {
        s: classify_slot(
            s,
            boot=parse_boot_head(heads[f"boot_{s}"]),
            vendor_boot=parse_vendor_boot_head(heads[f"vendor_boot_{s}"]),
            init_boot=parse_boot_head(heads[f"init_boot_{s}"]),
            super_slots=super_slots,
            fulldumpdb_ext4_valid=ext4_ok,
        )
        for s in ("a", "b")
    }
    report: dict[str, Any] = {
        "schema": "f50pro-rescue-classify/v1",
        "device_mutated": False,
        "partition_count": len(table),
        "f50pro_compatible": True,
        "head_bytes_read": sum(len(v) for v in heads.values()) + len(super_head),
        "unit_identity": unit_identity,
        "misc": misc_info,
        "super_slots": super_slots,
        "fulldumpdb_ext4_valid": ext4_ok,
        "slots": slots,
        "bootable_slots": [s for s in ("a", "b") if slots[s]["bootable"]],
    }
    return report, misc


def _close_session(sess: Any, *, reboot: bool) -> tuple[bool, str | None]:
    """Close a session, returning (reset_sent, close_error) using the shared _reset_written contract."""
    close_err: str | None = None
    try:
        sess.close(reboot=reboot)
    except Exception as exc:
        close_err = str(exc)
    if not reboot:
        return False, close_err
    raw = getattr(sess, "_reset_written", None)
    return (raw if isinstance(raw, bool) else close_err is None), close_err


def classify_live_slots(
    work_dir: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    active_session: Any = None,
    reset_after: bool = True,
) -> dict[str, Any]:
    """Read-only BROM triage of both A/B slots from ~1.03 MiB of partition heads (ZERO writes).

    Opens its own SPRD4 session unless ``active_session`` is injected. With ``reset_after`` the session is closed
    with an FDL2 reset (``reset_sent`` reports whether it was confirmed). An injected session with
    ``reset_after=False`` is left open for the caller.
    """
    _assert_safe_path(work_dir, "rescue work directory")
    work_dir.mkdir(parents=True, exist_ok=True)
    own_session = active_session is None
    sess = active_session
    if sess is None:
        sess = _open_rescue_session(
            work_dir,
            tools_dir=tools_dir,
            spd_mode=spd_mode,
            usb_dev=usb_dev,
            webui_password=webui_password,
            webui_host=webui_host,
            openwrt_host=openwrt_host,
            auth_context=auth_context,
            adb_serial=adb_serial,
        )
    elif getattr(sess, "work_dir", None) != work_dir and hasattr(sess, "switch_dir"):
        sess.switch_dir(work_dir)

    try:
        report, _misc = _classify_with_session(sess, work_dir)
    except Exception as exc:
        if own_session or reset_after:
            diag = _probe_failure_diag(sess, exc)
            safe_reboot = bool(diag.get("responsive") is True and diag.get("transport_lost") is False)
            _close_session(sess, reboot=safe_reboot)
        raise

    reset_sent = False
    if reset_after:
        reset_sent, close_err = _close_session(sess, reboot=True)
        if close_err:
            report["close_warning"] = close_err
    elif own_session:
        _close_session(sess, reboot=False)
        report["note"] = "Session closed without reset; the unit stays in download mode until power-cycled."
    report["reset_sent"] = reset_sent
    return report


# ----------------------------------------------------------------------------------------------------------------------
# BCAB selection
# ----------------------------------------------------------------------------------------------------------------------
def compute_rescue_bcab(
    target_slot: str,
    slots_info: dict[str, Any],
    *,
    mode: str = "auto",
) -> tuple[bytes, dict[str, Any]]:
    """Build the 32-byte rescue BCAB for a classified bootable target slot.

    - Android target: permanent (``auto``/``permanent``) or, with ``trial``, a 3-try hardware trial that falls back to
      a bootable OpenWrt opposite slot.
    - OpenWrt target: permanent (opposite slot marked unbootable) unless the opposite slot is a verified bootable
      Android, in which case ``auto``/``trial`` arms a 6-try OpenWrt boot with the Android slot as fallback.
    """
    if target_slot not in ("a", "b"):
        raise ValueError(f"Invalid rescue target slot {target_slot!r}; expected 'a' or 'b'")
    if mode not in RESCUE_MODES:
        raise ValueError(f"Invalid rescue mode {mode!r}; expected one of {RESCUE_MODES}")
    tgt = slots_info.get(target_slot) or {}
    opp_slot = opposite_slot(target_slot)
    opp = slots_info.get(opp_slot) or {}
    if not tgt.get("bootable"):
        raise ValueError(
            f"拒绝修复：槽位 _{target_slot} 不可启动（{tgt.get('reason') or '未通过启动完整性检测'}） / "
            f"Rescue refused: slot _{target_slot} is not bootable (os={tgt.get('os')!r})"
        )
    target_os = str(tgt.get("os"))
    opp_bootable = bool(opp.get("bootable"))
    opp_os = str(opp.get("os"))

    if target_os == "android":
        if mode == "trial":
            if not (opp_bootable and opp_os == "openwrt"):
                raise ValueError(
                    f"拒绝安卓试启动：对面槽 _{opp_slot} 不是可启动的 OpenWrt，无法兜底 / "
                    f"Rescue refused: Android trial on _{target_slot} needs a bootable OpenWrt fallback on _{opp_slot}"
                )
            bcab = build_android_trial_bcab_with_openwrt_fallback(target_slot, opp_slot, tries=3)
            eff_mode = "android_trial_with_openwrt_fallback"
            desc = (
                f"以硬件试启动方式进入 _{target_slot} 原厂安卓（最多 3 次），若仍起不来 U-Boot 自动回退到 _{opp_slot} 的 OpenWrt。"
            )
        else:
            bcab = build_slot_bcab_block(target_slot, trial=False)
            eff_mode = "android_permanent"
            desc = (
                f"永久切换到 _{target_slot} 原厂安卓（_{target_slot} 标记为已成功启动，对面 _{opp_slot} 置为不可启动，"
                "U-Boot 不会再回落到异常槽）。"
            )
    elif target_os == "openwrt":
        android_fallback = opp_bootable and opp_os == "android"
        if mode == "permanent" or (mode == "auto" and not android_fallback):
            bcab = build_slot_bcab_block(target_slot, trial=False)
            eff_mode = "openwrt_permanent_no_empty_fallback"
            desc = (
                f"永久切换到 _{target_slot} 的 OpenWrt（对面 _{opp_slot} 置为不可启动，防止 U-Boot 回落到空/无效安卓槽"
                "导致疯狂跳 USB 连接）。"
            )
        else:
            if not android_fallback:
                raise ValueError(
                    f"拒绝 OpenWrt 试启动：对面槽 _{opp_slot} 不是可启动的原厂安卓，无法兜底 / "
                    f"Rescue refused: OpenWrt trial on _{target_slot} needs a bootable Android fallback on _{opp_slot}"
                )
            bcab = build_slot_bcab_block(target_slot, trial=True, tries=6)
            eff_mode = "openwrt_with_android_fallback"
            desc = f"切换到 _{target_slot} 的 OpenWrt（试启动 6 次），对面 _{opp_slot} 的有效原厂安卓作为兜底。"
    else:
        raise ValueError(f"Rescue refused: unsupported target os {target_os!r} on slot _{target_slot}")

    return bcab, {
        "slot": target_slot,
        "os": target_os,
        "mode": eff_mode,
        "requested_mode": mode,
        "bcab_sha256": sha256_bytes(bcab),
        "bcab_hex": bcab.hex(),
        "description_zh": desc,
    }


def _resolve_target_slot(target: str, slots_info: dict[str, Any]) -> str:
    """Map a CLI target (a / b / android / openwrt) to a bootable physical slot or raise ValueError."""
    if target in ("a", "b"):
        slot = target
    elif target in ("android", "openwrt"):
        cands = [s for s in ("a", "b") if (slots_info.get(s) or {}).get("os") == target and (slots_info.get(s) or {}).get("bootable")]
        if not cands:
            detail = "; ".join(f"_{s}: {(slots_info.get(s) or {}).get('reason', '')}" for s in ("a", "b"))
            raise ValueError(
                f"拒绝修复：未检测到可启动的 {_OS_LABEL_ZH.get(target, target)} 槽位（{detail}） / "
                f"Rescue refused: no bootable {target} slot detected"
            )
        if len(cands) > 1:
            raise ValueError(f"Rescue target {target!r} is ambiguous (both slots qualify); pass --target a or --target b")
        slot = cands[0]
    else:
        raise ValueError(f"Invalid rescue target {target!r}; expected one of {RESCUE_TARGETS[1:]}")
    info = slots_info.get(slot) or {}
    if not info.get("bootable"):
        raise ValueError(
            f"拒绝修复：槽位 _{slot} 不可启动（{info.get('reason') or '未通过启动完整性检测'}） / "
            f"Rescue refused: slot _{slot} is not bootable (os={info.get('os')!r})"
        )
    return slot


def _build_targets(slots_info: dict[str, Any], mode: str) -> list[dict[str, Any]]:
    """List every distinct bootable rescue option (OpenWrt slots first, recommended option first)."""
    modes = ("auto", "trial", "permanent") if mode == "auto" else (mode,)
    order = sorted(
        (s for s in ("a", "b") if (slots_info.get(s) or {}).get("bootable")),
        key=lambda s: (0 if slots_info[s]["os"] == "openwrt" else 1, s),
    )
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for slot in order:
        for m in modes:
            try:
                bcab, meta = compute_rescue_bcab(slot, slots_info, mode=m)
            except ValueError:
                continue
            if meta["bcab_sha256"] in seen:
                continue
            seen.add(meta["bcab_sha256"])
            out.append(
                {
                    "slot": slot,
                    "os": meta["os"],
                    "mode": m,
                    "effective_mode": meta["mode"],
                    "bcab_sha256": meta["bcab_sha256"],
                    "bcab_hex": meta["bcab_hex"],
                    "description_zh": meta["description_zh"],
                    "recommended": False,
                }
            )
    if out:
        out[0]["recommended"] = True
    mode_zh = {
        "android_permanent": "永久切换",
        "android_trial_with_openwrt_fallback": "试启动，失败自动回 OpenWrt",
        "openwrt_permanent_no_empty_fallback": "永久切换",
        "openwrt_with_android_fallback": "原厂安卓兜底",
    }
    for t in out:
        tag = "有效，推荐" if t["recommended"] else "有效"
        t["label_zh"] = f"槽位 _{t['slot']} · {_OS_LABEL_ZH.get(t['os'], t['os'])}（{tag}）· {mode_zh.get(t['effective_mode'], t['effective_mode'])}"
    return out


# ----------------------------------------------------------------------------------------------------------------------
# Live misc preimage drift check
# ----------------------------------------------------------------------------------------------------------------------
def _is_boot_tries_progression(prev: bytes, live: bytes) -> bool:
    """True only when U-Boot decremented tries (or dropped priority to 0) on the same suffix slot, nothing else."""
    if len(prev) != 32 or len(live) != 32 or prev == live:
        return False
    if prev[0:12] != live[0:12] or prev[16:28] != live[16:28]:
        return False
    try:
        prev_bc = parse_boot_control(b"\x00" * MISC_BC_OFFSET + prev)
        live_bc = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live)
    except ValueError:
        return False
    suffix = str(prev_bc.get("suffix") or "")
    if suffix not in ("_a", "_b") or live_bc.get("suffix") != suffix:
        return False
    s = suffix[1]
    idx = 12 if s == "a" else 14
    opp_idx = 14 if s == "a" else 12
    if live[opp_idx : opp_idx + 2] != prev[opp_idx : opp_idx + 2] or live[idx + 1] != prev[idx + 1]:
        return False
    p = prev_bc["slots"][s]
    q = live_bc["slots"][s]
    if q["successful"] != p["successful"]:
        return False
    if not (0 <= q["tries_remaining"] <= p["tries_remaining"]):
        return False
    return q["priority"] == p["priority"] or q["priority"] == 0


def _assess_misc_drift(preview_misc: dict[str, Any], live_misc: dict[str, Any], live_raw: bytes) -> str:
    if live_misc.get("preimage_misc_sha256") == preview_misc.get("preimage_misc_sha256"):
        return "exact_match"
    if (
        preview_misc.get("bcab_valid") is True
        and live_misc.get("bcab_valid") is True
        and live_misc.get("read_bytes") == preview_misc.get("read_bytes")
        and live_misc.get("preimage_outside_bcab_sha256") == preview_misc.get("preimage_outside_bcab_sha256")
    ):
        try:
            prev_slice = bytes.fromhex(str(preview_misc.get("preimage_bcab_hex") or ""))
        except ValueError:
            prev_slice = b""
        if _is_boot_tries_progression(prev_slice, live_raw[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]):
            return "boot_tries_progressed"
    raise RuntimeError(
        "实时 misc 在只读检测之后发生了非预期变化，已拒绝写入 / Live misc changed unexpectedly since the read-only preview "
        f"(preview sha256={str(preview_misc.get('preimage_misc_sha256') or '')[:16]}..., "
        f"live sha256={str(live_misc.get('preimage_misc_sha256') or '')[:16]}...); re-run the read-only preview."
    )


# ----------------------------------------------------------------------------------------------------------------------
# Two-phase rescue
# ----------------------------------------------------------------------------------------------------------------------
def _load_verified_preview(run_dir: Path, expected_preview_sha256: str) -> dict[str, Any]:
    preview_path = run_dir / RESCUE_PREVIEW_FILENAME
    if is_link_or_reparse(preview_path):
        raise ValueError(f"Refusing symlink/reparse rescue preview: {preview_path}")
    if not preview_path.is_file():
        raise FileNotFoundError(
            f"Missing {RESCUE_PREVIEW_FILENAME}; run the read-only `rescue-slot` preview (without --execute) first"
        )
    doc = json.loads(preview_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Invalid rescue preview document")
    stored = str(doc.get("preview_sha256") or "").lower()
    core = {k: v for k, v in doc.items() if k != "preview_sha256"}
    recomputed = _canonical_sha256(core)
    if stored != expected_preview_sha256 or recomputed != expected_preview_sha256:
        raise ValueError(
            "Approved rescue preview SHA-256 mismatch "
            f"(expected={expected_preview_sha256[:16]}..., stored={stored[:16]}..., recomputed={recomputed[:16]}...); "
            "re-run the read-only preview."
        )
    if core.get("schema") != RESCUE_PREVIEW_SCHEMA:
        raise ValueError(f"Unsupported rescue preview schema {core.get('schema')!r}")
    return core


def execute_rescue_slot(
    work_dir: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    target: str = "auto",
    mode: str = "auto",
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    execute: bool = False,
    expected_preview_sha256: str | None = None,
    expected_bcab_sha256: str | None = None,
    reset_after_preview: bool = True,
    active_session: Any = None,
) -> dict[str, Any]:
    """Two-phase, backup-less boot-slot rescue writing ONLY 32 bytes at misc+2048.

    Phase 1 (``execute=False``): read-only live classification -> ``rescue-run/rescue_preview.json`` + preview_sha256.
    Phase 2 (``execute=True``): requires an explicit target plus the approved preview and BCAB digests; re-verifies
    everything on the live unit inside one session, writes, reads back and only then resets.
    """
    if target not in RESCUE_TARGETS:
        raise ValueError(f"Invalid rescue target {target!r}; expected one of {RESCUE_TARGETS}")
    if mode not in RESCUE_MODES:
        raise ValueError(f"Invalid rescue mode {mode!r}; expected one of {RESCUE_MODES}")
    run_dir = work_dir / RESCUE_RUN_DIRNAME
    _assert_safe_path(work_dir, "rescue work directory")
    _assert_safe_path(run_dir, "rescue-run directory")

    exp_prev = exp_bcab = ""
    if execute:
        if target == "auto":
            raise ValueError("`rescue-slot --execute` requires an explicit --target (a / b / android / openwrt)")
        exp_prev = _normalize_sha256_arg(expected_preview_sha256, "--expected-preview-sha256")
        exp_bcab = _normalize_sha256_arg(expected_bcab_sha256, "--expected-bcab-sha256")

    run_dir.mkdir(parents=True, exist_ok=True)
    _assert_safe_path(run_dir, "rescue-run directory")
    rescue_lock = _WorkspaceLock(run_dir / ".rescue.lock").acquire()
    try:
        if not execute:
            return _rescue_preview_phase(
                run_dir,
                target=target,
                mode=mode,
                tools_dir=tools_dir,
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
                spd_mode=spd_mode,
                usb_dev=usb_dev,
                reset_after_preview=reset_after_preview,
                active_session=active_session,
            )
        ws_locks = _acquire_workspace_locks([work_dir])
        try:
            return _rescue_execute_phase(
                run_dir,
                target=target,
                mode=mode,
                exp_prev=exp_prev,
                exp_bcab=exp_bcab,
                tools_dir=tools_dir,
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
                spd_mode=spd_mode,
                usb_dev=usb_dev,
                active_session=active_session,
            )
        finally:
            for lk in reversed(ws_locks):
                lk.release()
    finally:
        rescue_lock.release()


def _rescue_preview_phase(
    run_dir: Path,
    *,
    target: str,
    mode: str,
    tools_dir: Path,
    webui_password: str | None,
    webui_host: str,
    openwrt_host: str,
    auth_context: AuthContext | None,
    adb_serial: str | None,
    spd_mode: str,
    usb_dev: str | None,
    reset_after_preview: bool,
    active_session: Any,
) -> dict[str, Any]:
    live = classify_live_slots(
        run_dir,
        tools_dir=tools_dir,
        webui_password=webui_password,
        webui_host=webui_host,
        openwrt_host=openwrt_host,
        auth_context=auth_context,
        adb_serial=adb_serial,
        spd_mode=spd_mode,
        usb_dev=usb_dev,
        active_session=active_session,
        reset_after=reset_after_preview,
    )
    reset_sent = bool(live.get("reset_sent"))
    slots_info = live["slots"]
    targets = _build_targets(slots_info, mode)
    selected: dict[str, Any] | None = None
    if target != "auto":
        sel_slot = _resolve_target_slot(target, slots_info)
        matches = [t for t in targets if t["slot"] == sel_slot]
        if not matches:
            raise ValueError(
                f"拒绝修复：槽位 _{sel_slot} 在 mode={mode!r} 下没有安全的启动控制块方案 / "
                f"Rescue refused: no safe BCAB for slot _{sel_slot} with mode={mode!r}"
            )
        selected = matches[0]
    misc_info = live["misc"]
    core: dict[str, Any] = {
        "schema": RESCUE_PREVIEW_SCHEMA,
        "requested_target": target,
        "requested_mode": mode,
        "device_mutated": False,
        "partition_count": live["partition_count"],
        "f50pro_compatible": live["f50pro_compatible"],
        "head_bytes_read": live["head_bytes_read"],
        "unit_identity": live["unit_identity"],
        "misc": misc_info,
        "misc_info": misc_info.get("bcab"),
        "super_slots": live["super_slots"],
        "fulldumpdb_ext4_valid": live["fulldumpdb_ext4_valid"],
        "slots": slots_info,
        "targets": targets,
        "unbootable_slots": [
            {"slot": s, "os": slots_info[s]["os"], "detected_role": slots_info[s]["detected_role"], "reason": slots_info[s]["reason"]}
            for s in ("a", "b")
            if not slots_info[s]["bootable"]
        ],
        "selected_target": selected,
        "preimage_misc_sha256": misc_info["preimage_misc_sha256"],
        "preimage_bcab_sha256": misc_info["preimage_bcab_sha256"],
        "preimage_bcab_hex": misc_info["preimage_bcab_hex"],
        "write_scope": "misc+2048 (32 bytes) only; no system/boot/rootfs/super/userdata writes",
    }
    core = _json_roundtrip(core)
    preview_sha = _canonical_sha256(core)
    doc = dict(core)
    doc["preview_sha256"] = preview_sha
    preview_path = run_dir / RESCUE_PREVIEW_FILENAME
    write_json(preview_path, doc)
    return {
        **doc,
        "status": "RESCUE_PREVIEW_READY",
        "dry_run": True,
        "reset_sent": reset_sent,
        "rescue_preview_file": str(preview_path),
    }


def _rescue_execute_phase(
    run_dir: Path,
    *,
    target: str,
    mode: str,
    exp_prev: str,
    exp_bcab: str,
    tools_dir: Path,
    webui_password: str | None,
    webui_host: str,
    openwrt_host: str,
    auth_context: AuthContext | None,
    adb_serial: str | None,
    spd_mode: str,
    usb_dev: str | None,
    active_session: Any,
) -> dict[str, Any]:
    preview = _load_verified_preview(run_dir, exp_prev)
    prev_slots = preview.get("slots") or {}
    target_slot = _resolve_target_slot(target, prev_slots)
    approved = [t for t in (preview.get("targets") or []) if t.get("slot") == target_slot and t.get("bcab_sha256") == exp_bcab]
    if not approved:
        raise ValueError(
            f"Approved BCAB digest {exp_bcab[:16]}... is not a previewed rescue option for slot _{target_slot}; "
            "re-run the read-only preview."
        )
    prev_identity = preview.get("unit_identity")
    if not isinstance(prev_identity, dict) or not prev_identity:
        raise RuntimeError(
            "只读检测没有读到这台设备的身份信息，无法确认写入的是同一台设备，已拒绝写入 / Rescue preview has no unit identity; "
            "re-run the read-only preview with this version."
        )
    if (prev_slots.get(target_slot) or {}).get("os") == "android":
        refuse_interrupted_android_stage(run_dir.parent)

    earlier_write = write_left_unresolved(run_dir / "rescue_state.json")
    write_json(
        run_dir / "rescue_state.json",
        {"status": "RESCUE_STARTED", "device_mutated": earlier_write, "write_recorded_first": True, "target_slot": target_slot},
    )
    stage_dir = _make_private_stage_dir(run_dir, prefix=".rescuestage-")
    sess: Any = None
    session_closed = False
    try:
        sess = active_session
        if sess is None:
            sess = _open_rescue_session(
                run_dir,
                tools_dir=tools_dir,
                spd_mode=spd_mode,
                usb_dev=usb_dev,
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
            )
        elif getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
            sess.switch_dir(run_dir)

        any_write_attempted = False
        failed_stage = "live_classify"
        snapshot: dict[str, Any] | None = None
        try:
            masks = {part: rec.get("volatile_mask") for part, rec in prev_identity.items()}
            live, before_misc = _classify_with_session(sess, run_dir, identity_masks=masks)

            failed_stage = "verify_identity"
            if _json_roundtrip(live["unit_identity"]) != prev_identity:
                raise RuntimeError(
                    "当前连接的不是刚才只读检测的那台设备，已拒绝写入 / Connected hardware is NOT the previewed device; "
                    "re-run the read-only preview on this unit."
                )

            failed_stage = "verify_target"
            live_slot = live["slots"][target_slot]
            if not live_slot.get("bootable"):
                raise RuntimeError(
                    f"槽位 _{target_slot} 在实机上已不可启动，已拒绝写入 / Rescue target _{target_slot} is no longer bootable "
                    f"on the live unit ({live_slot.get('reason')}); re-run the read-only preview."
                )
            if live_slot.get("os") != (prev_slots.get(target_slot) or {}).get("os"):
                raise RuntimeError(
                    f"Live slot _{target_slot} os={live_slot.get('os')!r} differs from preview "
                    f"os={(prev_slots.get(target_slot) or {}).get('os')!r}; refusing rescue (device or slot changed)."
                )
            bcab, meta = compute_rescue_bcab(target_slot, live["slots"], mode=mode)
            if meta["bcab_sha256"] != exp_bcab:
                raise RuntimeError(
                    f"Live recomputed rescue BCAB {meta['bcab_sha256'][:16]}... differs from approved "
                    f"{exp_bcab[:16]}... (slot roles or mode changed since preview); refusing rescue."
                )

            failed_stage = "verify_misc_preimage"
            live_misc_state = _assess_misc_drift(preview.get("misc") or {}, live["misc"], before_misc)
            if len(before_misc) < MISC_BC_OFFSET + 32:
                raise RuntimeError(f"Live misc head too small: {len(before_misc)} B")

            failed_stage = "persist_preimage"
            _write_bytes_checked(run_dir / "pre_rescue_misc.bin", before_misc)
            snapshot = _capture_exclusive_pre_overwrite_snapshot(run_dir, "misc", before_misc)
            _write_bytes_checked(run_dir / "rescue_target_bcab.bin", bcab)

            if before_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] == bcab:
                method = "already_target_bcab"
            else:
                staged = stage_dir / f"{secrets.token_hex(8)}_misc_2048_rescue.bin"
                try:
                    _write_bytes_checked(staged, bcab)
                    failed_stage = "offset_write:misc+2048"
                    any_write_attempted = True
                    # On disk before the write: a power cut here must not read as "nothing was written".
                    write_json(
                        run_dir / "rescue_state.json",
                        {
                            "status": "RESCUE_WRITING",
                            "failed_stage": failed_stage,
                            "device_mutated": True,
                            "pending_partitions": ["misc+2048"],
                            "target_slot": target_slot,
                        },
                    )
                    sess.cmd(["wof", "misc", MISC_BC_OFFSET, str(staged)], "w_mem_to_part_offset: wrote to", timeout=60)
                    failed_stage = "offset_readback:misc+2048"
                    after_misc = sess.read_part("misc", len(before_misc), "misc_rescue_after.bin")
                    sess.safe_unlink("misc_rescue_after.bin")
                    expected_after = before_misc[:MISC_BC_OFFSET] + bcab + before_misc[MISC_BC_OFFSET + 32 :]
                    if bytes(after_misc) != expected_after:
                        raise RuntimeError("Rescue readback safety check failed on misc+2048; aborting without reboot.")
                finally:
                    unlink_retrying(staged)
                method = "wof_32b_verified"
            failed_stage = "completed"
        except Exception as exc:
            diag = _probe_failure_diag(sess, exc)
            session_closed = True
            safe_abort_reboot = bool(
                not any_write_attempted and diag.get("responsive") is True and diag.get("transport_lost") is False
            )
            abort_reset_sent, close_err = _close_session(sess, reboot=safe_abort_reboot)
            if close_err:
                diag["close_error"] = close_err
            if safe_abort_reboot:
                diag["note"] = (
                    "Zero flash writes attempted; sent FDL2 reset to return device to its untouched state."
                    if abort_reset_sent
                    else "Zero flash writes attempted, but FDL2 reset was not confirmed; power-cycle USB before retrying."
                )
            fail_state = {
                "status": "RESCUE_FAILED",
                "target": target,
                "target_slot": target_slot,
                "requested_mode": mode,
                "preview_sha256": exp_prev,
                "bcab_sha256": exp_bcab,
                "failed_stage": failed_stage,
                "error": str(exc),
                "device_mutated": bool(any_write_attempted or earlier_write),
                "safe_abort_reboot": safe_abort_reboot,
                "reset_sent": bool(abort_reset_sent),
                "completed_partitions": [],
                "pending_partitions": ["misc+2048"] if any_write_attempted else [],
                "pre_overwrite_snapshot": snapshot,
                "diagnostic_channel": diag,
            }
            write_json(run_dir / "rescue_state.json", fail_state)
            write_json(run_dir / "rescue_failure_report.json", fail_state)
            raise

        summary: dict[str, Any] = {
            "status": "RESCUE_SLOT_VERIFIED",
            "target": target,
            "target_slot": target_slot,
            "target_os": meta["os"],
            "mode": meta["mode"],
            "requested_mode": mode,
            "description_zh": meta["description_zh"],
            "preview_sha256": exp_prev,
            "bcab_sha256": meta["bcab_sha256"],
            "bcab_hex": meta["bcab_hex"],
            "method": method,
            "live_misc_state": live_misc_state,
            "device_mutated": method != "already_target_bcab",
            "write_scope": "misc+2048 (32 bytes)",
            "data_partitions_written": [],
            "completed_partitions": ["misc+2048"] if method == "wof_32b_verified" else [],
            "pending_partitions": [],
            "preimage_misc_sha256": live["misc"]["preimage_misc_sha256"],
            "preimage_bcab_hex": live["misc"]["preimage_bcab_hex"],
            "pre_rescue_misc_file": "pre_rescue_misc.bin",
            "pre_overwrite_snapshot": snapshot,
            "reset_sent": False,
            "reset_stage": "pending_reset",
        }
        write_json(run_dir / "rescue_state.json", summary)

        def _persist_reset_sent() -> None:
            summary["reset_sent"] = True
            summary["reset_stage"] = "sent"
            write_json(run_dir / "rescue_state.json", summary)

        try:
            sess.on_reset_written = _persist_reset_sent
        except Exception:
            pass

        session_closed = True
        reset_sent, close_warning = _close_session(sess, reboot=True)
        summary["reset_sent"] = reset_sent
        summary["reset_stage"] = "sent" if reset_sent else "failed"
        if close_warning is not None:
            summary["close_warning"] = close_warning
        if not reset_sent:
            summary["status"] = "RESCUE_WRITTEN_RESET_UNCONFIRMED"
            write_json(run_dir / "rescue_failure_report.json", summary)
        write_json(run_dir / "rescue_state.json", summary)
        return summary
    finally:
        if sess is not None and not session_closed:
            try:
                sess.close(reboot=False)
            except Exception:
                pass
        shutil.rmtree(stage_dir, ignore_errors=True)


# ----------------------------------------------------------------------------------------------------------------------
# Interrupted-write reconciliation
# ----------------------------------------------------------------------------------------------------------------------
_RUN_SPECS: tuple[tuple[str, str, str, str, frozenset[str]], ...] = (
    (
        "flash-run",
        "flash",
        "flash_state.json",
        "flash_failure_report.json",
        frozenset({"FLASH_AND_READBACK_VERIFIED"}),
    ),
    (
        "rollback-run",
        "rollback",
        "rollback_state.json",
        "rollback_failure_report.json",
        frozenset({"ROLLBACK_A_VERIFIED", "ROLLBACK_WRITTEN_RESET_UNCONFIRMED"}),
    ),
    (
        "rescue-run",
        "rescue",
        "rescue_state.json",
        "rescue_failure_report.json",
        frozenset({"RESCUE_SLOT_VERIFIED", "RESCUE_WRITTEN_RESET_UNCONFIRMED"}),
    ),
)
_FRESHNESS_SLACK_SEC = 2.0


def _resolve_build_dir(session_dir: Path) -> tuple[Path, bool]:
    build = session_dir / "build"
    if build.is_dir():
        return build, True
    if any((session_dir / spec[0]).is_dir() for spec in _RUN_SPECS):
        return session_dir, True
    return build, False


def _read_json_record(path: Path) -> tuple[dict[str, Any] | None, str | None, float | None]:
    """Return (parsed dict or {'_unreadable': True}, sha256 of raw bytes, mtime) or (None, None, None) when absent."""
    if is_link_or_reparse(path):
        raise ValueError(f"Refusing symlink/reparse reconcile evidence file: {path}")
    if not path.is_file():
        return None, None, None
    raw = path.read_bytes()
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            parsed = {"_unreadable": True}
    except (UnicodeDecodeError, ValueError):
        parsed = {"_unreadable": True}
    return parsed, sha256_bytes(raw), path.stat().st_mtime


def _partition_names(val: Any) -> list[str]:
    out: list[str] = []
    if isinstance(val, dict):
        out = [str(k) for k in val]
    elif isinstance(val, list):
        for item in val:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and item.get("partition"):
                off = int(item.get("offset") or 0)
                out.append(f"{item['partition']}+{off}" if off else str(item["partition"]))
    return sorted(dict.fromkeys(out))


def _assess_run(build_dir: Path, spec: tuple[str, str, str, str, frozenset[str]]) -> dict[str, Any]:
    run_name, kind, state_name, fail_name, success_statuses = spec
    run_dir = build_dir / run_name
    rec: dict[str, Any] = {
        "run": run_name,
        "kind": kind,
        "present": run_dir.is_dir(),
        "lock_present": False,
        "intent": None,
        "evidence_source": None,
        "last_status": None,
        "device_mutated": None,
        "reset_sent": None,
        "failed_stage": None,
        "completed_partitions": [],
        "pending_partitions": [],
        "assessment": "clean",
        "android_stage_interrupted": False,
        "boot_flag_interrupted": False,
        "detail_zh": "",
        "files": {},
    }
    if not rec["present"]:
        return rec
    if is_link_or_reparse(run_dir):
        raise ValueError(f"Refusing symlink/reparse run directory: {run_dir}")

    intent, intent_sha, intent_mtime = _read_json_record(run_dir / "active_write_intent.json")
    state, state_sha, state_mtime = _read_json_record(run_dir / state_name)
    fail, fail_sha, fail_mtime = _read_json_record(run_dir / fail_name)
    rec["files"] = {"active_write_intent.json": intent_sha, state_name: state_sha, fail_name: fail_sha}
    # Only finishing the Android-slot stage, or acknowledging it here, settles this record: reflashing the OpenWrt slot
    # does not repair a half-written Android slot, so the age of the record says nothing.
    stage2, stage2_sha, _ = _read_json_record(run_dir / ANDROID_STAGE_STATE)
    if stage2 is not None:
        rec["files"][ANDROID_STAGE_STATE] = stage2_sha
    slot_interrupted = stage2 is not None and stage2.get("status") not in ANDROID_SLOT_WRITTEN
    flag_interrupted = stage2 is not None and stage2.get("status") == "ANDROID_BOOT_FLAG_WRITING"
    stage2_interrupted = slot_interrupted or flag_interrupted
    rec["android_stage_interrupted"], rec["boot_flag_interrupted"] = slot_interrupted, flag_interrupted

    def _android_stage_partial() -> dict[str, Any]:
        _fill(stage2 or {}, "boot_flag" if flag_interrupted else "android_stage")
        rec["assessment"] = "partial_write_detected"
        rec["detail_zh"] = (
            f"{run_name} 写入启动标记（misc 分区里的 32 字节）时中断，两个系统本身都已写完，但设备可能不能正常开机。"
            if flag_interrupted
            else f"{run_name} 写入安卓槽时中断，安卓槽可能只写了一部分，现在切换到安卓会无法开机。"
        )
        return rec

    def _fill(evidence: dict[str, Any], source: str) -> None:
        rec["evidence_source"] = source
        rec["last_status"] = evidence.get("status")
        rec["device_mutated"] = evidence.get("device_mutated")
        rec["reset_sent"] = evidence.get("reset_sent")
        rec["failed_stage"] = evidence.get("failed_stage")
        rec["completed_partitions"] = _partition_names(
            evidence.get("completed_partitions") or evidence.get("verified_partitions") or []
        )
        rec["pending_partitions"] = _partition_names(
            evidence.get("pending_partitions") or evidence.get("pending_operations") or []
        )

    if intent is not None:
        rec["lock_present"] = True
        rec["intent"] = {
            k: intent.get(k)
            for k in ("operation", "state", "attempt_id", "rc", "status", "reset_sent", "started_epoch")
            if k in intent
        }
        started_raw = intent.get("started_epoch")
        started: float | None
        if isinstance(started_raw, (int, float)) and not isinstance(started_raw, bool):
            started = float(started_raw)
        elif intent.get("state") == "in_progress":
            started = intent_mtime
        else:
            started = None

        def _fresh(mtime: float | None) -> bool:
            return mtime is not None and started is not None and mtime >= started - _FRESHNESS_SLACK_SEC

        evidence: dict[str, Any] | None = None
        if state is not None and not state.get("_unreadable") and _fresh(state_mtime):
            evidence, source = state, "state"
        elif fail is not None and not fail.get("_unreadable") and (_fresh(fail_mtime) or started is None):
            # Failure reports are archived by the GUI before every new attempt, so a present one belongs to this attempt.
            evidence, source = fail, "failure_report"
        if evidence is None:
            rec["assessment"] = "partial_write_detected"
            rec["detail_zh"] = (
                f"{run_name} 存在未闭环写入锁，但找不到本次会话的状态记录（可能在写入中途断电/断线/进程被终止），"
                "无法证明设备未被部分写入。"
            )
            return rec
        _fill(evidence, source)
        if stage2_interrupted and (evidence.get("status") in success_statuses or evidence.get("device_mutated") is False):
            return _android_stage_partial()
        if evidence.get("status") in success_statuses:
            rec["assessment"] = "safe_to_clear"
            rec["detail_zh"] = f"{run_name} 上次会话已完成写入与读回校验（{evidence.get('status')}），残留的是过期锁。"
        elif evidence.get("device_mutated") is False and not (
            # Up to v1.4.0 this record stayed "not written" while the write was under way.
            str(evidence.get("status")).endswith("_STARTED")
            and evidence.get("write_recorded_first") is not True
            and intent.get("state") == "in_progress"
        ):
            rec["assessment"] = "safe_to_clear"
            rec["detail_zh"] = f"{run_name} 上次会话在写入前中止（device_mutated=false，0 字节写入），设备未被修改。"
        else:
            rec["assessment"] = "partial_write_detected"
            rec["detail_zh"] = (
                f"{run_name} 上次会话在写入阶段中断（{evidence.get('failed_stage') or evidence.get('status') or '未知阶段'}），"
                "设备可能已被部分写入。"
            )
        return rec

    # No lock: only an unresolved mutated failure (not superseded by a later verified success) needs attention.
    if fail is not None and not fail.get("_unreadable"):
        superseded = bool(
            state is not None
            and state.get("status") in success_statuses
            and state_mtime is not None
            and fail_mtime is not None
            and state_mtime >= fail_mtime
        )
        if fail.get("status") not in success_statuses and fail.get("device_mutated") is not False and not superseded:
            _fill(fail, "failure_report")
            rec["assessment"] = "partial_write_detected"
            rec["detail_zh"] = (
                f"{run_name} 留有未解决的写入失败报告（{fail.get('failed_stage') or fail.get('status')}），"
                "之后没有成功的写入会话覆盖它，设备可能处于部分写入状态。"
            )
            return rec
    if stage2_interrupted:
        return _android_stage_partial()
    finished = state is not None and state.get("status") in success_statuses
    if (state or {}).get("_unreadable") or ((fail or {}).get("_unreadable") and not finished):
        rec["assessment"] = "partial_write_detected"
        rec["detail_zh"] = f"{run_name} 的写入记录文件已损坏，无法证明设备没有被部分写入。"
        return rec
    if state is not None:
        _fill(state, "state")
        if state.get("device_mutated") is True and state.get("status") not in success_statuses:
            rec["assessment"] = "partial_write_detected"
            rec["detail_zh"] = f"{run_name} 的写入被打断过，之后没有成功完成的记录，设备可能已被部分写入。"
    return rec


def reconcile_workspace_state(
    session_dir: Path,
    *,
    clear_locks: bool = False,
    expected_report_sha256: str | None = None,
    acknowledge_partial_write: bool = False,
) -> dict[str, Any]:
    """Inspect (and optionally clear) interrupted-write locks across flash-run / rollback-run / rescue-run.

    Read-only by default. Clearing requires ``expected_report_sha256`` matching the read-only report digest; when a
    partial write is detected it additionally requires ``acknowledge_partial_write``. Cleared lock files (and
    acknowledged failure reports) are renamed to timestamped archives instead of being destroyed.
    """
    _assert_safe_path(session_dir, "session directory")
    build_dir, build_found = _resolve_build_dir(session_dir)
    _assert_safe_path(build_dir, "build directory")
    if not clear_locks or not build_found:
        return _reconcile(build_dir, build_found, clear_locks, expected_report_sha256, acknowledge_partial_write)
    # Lock first, then compare the digest: another process must not write between the check and the unlock.
    ws_locks = _acquire_workspace_locks([build_dir])
    try:
        return _reconcile(build_dir, build_found, clear_locks, expected_report_sha256, acknowledge_partial_write)
    finally:
        for lk in reversed(ws_locks):
            lk.release()


def _reconcile(
    build_dir: Path, build_found: bool, clear_locks: bool, expected_report_sha256: str | None, acknowledge_partial_write: bool
) -> dict[str, Any]:
    """Body of reconcile_workspace_state; the caller holds the workspace lock when ``clear_locks`` is set."""
    runs = [_assess_run(build_dir, spec) for spec in _RUN_SPECS] if build_found else []
    locks_found = [f"{r['run']}/active_write_intent.json" for r in runs if r["lock_present"]]
    partial_runs = [r for r in runs if r["assessment"] == "partial_write_detected"]
    if partial_runs:
        status = "partial_write_detected"
    elif locks_found:
        status = "safe_to_clear"
    else:
        status = "clean"

    alternatives: list[str] = []
    if status == "clean":
        summary_zh = "未发现未闭环写入锁或未解决的写入失败，工作目录状态干净。"
        action = "无需处理。"
        scenario: str | None = None
    elif status == "safe_to_clear":
        summary_zh = (
            f"发现 {len(locks_found)} 个未闭环写入锁（{', '.join(locks_found)}），核查证明对应会话未写入任何分区"
            "或已完成全部读回校验，可安全解锁。"
        )
        action = "点击「② 按核查结果安全解锁」，或执行 kit.py reconcile-state --clear-locks --expected-report-sha256 <report_sha256>。"
        scenario = None
    else:
        details = "；".join(
            r["detail_zh"]
            + (" 安卓槽也没有写完。" if r["android_stage_interrupted"] and r["evidence_source"] != "android_stage" else "")
            + (f" 已完成：{', '.join(r['completed_partitions'])}。" if r["completed_partitions"] else "")
            + (f" 未完成：{', '.join(r['pending_partitions'])}。" if r["pending_partitions"] else "")
            for r in partial_runs
        )
        summary_zh = f"检测到中断的写入会话，设备可能处于部分写入状态：{details}"
        boot_slot = any(r["evidence_source"] != "android_stage" for r in partial_runs)
        scenario = "usb_bootloop" if boot_slot else None
        if any(r["android_stage_interrupted"] for r in partial_runs):
            action = (
                "先不要切换到安卓，也不要用「故障 5：受控切回原厂安卓」。命令行版可以补写安卓槽：运行 kit.py "
                "provision-android --plan <flash_plan.json> --expected-plan-sha256 <计划摘要> --allow-dirty-target（写入前会先保存快照），成功后再核查一次；图形版请点「反馈问题」。"
                "解锁只是清除记录，不会修好安卓槽。"
                + ("设备不能开机时，用「故障 1：疯狂跳 USB 连接」只读检测，只选 OpenWrt 槽修复。" if boot_slot else "")
            )
        else:
            alternatives = ["controlled_rollback"]
            action = (
                "请先使用「故障 1：疯狂跳 USB 连接（启动槽位急救 · 仅写 32 字节）」只读检测并修复启动槽位；"
                "若保留了原厂备份，也可使用「故障 5：受控切回原厂安卓」。确认设备能正常开机后，"
                "再以 --acknowledge-partial-write 解锁。"
            )

    core: dict[str, Any] = {
        "schema": RECONCILE_SCHEMA,
        "status": status,
        "build_dir_found": build_found,
        "runs": runs,
        "locks_found": locks_found,
        "recommended_fault_scenario": scenario,
        "alternative_fault_scenarios": alternatives,
        "summary_zh": summary_zh,
        "recommended_action": action,
    }
    core = _json_roundtrip(core)
    report_sha = _canonical_sha256(core)
    result: dict[str, Any] = {
        **core,
        "report_sha256": report_sha,
        "clear_requested": bool(clear_locks),
        "cleared_locks": [],
        "acknowledged_failure_reports": [],
        "locks_cleared": False,
    }
    if not clear_locks or status == "clean":
        return result

    exp = str(expected_report_sha256 or "").strip().lower()
    if not exp:
        raise ValueError(
            "--clear-locks requires --expected-report-sha256 from a prior read-only `reconcile-state` check"
        )
    if exp != report_sha:
        raise ValueError(
            f"Reconcile report SHA-256 mismatch ({report_sha[:16]}... != {exp[:16]}...); workspace state changed — "
            "re-run the read-only check."
        )
    if status == "partial_write_detected" and not acknowledge_partial_write:
        raise ValueError(
            "拒绝解锁：检测到部分写入，请先执行启动槽位急救或受控回退 / Refusing to clear write locks: partial write "
            "detected; repair the boot slot first (Fault 1 / Fault 5) or pass --acknowledge-partial-write."
        )

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for r in runs:
        run_dir = build_dir / r["run"]
        if r["lock_present"]:
            lock_p = run_dir / "active_write_intent.json"
            if is_link_or_reparse(lock_p) or is_link_or_reparse(run_dir):
                raise ValueError(f"Refusing symlink/reparse lock path: {lock_p}")
            if lock_p.is_file():
                lock_p.replace(run_dir / f"active_write_intent.cleared.{stamp}.json")
                result["cleared_locks"].append(f"{r['run']}/active_write_intent.json")
        if r["assessment"] == "partial_write_detected":
            state_name, fail_name = next(spec[2:4] for spec in _RUN_SPECS if spec[0] == r["run"])
            for name in (
                fail_name,
                # Left in place it would be reported again, or carried over into the next rollback or rescue record.
                *([state_name] if write_left_unresolved(run_dir / state_name) else []),
                *([ANDROID_STAGE_STATE] if r["android_stage_interrupted"] or r["boot_flag_interrupted"] else []),
            ):
                fail_p = run_dir / name
                if fail_p.is_file() and not is_link_or_reparse(fail_p):
                    fail_p.replace(run_dir / f"{fail_p.stem}.acknowledged.{stamp}.json")
                    result["acknowledged_failure_reports"].append(f"{r['run']}/{name}")
    result["locks_cleared"] = True
    return result
