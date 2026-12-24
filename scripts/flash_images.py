"""Guarded SPRD4:AutoD (U-Boot autodloader) flasher executing ONLY a SHA-256 verified flash_plan.json.

SPRD4:AutoD operates through functional SPL + U-Boot. All partition writes—especially uboot_b
and BSP sync targets—must pass full SHA-256 readback before misc+2048 slot switching.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import lzma
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

from brom_backup import (
    FATAL_SPD_RE,
    SpdSession,
    _explain_libusb_error,
    erase_partition_fenced,
    open_sprd4_session,
    parse_partition_xml,
    read_partition_digest,
    trigger_zte_webui_reboot,
    unlink_retrying,
)
from common import (
    ASSETS_DIR,
    DEFAULT_TOOLS_DIR,
    F50PRO_VENDOR_BOOT_EXTRA_ARGS,
    FORBIDDEN_PARTITIONS,
    MISC_BC_OFFSET,
    PROFILE_ALLOWED_BROM_OPS,
    PROFILES,
    REPO_ROOT,
    AuthContext,
    align_up,
    allowed_brom_ops_for_slots,
    android_trial_fallback_bcab_variants,
    bsp_sync_pairs,
    build_slot_bcab_block,
    build_trial_bcab,
    compute_unit_identity_digest,
    decompress_lz4_legacy,
    derive_expected_rollback_bcab,
    encode_lz4_legacy_stored,
    encode_newc_cpio,
    file_is_all_zero,
    has_link_or_reparse_in_ancestry,
    hash_identity_partition_bytes,
    is_link_or_reparse,
    opposite_slot,
    parse_avb_footer,
    parse_boot_control,
    plan_identity_matches_backup,
    refuse_interrupted_android_stage,
    parse_newc_cpio,
    read_json,
    repack_boot_v4_with_avb,
    repack_vendor_boot_v4,
    resolve_tool,
    scan_file_digest_and_zero,
    sha256_bytes,
    heartbeat_scope,
    pulse_heartbeat,
    session_heartbeat,
    sha256_file,
    write_json,
    write_left_unresolved,
)


def _has_ext4_magic(buf: bytes) -> bool:
    return len(buf) >= 0x43A and buf[0x438:0x43A] == b"\x53\xef"


def _is_interrupted_zero_wipe(live: bytes, backup_path: Path) -> bool:
    """True if ``live`` is a zero prefix followed by the untouched backup suffix (an in-order zero-wipe died midway).

    FDL2 streams a ``w`` front to back, so a ``w`` of an all-zero image that stalled (LIBUSB_ERROR_PIPE) leaves
    exactly this shape. Re-zeroing such a must-be-all-zero partition only completes the planned end state.
    """
    if not backup_path.is_file() or backup_path.stat().st_size != len(live) or not any(live):
        return False
    zero_prefix = len(live) - len(live.lstrip(b"\x00"))
    with backup_path.open("rb") as fh:
        fh.seek(zero_prefix)
        return fh.read() == live[zero_prefix:]


def _is_expected_openwrt_ext4_drift(live_buf: bytes, bak_hdr: bytes) -> bool:
    """Allow live OpenWrt fulldumpdb ext4 superblock drift ONLY for the same volume UUID/geometry and monotonic writes."""
    if len(bak_hdr) < 0x560 or len(live_buf) < 0x560:
        return False
    if not (_has_ext4_magic(bak_hdr) and _has_ext4_magic(live_buf)):
        return False
    if live_buf[0x468:0x478] != bak_hdr[0x468:0x478]:
        return False
    for lo, hi in (
        (0x400, 0x404),  # s_inodes_count
        (0x404, 0x408),  # s_blocks_count_lo
        (0x414, 0x418),  # s_first_data_block
        (0x418, 0x41C),  # s_log_block_size
        (0x420, 0x424),  # s_blocks_per_group
        (0x428, 0x42C),  # s_inodes_per_group
        (0x44C, 0x450),  # s_rev_level
        (0x454, 0x458),  # s_first_ino
        (0x458, 0x45A),  # s_inode_size
        (0x45C, 0x468),  # s_feature_compat / s_feature_incompat / s_feature_ro_compat
        (0x550, 0x554),  # s_blocks_count_hi
    ):
        if live_buf[lo:hi] != bak_hdr[lo:hi]:
            return False
    bak_wtime = struct.unpack_from("<I", bak_hdr, 0x430)[0]
    live_wtime = struct.unpack_from("<I", live_buf, 0x430)[0]
    if live_wtime < bak_wtime:
        return False
    bak_mnt = struct.unpack_from("<H", bak_hdr, 0x434)[0]
    live_mnt = struct.unpack_from("<H", live_buf, 0x434)[0]
    return 0 <= (live_mnt - bak_mnt) <= 32


def _is_expected_openwrt_boot_log_drift(live_boot: bytes, bak_boot: bytes) -> bool:
    """Allow OpenWrt early-recorder boot log updates inside boot_<ow>+0x3000000 (max 8 MiB) with all other bytes identical."""
    log_off = 0x3000000
    log_max_bytes = 8 * 1024 * 1024
    if len(live_boot) != len(bak_boot) or len(live_boot) < log_off + 0x1000:
        return False
    log_end = min(len(live_boot) - 64, log_off + log_max_bytes)
    if live_boot[:log_off] != bak_boot[:log_off] or live_boot[log_end:] != bak_boot[log_end:]:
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
    """Allow U-Boot active-OpenWrt tries_remaining decrement ONLY when header, tail, Android fallback, priority & flags match."""
    if len(live_slice) != 32 or len(stock_slice) != 32:
        return False
    try:
        live_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live_slice)
        stock_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_slice)
    except Exception:
        return False
    ow_suffix = f"_{openwrt_slot}"
    expected_ow_prefix = ow_suffix.encode("ascii") + b"\x00\x00"
    if live_slice[:4] != expected_ow_prefix or stock_slice[:4] != expected_ow_prefix:
        return False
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
    live_ow = live_bcab["slots"][openwrt_slot]
    stock_ow = stock_bcab["slots"][openwrt_slot]
    if live_ow["priority"] != stock_ow["priority"]:
        return False
    if live_ow["successful"] != stock_ow["successful"]:
        return False
    return 0 <= live_ow["tries_remaining"] <= stock_ow["tries_remaining"]


def _is_expected_android_bcab_drift(
    live_slice: bytes,
    stock_slice: bytes,
    *,
    android_slot: str,
    openwrt_slot: str,
) -> bool:
    """Allow benign active-Android misc+2048 BCAB drift between backup and flash on the SAME active slot.

    Only two shapes are accepted, with header/tail, priorities, verity bytes and the opposite slot unchanged:
    (a) Android ``bootctrl`` marked the active slot successful after the backup reboot, or
    (b) U-Boot decremented the active slot's ``tries_remaining`` (successful flag unchanged).
    """
    if len(live_slice) != 32 or len(stock_slice) != 32:
        return False
    try:
        live_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + live_slice)
        stock_bcab = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_slice)
    except Exception:
        return False
    if android_slot not in ("a", "b") or openwrt_slot != opposite_slot(android_slot):
        return False
    and_suffix = f"_{android_slot}"
    expected_and_prefix = and_suffix.encode("ascii") + b"\x00\x00"
    if live_slice[:4] != expected_and_prefix or stock_slice[:4] != expected_and_prefix:
        return False
    if live_bcab.get("suffix") != and_suffix or stock_bcab.get("suffix") != and_suffix:
        return False
    if live_slice[4:12] != stock_slice[4:12] or live_slice[16:28] != stock_slice[16:28]:
        return False
    and_slot_idx = 12 if android_slot == "a" else 14
    and_ver_idx = and_slot_idx + 1
    ow_slot_idx = 14 if android_slot == "a" else 12
    ow_ver_idx = ow_slot_idx + 1
    if live_slice[ow_slot_idx] != stock_slice[ow_slot_idx] or live_slice[ow_ver_idx] != stock_slice[ow_ver_idx]:
        return False
    if live_slice[and_ver_idx] != stock_slice[and_ver_idx]:
        return False
    live_and = live_bcab["slots"][android_slot]
    stock_and = stock_bcab["slots"][android_slot]
    if live_and["priority"] != stock_and["priority"]:
        return False
    if not stock_and["successful"] and live_and["successful"]:
        return 0 <= live_and["tries_remaining"] <= 7
    return live_and["successful"] == stock_and["successful"] and (
        0 <= live_and["tries_remaining"] <= stock_and["tries_remaining"]
    )


def _bcab_brief(slice32: bytes) -> str:
    """Compact, non-PII BCAB summary (active suffix + per-slot prio/tries/succ) for refusal diagnostics."""
    if len(slice32) != 32:
        return f"<{len(slice32)} B, unparsable>"
    try:
        bc = parse_boot_control(b"\x00" * MISC_BC_OFFSET + slice32)
    except Exception as exc:
        return f"<unparsable: {type(exc).__name__}>"
    parts = [f"slot={bc.get('suffix') or '?'}"]
    for name in ("a", "b"):
        s = bc["slots"][name]
        parts.append(f"{name}:prio={s['priority']}/tries={s['tries_remaining']}/succ={int(bool(s['successful']))}")
    return " ".join(parts)


def _token(val: object) -> str:
    s = str(val)
    if any(ch in s for ch in ('\r', '\n', '"')):
        raise ValueError(f"Unsafe spd_dump token: {s!r}")
    return f'"{s}"'


_file_is_all_zero = file_is_all_zero


def _has_unsafe_link(path: Path) -> bool:
    return has_link_or_reparse_in_ancestry(path, check_fn=is_link_or_reparse)


def _hash_and_check_zero(path: Path) -> tuple[str, int, bool]:
    """Read artifact once, returning (sha256_hex, size_bytes, is_all_zero) while refusing links/reparse points."""
    if _has_unsafe_link(path):
        raise ValueError(f"Refusing symlink/junction/reparse artifact path: {path}")
    digest, total, all_zero = scan_file_digest_and_zero(path, compute_sha256=True, check_zero=True)
    return str(digest), total, all_zero


def _make_private_stage_dir(parent_dir: Path, prefix: str = ".stage-") -> Path:
    if _has_unsafe_link(parent_dir) or not parent_dir.is_dir():
        raise ValueError(f"Refusing unsafe or missing workspace staging parent: {parent_dir}")
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=parent_dir))
    if os.name != "nt":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _open_exclusive_nofollow_wb(path: Path) -> int:
    if is_link_or_reparse(path):
        raise ValueError(f"Refusing symlink/reparse path before open: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(os.fspath(path), flags, 0o600)
    if is_link_or_reparse(path):
        os.close(fd)
        raise ValueError(f"Refusing symlink/reparse path created during open: {path}")
    return fd


def _capture_exclusive_pre_overwrite_snapshot(run_dir: Path, part: str, full_live: bytes) -> dict[str, Any]:
    """Persist an exclusive, fsynced, readback-verified pre-overwrite recovery snapshot without overwriting prior ones."""
    if _has_unsafe_link(run_dir):
        raise ValueError(f"Refusing symlink/reparse flash-run directory: {run_dir}")
    snap_dir = run_dir / "pre_overwrite_snapshots"
    if _has_unsafe_link(snap_dir):
        raise ValueError(f"Refusing symlink/reparse pre_overwrite_snapshots directory: {snap_dir}")
    snap_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(snap_dir, 0o700)
        except OSError:
            pass
    if _has_unsafe_link(snap_dir):
        raise ValueError(f"Refusing symlink/reparse pre_overwrite_snapshots directory: {snap_dir}")

    live_snap_sha = sha256_bytes(full_live)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"{part}.{ts}.{secrets.token_hex(6)}.pre_overwrite"
    snap_file = snap_dir / f"{stem}.img"
    sha_file = snap_dir / f"{stem}.sha256"

    fd_img = _open_exclusive_nofollow_wb(snap_file)
    with os.fdopen(fd_img, "wb") as sfh:
        sfh.write(full_live)
        sfh.flush()
        os.fsync(sfh.fileno())
    if is_link_or_reparse(snap_file) or sha256_file(snap_file) != live_snap_sha:
        raise RuntimeError(f"Pre-overwrite {part} snapshot disk verification failed")

    fd_sha = _open_exclusive_nofollow_wb(sha_file)
    with os.fdopen(fd_sha, "wb") as xfh:
        xfh.write(f"{live_snap_sha} *{snap_file.name}\n".encode("utf-8"))
        xfh.flush()
        os.fsync(xfh.fileno())
    if is_link_or_reparse(sha_file):
        raise RuntimeError(f"Pre-overwrite {part} checksum file unsafe")

    return {
        "file": str(snap_file),
        "sha256_file": str(sha_file),
        "size_bytes": len(full_live),
        "sha256": live_snap_sha,
    }


def _acquire_workspace_locks(workspace_dirs: list[Path]) -> list["_WorkspaceLock"]:
    """Acquire shared per-workspace lock(s) before unlinking checkpoints or mutating workspace state."""
    unique_dirs: dict[str, Path] = {}
    for raw_dir in workspace_dirs:
        if _has_unsafe_link(raw_dir):
            raise ValueError(f"Refusing symlink/reparse workspace directory: {raw_dir}")
        key = os.path.normcase(os.path.abspath(os.fspath(raw_dir)))
        unique_dirs.setdefault(key, raw_dir)
    locks: list[_WorkspaceLock] = []
    try:
        for key in sorted(unique_dirs):
            ws_dir = unique_dirs[key]
            ws_dir.mkdir(parents=True, exist_ok=True)
            if _has_unsafe_link(ws_dir):
                raise ValueError(f"Refusing symlink/reparse workspace directory: {ws_dir}")
            locks.append(_WorkspaceLock(ws_dir / ".workspace.lock").acquire())
    except Exception:
        for lk in reversed(locks):
            lk.release()
        raise
    return locks


def _verify_android_init_boot_provenance(
    cand_bytes: bytes,
    stock_bytes: bytes,
    *,
    expected_model: str | None,
    label: str,
    plan: dict[str, Any] | None = None,
    android_slot: str = "a",
    openwrt_slot: str | None = None,
    env_dir: Path | None = None,
    backup_misc: bytes | None = None,
) -> None:
    """Prove Android Magisk init_boot was re-derived identically from backed-up stock + verified assets & runtime."""
    from build_images import _render_template
    from inspect_backup import inspect_init_boot

    if plan is None or env_dir is None:
        raise ValueError(f"{label} requires plan and verified magisk runtime directory for provenance validation")
    prof_id = str(plan.get("profile") or "")
    prof_cfg = PROFILES.get(prof_id)
    if not prof_cfg or not prof_cfg["android_root"]:
        raise ValueError(f"{label} invalid profile for Android provenance validation: {prof_id!r}")
    ow_slot = openwrt_slot or opposite_slot(android_slot)

    if len(cand_bytes) != len(stock_bytes) or not cand_bytes.startswith(b"ANDROID!"):
        raise ValueError(f"{label} header/size mismatches backed-up stock init_boot")
    if struct.unpack_from("<I", cand_bytes, 40)[0] != 4:
        raise ValueError(f"{label} expected boot header v4")
    k_sz, r_sz = struct.unpack_from("<II", cand_bytes, 8)
    r_off = 4096 + align_up(k_sz, 4096)
    if r_sz <= 0 or r_off + r_sz > len(cand_bytes):
        raise ValueError(f"{label} invalid ramdisk bounds")
    cand_ram = cand_bytes[r_off : r_off + r_sz]
    re_img, _ = repack_boot_v4_with_avb(stock_bytes, ramdisk=cand_ram)
    if cand_bytes != re_img:
        raise ValueError(f"{label} AVB/header does not derive from backed-up stock init_boot")

    ib_meta = inspect_init_boot(cand_bytes)
    if not ib_meta.get("already_magisk") or (expected_model and ib_meta.get("model") != expected_model):
        raise ValueError(f"{label} payload fails Magisk/model provenance validation")

    cand_dedup = {e["name"]: e for e in parse_newc_cpio(decompress_lz4_legacy(cand_ram))}
    st_k_sz, st_r_sz = struct.unpack_from("<II", stock_bytes, 8)
    st_r_off = 4096 + align_up(st_k_sz, 4096)
    stock_entries = parse_newc_cpio(decompress_lz4_legacy(stock_bytes[st_r_off : st_r_off + st_r_sz]))
    stock_dedup = {e["name"]: e for e in stock_entries}

    if ".backup/init.xz" in stock_dedup:
        stock_orig_init = lzma.decompress(stock_dedup[".backup/init.xz"]["data"])
    elif "init" in stock_dedup:
        stock_orig_init = stock_dedup["init"]["data"]
    else:
        raise ValueError(f"{label} stock init_boot missing init")

    if ".backup/init.xz" not in cand_dedup:
        raise ValueError(f"{label} missing .backup/init.xz")
    try:
        cand_orig_init = lzma.decompress(cand_dedup[".backup/init.xz"]["data"])
    except Exception as exc:
        raise ValueError(f"{label} corrupt .backup/init.xz") from exc
    if cand_orig_init != stock_orig_init:
        raise ValueError(f"{label} .backup/init.xz mismatches backed-up stock init")

    stock_sha1 = hashlib.sha1(stock_bytes).hexdigest()
    if ".backup/.magisk" in stock_dedup:
        st_mag_txt = stock_dedup[".backup/.magisk"]["data"].decode("utf-8", errors="replace")
        m_st = re.search(r"^SHA1=([0-9a-fA-F]{40})$", st_mag_txt, flags=re.M)
        if m_st:
            stock_sha1 = m_st.group(1).lower()
    if ".backup/.magisk" not in cand_dedup:
        raise ValueError(f"{label} missing .backup/.magisk")
    expected_cfg = (
        "KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nRECOVERYMODE=false\n"
        f"PREINITDEVICE=metadata\nSHA1={stock_sha1}\n"
    ).encode("utf-8")
    if cand_dedup[".backup/.magisk"]["data"] != expected_cfg:
        raise ValueError(f"{label} .backup/.magisk mismatches backed-up stock init_boot")

    if "system/etc/ramdisk/build.prop" in stock_dedup:
        if (
            "system/etc/ramdisk/build.prop" not in cand_dedup
            or cand_dedup["system/etc/ramdisk/build.prop"]["data"] != stock_dedup["system/etc/ramdisk/build.prop"]["data"]
        ):
            raise ValueError(f"{label} system/etc/ramdisk/build.prop mismatches backed-up stock init_boot")

    strip_names: set[str] = set()
    if ".backup/.rmlist" in stock_dedup:
        for raw_nm in stock_dedup[".backup/.rmlist"]["data"].split(b"\x00"):
            nm = raw_nm.decode("utf-8", errors="replace").strip("/")
            if nm:
                strip_names.add(nm)
    expected_stock_base: set[str] = set()
    for k, ent in stock_dedup.items():
        if (
            k == "init"
            or k in strip_names
            or k == ".backup"
            or k.startswith(".backup/")
            or k == "overlay.d"
            or k.startswith("overlay.d/")
        ):
            continue
        expected_stock_base.add(k)
        if k not in cand_dedup or cand_dedup[k]["data"] != ent["data"] or cand_dedup[k]["mode"] != ent["mode"]:
            raise ValueError(f"{label} base ramdisk entry {k!r} mismatches backed-up stock init_boot")

    # Verify Magisk executable /init and all compressed overlay binaries against verified magisk-env runtime.
    init_ent = cand_dedup.get("init")
    magiskinit_p = env_dir / "magiskinit"
    if not magiskinit_p.is_file() or init_ent is None or init_ent["mode"] != 0o100750 or init_ent["data"] != magiskinit_p.read_bytes():
        raise ValueError(f"{label} /init executable mismatches verified magiskinit binary")
    for ov_name, bin_name in (
        ("overlay.d/sbin/magisk.xz", "magisk"),
        ("overlay.d/sbin/init-ld.xz", "init-ld"),
        ("overlay.d/sbin/stub.xz", "stub.apk"),
    ):
        ov_ent = cand_dedup.get(ov_name)
        bin_p = env_dir / bin_name
        if not bin_p.is_file() or ov_ent is None or ov_ent["mode"] != 0o100644:
            raise ValueError(f"{label} missing verified Magisk binary entry {ov_name!r}")
        try:
            if lzma.decompress(ov_ent["data"]) != bin_p.read_bytes():
                raise ValueError(f"{label} {ov_name!r} mismatches verified Magisk runtime {bin_name!r}")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"{label} corrupt compressed entry {ov_name!r}") from exc

    mr = plan.get("magisk_runtime") if isinstance(plan.get("magisk_runtime"), dict) else {}
    stage = plan.get("android_a_stage") if isinstance(plan.get("android_a_stage"), dict) else {}
    usb_mode = str(stage.get("usb_mode") or mr.get("usb_mode") or prof_cfg["default_usb_mode"] or "charging,adb")
    enable_timer = bool(prof_cfg["openwrt"])
    rollback_tok = str(stage["rollback_token"] if "rollback_token" in stage else mr.get("rollback_token", ""))
    if enable_timer and not rollback_tok:
        raise ValueError(f"{label} missing dual-boot rollback_token in plan metadata")
    scripts_dir = ASSETS_DIR / "android-scripts"
    expected_scripts = {
        "overlay.d/f50pro-root.rc": (0o100644, _render_template(scripts_dir / "overlay-root.rc", {})),
        "overlay.d/sbin/f50pro-root-onboot.sh": (
            0o100755,
            _render_template(
                scripts_dir / "overlay-onboot.sh.tpl",
                {"__USB_MODE__": usb_mode, "__ANDROID_SLOT_SUFFIX__": f"_{android_slot}"},
            ),
        ),
        "overlay.d/sbin/f50pro-test-return-b.sh": (
            0o100755,
            _render_template(
                scripts_dir / "overlay-return-b.sh.tpl",
                {
                    "__ENABLE_RETURN_B_TIMER__": "1" if enable_timer else "0",
                    "__ROLLBACK_TOKEN__": rollback_tok,
                    "__ANDROID_SLOT_SUFFIX__": f"_{android_slot}",
                },
            ),
        ),
    }
    for s_name, (exp_mode, exp_data) in expected_scripts.items():
        s_ent = cand_dedup.get(s_name)
        if s_ent is None or s_ent["mode"] != exp_mode or s_ent["data"] != exp_data:
            raise ValueError(f"{label} overlay script {s_name!r} mismatches verified asset template")

    if cand_dedup.get("overlay.d", {}).get("mode") != 0o040750 or cand_dedup.get("overlay.d/sbin", {}).get("mode") != 0o040750:
        raise ValueError(f"{label} invalid overlay.d directory structure")

    adb_ent = cand_dedup.get("overlay.d/sbin/f50pro-adb-authorized-key.pub")
    if adb_ent is None or adb_ent["mode"] != 0o100644:
        raise ValueError(f"{label} missing ADB authorized key overlay entry")
    try:
        pub_line = adb_ent["data"].decode("utf-8", errors="strict").strip()
        if "\n" in pub_line or not pub_line:
            raise ValueError("multiline/empty ADB key")
        pub_decoded = base64.b64decode(pub_line.split()[0], validate=True)
        if len(pub_decoded) != 524 or struct.unpack_from("<I", pub_decoded, 0)[0] != 64:
            raise ValueError("invalid RSA-2048 ADB key structure")
    except Exception as exc:
        raise ValueError(f"{label} invalid overlay ADB key: {exc}") from exc
    exp_adb_sha = str(stage.get("adb_pubkey_sha256") or mr.get("adb_pubkey_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", exp_adb_sha):
        raise ValueError(f"{label} missing mandatory approved adb_pubkey_sha256 fingerprint in flash plan")
    if sha256_bytes(pub_decoded) != exp_adb_sha:
        raise ValueError(f"{label} overlay ADB public key mismatches approved plan fingerprint")

    if prof_cfg["openwrt"]:
        if not backup_misc or len(backup_misc) < MISC_BC_OFFSET + 32:
            raise ValueError(f"{label} missing backup misc to derive expected known-good BCAB")
        stock_mc = parse_boot_control(backup_misc)
        and_boot = bool(stock_mc["slots"][android_slot]["successful"] or stock_mc["slots"][android_slot]["tries_remaining"])
        t_base = (
            backup_misc[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
            if (stock_mc["suffix"] in (f"_{android_slot}", f"_{ow_slot}") and and_boot)
            else build_slot_bcab_block(android_slot, trial=False)
        )
        exp_known_bcab = build_trial_bcab(t_base, ow_slot, tries=6)
        kg_ent = cand_dedup.get("overlay.d/sbin/f50pro-known-good-b-bcab.bin")
        if kg_ent is None or kg_ent["mode"] != 0o100644 or kg_ent["data"] != exp_known_bcab:
            raise ValueError(f"{label} overlay known-good-{ow_slot} BCAB mismatches backup-derived block")
    elif "overlay.d/sbin/f50pro-known-good-b-bcab.bin" in cand_dedup:
        raise ValueError(f"{label} Profile 1 must not include known-good return BCAB")

    overlay_names = [
        "overlay.d",
        "overlay.d/f50pro-root.rc",
        "overlay.d/sbin",
        "overlay.d/sbin/f50pro-adb-authorized-key.pub",
        *(["overlay.d/sbin/f50pro-known-good-b-bcab.bin"] if prof_cfg["openwrt"] else []),
        "overlay.d/sbin/f50pro-root-onboot.sh",
        "overlay.d/sbin/f50pro-test-return-b.sh",
        "overlay.d/sbin/init-ld.xz",
        "overlay.d/sbin/magisk.xz",
        "overlay.d/sbin/stub.xz",
    ]
    exp_rmlist = b"\x00".join(nm.encode("utf-8") for nm in overlay_names) + b"\x00"
    if ".backup/.rmlist" not in cand_dedup or cand_dedup[".backup/.rmlist"]["data"] != exp_rmlist:
        raise ValueError(f"{label} .backup/.rmlist mismatches expected overlay entry list")
    expected_all = expected_stock_base | {"init", ".backup", ".backup/.magisk", ".backup/.rmlist", ".backup/init.xz"} | set(overlay_names)
    if set(cand_dedup.keys()) != expected_all:
        extra = sorted(set(cand_dedup.keys()) - expected_all)
        missing_k = sorted(expected_all - set(cand_dedup.keys()))
        raise ValueError(f"{label} unexpected ramdisk entry set (extra={extra}, missing={missing_k})")


def _redact_topology_val(key: str, val: object) -> str:
    if key == "serial":
        return f"sha256:{sha256_bytes(str(val).encode('utf-8'))[:12]}"
    return str(val)


class _WorkspaceLock:
    """Advisory non-blocking cross-process lock preventing concurrent workspace mutations."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fh: Any = None

    def acquire(self) -> "_WorkspaceLock":
        if _has_unsafe_link(self.lock_path.parent) or is_link_or_reparse(self.lock_path):
            raise ValueError(f"Refusing symlink/reparse point workspace lock: {self.lock_path}")
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        fh = os.fdopen(fd, "r+b")
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\x00")
                fh.flush()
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
                f"Workspace lock is already held by another flash/rollback process: {self.lock_path}"
            ) from exc
        self._fh = fh
        return self

    def release(self) -> None:
        fh = self._fh
        if fh is None:
            return
        self._fh = None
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
            fh.close()

    def __enter__(self) -> "_WorkspaceLock":
        return self.acquire()

    def __exit__(self, *_exc: object) -> None:
        self.release()


def validate_plan_safety(plan: dict[str, Any], *, heartbeat_fn: Callable[[], None] | None = None) -> None:
    """Enforce profile allowlists, backup-bound symmetric A/B slot roles, provenance, and artifact digests.

    ``heartbeat_fn`` (optional) is pulsed per operation and per hashed chunk so a held FDL2 session stays alive.
    """
    with heartbeat_scope(heartbeat_fn):
        _validate_plan_safety_impl(plan)


def _validate_plan_safety_impl(plan: dict[str, Any]) -> None:
    prof_id = plan["profile"]
    prof = PROFILES[prof_id]
    android_slot = str(plan.get("android_slot") or "a")
    openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
    allowlist = allowed_brom_ops_for_slots(prof_id, android_slot=android_slot, openwrt_slot=openwrt_slot)

    part_caps: dict[str, int] | None = None
    bdir = plan.get("backup_dir")
    bdir_p: Path | None = None
    hw: dict[str, Any] | None = None
    bsp_src_by_dst: dict[str, str] = {}
    expected_tos_sha: str | None = None
    expected_tos_len: int | None = None
    if bdir:
        bdir_p = Path(bdir)
        if _has_unsafe_link(bdir_p) or not bdir_p.is_dir():
            raise ValueError(f"Invalid or symlink/reparse backup_dir: {bdir_p}")
        xml_p = bdir_p / "partition_list.xml"
        if xml_p.is_file():
            part_caps = parse_partition_xml(xml_p)
        from build_images import derive_own_trustos_noavb
        from inspect_backup import inspect_backup_dir, inspect_init_boot, inspect_vendor_boot

        hw = inspect_backup_dir(bdir_p)
        hw_and_slot = str(hw["android_slot"])
        hw_ow_slot = str(hw["openwrt_slot"])
        if android_slot != hw_and_slot or openwrt_slot != hw_ow_slot:
            raise ValueError(
                f"Flash plan slot roles (android=_{android_slot}, openwrt=_{openwrt_slot}) mismatch verified backup "
                f"(android=_{hw_and_slot}, openwrt=_{hw_ow_slot})"
            )
        hw_misc_suffix = str(hw.get("active_slot_from_misc") or f"_{hw_and_slot}")
        if plan.get("expected_live_misc_suffix") is not None and str(plan["expected_live_misc_suffix"]) != hw_misc_suffix:
            raise ValueError(
                f"Flash plan expected_live_misc_suffix={plan['expected_live_misc_suffix']!r} mismatches backup misc ({hw_misc_suffix!r})"
            )
        hw_non_fresh = hw.get("non_fresh_state") or {}
        if hw_non_fresh.get("unexpected_opposite_slot_active"):
            raise ValueError(
                f"Backup misc selects opposite slot ({hw_misc_suffix}) without positive OpenWrt image evidence; refusing ambiguous slot state."
            )
        hw_ow_active = bool(hw_non_fresh.get("openwrt_active_in_misc"))
        if plan.get("non_fresh_detected") is not None and bool(
            (plan["non_fresh_detected"] or {}).get("openwrt_active_in_misc")
        ) != hw_ow_active:
            raise ValueError("Flash plan non_fresh_detected mismatches verified backup misc state")
        if not prof["openwrt"] and hw_ow_active:
            raise ValueError(
                f"Profile '{prof_id}' refuses OpenWrt-active backup state ({hw_misc_suffix})"
            )
        plan_id = plan.get("device_identity")
        if not plan_id or not isinstance(plan_id, dict):
            raise ValueError("Flash plan missing mandatory device_identity target binding")
        hw_id = hw.get("device_identity") or {}
        if plan_id.get("unit_identity_sha256") != hw_id.get("unit_identity_sha256"):
            raise ValueError("Flash plan device_identity.unit_identity_sha256 mismatches backup hardware facts")
        vb_key = f"vendor_boot_{hw_and_slot}_sha256"
        plan_vb = (plan_id.get("firmware_build") or {}).get(vb_key)
        hw_vb = (hw_id.get("firmware_build") or {}).get(vb_key)
        if not plan_vb or plan_vb != hw_vb:
            raise ValueError(f"Flash plan firmware_build.{vb_key} mismatches verified backup")

        if prof["openwrt"]:
            bsp_src_by_dst = {dst: src for src, dst in bsp_sync_pairs(android_slot, openwrt_slot)}
        tos_src_p = bdir_p / f"trustos_{android_slot}"
        tos_ow_p = bdir_p / f"trustos_{openwrt_slot}"
        sml_src_p = bdir_p / f"sml_{android_slot}"
        tos_ow_cap = (part_caps.get(f"trustos_{openwrt_slot}") if part_caps else 0) or (
            tos_ow_p.stat().st_size if tos_ow_p.is_file() else 0
        )
        tos_and_cap = (part_caps.get(f"trustos_{android_slot}") if part_caps else 0) or tos_src_p.stat().st_size
        if prof["openwrt"] and prof["android_root"]:
            tos_cap = min(tos_ow_cap, tos_and_cap)
        elif prof["android_root"]:
            tos_cap = tos_and_cap
        else:
            tos_cap = tos_ow_cap
        expected_tos_bytes = derive_own_trustos_noavb(
            sml_src_p.read_bytes(),
            tos_src_p.read_bytes(),
            int(hw["trustos_active"]["patch_code_offset"]),
            pad_to_size=tos_cap,
        )
        expected_tos_sha = sha256_bytes(expected_tos_bytes)
        expected_tos_len = len(expected_tos_bytes)

    ops = plan.get("operations")
    if not isinstance(ops, list) or not ops:
        raise ValueError("Flash plan contains no operations")

    seen_targets: set[tuple[str, str, int]] = set()
    ow_boot_ramdisk_bytes: bytes | None = None
    ow_vendor_boot_bytes: bytes | None = None
    for op in ops:
        pulse_heartbeat()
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
        if not fpath.is_file():
            raise ValueError(f"Missing or corrupted artifact for {part}: {fpath}")
        actual_sha, actual_sz, actual_all_zero = _hash_and_check_zero(fpath)
        if actual_sha != op["sha256"]:
            raise ValueError(f"Missing or corrupted artifact for {part}: {fpath}")
        declared_sz = int(op.get("size_bytes", actual_sz))
        if declared_sz <= 0 or actual_sz != declared_sz:
            raise ValueError(f"Size mismatch for {part}: file={actual_sz} declared={declared_sz}")
        if spec.get("exact_size") is not None and declared_sz != spec["exact_size"]:
            raise ValueError(f"Partition '{part}' requires exact length {spec['exact_size']} B, got {declared_sz}")
        if spec.get("must_be_all_zero"):
            if not actual_all_zero:
                raise ValueError(f"Partition '{part}' payload must contain only zero bytes")
            if part_caps is not None and (part_caps.get(part, 0) <= 0 or declared_sz != part_caps[part]):
                raise ValueError(
                    f"Zero-wipe artifact for '{part}' must match full GPT capacity ({part_caps.get(part)} B), got {declared_sz} B"
                )
            if bdir_p is not None:
                if part_caps is None or part_caps.get(part, 0) <= 0 or declared_sz != part_caps[part]:
                    raise ValueError(
                        f"Zero-wipe artifact for '{part}' requires positive GPT capacity in partition_list.xml"
                    )
                bak_zero = bdir_p / part
                if not bak_zero.is_file() or bak_zero.stat().st_size != declared_sz:
                    raise ValueError(f"Full preimage backup missing or truncated for zero-wipe partition '{part}'")
                if int(op.get("expected_before_size_bytes") or 0) != declared_sz:
                    raise ValueError(
                        f"Zero-wipe operation for '{part}' requires full-partition expected_before_size_bytes={declared_sz}"
                    )
                if op.get("expected_before_sha256") != sha256_file(bak_zero):
                    raise ValueError(
                        f"Zero-wipe operation expected_before_sha256 mismatches backup preimage for '{part}'"
                    )
        if part == "misc":
            artifact = fpath.read_bytes()
            boot_control = parse_boot_control(bytes(MISC_BC_OFFSET) + artifact)
            if not bdir_p:
                raise ValueError("OpenWrt trial boot requires backed-up boot control data")
            baseline = (bdir_p / "misc").read_bytes()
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
        if bdir_p is not None and hw is not None:
            if prof["openwrt"] and part in bsp_src_by_dst:
                src_f = bdir_p / bsp_src_by_dst[part]
                if not src_f.is_file() or actual_sz != src_f.stat().st_size or actual_sha != sha256_file(src_f):
                    raise ValueError(f"BSP sync payload for '{part}' does not match verified backup '{src_f.name}'")
            elif part in (f"trustos_{openwrt_slot}", f"trustos_{android_slot}"):
                if actual_sz != expected_tos_len or actual_sha != expected_tos_sha:
                    raise ValueError(f"TrustOS payload for '{part}' does not match stock backup-derived no-AVB image")
            elif part == f"vendor_boot_{openwrt_slot}":
                vb_raw = fpath.read_bytes()
                parse_avb_footer(vb_raw)
                vb_meta = inspect_vendor_boot(vb_raw)
                if (
                    vb_meta["header_version"] != 4
                    or vb_meta["dtb_sha256"] != hw["vendor_boot_active"]["dtb_sha256"]
                    or vb_meta["dtb_size"] != hw["vendor_boot_active"]["dtb_size"]
                    or not any("ums9632" in item for item in (vb_meta.get("bootconfig") or []))
                ):
                    raise ValueError(f"vendor_boot payload for '{part}' DTB/header mismatches verified backup")
                ow_vendor_boot_bytes = vb_raw
            elif part == f"boot_{openwrt_slot}":
                boot_raw = fpath.read_bytes()
                if len(boot_raw) < 4096 or boot_raw[:8] != b"ANDROID!":
                    raise ValueError(f"boot payload for '{part}' missing ANDROID! header")
                parse_avb_footer(boot_raw)
                k_sz, r_sz = struct.unpack_from("<II", boot_raw, 8)
                if k_sz <= 0 or r_sz <= 0:
                    raise ValueError(f"boot payload for '{part}' missing kernel or ramdisk")
                r_off = 4096 + align_up(k_sz, 4096)
                k_bytes = boot_raw[4096 : 4096 + k_sz]
                r_bytes = boot_raw[r_off : r_off + r_sz]
                re_boot, _ = repack_boot_v4_with_avb(
                    (bdir_p / f"boot_{android_slot}").read_bytes(),
                    kernel=k_bytes,
                    ramdisk=r_bytes,
                )
                re_boot_buf = bytearray(re_boot)
                re_boot_buf[44:1580] = b"loglevel=5\x00".ljust(1536, b"\x00")
                struct.pack_into("<I", re_boot_buf, 1580, 0)
                if boot_raw != bytes(re_boot_buf):
                    raise ValueError(f"boot payload for '{part}' AVB/header does not derive from backed-up stock boot_{android_slot}")
                ram_entries = {
                    e["name"]: e["data"] for e in parse_newc_cpio(decompress_lz4_legacy(r_bytes))
                }
                if not ram_entries.get("init"):
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required init")
                if "etc/mu300-android-slot" not in ram_entries:
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required etc/mu300-android-slot")
                if ram_entries["etc/mu300-android-slot"].decode("ascii", "replace").strip() != android_slot:
                    raise ValueError(f"OpenWrt ramdisk etc/mu300-android-slot does not match '{android_slot}'")
                rb_ent_name = f"etc/misc-bc-slot-{android_slot}.bin"
                if rb_ent_name not in ram_entries:
                    raise ValueError(f"OpenWrt ramdisk for '{part}' missing required {rb_ent_name}")
                rb_blk = parse_boot_control(b"\x00" * MISC_BC_OFFSET + ram_entries[rb_ent_name])
                rb_slot = rb_blk["slots"][android_slot]
                if rb_blk.get("suffix") != f"_{android_slot}" or not (rb_slot["successful"] or rb_slot["tries_remaining"]):
                    raise ValueError(f"OpenWrt ramdisk {rb_ent_name} has wrong or non-bootable slot suffix {rb_blk.get('suffix')!r}")
                if android_slot == "b":
                    if "etc/misc-bc-slot-a-trial.bin" not in ram_entries:
                        raise ValueError("OpenWrt ramdisk missing required etc/misc-bc-slot-a-trial.bin for slot _a")
                    tr_blk = parse_boot_control(b"\x00" * MISC_BC_OFFSET + ram_entries["etc/misc-bc-slot-a-trial.bin"])
                    if tr_blk.get("suffix") != "_a":
                        raise ValueError(f"OpenWrt ramdisk etc/misc-bc-slot-a-trial.bin has wrong suffix {tr_blk.get('suffix')!r}")
                ow_boot_ramdisk_bytes = r_bytes
            elif part == f"init_boot_{openwrt_slot}":
                ib_ow_raw = fpath.read_bytes()
                ib_meta = inspect_init_boot(ib_ow_raw)
                if ib_meta["entry_count"] != 0 or ib_meta["avb_size"] <= 0:
                    raise ValueError(f"OpenWrt '{part}' must carry an empty AVB-signed ramdisk")
                empty_ram = encode_lz4_legacy_stored(encode_newc_cpio([]))
                exp_ib_ow, _ = repack_boot_v4_with_avb((bdir_p / f"init_boot_{android_slot}").read_bytes(), ramdisk=empty_ram)
                exp_ib_buf = bytearray(exp_ib_ow)
                struct.pack_into("<I", exp_ib_buf, 1580, 0)
                if ib_ow_raw != bytes(exp_ib_buf):
                    raise ValueError(f"OpenWrt '{part}' AVB/header does not derive from backed-up stock init_boot_{android_slot}")
            elif part == f"init_boot_{android_slot}":
                from build_images import verify_magisk_runtime

                rt_manifest_p, _ = verify_magisk_runtime(plan)
                _verify_android_init_boot_provenance(
                    fpath.read_bytes(),
                    (bdir_p / f"init_boot_{android_slot}").read_bytes(),
                    expected_model=hw["init_boot_active"].get("model"),
                    label=f"Android '{part}'",
                    plan=plan,
                    android_slot=android_slot,
                    openwrt_slot=openwrt_slot,
                    env_dir=rt_manifest_p.parent,
                    backup_misc=(bdir_p / "misc").read_bytes() if (bdir_p / "misc").is_file() else None,
                )
            elif part == "fulldumpdb":
                if file_is_all_zero(fpath, max_scan_bytes=65536):
                    raise ValueError("fulldumpdb payload header cannot be all-zero")
        if part_caps is not None and part in part_caps and part_caps[part] > 0:
            if offset + declared_sz > part_caps[part]:
                raise ValueError(
                    f"Write for '{part}' ({offset}+{declared_sz} B) exceeds GPT capacity ({part_caps[part]} B)"
                )

    required_parts = {k for k, spec in allowlist.items() if not spec.get("optional")}
    if prof["openwrt"]:
        agdsp_ow = f"l_agdsp_{openwrt_slot}"
        opp_map = plan.get("slot_opposite_coprocessor_populated") or {}
        agdsp_bak = (bdir_p / agdsp_ow) if bdir_p else None
        agdsp_populated = bool(opp_map.get(agdsp_ow)) or bool(
            agdsp_bak is not None and agdsp_bak.is_file() and not file_is_all_zero(agdsp_bak)
        )
        if agdsp_populated:
            required_parts.add(agdsp_ow)
    missing = required_parts - {part for _, part, _ in seen_targets}
    if missing:
        raise ValueError(f"Missing required flash operations: {', '.join(sorted(missing))}")
    if prof["openwrt"] and bdir_p is not None and hw is not None and ow_vendor_boot_bytes is not None:
        if ow_boot_ramdisk_bytes is None:
            raise ValueError(f"vendor_boot_{openwrt_slot} requires corresponding boot_{openwrt_slot} ramdisk")
        exp_vb, _ = repack_vendor_boot_v4(
            (bdir_p / f"vendor_boot_{android_slot}").read_bytes(),
            F50PRO_VENDOR_BOOT_EXTRA_ARGS,
            expected_dtb_sha256=hw["vendor_boot_active"]["dtb_sha256"],
            ramdisk=ow_boot_ramdisk_bytes,
        )
        if ow_vendor_boot_bytes != exp_vb:
            raise ValueError(f"vendor_boot payload for 'vendor_boot_{openwrt_slot}' DTB/header mismatches verified backup")

    if bdir_p and not plan.get("device_identity"):
        raise ValueError("Flash plan missing mandatory device_identity target binding")
    if bdir_p and hw is not None and prof["openwrt"] and prof["android_root"]:
        stage = plan.get("android_a_stage")
        if not isinstance(stage, dict):
            raise ValueError("Profile 3 plan missing android_a_stage metadata")
        if stage.get("android_slot") != android_slot or stage.get("openwrt_slot") != openwrt_slot:
            raise ValueError("Profile 3 android_a_stage slot roles mismatch plan")
        tos_st = stage.get(f"trustos_{android_slot}") or {}
        tos_st_f = Path(str(tos_st.get("file") or ""))
        if not tos_st_f.is_file():
            raise ValueError(f"Missing Profile 3 staged trustos_{android_slot}: {tos_st_f}")
        st_tos_sha, st_tos_sz, _ = _hash_and_check_zero(tos_st_f)
        if st_tos_sha != expected_tos_sha or st_tos_sz != expected_tos_len or tos_st.get("sha256") != expected_tos_sha:
            raise ValueError(f"Profile 3 staged trustos_{android_slot} fails backup-derived provenance check")
        ib_st = stage.get(f"init_boot_{android_slot}") or {}
        ib_st_f = Path(str(ib_st.get("file") or ""))
        if not ib_st_f.is_file():
            raise ValueError(f"Missing Profile 3 staged init_boot_{android_slot}: {ib_st_f}")
        st_ib_sha, st_ib_sz, _ = _hash_and_check_zero(ib_st_f)
        if st_ib_sha != ib_st.get("sha256") or st_ib_sz != int(ib_st.get("size_bytes", -1)):
            raise ValueError(f"Profile 3 staged init_boot_{android_slot} digest/size mismatch")
        from build_images import verify_magisk_runtime

        rt_manifest_p3, _ = verify_magisk_runtime(plan)
        _verify_android_init_boot_provenance(
            ib_st_f.read_bytes(),
            (bdir_p / f"init_boot_{android_slot}").read_bytes(),
            expected_model=hw["init_boot_active"].get("model"),
            label=f"Profile 3 staged init_boot_{android_slot}",
            plan=plan,
            android_slot=android_slot,
            openwrt_slot=openwrt_slot,
            env_dir=rt_manifest_p3.parent,
            backup_misc=(bdir_p / "misc").read_bytes() if (bdir_p / "misc").is_file() else None,
        )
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
        webui_host: str = "auto",
        model_checked_before: bool = False,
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
            webui_host=webui_host,
            model_checked_before=model_checked_before,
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
                raise RuntimeError(
                    f"Target USB topology mismatch ({k}): "
                    f"plan={_redact_topology_val(k, pv)} vs live={_redact_topology_val(k, lv)}"
                )

    live_part_records: dict[str, dict[str, Any]] = {}
    for pname, spec in sorted(unit_specs.items()):
        sz = int(spec["size_bytes"])
        probe_name = f"_{pname}_id_probe.bin"
        raw = sess.read_part(pname, sz, probe_name)
        sess.safe_unlink(probe_name)
        digest, _ = hash_identity_partition_bytes(
            pname, raw, volatile_mask=spec.get("volatile_mask"), auto_detect=False
        )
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
    if not expected_vb_sha:
        raise RuntimeError(f"Flash plan missing mandatory firmware_build.{vb_part}_sha256 verification digest")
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
    wait_sec: int = 90,
    on_wait_brom: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Execute or dry-run a verified flash_plan.json with full readback verification and safe failure handling.

    All offline preflight (backup re-hash, plan safety, staging/disk checks) runs BEFORE any BROM listener starts.
    Without ``active_session``, ``on_wait_brom`` (optional, caller-side notification; nothing is printed here so
    kit.py stdout stays pure JSON) fires right before ``open_sprd4_session(wait_sec=wait_sec)`` arms spd_dump, so the
    handshake is followed immediately by ``before.xml``. With ``active_session``, the offline preflight pulses its
    throttled ``keepalive_ping`` so the held FDL2 session never idles into its ~15-20 s timeout.
    """
    if is_link_or_reparse(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
    plan_raw = plan_path.read_bytes()
    plan_sha256 = sha256_bytes(plan_raw)
    plan: Any = None
    parse_exc: Exception | None = None
    try:
        plan = json.loads(plan_raw.decode("utf-8"))
    except Exception as exc:
        parse_exc = exc

    if not execute:
        if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
            raise ValueError(
                f"Approved flash_plan.json SHA-256 mismatch inside execute_flash: {plan_sha256} != {expected_plan_sha256}"
            )
        if parse_exc is not None:
            raise parse_exc
        validate_plan_safety(plan)
        return {
            "dry_run": True,
            "device_mutated": False,
            "device_rebooted": False,
            "plan_sha256": plan_sha256,
            "profile": plan["profile"],
            "spd_mode": spd_mode,
            "operations": [
                {"op": o["op"], "partition": o["partition"], "size_bytes": o["size_bytes"]}
                for o in plan["operations"]
            ],
        }

    out_dir_raw = plan.get("out_dir") if isinstance(plan, dict) else None
    out_dir_p = Path(out_dir_raw) if out_dir_raw else None
    if _has_unsafe_link(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
    if out_dir_p is not None and _has_unsafe_link(out_dir_p):
        raise ValueError(f"Refusing symlink/reparse out_dir: {out_dir_p}")
    lock_roots = [plan_path.parent] + ([out_dir_p] if out_dir_p is not None else [])
    ws_locks = _acquire_workspace_locks(lock_roots)
    stage_dir: Path | None = None
    sess: Any = None
    session_closed = False
    try:
        # Invalidate any prior checkpoint ONLY AFTER acquiring the shared workspace lock.
        for fr_dir in (
            plan_path.parent / "flash-run",
            (out_dir_p / "flash-run") if out_dir_p is not None else None,
        ):
            if fr_dir is not None and not _has_unsafe_link(fr_dir):
                fr_res = fr_dir / "flash_result.json"
                if not is_link_or_reparse(fr_res):
                    fr_res.unlink(missing_ok=True)
        if expected_plan_sha256 and plan_sha256 != expected_plan_sha256:
            raise ValueError(
                f"Approved flash_plan.json SHA-256 mismatch inside execute_flash: {plan_sha256} != {expected_plan_sha256}"
            )
        if parse_exc is not None:
            raise parse_exc

        # Verify backup integrity BEFORE validate_plan_safety() parses partition_list.xml so malformed XML
        # always overwrites any stale checks_passed=true verification_report.json on disk (even on legacy plans
        # missing backup_sha256sums_sha256).
        backup_dir_raw = plan.get("backup_dir")
        if not backup_dir_raw:
            raise ValueError("Flash plan missing backup_dir")
        backup_dir = Path(backup_dir_raw)
        if _has_unsafe_link(backup_dir):
            raise ValueError(f"Refusing symlink/reparse backup_dir: {backup_dir}")
        sums_path = backup_dir / "SHA256SUMS.txt"
        expected_sums_sha = plan.get("backup_sha256sums_sha256")
        from brom_backup import verify_backup_dir

        # Held FDL2 session (single-session backup -> flash): keep it alive through the offline hashing.
        held_hb = session_heartbeat(active_session)
        bak_rep = verify_backup_dir(
            backup_dir,
            require_complete_table=True,
            require_existing_manifest=True,
            heartbeat_fn=held_hb,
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

        validate_plan_safety(plan, heartbeat_fn=held_hb)

        run_dir = Path(plan["out_dir"]) / "flash-run"
        if _has_unsafe_link(run_dir):
            raise ValueError(f"Refusing symlink/reparse flash-run directory: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)
        earlier_write = write_left_unresolved(run_dir / "flash_state.json")
        stage_dir = _make_private_stage_dir(run_dir, prefix=".stage-")
        fr_run_res = run_dir / "flash_result.json"
        if is_link_or_reparse(fr_run_res):
            raise ValueError(f"Refusing symlink/reparse flash_result.json: {fr_run_res}")
        fr_run_res.unlink(missing_ok=True)
        prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
        expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")

        # Preflight native staging paths & workspace disk capacity BEFORE opening BROM or mutating anything.
        for o in plan["operations"]:
            cand_p = stage_dir / f"{'0' * 16}_{o['partition']}.verified.img"
            cand_s = _token(str(cand_p)).strip('"')
            if any(ord(c) < 32 for c in cand_s):
                raise ValueError(f"Unsafe control characters in staging path: {cand_p}")
            if sys.platform == "win32":
                tail_s = cand_s[2:] if (len(cand_s) >= 2 and cand_s[1] == ":") else cand_s
                if any(ch in tail_s for ch in ('*', '?', '"', '<', '>', '|')):
                    raise ValueError(f"Illegal Windows characters in staging path: {cand_p}")
                try:
                    cand_s.encode("mbcs", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValueError(f"Staging path incompatible with Windows mbcs narrow C tools: {cand_p}") from exc
                if len(cand_s) > 240:
                    raise ValueError(f"Staging path exceeds safe native Windows tool length (240 chars): {cand_p}")
        max_stage_bytes = max((int(o["size_bytes"]) for o in plan["operations"]), default=0)
        snap_reserve = (
            int(expected_xml.get("fulldumpdb") or (backup_dir / "fulldumpdb").stat().st_size)
            if any(o.get("partition") == "fulldumpdb" for o in plan["operations"]) and (backup_dir / "fulldumpdb").is_file()
            else 0
        )
        required_free = max_stage_bytes + snap_reserve + (16 << 20)
        avail_free = shutil.disk_usage(stage_dir).free
        if avail_free < required_free:
            raise RuntimeError(
                f"Insufficient free disk space in workspace staging directory {stage_dir}: "
                f"need >= {required_free} B, available={avail_free} B"
            )

        sess = active_session
        reused_session = active_session is not None
        if sess is not None:
            if getattr(sess, "work_dir", None) != run_dir and hasattr(sess, "switch_dir"):
                sess.switch_dir(run_dir)
        else:
            spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)
            try:
                # Every offline precheck is done: arm spd_dump only now, so the FDL2 handshake is followed
                # immediately by before.xml / precheck_identity (zero idle gap after the user plugs in).
                if on_wait_brom is not None:
                    on_wait_brom()
                sess, _ = open_sprd4_session(
                    spd_dump,
                    run_dir,
                    wait_sec=wait_sec,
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
                    "device_mutated": earlier_write,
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

        prof_cfg = PROFILES[plan["profile"]]
        android_slot = str(plan.get("android_slot") or "a")
        openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
        allowlist = allowed_brom_ops_for_slots(plan["profile"], android_slot=android_slot, openwrt_slot=openwrt_slot)
        ow_init_boot_part = f"init_boot_{openwrt_slot}"

        w_ops = [o for o in plan["operations"] if o["op"] in ("w", "w_force")]
        w_ops.sort(key=lambda o: (o["partition"] == ow_init_boot_part, o["partition"] == "fulldumpdb"))
        wof_ops = [o for o in plan["operations"] if o["op"] == "wof"]
        ordered_ops = [*w_ops, *wof_ops]

        results: dict[str, Any] = {}
        verified_partitions: list[dict[str, Any]] = []
        completed_keys: set[tuple[str, str, int]] = set()
        pre_overwrite_snapshots: dict[str, dict[str, Any]] = {}
        pre_read_cache: dict[tuple[str, str, int], bytes] = {}
        reconciling_committed_bcab = False
        any_write_attempted = False
        failed_stage = "precheck_gpt"

        def _op_key(o: dict[str, Any]) -> tuple[str, str, int]:
            return (o["op"], o["partition"], int(o.get("offset", 0)))

        def _write_starts() -> None:
            """On disk before the first write: from here on "no record of a write" really means that none was sent."""
            nonlocal any_write_attempted
            if not any_write_attempted:
                write_json(
                    run_dir / "flash_state.json",
                    {
                        "status": "FLASH_WRITING",
                        "profile": plan["profile"],
                        "failed_stage": failed_stage,
                        "device_mutated": True,
                        "pending_operations": [
                            {"op": o["op"], "partition": o["partition"], "offset": o.get("offset", 0), "size_bytes": o["size_bytes"]}
                            for o in ordered_ops
                        ],
                    },
                )
            any_write_attempted = True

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
            if not prof_cfg["openwrt"] and live_bcab_pre.get("suffix") != f"_{android_slot}":
                raise RuntimeError(
                    f"Live misc+2048 active slot ({live_bcab_pre.get('suffix')!r}) indicates OpenWrt is active; "
                    f"Profile {plan['profile']} requires active Android slot '_{android_slot}'."
                )
            misc_wof = next(
                (o for o in wof_ops if o["partition"] == "misc" and int(o.get("offset", 0)) == MISC_BC_OFFSET),
                None,
            )
            live_slice = live_misc_pre[MISC_BC_OFFSET : MISC_BC_OFFSET + 32] if len(live_misc_pre) >= MISC_BC_OFFSET + 32 else b""
            if live_bcab_pre.get("suffix") != expected_misc_suffix:
                if misc_wof is not None and len(live_slice) == 32:
                    planned_trial = Path(misc_wof["file"]).read_bytes()
                    if live_slice == planned_trial or _is_expected_openwrt_bcab_drift(
                        live_slice, planned_trial, android_slot=android_slot, openwrt_slot=openwrt_slot
                    ):
                        reconciling_committed_bcab = True
                if not reconciling_committed_bcab:
                    raise RuntimeError(
                        f"Live misc+2048 active slot ({live_bcab_pre.get('suffix')!r}) differs from plan's "
                        f"expected slot ({expected_misc_suffix!r}); re-backup and rebuild plan before flashing."
                    )
            elif len(stock_misc_bytes) >= MISC_BC_OFFSET + 32:
                stock_slice = stock_misc_bytes[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
                planned_trial = Path(misc_wof["file"]).read_bytes() if misc_wof is not None else b""
                live_matches_planned = (
                    misc_wof is not None
                    and len(live_slice) == 32
                    and (
                        live_slice == planned_trial
                        or _is_expected_openwrt_bcab_drift(
                            live_slice, planned_trial, android_slot=android_slot, openwrt_slot=openwrt_slot
                        )
                    )
                )
                if is_ow_active_plan:
                    live_matches_stock_drift = _is_expected_openwrt_bcab_drift(
                        live_slice, stock_slice, android_slot=android_slot, openwrt_slot=openwrt_slot
                    )
                else:
                    # Active Android: bootctrl may finalize the slot / U-Boot may decrement tries after the backup reboot.
                    live_matches_stock_drift = _is_expected_android_bcab_drift(
                        live_slice, stock_slice, android_slot=android_slot, openwrt_slot=openwrt_slot
                    )
                if live_slice != stock_slice:
                    if not live_matches_stock_drift:
                        if is_ow_active_plan and live_matches_planned:
                            reconciling_committed_bcab = True
                        if not reconciling_committed_bcab and not allow_dirty_target:
                            raise RuntimeError(
                                "Live misc+2048 BCAB changed since backup was captured; refusing stale plan before any partition write. "
                                f"backup[{_bcab_brief(stock_slice)}] vs live[{_bcab_brief(live_slice)}]. "
                                "No partition was written; re-run the read-only backup into a NEW directory and rebuild the plan."
                            )
                # Disambiguate same-slot trial resets where booted BCAB overlaps stock or stock-drift tries (e.g., 2 -> 3 -> 2 or 2 -> 3 -> 1).
                if not reconciling_committed_bcab and is_ow_active_plan and live_matches_planned:
                    probe_ok = True
                    any_target_proven = False
                    all_exact_target = True
                    for op_probe in w_ops:
                        p_probe = op_probe["partition"]
                        sz_probe = int(op_probe["size_bytes"])
                        f_probe = Path(op_probe["file"])
                        failed_stage = f"precheck_reconcile_probe:{p_probe}"
                        raw_probe = sess.read_part(p_probe, sz_probe, f"{p_probe}_reconcile_probe.bin")
                        sess.safe_unlink(f"{p_probe}_reconcile_probe.bin")
                        pre_read_cache[_op_key(op_probe)] = raw_probe
                        probe_sha = sha256_bytes(raw_probe)
                        if probe_sha == op_probe["sha256"]:
                            if op_probe.get("expected_before_sha256") and probe_sha != op_probe["expected_before_sha256"]:
                                any_target_proven = True
                            continue
                        if p_probe == f"boot_{openwrt_slot}":
                            all_exact_target = False
                            target_boot_p = f_probe.read_bytes()
                            if _is_expected_openwrt_boot_log_drift(raw_probe, target_boot_p):
                                bak_boot_path = backup_dir / p_probe
                                if bak_boot_path.is_file():
                                    bak_boot_p = bak_boot_path.read_bytes()[: len(raw_probe)]
                                    if (
                                        raw_probe != bak_boot_p
                                        and bak_boot_p != target_boot_p
                                        and not _is_expected_openwrt_boot_log_drift(raw_probe, bak_boot_p)
                                        and not _is_expected_openwrt_boot_log_drift(bak_boot_p, target_boot_p)
                                    ):
                                        any_target_proven = True
                                continue
                        if p_probe == "fulldumpdb":
                            all_exact_target = False
                            with f_probe.open("rb") as tfh:
                                target_hdr_p = tfh.read(4096)
                            if _is_expected_openwrt_ext4_drift(raw_probe[:4096], target_hdr_p):
                                if (backup_dir / "fulldumpdb").is_file():
                                    with (backup_dir / "fulldumpdb").open("rb") as bfh:
                                        bak_hdr_p = bfh.read(4096)
                                    same_ext4_vol = (
                                        _has_ext4_magic(bak_hdr_p)
                                        and _has_ext4_magic(target_hdr_p)
                                        and bak_hdr_p[0x468:0x478] == target_hdr_p[0x468:0x478]
                                    )
                                    if (
                                        raw_probe[:4096] != bak_hdr_p
                                        and bak_hdr_p != target_hdr_p
                                        and not same_ext4_vol
                                        and not _is_expected_openwrt_ext4_drift(raw_probe[:4096], bak_hdr_p)
                                        and not _is_expected_openwrt_ext4_drift(bak_hdr_p, target_hdr_p)
                                    ):
                                        any_target_proven = True
                                continue
                        probe_ok = False
                        break
                    if probe_ok and (
                        any_target_proven
                        or (bool(w_ops) and all_exact_target and live_slice == planned_trial)
                    ):
                        reconciling_committed_bcab = True
                    else:
                        pre_read_cache.clear()

            # Live omitted-DSP precondition: if l_agdsp_<openwrt_slot> is omitted from w_ops, require known positive capacity & all-zero live bytes.
            if prof_cfg["openwrt"]:
                agdsp_ow = f"l_agdsp_{openwrt_slot}"
                if not any(o["partition"] == agdsp_ow for o in w_ops):
                    agdsp_cap = int(expected_xml.get(agdsp_ow) or 0)
                    if (agdsp_ow in expected_xml) or (agdsp_ow in before_tbl) or (backup_dir / agdsp_ow).is_file():
                        if agdsp_cap <= 0:
                            raise RuntimeError(
                                f"Cannot verify omitted DSP partition {agdsp_ow}: GPT capacity is missing or zero ({agdsp_cap}); "
                                "refusing to skip live zero check."
                            )
                        failed_stage = f"precheck_omitted_dsp:{agdsp_ow}"
                        live_agdsp = sess.read_part(agdsp_ow, agdsp_cap, f"{agdsp_ow}_precheck.bin")
                        sess.safe_unlink(f"{agdsp_ow}_precheck.bin")
                        if len(live_agdsp) != agdsp_cap or any(live_agdsp):
                            raise RuntimeError(
                                f"Live {agdsp_ow} is unexpectedly non-zero on device despite being omitted from flash plan; "
                                f"capture a fresh backup and rebuild plan so {agdsp_ow} is zero-wiped before switching slots."
                            )

            # Pre-check ALL planned must-be-all-zero DSP partitions BEFORE any partition write begins.
            for op in w_ops:
                part = op["partition"]
                if not allowlist[part].get("must_be_all_zero"):
                    continue
                sz = op["size_bytes"]
                failed_stage = f"precheck_dsp:{part}"
                live_dsp = sess.read_part(part, sz, f"{part}_dsp_pre.bin")
                sess.safe_unlink(f"{part}_dsp_pre.bin")
                live_dsp_sha = sha256_bytes(live_dsp)
                if live_dsp_sha == op["sha256"]:
                    continue
                if reconciling_committed_bcab:
                    raise RuntimeError(
                        f"Live misc+2048 already holds committed OpenWrt trial BCAB, but partition '{part}' "
                        f"({live_dsp_sha}) does not match target digest ({op['sha256']}); refusing partial flash while slot _{openwrt_slot} is active."
                    )
                bak_zero_p = backup_dir / part
                exp_before = op.get("expected_before_sha256")
                before_len = int(op.get("expected_before_size_bytes") or sz)
                if (
                    not exp_before
                    or before_len != sz
                    or len(live_dsp) != sz
                    or not bak_zero_p.is_file()
                    or bak_zero_p.stat().st_size != sz
                    or exp_before != sha256_file(bak_zero_p)
                ):
                    raise RuntimeError(
                        f"Zero-wipe baseline mismatch or incomplete preimage for {part}; rebuild plan from full verified backup."
                    )
                if live_dsp_sha != exp_before and not _is_interrupted_zero_wipe(live_dsp, bak_zero_p):
                    raise RuntimeError(
                        f"Live partition {part} differs from verified backup baseline before write "
                        f"(live={live_dsp_sha} != backup={exp_before}); take a fresh backup or pass allow_dirty_target=True."
                    )

            # Write full partitions first (fulldumpdb before init_boot_<openwrt_slot>, which uses w_force + guard)
            for op in w_ops:
                part = op["partition"]
                fpath = Path(op["file"])
                sz = op["size_bytes"]
                exp_sha = op["sha256"]
                is_must_zero = bool(allowlist[part].get("must_be_all_zero"))

                failed_stage = f"pre_read:{part}"
                opk = _op_key(op)
                if opk in pre_read_cache:
                    existing = pre_read_cache.pop(opk)
                else:
                    existing = sess.read_part(part, sz, f"{part}_pre.bin")
                    sess.safe_unlink(f"{part}_pre.bin")
                existing_sha = sha256_bytes(existing)
                if existing_sha == exp_sha:
                    rec = {"partition": part, "method": "already_verified", "size_bytes": sz, "sha256": exp_sha}
                    results[part] = {"method": "already_verified", "sha256": exp_sha}
                    verified_partitions.append(rec)
                    completed_keys.add(opk)
                    continue
                if reconciling_committed_bcab:
                    post_boot_drift_ok = False
                    drift_scope = ""
                    if part == f"boot_{openwrt_slot}":
                        post_boot_drift_ok = _is_expected_openwrt_boot_log_drift(existing, fpath.read_bytes())
                        drift_scope = "boot_log_bounded_window"
                    elif part == "fulldumpdb":
                        with fpath.open("rb") as tfh:
                            target_hdr = tfh.read(4096)
                        post_boot_drift_ok = _is_expected_openwrt_ext4_drift(existing[:4096], target_hdr)
                        drift_scope = "ext4_superblock_header"
                    if post_boot_drift_ok:
                        rec = {
                            "partition": part,
                            "method": "already_verified_post_boot_drift",
                            "size_bytes": sz,
                            "observed_sha256": existing_sha,
                            "expected_sha256": exp_sha,
                            "verified_scope": drift_scope,
                        }
                        results[part] = {
                            "method": "already_verified_post_boot_drift",
                            "observed_sha256": existing_sha,
                            "expected_sha256": exp_sha,
                            "verified_scope": drift_scope,
                        }
                        verified_partitions.append(rec)
                        completed_keys.add(opk)
                        continue
                    raise RuntimeError(
                        f"Live misc+2048 already holds committed OpenWrt trial BCAB, but partition '{part}' "
                        f"({existing_sha}) does not match target digest ({exp_sha}); refusing partial flash while slot _{openwrt_slot} is active."
                    )
                exp_before = op.get("expected_before_sha256")
                before_len = int(op.get("expected_before_size_bytes") or sz)
                live_before_sha = sha256_bytes(existing[:before_len]) if before_len < len(existing) else existing_sha
                need_fulldump_snapshot = False
                resumed_zero_wipe = False
                if not allow_dirty_target or is_must_zero:
                    if not exp_before:
                        raise RuntimeError(
                            f"Flash plan missing expected_before_sha256 baseline for {part}; "
                            "rebuild from a complete backup."
                        )
                    if is_must_zero:
                        bak_zero_p = backup_dir / part
                        if (
                            before_len != sz
                            or len(existing) != sz
                            or not bak_zero_p.is_file()
                            or bak_zero_p.stat().st_size != sz
                            or exp_before != sha256_file(bak_zero_p)
                        ):
                            raise RuntimeError(
                                f"Zero-wipe baseline mismatch or incomplete preimage for {part}; rebuild plan from full verified backup."
                            )
                    if is_must_zero and live_before_sha != exp_before:
                        # A prior attempt died mid-zeroing (FDL2 'w' stall): zero prefix + untouched backup suffix.
                        resumed_zero_wipe = _is_interrupted_zero_wipe(existing, backup_dir / part)
                    if live_before_sha != exp_before and not resumed_zero_wipe:
                        # Active OpenWrt mounts fulldumpdb RW as '/' between backup and flash, updating ext4 superblock/journal,
                        # and early-recorder writes bounded boot diagnostics into boot_<openwrt_slot>+0x3000000 tail.
                        rw_ext4_expected = False
                        if part == "fulldumpdb" and is_ow_active_plan and (backup_dir / "fulldumpdb").is_file():
                            with (backup_dir / "fulldumpdb").open("rb") as bfh:
                                bak_hdr = bfh.read(4096)
                            rw_ext4_expected = _is_expected_openwrt_ext4_drift(existing[:4096], bak_hdr)
                            need_fulldump_snapshot = rw_ext4_expected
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
                elif part == "fulldumpdb" and (not exp_before or live_before_sha != exp_before):
                    need_fulldump_snapshot = bool(
                        (backup_dir / "fulldumpdb").is_file()
                        and (is_ow_active_plan or _has_ext4_magic(existing[:4096]) or any(existing))
                    )
                elif (not exp_before or live_before_sha != exp_before) and any(existing):
                    failed_stage = f"snapshot_pre_overwrite:{part}"
                    pre_overwrite_snapshots[part] = _capture_exclusive_pre_overwrite_snapshot(
                        run_dir, part, existing
                    )

                if need_fulldump_snapshot:
                    failed_stage = "snapshot_pre_overwrite:fulldumpdb"
                    full_cap = int(expected_xml.get("fulldumpdb") or (backup_dir / "fulldumpdb").stat().st_size)
                    full_live = (
                        existing
                        if len(existing) == full_cap
                        else sess.read_part("fulldumpdb", full_cap, "fulldumpdb_pre_snapshot.bin")
                    )
                    if len(existing) != full_cap:
                        sess.safe_unlink("fulldumpdb_pre_snapshot.bin")
                    pre_overwrite_snapshots["fulldumpdb"] = _capture_exclusive_pre_overwrite_snapshot(
                        run_dir, "fulldumpdb", full_live
                    )

                failed_stage = f"stage_verified:{part}"
                if is_link_or_reparse(fpath):
                    raise ValueError(f"Refusing symlink/reparse artifact during staging: {fpath}")
                raw_img = fpath.read_bytes()
                if len(raw_img) != sz or sha256_bytes(raw_img) != exp_sha:
                    raise RuntimeError(f"Artifact changed before staging on {part}: expected {exp_sha}")
                if is_must_zero and any(raw_img):
                    raise RuntimeError(f"Zero-wipe artifact for {part} contains non-zero byte at staging")

                if not any(raw_img):
                    if op["op"] != "w":
                        raise RuntimeError(f"Refusing {op['op']} of an all-zero image to {part}")
                    # FDL2 stalls (LIBUSB_ERROR_PIPE -> NO_DEVICE) on the last packet of an all-zero 'w' to signed /
                    # coprocessor partitions: every all-zero target is zeroed with fenced 'e' + full zero readback.
                    failed_stage = f"write:{part}"
                    _write_starts()
                    erase_partition_fenced(sess, part)
                    failed_stage = f"readback:{part}"
                    rb_sha, rb_zero = read_partition_digest(sess, part, sz, "erase_rb", tmp_dir=run_dir)
                    if not rb_zero or rb_sha != exp_sha:
                        raise RuntimeError(f"Readback SHA mismatch on {part} after erase: {rb_sha} != {exp_sha}")
                    exec_method = "e"
                else:
                    staged_img = stage_dir / f"{secrets.token_hex(8)}_{part}.verified.img"
                    try:
                        staged_img.write_bytes(raw_img)
                        if os.name != "nt":
                            try:
                                os.chmod(staged_img, 0o600)
                            except OSError:
                                pass

                        failed_stage = f"write:{part}"
                        _write_starts()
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
                    finally:
                        # An aborted spd_dump can still hold the staged image ([WinError 32]); never let cleanup
                        # replace the real failure. Leftovers are removed with stage_dir at the end.
                        unlink_retrying(staged_img)
                    exec_method = str(op["op"])

                rec = {"partition": part, "method": exec_method, "size_bytes": sz, "readback_sha256": rb_sha}
                results[part] = {"method": exec_method, "size_bytes": sz, "readback_sha256": rb_sha}
                if resumed_zero_wipe:
                    rec["observed_preimage"] = results[part]["observed_preimage"] = "interrupted_zero_wipe"
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))

            # Offset writes (e.g. misc+2048 BCAB trial block) written LAST after all partitions verify
            for op in wof_ops:
                part = op["partition"]
                offset = op["offset"]
                sz = op["size_bytes"]
                exp_wof_sha = op["sha256"]
                wof_file = Path(op["file"])
                if is_link_or_reparse(wof_file):
                    raise ValueError(f"Refusing symlink/reparse offset artifact: {wof_file}")
                data = wof_file.read_bytes()
                data_sha = sha256_bytes(data)
                if len(data) != sz or data_sha != exp_wof_sha:
                    raise RuntimeError(
                        f"Offset write artifact changed after plan validation on {part}+{offset}: "
                        f"len={len(data)}/{sz}, sha={data_sha} != {exp_wof_sha}"
                    )
                failed_stage = f"offset_pre_read:{part}+{offset}"
                before_full = sess.read_part(part, (backup_dir / part).stat().st_size, f"{part}_before.bin")
                sess.safe_unlink(f"{part}_before.bin")
                live_bcab_wof = parse_boot_control(before_full) if part == "misc" else {}
                live_slice_bytes = before_full[offset : offset + sz]
                live_slice_sha = sha256_bytes(live_slice_bytes)
                reconciled_drift = (
                    reconciling_committed_bcab
                    and part == "misc"
                    and offset == MISC_BC_OFFSET
                    and _is_expected_openwrt_bcab_drift(
                        live_slice_bytes, data, android_slot=android_slot, openwrt_slot=openwrt_slot
                    )
                )
                if live_slice_sha == exp_wof_sha or reconciled_drift:
                    rec = {"partition": f"{part}+{offset}", "method": "already_verified", "size_bytes": sz, "sha256": live_slice_sha}
                    results[f"{part}+{offset}"] = {"method": "already_verified", "sha256": live_slice_sha}
                    verified_partitions.append(rec)
                    completed_keys.add(_op_key(op))
                    continue
                exp_before_slice = op.get("expected_before_sha256")
                wof_preimage_override = False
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
                                live_slice_bytes,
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
                elif part == "misc" and offset == MISC_BC_OFFSET:
                    slots_wof = live_bcab_wof.get("slots") or {}
                    and_wof = slots_wof.get(android_slot) or {}
                    if live_bcab_wof.get("suffix") not in (f"_{android_slot}", f"_{openwrt_slot}") or not (
                        and_wof.get("successful") or and_wof.get("tries_remaining")
                    ):
                        raise RuntimeError(
                            f"Unsafe live misc+2048 BCAB under allow_dirty_target=True "
                            f"(suffix={live_bcab_wof.get('suffix')!r}, missing bootable Android fallback _{android_slot})"
                        )
                    if not exp_before_slice or live_slice_sha != exp_before_slice:
                        wof_preimage_override = True
                        pre_overwrite_snapshots["misc"] = _capture_exclusive_pre_overwrite_snapshot(
                            run_dir, "misc", before_full
                        )
                staged_wof = stage_dir / f"{secrets.token_hex(8)}_{part}_{offset}_verified.bin"
                try:
                    staged_wof.write_bytes(data)
                    if os.name != "nt":
                        try:
                            os.chmod(staged_wof, 0o600)
                        except OSError:
                            pass
                    failed_stage = f"offset_write:{part}+{offset}"
                    _write_starts()
                    sess.cmd(["wof", part, offset, str(staged_wof)], "w_mem_to_part_offset: wrote to", timeout=60)
                    failed_stage = f"offset_readback:{part}+{offset}"
                    after_full = sess.read_part(part, len(before_full), f"{part}_after.bin")
                    sess.safe_unlink(f"{part}_after.bin")
                    after_slice_sha = sha256_bytes(after_full[offset : offset + sz])
                    if after_slice_sha != exp_wof_sha or after_full != before_full[:offset] + data + before_full[offset + sz :]:
                        raise RuntimeError(f"Offset write safety check failed on {part}+{offset}")
                finally:
                    unlink_retrying(staged_wof)
                rec = {
                    "partition": f"{part}+{offset}",
                    "method": "wof",
                    "size_bytes": sz,
                    "sha256": exp_wof_sha,
                    "observed_preimage_sha256": live_slice_sha,
                }
                res_wof: dict[str, Any] = {"method": "wof", "sha256": exp_wof_sha, "observed_preimage_sha256": live_slice_sha}
                if wof_preimage_override:
                    rec["preimage_override"] = True
                    res_wof["preimage_override"] = True
                results[f"{part}+{offset}"] = res_wof
                verified_partitions.append(rec)
                completed_keys.add(_op_key(op))

            # Explicit success path: all writes and readbacks verified before attempting session reset/close.
            failed_stage = "completed"
        except Exception as exc:
            diag = _probe_failure_diag(sess, exc)
            session_closed = True
            safe_abort_reboot = bool(
                not any_write_attempted
                and diag.get("responsive") is True
                and diag.get("transport_lost") is False
            )
            close_err: str | None = None
            try:
                sess.close(reboot=safe_abort_reboot)
            except Exception as close_exc:
                close_err = str(close_exc)
                diag["close_error"] = close_err
            if safe_abort_reboot:
                raw_rst = getattr(sess, "_reset_written", None)
                abort_reset_sent = raw_rst if isinstance(raw_rst, bool) else (close_err is None)
                diag["note"] = (
                    "Zero flash writes attempted; sent FDL2 reset to return device cleanly to its untouched OS."
                    if abort_reset_sent
                    else "Zero flash writes attempted, but FDL2 reset was not confirmed; power-cycle USB before retrying."
                )
            else:
                abort_reset_sent = False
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
                "device_mutated": bool(any_write_attempted or earlier_write),
                "safe_abort_reboot": bool(safe_abort_reboot),
                "reset_sent": bool(abort_reset_sent),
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

        # Persist BOTH flash_state.json and flash_result.json BEFORE attempting session close/reboot,
        # then update both with final reset_sent & close_warning so interrupted post-reset shutdown never loses --resume state.
        summary: dict[str, Any] = {
            "status": "FLASH_AND_READBACK_VERIFIED",
            "profile": plan["profile"],
            "plan_sha256": plan_sha256,
            "backup_sha256sums_sha256": expected_sums_sha,
            "reused_brom_session": reused_session,
            "reconciled_committed_bcab": reconciling_committed_bcab,
            "device_identity_verified": identity_check,
            "reset_sent": False,
            "reset_stage": "pending_reset",
            "slot_switched": bool(wof_ops),
            "auto_rollback_attempted": False,
            "verified_partitions": verified_partitions,
            "pre_overwrite_snapshots": pre_overwrite_snapshots,
            "pending_operations": [],
            "results": results,
            "log_path": str(run_dir / ("spd_dump_session.log" if reused_session else "spd_dump_flash.log")),
        }
        write_json(run_dir / "flash_state.json", summary)
        write_json(run_dir / "flash_result.json", summary)

        def _persist_reset_sent() -> None:
            summary["reset_sent"] = True
            summary["reset_stage"] = "sent"
            write_json(run_dir / "flash_state.json", summary)
            write_json(run_dir / "flash_result.json", summary)

        try:
            sess.on_reset_written = _persist_reset_sent
        except Exception:
            pass

        close_warning: str | None = None
        session_closed = True
        try:
            sess.close(reboot=True)
        except Exception as close_exc:
            close_warning = str(close_exc)
        raw_reset_flag = getattr(sess, "_reset_written", None)
        summary["reset_sent"] = raw_reset_flag if isinstance(raw_reset_flag, bool) else (close_warning is None)
        summary["reset_stage"] = "sent" if summary["reset_sent"] else "failed"
        if close_warning is not None:
            summary["close_warning"] = close_warning
        write_json(run_dir / "flash_state.json", summary)
        write_json(run_dir / "flash_result.json", summary)
        return summary
    finally:
        if sess is not None and not session_closed:
            try:
                sess.close(reboot=False)
            except Exception:
                pass
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)
        for lk in reversed(ws_locks):
            lk.release()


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
    if _has_unsafe_link(plan_path):
        raise ValueError(f"Refusing symlink/reparse flash_plan.json: {plan_path}")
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
    if _has_unsafe_link(backup_dir) or _has_unsafe_link(out_dir):
        raise ValueError("Refusing symlink/reparse backup_dir or out_dir during rollback")
    if _has_unsafe_link(plan_path.parent):
        raise ValueError(f"Refusing symlink/reparse plan directory: {plan_path.parent}")
    refuse_interrupted_android_stage(out_dir)
    ws_locks = _acquire_workspace_locks([plan_path.parent, out_dir]) if execute else []
    rb_stage_dir: Path | None = None
    sess: Any = None
    rb_session_closed = False
    try:
        sums_path = backup_dir / "SHA256SUMS.txt"
        expected_sums_sha = plan.get("backup_sha256sums_sha256")
        if not expected_sums_sha:
            raise ValueError("Flash plan missing backup_sha256sums_sha256; cannot authorize controlled rollback.")

        from brom_backup import _parse_sha256sums, verify_backup_dir
        from inspect_backup import inspect_backup_dir

        rb_held_hb = session_heartbeat(active_session)
        bak_rep = verify_backup_dir(
            backup_dir, require_complete_table=True, require_existing_manifest=True, heartbeat_fn=rb_held_hb
        )
        cov = bak_rep.get("backup_coverage") or {}
        if not cov.get("flashed_targets_and_boot_slots_covered", False):
            raise ValueError(f"Backup missing required boot/target partition coverage before rollback: {cov}")
        with heartbeat_scope(rb_held_hb):
            hw_rb = inspect_backup_dir(backup_dir)
        android_slot = str(plan.get("android_slot") or "a")
        openwrt_slot = str(plan.get("openwrt_slot") or opposite_slot(android_slot))
        if android_slot != hw_rb["android_slot"] or openwrt_slot != hw_rb["openwrt_slot"]:
            raise ValueError(
                f"Rollback plan slot roles (android=_{android_slot}, openwrt=_{openwrt_slot}) mismatch verified backup "
                f"(android=_{hw_rb['android_slot']}, openwrt=_{hw_rb['openwrt_slot']})"
            )
        plan_identity = plan.get("device_identity") or plan.get("target_identity") or {}
        plan_uid = plan_identity.get("unit_identity_sha256")
        hw_uid = (hw_rb.get("device_identity") or {}).get("unit_identity_sha256")
        live_plan = plan
        if plan_uid and hw_uid:
            if plan_uid != hw_uid and not plan_identity_matches_backup(plan_identity, backup_dir):
                raise ValueError("Rollback plan device identity mismatches verified backup")
            # A plan made before v1.2.10 hashed ztecfg whole; its own device no longer matches that digest once
            # Android has updated a runtime slot, so compare the device with the backup's identity as computed today.
            # Also when both digests agree: slots still empty in the backup hash the same with and without the mask.
            live_plan = {**plan, "device_identity": hw_rb["device_identity"]}
        if execute and (not plan_uid or not hw_uid):
            raise ValueError("Refusing rollback execute without verified plan and backup device identities")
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
        verified_sums = _parse_sha256sums(sums_path)

        rollback_bin = (
            Path(plan["rollback_file"])
            if plan.get("rollback_file")
            else (out_dir / "stage3" / f"misc_rollback_{android_slot}.bin")
        )
        if not rollback_bin.is_file() or is_link_or_reparse(rollback_bin):
            raise FileNotFoundError(f"Missing or unsafe verified rollback block: {rollback_bin}")
        rb_data = rollback_bin.read_bytes()
        if len(rb_data) != 32:
            raise ValueError(f"Invalid rollback block length: {len(rb_data)} != 32")

        stock_misc = (backup_dir / "misc").read_bytes()
        exp_misc_sha = verified_sums.get("misc")
        if not exp_misc_sha or sha256_bytes(stock_misc) != exp_misc_sha:
            raise ValueError("Backup misc SHA-256 changed after SHA256SUMS.txt verification (TOCTOU guard)")
        if len(stock_misc) < 2080:
            raise ValueError(f"Backup misc partition too small: {len(stock_misc)} B")
        parse_boot_control(stock_misc)
        stock_bcab = stock_misc[2048:2080]
        expected_rb = derive_expected_rollback_bcab(stock_bcab, android_slot)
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
                "unit_identity_sha256": plan_uid,
                "backup_unit_identity_sha256": hw_uid,
                "target_partition": "misc",
                "offset": 2048,
                "size_bytes": 32,
                "rollback_sha256": rb_sha,
                "target_slot": target_suffix,
            }

        run_dir = out_dir / "rollback-run"
        if _has_unsafe_link(run_dir):
            raise ValueError(f"Refusing symlink/reparse rollback-run directory: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)
        earlier_write = write_left_unresolved(run_dir / "rollback_state.json")
        write_json(
            run_dir / "rollback_state.json",
            {
                "status": "ROLLBACK_STARTED",
                "device_mutated": earlier_write,
                "write_recorded_first": True,
                "target_slot": target_suffix,
            },
        )
        rb_stage_dir = _make_private_stage_dir(run_dir, prefix=".rbstage-")
        expected_xml = parse_partition_xml(backup_dir / "partition_list.xml")

        sess = active_session
        rb_snapshots: dict[str, dict[str, Any]] = {}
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

        any_write_attempted = False
        failed_stage = "precheck_gpt"
        try:
            before_tbl = sess.table("before.xml")
            if dict(before_tbl) != expected_xml:
                raise RuntimeError("Live GPT partition table differs from verified backup; aborting rollback.")

            failed_stage = "precheck_identity"
            identity_check = _verify_live_target_identity(
                sess,
                live_plan,
                confirm_weak_identity=confirm_weak_identity,
            )

            failed_stage = "pre_read:misc"
            before_full = sess.read_part("misc", len(stock_misc), "misc_before.bin")
            live_bcab = parse_boot_control(before_full)
            live_slice = before_full[2048:2080]
            live_misc_state = "unexpected"
            if live_slice == rb_data:
                method = f"already_slot_{android_slot}"
                live_misc_state = "android_rollback_block"
            else:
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
                # Device left in the Android hardware-trial block (Android successful=0, tries 0..3; OpenWrt 0xFE),
                # e.g. after U-Boot fell back to OpenWrt or when BROM is entered via test-point jumper mid-trial.
                compatible_android_trial = live_slice in android_trial_fallback_bcab_variants(android_slot, openwrt_slot)
                if compatible_openwrt_slot:
                    live_misc_state = "openwrt_active"
                elif compatible_android_trial:
                    live_misc_state = "android_trial_with_openwrt_fallback"
                if not allow_unexpected_misc and not (compatible_openwrt_slot or compatible_android_trial):
                    raise RuntimeError(
                        f"Unexpected live misc+2048 BCAB state before rollback (suffix={live_bcab.get('suffix')!r}, "
                        f"expected={openwrt_suffix!r} or Android {target_suffix!r} trial with OpenWrt fallback, "
                        f"sha256={sha256_bytes(live_slice)[:16]}...); refusing to overwrite "
                        "unexpected boot control without explicit --allow-unexpected-misc."
                    )
                if not (compatible_openwrt_slot or compatible_android_trial):
                    rb_snapshots["misc"] = _capture_exclusive_pre_overwrite_snapshot(run_dir, "misc", before_full)
                staged = rb_stage_dir / f"{secrets.token_hex(8)}_misc_2048_rollback.bin"
                try:
                    staged.write_bytes(rb_data)
                    if os.name != "nt":
                        try:
                            os.chmod(staged, 0o600)
                        except OSError:
                            pass
                    failed_stage = "offset_write:misc+2048"
                    any_write_attempted = True
                    # On disk before the write: a power cut here must not read as "nothing was written".
                    write_json(
                        run_dir / "rollback_state.json",
                        {
                            "status": "ROLLBACK_WRITING",
                            "failed_stage": failed_stage,
                            "device_mutated": True,
                            "pending_partitions": ["misc+2048"],
                            "target_slot": target_suffix,
                        },
                    )
                    sess.cmd(["wof", "misc", 2048, str(staged)], "w_mem_to_part_offset: wrote to", timeout=60)
                    failed_stage = "offset_readback:misc+2048"
                    after_full = sess.read_part("misc", len(before_full), "misc_after.bin")
                    sess.safe_unlink("misc_after.bin")
                    if after_full != before_full[:2048] + rb_data + before_full[2080:]:
                        raise RuntimeError("Rollback readback safety check failed on misc+2048; aborting without reboot.")
                finally:
                    unlink_retrying(staged)
                method = "wof_verified"
            failed_stage = "completed"
        except Exception as exc:
            diag = _probe_failure_diag(sess, exc)
            rb_session_closed = True
            safe_abort_reboot = bool(
                not any_write_attempted
                and diag.get("responsive") is True
                and diag.get("transport_lost") is False
            )
            close_err: str | None = None
            try:
                sess.close(reboot=safe_abort_reboot)
            except Exception as close_exc:
                close_err = str(close_exc)
                diag["close_error"] = close_err
            if safe_abort_reboot:
                raw_rst = getattr(sess, "_reset_written", None)
                abort_reset_sent = raw_rst if isinstance(raw_rst, bool) else (close_err is None)
                diag["note"] = (
                    "Zero flash writes attempted; sent FDL2 reset to return device cleanly to its untouched OS."
                    if abort_reset_sent
                    else "Zero flash writes attempted, but FDL2 reset was not confirmed; power-cycle USB before retrying."
                )
            else:
                abort_reset_sent = False
            fail_state = {
                "status": "ROLLBACK_FAILED",
                "failed_stage": failed_stage,
                "error": str(exc),
                "device_mutated": bool(any_write_attempted or earlier_write),
                "safe_abort_reboot": bool(safe_abort_reboot),
                "reset_sent": bool(abort_reset_sent),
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
            "live_misc_state": live_misc_state,
            "device_identity_verified": identity_check,
            "pre_overwrite_snapshots": rb_snapshots,
            "reset_sent": False,
            "reset_stage": "pending_reset",
        }
        write_json(run_dir / "rollback_state.json", summary)

        def _persist_rb_reset_sent() -> None:
            summary["reset_sent"] = True
            summary["reset_stage"] = "sent"
            write_json(run_dir / "rollback_state.json", summary)

        try:
            sess.on_reset_written = _persist_rb_reset_sent
        except Exception:
            pass

        close_warning: str | None = None
        rb_session_closed = True
        try:
            sess.close(reboot=True)
        except Exception as close_exc:
            close_warning = str(close_exc)
        raw_reset = getattr(sess, "_reset_written", None)
        summary["reset_sent"] = raw_reset if isinstance(raw_reset, bool) else (close_warning is None)
        summary["reset_stage"] = "sent" if summary["reset_sent"] else "failed"
        if close_warning is not None:
            summary["close_warning"] = close_warning
        if not summary["reset_sent"]:
            summary["status"] = "ROLLBACK_WRITTEN_RESET_UNCONFIRMED"
            write_json(run_dir / "rollback_failure_report.json", summary)
        write_json(run_dir / "rollback_state.json", summary)
        return summary
    finally:
        if sess is not None and not rb_session_closed:
            try:
                sess.close(reboot=False)
            except Exception:
                pass
        if rb_stage_dir is not None:
            shutil.rmtree(rb_stage_dir, ignore_errors=True)
        for lk in reversed(ws_locks):
            lk.release()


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
    parser.add_argument("--expected-plan-sha256", help="Require flash_plan.json SHA-256 to match an approved dry-run digest")
    parser.add_argument("--execute", action="store_true", help="Actually flash device (default is dry-run)")
    args = parser.parse_args()
    p = args.plan if args.plan.is_absolute() else (REPO_ROOT / args.plan)
    exp_fl_sha = str(args.expected_plan_sha256 or "").strip()
    if args.execute and not exp_fl_sha:
        raise ValueError("Live `flash_images.py --execute` requires `--expected-plan-sha256` from an approved dry-run preview.")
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
        expected_plan_sha256=exp_fl_sha or None,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 1 if args.execute and res.get("reset_sent") is not True else 0


if __name__ == "__main__":
    raise SystemExit(main())
