"""Shared binary parsers, constants, profiles, and safety guardrails."""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import lzma
import math
import os
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any, Callable

def _match_verified_root_rel_lexical(path: Path, root: Path) -> str:
    """Match path strictly inside root lexically (immune to post-auth symlink redirection), preserving suffix case."""
    p_norm = os.path.normpath(os.path.abspath(os.fspath(path)))
    r_norm = os.path.normpath(os.path.abspath(os.fspath(root)))
    p_cmp = os.path.normcase(p_norm)
    r_cmp = os.path.normcase(r_norm)
    prefix = r_cmp if r_cmp.endswith(os.sep) else (r_cmp + os.sep)
    if p_cmp == r_cmp or not p_cmp.startswith(prefix):
        return ""
    rel = p_norm[len(r_norm) :].lstrip("\\/").replace("\\", "/")
    if not rel or rel == ".":
        return ""
    return rel


def _derive_repo_root() -> Path:
    """Anchor REPO_ROOT to verified RAM root when authenticated/frozen; resolve on disk only in unauthenticated CLI runs."""
    raw_file = Path(os.path.normpath(os.path.abspath(__file__)))
    rt_root = getattr(sys, "_f50_verified_runtime_root", None)
    if rt_root is not None:
        rt_p = Path(os.path.normpath(os.path.abspath(os.fspath(rt_root))))
        if _match_verified_root_rel_lexical(raw_file, rt_p):
            return rt_p
        return raw_file.parents[1]
    if getattr(sys, "frozen", False):
        b_root = getattr(sys, "_f50_verified_bundled_root", None)
        if b_root is not None:
            b_p = Path(os.path.normpath(os.path.abspath(os.fspath(b_root))))
            if _match_verified_root_rel_lexical(raw_file, b_p):
                return b_p
        return raw_file.parents[1]
    return Path(__file__).resolve().parents[1]


REPO_ROOT = _derive_repo_root()
ASSETS_DIR = REPO_ROOT / "assets"
MANIFEST_PATH = ASSETS_DIR / "release-manifest.json"
DEFAULT_TOOLS_DIR = REPO_ROOT / "build" / "runtime-tools"
DEFAULT_CACHE_DIR = REPO_ROOT / "bundle-cache"

# Partitions that MUST NEVER be modified by automated flashing workflows.
FORBIDDEN_PARTITIONS = frozenset({
    "splloader",
    "prodnv",
    "calinv",
    "ztecfg",
    "ztepersist",
    "persist",
    "miscdata",
    "super",
    "userdata",
    "nr_fixnv1",
    "nr_fixnv2",
    "nr_runtimenv1",
    "nr_runtimenv2",
    "l_fixnv1",
    "l_fixnv2",
    "l_runtimenv1",
    "l_runtimenv2",
    "nr_cali",
    "l_cali",
})

# Profile 3 writes the Android slot from the running OpenWrt, after flash_state.json already says "verified".
ANDROID_STAGE_STATE = "android_stage_state.json"
# Statuses in that record with which the Android slot itself is complete; the second one was cut off at misc+2048.
ANDROID_SLOT_WRITTEN = ("ANDROID_STAGE_VERIFIED", "ANDROID_BOOT_FLAG_WRITING")

BSP_SYNC_BASE_PARTITIONS: tuple[str, ...] = (
    "uboot",
    "sml",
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
)


def opposite_slot(slot: str) -> str:
    """Return the opposite A/B slot name ('a' <-> 'b')."""
    if slot == "a":
        return "b"
    if slot == "b":
        return "a"
    raise ValueError(f"Unsupported A/B slot: {slot!r}; expected 'a' or 'b'")


def bsp_sync_pairs(src_slot: str = "a", dst_slot: str = "b") -> tuple[tuple[str, str], ...]:
    """Return the 12 exact stock BSP partition sync pairs from src_slot -> dst_slot."""
    if src_slot not in ("a", "b") or dst_slot not in ("a", "b") or src_slot == dst_slot:
        raise ValueError(f"Invalid BSP sync slots: {src_slot!r} -> {dst_slot!r}")
    return tuple((f"{base}_{src_slot}", f"{base}_{dst_slot}") for base in BSP_SYNC_BASE_PARTITIONS)


# Exact 12 A->B stock BSP pairs mirrored to slot _b for F50 Pro MU3356 (kept for compatibility):
BSP_SYNC_PAIRS_F50PRO: tuple[tuple[str, str], ...] = bsp_sync_pairs("a", "b")

# Unique 64-byte context around the 4-byte TEE AVB verdict instruction (e0031a2a -> 00008052).
# Verified identical across MU3356 B15 (0x981ec) and MU3356 B28 (0x9856c).
TRUSTOS_AVB_SIG_ORIG = bytes.fromhex(
    "04020054760a00b0f6420791880240f9082140b91f0d00718b010054e10300aa"
    "e0031a2a04000094a8000037000100f060623f91a0f8ff97fb0300aaf7030014"
)
TRUSTOS_AVB_SIG_OFFSET = 32
TRUSTOS_ORIG_OPCODE = bytes.fromhex("e0031a2a")
TRUSTOS_PATCH_OPCODE = bytes.fromhex("00008052")

F50PRO_VENDOR_BOOT_EXTRA_ARGS = (
    "u30pro_sim_mux.layout=mu3356 "
    "u30pro_ump965x_fgu.battery_present=0 "
    "u30pro_sgm41513.battery_present=0 "
    "f50pro_external_power_only=1"
)

PROFILES: dict[str, dict[str, Any]] = {
    "1-android-ufi": {
        "name": "Android Root + UFI-TOOLS (Active Android Slot)",
        "touches_slot_a": True,
        "touches_slot_b": False,
        "android_root": True,
        "openwrt": False,
        "default_usb_mode": "rndis,serial_smd,diag,adb",
    },
    "2-dual-stock-openwrt": {
        "name": "Stock Android (Active Slot Untouched) + OpenWrt 25.12.6 (Opposite Slot)",
        "touches_slot_a": False,
        "touches_slot_b": True,
        "android_root": False,
        "openwrt": True,
        "default_usb_mode": None,
    },
    "3-dual-full": {
        "name": "Full Dual-Boot: Android Root + UFI-TOOLS (Active Slot) + OpenWrt 25.12.6 (Opposite Slot) + 5s Switch",
        "touches_slot_a": True,
        "touches_slot_b": True,
        "android_root": True,
        "openwrt": True,
        "default_usb_mode": "charging,adb",
    },
}

LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
BOOT_MAGIC = b"ANDROID!"
VENDOR_BOOT_MAGIC = b"VNDRBOOT"
AVB_FOOTER_MAGIC = b"AVBf"
AVB0_MAGIC = b"AVB0"
MISC_BC_OFFSET = 2048
SUPPORTED_BOARD_VARIANTS = {
    "0": "F50 Pro 内置贴片/eSIM 变体 (board_id=0, chip_select 切换)",
    "1": "F50 Pro 内置双 eSIM 版 (board_id=1, 如 B15/部分 B16，fixed mux, is_support_psim=0)",
    "2": "F50 Pro 内置双网固定变体 (board_id=2, fixed mux)",
    "3": "F50 Pro 插卡/eSIM 复用变体 (board_id=3, psim_select/chip_select 切换)",
    "4": "F50 Pro 插卡/eSIM 复用变体 (board_id=4, psim_select/chip_select 切换)",
    "5": "F50 Pro 固定双 SIM 变体 (board_id=5, fixed mux)",
    "6": "F50 Pro 插卡版 (board_id=6, 如 B28，外置 Nano-SIM + 内置 eSIM 切换)",
}

# Truly immutable factory partitions across OS reboots (NEVER runtime-mutable prodnv/miscdata) hashed in-memory to bind one device.
IDENTITY_PARTITIONS: tuple[str, ...] = ("ztecfg", "persist")

# ZTE U-Boot and Android update these 32-byte runtime setting value slots inside ztecfg across GPT resizes,
# SIM/eSIM switches, and /data factory resets; all 7 per-unit factory identity records
# (eUICC ICCID/IMSI, USB MAC, digital labels) remain immutable and unmasked.
ZTECFG_RECORD_SIZE = 0x80
ZTECFG_RECORD_HEAD = b"this-is-cfg-head\x00"
ZTECFG_RECORD_SIG = b"cfg-signature-is-here\x00"
ZTECFG_VOLATILE_KEYS: tuple[bytes, ...] = (
    b"persist.sys.locale\x00",
    b"zte.emodemenu.lock\x00",
    b"vendor.system_firmware_size\x00",
    b"zte.poweroff.timezone\x00",
    b"zte.sim.switch\x00",
)


# Upper bounds so a tampered/buggy plan can never mask away the per-unit identity it is meant to prove.
ZTECFG_MAX_MASK_RANGES = 16


def find_ztecfg_volatile_masks(raw: bytes) -> list[dict[str, int]]:
    """Locate the mutable OS/U-Boot value slots inside a ztecfg partition image.

    Every record carrying a volatile key gets its 32-byte value slot (+0x60) masked. If the image lacks some
    volatile keys (older firmware), as many completely blank (all 0x00 / all 0xFF) record slots directly after the
    last record are masked whole, so a key U-Boot/Android appends later does not break identity verification.
    Masking bytes that were blank at backup time removes no identity information.
    """
    rs = ZTECFG_RECORD_SIZE
    masks: list[dict[str, int]] = []
    present: set[bytes] = set()
    table_end: int | None = None
    pos = raw.find(ZTECFG_RECORD_HEAD)
    while pos != -1:
        if pos % rs == 0 and pos + rs <= len(raw) and raw[pos + 0x40 : pos + 0x40 + len(ZTECFG_RECORD_SIG)] == ZTECFG_RECORD_SIG:
            table_end = pos + rs
            key = next((k for k in ZTECFG_VOLATILE_KEYS if raw[pos + 0x20 : pos + 0x20 + len(k)] == k), None)
            if key is not None:
                masks.append({"offset": pos + 0x60, "length": 0x20})
                present.add(key)
        pos = raw.find(ZTECFG_RECORD_HEAD, pos + 1)
    missing = len(ZTECFG_VOLATILE_KEYS) - len(present)
    off = table_end
    while missing > 0 and off is not None and off + rs <= len(raw):
        slot = raw[off : off + rs]
        if slot[:1] not in (b"\x00", b"\xff") or slot.count(slot[:1]) != rs:
            break
        masks.append({"offset": off, "length": rs})
        off += rs
        missing -= 1
    return masks


def find_ztecfg_volatile_mask(raw: bytes) -> dict[str, int] | list[dict[str, int]] | None:
    """Locate volatile value slot(s) in ztecfg; returns single dict (1 slot), list[dict] (>=2 slots), or None."""
    masks = find_ztecfg_volatile_masks(raw)
    if not masks:
        return None
    return masks[0] if len(masks) == 1 else masks


def _normalize_volatile_masks(
    volatile_mask: dict[str, int] | list[dict[str, int]] | tuple[dict[str, int], ...] | None,
    *,
    size: int,
    part_name: str = "partition",
) -> list[tuple[int, int]]:
    if volatile_mask is None:
        return []
    items: list[Any]
    if isinstance(volatile_mask, dict):
        items = [volatile_mask]
    elif isinstance(volatile_mask, (list, tuple)):
        if not volatile_mask:
            raise ValueError(f"Empty volatile_mask list for {part_name}")
        items = list(volatile_mask)
    else:
        raise ValueError(f"Invalid volatile_mask for {part_name}: {volatile_mask!r}")
    if len(items) > ZTECFG_MAX_MASK_RANGES:
        raise ValueError(f"Too many volatile_mask ranges for {part_name}: {len(items)} > {ZTECFG_MAX_MASK_RANGES}")
    ranges: list[tuple[int, int]] = []
    for item in items:
        if not isinstance(item, dict) or "offset" not in item or "length" not in item:
            raise ValueError(f"Invalid volatile_mask entry for {part_name}: {item!r}")
        if any(isinstance(item[k], bool) or not isinstance(item[k], int) for k in ("offset", "length")):
            raise ValueError(f"Non-integer volatile_mask entry for {part_name}: {item!r}")
        off = int(item["offset"])
        length = int(item["length"])
        if length > ZTECFG_RECORD_SIZE:
            raise ValueError(f"Oversized volatile_mask range for {part_name}: length={length} > {ZTECFG_RECORD_SIZE}")
        if off < 0 or length <= 0 or off + length > size:
            raise ValueError(
                f"Out-of-bounds volatile_mask for {part_name} (size={size}): offset={off} length={length}"
            )
        ranges.append((off, length))
    ranges.sort(key=lambda r: r[0])
    prev_end = -1
    for off, length in ranges:
        if off < prev_end:
            raise ValueError(f"Overlapping volatile_mask ranges for {part_name}: {ranges!r}")
        prev_end = off + length
    return ranges


def hash_identity_partition_bytes(
    part_name: str,
    raw: bytes,
    *,
    volatile_mask: dict[str, int] | list[dict[str, int]] | None = None,
    auto_detect: bool = False,
) -> tuple[str, dict[str, int] | list[dict[str, int]] | None]:
    """Compute SHA-256 of an identity partition, zeroing bounded volatile U-Boot/OS setting value slots."""
    mask = volatile_mask
    if mask is None and auto_detect and part_name == "ztecfg":
        mask = find_ztecfg_volatile_mask(raw)
    if mask is None:
        return sha256_bytes(raw), None
    ranges = _normalize_volatile_masks(mask, size=len(raw), part_name=part_name)
    buf = bytearray(raw)
    for off, length in ranges:
        buf[off : off + length] = b"\x00" * length
    norm_dicts = [{"offset": off, "length": length} for off, length in ranges]
    normalized_mask: dict[str, int] | list[dict[str, int]] = norm_dicts[0] if len(norm_dicts) == 1 else norm_dicts
    return sha256_bytes(bytes(buf)), normalized_mask


def shell_hash_identity_partition_cmd(
    dev: str,
    size: int,
    volatile_mask: dict[str, int] | list[dict[str, int]] | None = None,
) -> str:
    """Build a POSIX/BusyBox/Toybox command to SHA-256 hash a device partition with optional zero-masking."""
    if size <= 0:
        raise ValueError(f"Invalid identity partition size: {size}")
    ranges = _normalize_volatile_masks(volatile_mask, size=size, part_name=dev)
    if not ranges:
        return f"head -c {size} {dev} | sha256sum | cut -d' ' -f1"
    cmds: list[str] = []

    def _emit_copy(start: int, end: int) -> None:
        cur = start
        if cur >= end:
            return
        if end - cur >= 4096:
            to_4k = (4096 - (cur % 4096)) % 4096
            if to_4k and cur + to_4k <= end:
                bs = math.gcd(to_4k, 4096)
                cmds.append(f"dd bs={bs} count={to_4k // bs} 2>/dev/null")
                cur += to_4k
            pages = (end - cur) // 4096
            if pages > 0:
                cmds.append(f"dd bs=4096 count={pages} 2>/dev/null")
                cur += pages * 4096
        tail = end - cur
        if tail > 0:
            bs = math.gcd(tail, 4096)
            cmds.append(f"dd bs={bs} count={tail // bs} 2>/dev/null")

    pos = 0
    for off, length in ranges:
        _emit_copy(pos, off)
        m_bs = math.gcd(length, 4096)
        cmds.append(f"dd bs={m_bs} count={length // m_bs} >/dev/null 2>&1")
        cmds.append(f"dd bs={m_bs} count={length // m_bs} </dev/zero 2>/dev/null")
        pos = off + length
    _emit_copy(pos, size)
    return "{ " + "; ".join(cmds) + f"; }} <{dev} | sha256sum | cut -d' ' -f1"

def allowed_brom_ops_for_slots(
    profile_id: str,
    *,
    android_slot: str = "a",
    openwrt_slot: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Build explicit per-profile BROM allowlist for symmetrical A/B slot layouts."""
    if profile_id not in PROFILES:
        raise ValueError(f"Unknown profile {profile_id!r}")
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot {android_slot!r}")
    ow_slot = opposite_slot(android_slot) if openwrt_slot is None else openwrt_slot
    if ow_slot != opposite_slot(android_slot):
        raise ValueError(
            f"android_slot ({android_slot!r}) and openwrt_slot ({ow_slot!r}) must be opposite A/B slots"
        )
    if profile_id == "1-android-ufi":
        return {
            f"trustos_{android_slot}": {"op": "w", "offset": 0, "exact_size": None},
            f"init_boot_{android_slot}": {"op": "w", "offset": 0, "exact_size": None},
        }
    return {
        **{dst: {"op": "w", "offset": 0, "exact_size": None} for _, dst in bsp_sync_pairs(android_slot, ow_slot)},
        f"trustos_{ow_slot}": {"op": "w", "offset": 0, "exact_size": None},
        f"l_agdsp_{ow_slot}": {
            "op": "w",
            "offset": 0,
            "exact_size": None,
            "optional": True,
            "must_be_all_zero": True,
        },
        f"boot_{ow_slot}": {"op": "w", "offset": 0, "exact_size": None},
        f"vendor_boot_{ow_slot}": {"op": "w", "offset": 0, "exact_size": None},
        "fulldumpdb": {"op": "w", "offset": 0, "exact_size": None},
        f"init_boot_{ow_slot}": {"op": "w_force", "offset": 0, "exact_size": None},
        "misc": {"op": "wof", "offset": MISC_BC_OFFSET, "exact_size": 32},
    }


def allowed_openwrt_stage_ops(android_slot: str = "a") -> frozenset[str]:
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot {android_slot!r}")
    return frozenset({f"trustos_{android_slot}", f"init_boot_{android_slot}"})


# Explicit per-profile operation/partition/offset/length allowlists (default _a Android / _b OpenWrt):
_OPENWRT_SLOT_B_ALLOWLIST: dict[str, dict[str, Any]] = allowed_brom_ops_for_slots(
    "2-dual-stock-openwrt", android_slot="a", openwrt_slot="b"
)

PROFILE_ALLOWED_BROM_OPS: dict[str, dict[str, dict[str, Any]]] = {
    "1-android-ufi": allowed_brom_ops_for_slots("1-android-ufi", android_slot="a", openwrt_slot="b"),
    "2-dual-stock-openwrt": dict(_OPENWRT_SLOT_B_ALLOWLIST),
    "3-dual-full": dict(_OPENWRT_SLOT_B_ALLOWLIST),
}

PROFILE_ALLOWED_OPENWRT_STAGE_OPS: frozenset[str] = allowed_openwrt_stage_ops("a")


def _host_is_windows() -> bool:
    """Single platform switch, so tests can simulate Windows without patching os.name (which breaks pathlib)."""
    return os.name == "nt"


def is_link_or_reparse(path: Path) -> bool:
    """Return True if path is a symlink, Windows NTFS directory junction, or reparse point."""
    try:
        if path.is_symlink():
            return True
        isjunc = getattr(os.path, "isjunction", None)
        if callable(isjunc) and isjunc(path):
            return True
        if _host_is_windows():
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
                return True
    except OSError:
        return False
    return False


def has_link_or_reparse_in_ancestry(
    path: Path,
    *,
    check_fn: Callable[[Path], bool] | None = None,
) -> bool:
    """Return True if path or any ancestor directory is a symlink, junction, or reparse point."""
    fn = check_fn or is_link_or_reparse
    cur = Path(os.path.abspath(os.fspath(path)))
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
        if fn(comp):
            return True
    return False


def windows_system_dir() -> Path:
    """Resolve the genuine Windows System32 directory via kernel32!GetSystemDirectoryW without mutable PATH/env."""
    if sys.platform != "win32":
        raise RuntimeError("windows_system_exe called on non-Windows host")
    import ctypes
    import ctypes.wintypes as wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetSystemDirectoryW.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    kernel32.GetSystemDirectoryW.restype = wintypes.UINT
    cap = 260
    while True:
        buf = ctypes.create_unicode_buffer(cap)
        n = kernel32.GetSystemDirectoryW(buf, cap)
        if n == 0:
            raise OSError(ctypes.get_last_error(), "GetSystemDirectoryW failed")
        if n < cap:
            sys_dir = Path(buf.value)
            break
        cap = int(n) + 1
    if not sys_dir.is_absolute() or is_link_or_reparse(sys_dir) or not sys_dir.is_dir():
        raise RuntimeError(f"Unsafe or invalid Windows system directory: {sys_dir}")
    return sys_dir


def windows_system_exe(rel_exe: str) -> str:
    """Resolve a Windows system executable strictly inside System32 (never PATH/CWD/app-dir bare names)."""
    raw = str(rel_exe or "").strip()
    if not raw or "\x00" in raw or any(ord(c) < 32 for c in raw):
        raise ValueError(f"Invalid system executable relative path: {rel_exe!r}")
    if raw.startswith(("/", "\\")) or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Expected relative path under System32, got: {rel_exe!r}")
    parts = [p for p in raw.replace("/", "\\").split("\\") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe system executable relative path: {rel_exe!r}")
    sys_dir = windows_system_dir()
    cur = sys_dir
    for part in parts[:-1]:
        cur = cur / part
        if is_link_or_reparse(cur) or not cur.is_dir():
            raise RuntimeError(f"Unsafe System32 subdirectory component: {cur}")
    cand = cur / parts[-1]
    if is_link_or_reparse(cand) or not cand.is_file():
        raise FileNotFoundError(f"Trusted Windows system executable missing or unsafe: {cand}")
    return str(cand)


def compute_unit_identity_digest(part_records: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Derive a one-way cryptographic unit fingerprint strictly from non-zero read-only partitions."""
    sources = sorted(part_records.keys())
    if not sources:
        return {"identity_strength": "weak", "unit_identity_sources": [], "unit_identity_sha256": None, "partitions": {}}
    canonical = "\n".join(
        f"{p}:{part_records[p]['size_bytes']}:{part_records[p]['sha256']}" for p in sources
    ).encode("utf-8")
    return {
        "identity_strength": "strong",
        "unit_identity_sources": sources,
        "unit_identity_sha256": sha256_bytes(canonical),
        "partitions": part_records,
    }


def plan_identity_matches_backup(identity: dict[str, Any], backup_dir: Path) -> bool:
    """Recompute the plan's unit identity from the backup the way the plan recorded it.

    Plans made before v1.2.10 hashed ztecfg whole, later ones mask its runtime value slots, so the digests of an old
    plan and of today's code differ for the same backup.
    """
    specs = identity.get("unit_identity_partitions")
    if not isinstance(specs, dict) or not set(specs) <= set(IDENTITY_PARTITIONS):
        return False
    records: dict[str, dict[str, Any]] = {}
    for part in IDENTITY_PARTITIONS:
        path = backup_dir / part
        if is_link_or_reparse(path):
            return False
        raw = path.read_bytes() if path.is_file() else b""
        if not any(raw):
            if part in specs:
                return False
            continue
        spec = specs.get(part)
        # Only ztecfg has value slots that change at runtime.
        if not isinstance(spec, dict) or (part != "ztecfg" and spec.get("volatile_mask")):
            return False
        try:
            digest, _ = hash_identity_partition_bytes(part, raw, volatile_mask=spec.get("volatile_mask"))
        except ValueError:  # malformed mask
            return False
        records[part] = {"size_bytes": len(raw), "sha256": digest}
        if digest != spec.get("sha256"):
            return False
    return bool(records) and compute_unit_identity_digest(records)["unit_identity_sha256"] == identity.get("unit_identity_sha256")


def build_backup_identity_record(
    backup_dir: Path,
    *,
    board_id: str | None = None,
    usb_topology: dict[str, Any] | None = None,
    firmware_build: dict[str, Any] | None = None,
    android_slot: str = "a",
) -> dict[str, Any]:
    """Assemble non-PII target identity record combining hashed unit partitions, GPT, firmware build, board_id, and USB topology."""
    part_records: dict[str, dict[str, Any]] = {}
    for pname in IDENTITY_PARTITIONS:
        p = backup_dir / pname
        if not p.is_file():
            continue
        raw = p.read_bytes()
        if raw and any(raw):
            digest, vmask = hash_identity_partition_bytes(pname, raw, auto_detect=True)
            rec: dict[str, Any] = {"size_bytes": len(raw), "sha256": digest}
            if vmask is not None:
                rec["volatile_mask"] = vmask
            part_records[pname] = rec

    unit_id = compute_unit_identity_digest(part_records)
    xml_path = backup_dir / "partition_list.xml"
    sums_path = backup_dir / "SHA256SUMS.txt"

    fw_hashes: dict[str, Any] = {
        "android_slot": android_slot,
        "immutable_stock_vendor_boot_part": f"vendor_boot_{android_slot}",
    }
    for fw_part in (
        "trustos_a",
        "vendor_boot_a",
        "init_boot_a",
        "boot_a",
        "trustos_b",
        "vendor_boot_b",
        "init_boot_b",
        "boot_b",
    ):
        fp = backup_dir / fw_part
        if fp.is_file() and fp.stat().st_size > 0:
            fw_hashes[f"{fw_part}_sha256"] = sha256_file(fp)
            fw_hashes[f"{fw_part}_size_bytes"] = fp.stat().st_size

    combined_fw = dict(firmware_build or {})
    combined_fw.update(fw_hashes)

    return {
        "identity_version": 2,
        "identity_strength": unit_id["identity_strength"],
        "unit_identity_sources": unit_id["unit_identity_sources"],
        "unit_identity_sha256": unit_id["unit_identity_sha256"],
        "unit_identity_partitions": unit_id["partitions"],
        "gpt_sha256": sha256_file(xml_path) if xml_path.is_file() else None,
        "backup_manifest_sha256": sha256_file(sums_path) if sums_path.is_file() else None,
        "backup_source": str(backup_dir.resolve()),
        "android_slot": android_slot,
        "board_id": board_id,
        "usb_topology": usb_topology,
        "firmware_build": combined_fw,
        "pii_policy": "one_way_sha256_only_no_raw_imei_sn_nv",
    }


class AuthContext:
    """In-memory SSH/WebUI authentication context that never exposes raw secrets in repr or public logs."""

    def __init__(
        self,
        *,
        host: str = "192.168.77.1",
        username: str = "root",
        password: str | None = None,
        source: str = "default_probe",
        credentials_file: Path | None = None,
        ssh_host_key_sha256: str | None = None,
    ) -> None:
        self.host = host
        self.username = username
        self._password = password
        self.source = source
        self.credentials_file = str(credentials_file) if credentials_file else None
        raw_hk = (ssh_host_key_sha256 or "").strip().lower()
        if raw_hk and not re.fullmatch(r"[0-9a-f]{64}", raw_hk):
            raise ValueError(f"Invalid ssh_host_key_sha256 fingerprint: {ssh_host_key_sha256!r}")
        self.ssh_host_key_sha256: str | None = raw_hk or None

    @property
    def password(self) -> str | None:
        return self._password

    def candidate_passwords(self) -> tuple[str, ...]:
        if self._password:
            return (self._password,)
        return ("", "root")

    def to_public_metadata(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "username": self.username,
            "password_configured": bool(self._password),
            "host_key_pinned": bool(self.ssh_host_key_sha256),
            "source": self.source,
            "credentials_file": self.credentials_file,
        }

    def __repr__(self) -> str:
        return (
            f"AuthContext(host={self.host!r}, source={self.source!r}, "
            f"password_configured={bool(self._password)}, host_key_pinned={bool(self.ssh_host_key_sha256)})"
        )


def _normalize_pin_sha256(val: object) -> str | None:
    if val is None:
        return None
    raw = str(val).strip().lower()
    if not raw:
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", raw):
        raise ValueError(f"Invalid ssh_host_key_sha256 fingerprint: {val!r}")
    return raw


def resolve_auth_context(
    *,
    explicit_password: str | None = None,
    credentials_file: Path | str | None = None,
    host: str = "192.168.77.1",
    username: str = "root",
    ssh_host_key_sha256: str | None = None,
) -> AuthContext:
    """Build unified AuthContext preferring explicit password, then generated credentials file, carrying pinned host key."""
    if isinstance(credentials_file, Path):
        cred_p: Path | None = credentials_file
    elif isinstance(credentials_file, str):
        stripped = credentials_file.strip()
        cred_p = Path(stripped) if stripped else None
    else:
        cred_p = None
    cred_data: dict[str, Any] = {}
    if cred_p is not None and cred_p.is_file():
        loaded = read_json(cred_p)
        if isinstance(loaded, dict):
            cred_data = loaded
    saved_pin = _normalize_pin_sha256(ssh_host_key_sha256)
    if saved_pin is None:
        saved_pin = _normalize_pin_sha256(cred_data.get("ssh_host_key_sha256"))
    if saved_pin is None and cred_p is not None:
        hk_file = cred_p.parent / "openwrt-host-key.json"
        if hk_file.is_file():
            hk_loaded = read_json(hk_file)
            if isinstance(hk_loaded, dict):
                saved_pin = _normalize_pin_sha256(hk_loaded.get("ssh_host_key_sha256"))

    if explicit_password:
        return AuthContext(
            host=host,
            username=username,
            password=explicit_password,
            source="explicit_password",
            credentials_file=cred_p,
            ssh_host_key_sha256=saved_pin,
        )
    pw = cred_data.get("password")
    if pw:
        return AuthContext(
            host=cred_data.get("host", host),
            username=cred_data.get("username", username),
            password=pw,
            source="credentials_file",
            credentials_file=cred_p,
            ssh_host_key_sha256=saved_pin,
        )
    return AuthContext(
        host=host,
        username=username,
        password=None,
        source="default_probe",
        credentials_file=cred_p,
        ssh_host_key_sha256=saved_pin,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------------------------------------------------
# FDL2 idle keepalive: an open SPRD4:AutoD FDL2 session times out and the unit cold-reboots after ~15-20 s with no
# host USB command (pass8 2026-12-05: 22 s of offline hashing between the last read_part and before.xml dropped the
# link). Long offline phases that run while a session is held pulse an ambient, same-thread heartbeat. Hash loops call
# pulse_heartbeat() per chunk; it is a no-op unless a caller opened heartbeat_scope(fn). No threads, no device writes.
# ----------------------------------------------------------------------------------------------------------------------
_USB_HEARTBEAT: contextvars.ContextVar[Callable[[], None] | None] = contextvars.ContextVar(
    "f50pro_usb_heartbeat", default=None
)


@contextlib.contextmanager
def heartbeat_scope(fn: Callable[[], None] | None):
    """Install ``fn`` as the ambient heartbeat for this thread/context; ``None`` keeps any outer heartbeat."""
    if fn is None:
        yield
        return
    token = _USB_HEARTBEAT.set(fn)
    try:
        yield
    finally:
        _USB_HEARTBEAT.reset(token)


def pulse_heartbeat() -> None:
    """Invoke the ambient heartbeat (if any). The heartbeat itself throttles; exceptions propagate (dead link)."""
    fn = _USB_HEARTBEAT.get()
    if fn is not None:
        fn()


def session_heartbeat(sess: Any, min_interval_sec: float = 4.0) -> Callable[[], None] | None:
    """Heartbeat callable bound to ``sess.keepalive_ping``; ``None`` for no session or mocks lacking the method."""
    ping = getattr(sess, "keepalive_ping", None) if sess is not None else None
    if not callable(ping):
        return None

    def _hb() -> None:
        ping(min_interval_sec)

    return _hb


def scan_file_digest_and_zero(
    path: Path,
    *,
    compute_sha256: bool = True,
    check_zero: bool = True,
    max_scan_bytes: int | None = None,
    stop_on_nonzero: bool = False,
    chunk_size: int = 1 << 20,
) -> tuple[str | None, int, bool]:
    """Stream-scan a file once for optional SHA-256 digest, scanned byte count, and all-zero status."""
    h = hashlib.sha256() if compute_sha256 else None
    zero_blk = (b"\x00" * chunk_size) if check_zero else b""
    remaining = max_scan_bytes
    total = 0
    all_zero = True
    with path.open("rb") as fh:
        while remaining is None or remaining > 0:
            to_read = chunk_size if remaining is None else min(chunk_size, remaining)
            pulse_heartbeat()
            chunk = fh.read(to_read)
            if not chunk:
                break
            total += len(chunk)
            if remaining is not None:
                remaining -= len(chunk)
            if h is not None:
                h.update(chunk)
            if check_zero and all_zero:
                if len(chunk) == len(zero_blk):
                    if chunk != zero_blk:
                        all_zero = False
                elif any(chunk):
                    all_zero = False
                if not all_zero and stop_on_nonzero and h is None:
                    break
    return (h.hexdigest() if h is not None else None), total, all_zero


def sha256_file(path: Path) -> str:
    return str(scan_file_digest_and_zero(path, compute_sha256=True, check_zero=False)[0])


def file_has_nonzero_bytes(path: Path, chunk_size: int = 262144) -> bool:
    """Stream-scan an entire partition dump, returning True as soon as any non-zero byte appears."""
    return not scan_file_digest_and_zero(
        path,
        compute_sha256=False,
        check_zero=True,
        stop_on_nonzero=True,
        chunk_size=chunk_size,
    )[2]


def file_is_all_zero(path: Path, *, max_scan_bytes: int | None = None, chunk_size: int = 1 << 20) -> bool:
    """Return True if file (or its initial max_scan_bytes prefix) contains only 0x00 bytes."""
    return scan_file_digest_and_zero(
        path,
        compute_sha256=False,
        check_zero=True,
        max_scan_bytes=max_scan_bytes,
        stop_on_nonzero=True,
        chunk_size=chunk_size,
    )[2]


def _match_verified_root_rel(path: Path, root: Path, *, allow_disk_resolve: bool = True) -> str:
    """Match path lexically first (immune to post-auth symlink redirection), then optionally resolved."""
    rel = _match_verified_root_rel_lexical(path, root)
    if rel:
        return rel
    if not allow_disk_resolve:
        return ""
    try:
        rel_res = path.resolve().relative_to(root.resolve()).as_posix()
        if rel_res and rel_res != ".":
            return rel_res
    except ValueError:
        pass
    return ""


def read_verified_asset_bytes(path: Path, *, allow_unauthenticated_external: bool = False) -> bytes:
    """Serve authenticated bundled or patched runtime assets from verified RAM rather than mutable disk paths."""
    is_frozen = bool(getattr(sys, "frozen", False))
    rt_root = getattr(sys, "_f50_verified_runtime_root", None)
    rt_blobs = getattr(sys, "_f50_verified_runtime_blobs", None)
    allow_disk_resolve = not (is_frozen or rt_root is not None)

    roots: list[tuple[Any, Any]] = []
    if rt_root is not None:
        roots.append((rt_root, rt_blobs))
    if is_frozen:
        roots.append((getattr(sys, "_f50_verified_bundled_root", None), getattr(sys, "_f50_verified_bundled_blobs", None)))

    for root, blobs in roots:
        if root is None:
            continue
        rel = _match_verified_root_rel(path, Path(root), allow_disk_resolve=allow_disk_resolve)
        if rel:
            if not isinstance(blobs, dict) or rel not in blobs:
                raise RuntimeError(f"Unverified or missing asset in authenticated runtime: {rel}")
            return blobs[rel]

    if is_frozen or rt_root is not None:
        if not allow_unauthenticated_external:
            raise RuntimeError(f"Refusing unauthenticated asset read outside verified RAM store: {path}")
        if is_frozen:
            for cand_root in (getattr(sys, "_MEIPASS", None), Path(sys.executable).parent / "_internal"):
                if not cand_root:
                    continue
                if _match_verified_root_rel(path, Path(cand_root), allow_disk_resolve=False):
                    raise RuntimeError(
                        f"Unauthenticated asset access inside frozen bundle without verified RAM store: {path}"
                    )

    return path.read_bytes()


def read_verified_json(path: Path) -> Any:
    return json.loads(read_verified_asset_bytes(path, allow_unauthenticated_external=False).decode("utf-8"))


def read_json(path: Path) -> Any:
    return json.loads(read_verified_asset_bytes(path, allow_unauthenticated_external=True).decode("utf-8"))


def refuse_interrupted_android_stage(out_dir: Path) -> None:
    """Switching to an Android slot that was only partly written leaves a device that cannot boot."""
    for base in (out_dir, out_dir / "build"):  # rescue-slot --work-dir takes the session directory as well
        try:
            record = read_json(base / "flash-run" / ANDROID_STAGE_STATE)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            record = None
        if not isinstance(record, dict) or record.get("status") not in ANDROID_SLOT_WRITTEN:
            raise ValueError(
                "拒绝切换到安卓：上次写入安卓槽时中断，安卓槽可能只写了一部分，切换后会无法开机。请先到「4. 刷到一半断电或断线」查看处理方法 / "
                "Refusing to switch to Android: the last Android slot write was interrupted; run `kit.py reconcile-state` for the next step."
            )


def write_left_unresolved(state_path: Path) -> bool:
    """The session recorded here sent a write and never finished: a later attempt that stops early must keep saying so."""
    try:
        state = read_json(state_path)
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True  # a damaged record cannot prove that nothing was written
    return (
        isinstance(state, dict)
        and state.get("device_mutated") is True
        and str(state.get("status")).endswith(("_STARTED", "_WRITING", "_FAILED"))
    )


def write_json(path: Path, obj: Any) -> None:
    """Atomically write UTF-8 JSON to disk via temp file + fsync + os.replace, refusing link/reparse targets."""
    if is_link_or_reparse(path) or is_link_or_reparse(path.parent):
        raise ValueError(f"Refusing symlink/junction/reparse JSON target: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if is_link_or_reparse(path.parent):
        raise ValueError(f"Refusing symlink/junction/reparse JSON parent: {path.parent}")
    payload = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        if is_link_or_reparse(path):
            raise ValueError(f"Refusing symlink/junction/reparse JSON target before replace: {path}")
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def align_up(value: int, page_size: int) -> int:
    return ((value + page_size - 1) // page_size) * page_size


def xz_compress_crc32(data: bytes) -> bytes:
    """Compress payload into XZ stream using CRC32 check (compatible with Magisk/Linux xz)."""
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, preset=9)


def parse_dhtb_header(data: bytes) -> dict[str, int]:
    """Parse Unisoc DHTB signed container header."""
    if len(data) < 0x200 or data[:4] != b"DHTB":
        raise ValueError("Missing DHTB magic")
    payload_sz = struct.unpack_from("<I", data, 0x30)[0]
    trailer_offset = 0x200 + payload_sz
    if trailer_offset > len(data):
        raise ValueError(f"DHTB payload size exceeds file length: {trailer_offset} > {len(data)}")
    return {"payload_sz": payload_sz, "trailer_offset": trailer_offset}


def parse_simghdr(data: bytes, trailer_offset: int) -> dict[str, int]:
    """Parse Unisoc SIMGHDR footer located right after the DHTB payload."""
    chunk = data[trailer_offset:]
    if len(chunk) < 0x30 or chunk[:8] != b"SIMGHDR\x00":
        raise ValueError("Missing SIMGHDR trailer")
    return {
        "data_sz": struct.unpack_from("<I", chunk, 0x10)[0],
        "pay_off": struct.unpack_from("<I", chunk, 0x18)[0],
        "cert_off": struct.unpack_from("<I", chunk, 0x28)[0],
    }


def dhtb_data_size(data: bytes) -> int:
    """Compute exact Unisoc DHTB+SIMGHDR+certificate footprint, stripping partition zero tail."""
    dhtb = parse_dhtb_header(data)
    raw_end = dhtb["trailer_offset"]
    if raw_end + 0x60 > len(data):
        return raw_end
    max_end = raw_end + 0x60
    for sz_off, off_off in ((0x20, 0x28), (0x30, 0x38), (0x50, 0x58)):
        seg_sz = struct.unpack_from("<Q", data, raw_end + sz_off)[0]
        seg_off = struct.unpack_from("<Q", data, raw_end + off_off)[0]
        if seg_sz and seg_off and seg_off + seg_sz > max_end and seg_off + seg_sz <= len(data):
            max_end = seg_off + seg_sz
    return max_end


def parse_boot_control(misc_bytes: bytes) -> dict[str, Any]:
    """Decode Android bootloader_control structure at misc+2048."""
    if len(misc_bytes) < MISC_BC_OFFSET + 32:
        raise ValueError("misc image smaller than 2080 bytes")
    blk = misc_bytes[MISC_BC_OFFSET : MISC_BC_OFFSET + 32]
    if blk[4:8] != b"BCAB":
        raise ValueError(f"Invalid BCAB magic at misc+2048: {blk[4:8]!r}")
    crc_stored = struct.unpack_from("<I", blk, 28)[0]
    crc_calc = zlib.crc32(blk[:28]) & 0xFFFFFFFF
    if crc_stored != crc_calc:
        raise ValueError(f"BCAB CRC32 mismatch: stored=0x{crc_stored:08x} calc=0x{crc_calc:08x}")
    suffix = blk[:4].split(b"\x00", 1)[0].decode("ascii", "replace")
    slots = {}
    for idx, name in ((12, "a"), (14, "b")):
        info = blk[idx]
        slots[name] = {
            "priority": info & 0x0F,
            "tries_remaining": (info >> 4) & 0x07,
            "successful": bool((info >> 7) & 0x01),
            "raw_byte": info,
        }
    return {
        "suffix": suffix,
        "version": blk[8],
        "nb_slot": blk[9],
        "slots": slots,
        "crc32": f"0x{crc_stored:08x}",
        "raw_hex": blk.hex(),
    }


def build_slot_bcab_block(target_slot: str, *, trial: bool = False, tries: int = 2) -> bytes:
    """Build canonical 32-byte Android bootloader_control block matching upstream initramfs misc-bc-slot-*.bin layout.

    - trial=False (Android permanent): target=(prio=15, tries=7, successful=1 -> 0xFF), other=(prio=15, tries=0, successful=0 -> 0x0F).
    - trial=True  (Linux/OpenWrt trial): target=(prio=15, tries=tries, successful=0), other=(prio=14, tries=1, successful=1 -> 0x9E).
    """
    if target_slot not in ("a", "b") or not (1 <= tries <= 7):
        raise ValueError(f"Invalid target_slot={target_slot!r} or tries={tries!r}")
    blk = bytearray(32)
    blk[0:4] = f"_{target_slot}".encode("ascii") + b"\x00\x00"
    blk[4:8] = b"BCAB"
    blk[8] = 1
    blk[9] = 2
    active_off, other_off = (12, 14) if target_slot == "a" else (14, 12)
    if trial:
        blk[active_off] = 15 | (tries << 4)
        blk[other_off] = 14 | (1 << 4) | 0x80
    else:
        blk[active_off] = 15 | (7 << 4) | 0x80
        blk[other_off] = 15
    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
    return bytes(blk)


def build_android_trial_bcab_with_openwrt_fallback(android_slot: str, openwrt_slot: str, tries: int = 3) -> bytes:
    """Build canonical 32-byte BCAB arming a U-Boot hardware trial boot of Android with OpenWrt as proven fallback.

    - android_slot: (prio=15, tries=tries, successful=0) -> U-Boot decrements tries on every failed Android boot.
    - openwrt_slot: (prio=14, tries=7, successful=1 -> 0xFE) -> U-Boot falls back here once Android tries run out,
      instead of looping a crashing Android forever (endless USB re-enumeration).
    """
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot={android_slot!r}; expected 'a' or 'b'")
    if openwrt_slot != opposite_slot(android_slot):
        raise ValueError(f"Invalid openwrt_slot={openwrt_slot!r} for android_slot={android_slot!r}")
    if isinstance(tries, bool) or not isinstance(tries, int) or not (1 <= tries <= 7):
        raise ValueError(f"Invalid Android trial tries={tries!r}; expected 1..7")
    blk = bytearray(32)
    blk[0:4] = f"_{android_slot}".encode("ascii") + b"\x00\x00"
    blk[4:8] = b"BCAB"
    blk[8] = 1
    blk[9] = 2
    and_off, ow_off = (12, 14) if android_slot == "a" else (14, 12)
    blk[and_off] = 15 | (tries << 4)
    blk[ow_off] = 14 | (7 << 4) | 0x80
    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
    return bytes(blk)


def android_trial_fallback_bcab_variants(android_slot: str, openwrt_slot: str, *, max_tries: int = 3) -> frozenset[bytes]:
    """Exact CRC-valid BCAB states U-Boot can leave behind from the Android trial block (tries 0..max_tries).

    Android stays successful=0 with priority 15 (or 0 once U-Boot marks it unbootable); the OpenWrt fallback
    byte stays exactly 0xFE. Both suffix fields are accepted because U-Boot may record the slot it fell back to.
    """
    base = build_android_trial_bcab_with_openwrt_fallback(android_slot, openwrt_slot, tries=1)
    and_off = 12 if android_slot == "a" else 14
    out: set[bytes] = set()
    for suffix_slot in (android_slot, openwrt_slot):
        for prio in (15, 0):
            for t in range(0, max_tries + 1):
                blk = bytearray(base)
                blk[0:4] = f"_{suffix_slot}".encode("ascii") + b"\x00\x00"
                blk[and_off] = prio | (t << 4)
                struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
                out.add(bytes(blk))
    return frozenset(out)


def build_trial_bcab(current_blk: bytes, target_slot: str, tries: int = 3) -> bytes:
    """Build 32-byte BCAB trial block targeting 'a' or 'b' with fallback to opposite slot."""
    if len(current_blk) != 32 or current_blk[4:8] != b"BCAB":
        raise ValueError("Invalid current BCAB block")
    if target_slot not in ("a", "b") or not (1 <= tries <= 7):
        raise ValueError("Invalid target slot or tries count")
    blk = bytearray(current_blk)
    blk[:4] = f"_{target_slot}".encode("ascii") + b"\x00\x00"
    active_off, fallback_off = (12, 14) if target_slot == "a" else (14, 12)
    blk[active_off] = 15 | (tries << 4)
    blk[active_off + 1] &= ~1
    fb_byte = blk[fallback_off]
    fb_succ = fb_byte & 0x80
    fb_tries = (fb_byte >> 4) & 0x07
    if fb_succ and fb_tries == 0:
        fb_tries = 1
    blk[fallback_off] = fb_succ | (fb_tries << 4) | 14
    struct.pack_into("<I", blk, 28, zlib.crc32(blk[:28]) & 0xFFFFFFFF)
    return bytes(blk)


def derive_expected_rollback_bcab(stock_bcab: bytes, android_slot: str) -> bytes:
    """Preserve live Android BCAB when targeting android_slot and bootable, else canonical permanent BCAB."""
    if android_slot not in ("a", "b"):
        raise ValueError(f"Invalid android_slot {android_slot!r}")
    canonical = build_slot_bcab_block(android_slot, trial=False)
    try:
        info = parse_boot_control(b"\x00" * MISC_BC_OFFSET + stock_bcab)
    except ValueError:
        return canonical
    slot_meta = info["slots"][android_slot]
    slot_bootable = bool(slot_meta["successful"] or slot_meta["tries_remaining"])
    if info.get("suffix") == f"_{android_slot}" and slot_bootable:
        return stock_bcab
    return canonical


def parse_avb_footer(image: bytes) -> dict[str, int]:
    """Read 64-byte AVB0 footer at end of an Android partition image."""
    if len(image) < 64:
        raise ValueError("Image smaller than 64 bytes")
    footer = image[-64:]
    if footer[:4] != AVB_FOOTER_MAGIC:
        raise ValueError("Missing AVBf footer at image tail")
    major, minor, orig_size, vbmeta_offset, vbmeta_size = struct.unpack_from(">IIQQQ", footer, 4)
    if image[vbmeta_offset : vbmeta_offset + 4] != AVB0_MAGIC:
        raise ValueError(f"Missing AVB0 header at 0x{vbmeta_offset:x}")
    return {
        "major": major,
        "minor": minor,
        "original_image_size": orig_size,
        "vbmeta_offset": vbmeta_offset,
        "vbmeta_size": vbmeta_size,
    }


def decompress_lz4_legacy(blob: bytes) -> bytes:
    """Decompress Linux/Android LZ4-legacy stream using pure Python."""
    if not blob.startswith(LZ4_LEGACY_MAGIC):
        raise ValueError("Not an LZ4-legacy stream")
    pos = 4
    out = bytearray()
    total = len(blob)
    while pos + 4 <= total:
        blk_sz = struct.unpack_from("<I", blob, pos)[0]
        pos += 4
        if blk_sz == 0 or pos + blk_sz > total:
            break
        block = blob[pos : pos + blk_sz]
        pos += blk_sz
        bpos = 0
        while bpos < len(block):
            token = block[bpos]
            bpos += 1
            lit_len = token >> 4
            if lit_len == 15:
                while bpos < len(block):
                    add = block[bpos]
                    bpos += 1
                    lit_len += add
                    if add != 255:
                        break
            out.extend(block[bpos : bpos + lit_len])
            bpos += lit_len
            if bpos >= len(block):
                break
            match_off = struct.unpack_from("<H", block, bpos)[0]
            bpos += 2
            match_len = (token & 0x0F) + 4
            if (token & 0x0F) == 15:
                while bpos < len(block):
                    add = block[bpos]
                    bpos += 1
                    match_len += add
                    if add != 255:
                        break
            if match_off == 0 or match_off > len(out):
                raise ValueError(f"Invalid LZ4 backreference offset {match_off}")
            for _ in range(match_len):
                out.append(out[-match_off])
    return bytes(out)


def encode_lz4_legacy_stored(payload: bytes) -> bytes:
    """Encode payload as uncompressed LZ4-legacy blocks (pure Python, zero dependencies)."""
    out = bytearray(LZ4_LEGACY_MAGIC)
    max_lit = 4 << 20
    for start in range(0, max(1, len(payload)), max_lit):
        chunk = payload[start : start + max_lit]
        lit_len = len(chunk)
        blk = bytearray()
        if lit_len < 15:
            blk.append(lit_len << 4)
        else:
            blk.append(0xF0)
            rem = lit_len - 15
            while rem >= 255:
                blk.append(255)
                rem -= 255
            blk.append(rem)
        blk.extend(chunk)
        out.extend(struct.pack("<I", len(blk)))
        out.extend(blk)
    return bytes(out)


def parse_newc_cpio(blob: bytes) -> list[dict[str, Any]]:
    """Parse SVR4 newc (070701) CPIO archive until TRAILER!!!."""
    entries: list[dict[str, Any]] = []
    pos = 0
    while pos + 110 <= len(blob):
        magic = blob[pos : pos + 6]
        if magic != b"070701":
            raise ValueError(f"Unexpected CPIO magic at 0x{pos:x}: {magic!r}")
        hdr = blob[pos : pos + 110].decode("ascii")
        fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_start = pos + 110
        name = blob[name_start : name_start + namesize - 1].decode("utf-8", "replace")
        data_start = align_up(name_start + namesize, 4)
        data = blob[data_start : data_start + filesize]
        pos = align_up(data_start + filesize, 4)
        if name == "TRAILER!!!":
            break
        entries.append(
            {
                "name": name,
                "ino": fields[0],
                "mode": mode,
                "uid": fields[2],
                "gid": fields[3],
                "nlink": fields[4],
                "mtime": fields[5],
                "devmajor": fields[7],
                "devminor": fields[8],
                "rdevmajor": fields[9],
                "rdevminor": fields[10],
                "data": data,
            }
        )
    return entries


def encode_newc_cpio(entries: list[dict[str, Any]]) -> bytes:
    """Encode list of CPIO entry dicts into SVR4 newc (070701) CPIO bytes preserving all metadata fields."""
    out = bytearray()
    next_ino = max((int(it.get("ino") or 0) for it in entries), default=0) + 1
    for item in entries:
        name_b = item["name"].encode("utf-8") + b"\x00"
        data = item["data"]
        mode = int(item["mode"]) & 0xFFFFFFFF
        raw_ino = item.get("ino")
        if "ino" in item and raw_ino is not None:
            ino = int(raw_ino) & 0xFFFFFFFF
        else:
            ino = next_ino & 0xFFFFFFFF
            next_ino += 1
        uid = int(item.get("uid", 0)) & 0xFFFFFFFF
        gid = int(item.get("gid", 0)) & 0xFFFFFFFF
        raw_nlink = item.get("nlink")
        nlink = (int(raw_nlink) & 0xFFFFFFFF) if raw_nlink is not None else (2 if stat.S_ISDIR(mode) else 1)
        mtime = int(item.get("mtime", 0)) & 0xFFFFFFFF
        devmajor = int(item.get("devmajor", 0)) & 0xFFFFFFFF
        devminor = int(item.get("devminor", 0)) & 0xFFFFFFFF
        rdevmajor = int(item.get("rdevmajor", 0)) & 0xFFFFFFFF
        rdevminor = int(item.get("rdevminor", 0)) & 0xFFFFFFFF
        fields = [
            ino,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            len(data) & 0xFFFFFFFF,
            devmajor,
            devminor,
            rdevmajor,
            rdevminor,
            len(name_b) & 0xFFFFFFFF,
            0,
        ]
        hdr = b"070701" + "".join(f"{x:08x}" for x in fields).encode("ascii") + name_b
        out.extend(hdr)
        out.extend(b"\x00" * ((-len(hdr)) % 4))
        out.extend(data)
        out.extend(b"\x00" * ((-len(data)) % 4))
    tname = b"TRAILER!!!\x00"
    tfields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(tname), 0]
    thdr = b"070701" + "".join(f"{x:08x}" for x in tfields).encode("ascii") + tname
    out.extend(thdr)
    out.extend(b"\x00" * ((-len(thdr)) % 4))
    return bytes(out)


def repack_boot_v4_with_avb(
    template: bytes,
    *,
    kernel: bytes | None = None,
    ramdisk: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Repack Android boot/init_boot v4 image preserving template AVB0/AVBf framing."""
    if not template.startswith(BOOT_MAGIC):
        raise ValueError("Missing ANDROID! magic")
    header_ver = struct.unpack_from("<I", template, 40)[0]
    if header_ver != 4:
        raise ValueError(f"Expected boot header v4, got {header_ver}")
    footer = parse_avb_footer(template)
    vbmeta = template[footer["vbmeta_offset"] : footer["vbmeta_offset"] + footer["vbmeta_size"]]
    old_k_sz = struct.unpack_from("<I", template, 8)[0]
    old_r_sz = struct.unpack_from("<I", template, 12)[0]
    page = 4096
    old_k_start = page
    old_r_start = old_k_start + align_up(old_k_sz, page)
    new_k = template[old_k_start : old_k_start + old_k_sz] if kernel is None else kernel
    new_r = template[old_r_start : old_r_start + old_r_sz] if ramdisk is None else ramdisk

    payload = bytearray(template[:page])
    struct.pack_into("<II", payload, 8, len(new_k), len(new_r))
    if new_k:
        payload.extend(new_k.ljust(align_up(len(new_k), page), b"\x00"))
    if new_r:
        payload.extend(new_r.ljust(align_up(len(new_r), page), b"\x00"))

    new_vbmeta_off = len(payload)
    if new_vbmeta_off + len(vbmeta) + 64 > len(template):
        raise ValueError(
            f"Repacked payload ({new_vbmeta_off} B) + AVB exceeds partition ({len(template)} B)"
        )
    out = bytearray(len(template))
    out[:new_vbmeta_off] = payload
    out[new_vbmeta_off : new_vbmeta_off + len(vbmeta)] = vbmeta
    new_footer = bytearray(template[-64:])
    struct.pack_into(">QQ", new_footer, 12, new_vbmeta_off, new_vbmeta_off)
    out[-64:] = new_footer
    result = bytes(out)
    return result, {
        "partition_size": len(result),
        "kernel_size": len(new_k),
        "ramdisk_size": len(new_r),
        "avb_offset": new_vbmeta_off,
        "avb_size": len(vbmeta),
        "sha256": sha256_bytes(result),
    }


def repack_vendor_boot_v4(
    template: bytes,
    extra_bootconfig: str,
    *,
    expected_dtb_sha256: str,
    ramdisk: bytes,
) -> tuple[bytes, dict[str, Any]]:
    """Repack vendor_boot v4 keeping device-native DTB and updating vendor_ramdisk + bootconfig."""
    if not template.startswith(VENDOR_BOOT_MAGIC):
        raise ValueError("Missing VNDRBOOT magic")
    header_ver, page, _k_addr, _r_addr, v_ram_sz = struct.unpack_from("<5I", template, 8)
    if header_ver != 4:
        raise ValueError(f"Expected vendor_boot v4, got {header_ver}")
    hdr_sz, dtb_sz, _dtb_addr = struct.unpack_from("<IIQ", template, 2096)
    tbl_sz, tbl_num, tbl_ent_sz, bc_sz = struct.unpack_from("<4I", template, 2112)
    footer = parse_avb_footer(template)
    vbmeta = template[footer["vbmeta_offset"] : footer["vbmeta_offset"] + footer["vbmeta_size"]]

    off_ram = align_up(hdr_sz, page)
    off_dtb = off_ram + align_up(v_ram_sz, page)
    off_tbl = off_dtb + align_up(dtb_sz, page)
    off_bc = off_tbl + align_up(tbl_sz, page)

    dtb_bytes = template[off_dtb : off_dtb + dtb_sz]
    if sha256_bytes(dtb_bytes) != expected_dtb_sha256:
        raise ValueError("vendor_boot_a DTB digest mismatch")
    # Repacking replaces vendor_ramdisk with a single generic platform ramdisk buffer, so emit one clean
    # VENDOR_RAMDISK_TYPE_PLATFORM (1) table entry with zeroed board_id/name (never copying fragment filters).
    if tbl_ent_sz < 16:
        raise ValueError(f"Invalid vendor_boot v4 ramdisk table entry size: {tbl_ent_sz} (expected >= 16)")
    ent_sz = tbl_ent_sz
    single_tbl = bytearray(ent_sz)
    struct.pack_into("<III", single_tbl, 0, len(ramdisk), 0, 1)
    old_bc_raw = template[off_bc : off_bc + bc_sz]

    cur_cmd = template[28:2076].split(b"\x00", 1)[0].decode("ascii", errors="strict")
    cmd_tokens = cur_cmd.split()
    for tok in extra_bootconfig.split():
        if tok not in cmd_tokens:
            cmd_tokens.append(tok)
    new_cmd = " ".join(cmd_tokens)
    cmd_bytes = new_cmd.encode("ascii") + b"\x00"
    if len(cmd_bytes) > 2048:
        raise ValueError("Combined vendor_boot cmdline exceeds 2048 bytes")

    hdr = bytearray(template[:off_ram])
    hdr[28:2076] = cmd_bytes.ljust(2048, b"\x00")
    struct.pack_into("<I", hdr, 24, len(ramdisk))
    struct.pack_into("<4I", hdr, 2112, len(single_tbl), 1, ent_sz, len(old_bc_raw))

    payload = bytearray(hdr)
    payload.extend(ramdisk.ljust(align_up(len(ramdisk), page), b"\x00"))
    payload.extend(dtb_bytes.ljust(align_up(len(dtb_bytes), page), b"\x00"))
    payload.extend(bytes(single_tbl).ljust(align_up(len(single_tbl), page), b"\x00"))
    payload.extend(old_bc_raw.ljust(align_up(len(old_bc_raw), page), b"\x00"))

    new_vbmeta_off = len(payload)
    if new_vbmeta_off + len(vbmeta) + 64 > len(template):
        raise ValueError("Repacked vendor_boot_b exceeds partition size")
    out = bytearray(len(template))
    out[:new_vbmeta_off] = payload
    out[new_vbmeta_off : new_vbmeta_off + len(vbmeta)] = vbmeta
    new_footer = bytearray(template[-64:])
    struct.pack_into(">QQQ", new_footer, 12, new_vbmeta_off, new_vbmeta_off, len(vbmeta))
    out[-64:] = new_footer
    result = bytes(out)
    return result, {
        "partition_size": len(result),
        "ramdisk_size": len(ramdisk),
        "dtb_sha256": expected_dtb_sha256,
        "cmdline": new_cmd,
        "avb_offset": new_vbmeta_off,
        "sha256": sha256_bytes(result),
    }


HOST_PLATFORMS: tuple[str, ...] = (
    "win64",
    "linux-x64",
    "linux-arm64",
    "macos",
    "android-arm64",
)


def detect_host_platform() -> str:
    """Detect canonical host platform ID for tool/driver resolution."""
    plat = sys.platform.lower()
    if plat == "win32":
        return "win64"
    if plat == "darwin":
        return "macos"
    is_android = bool(
        os.environ.get("TERMUX_VERSION")
        or Path("/data/data/com.termux/files/usr").is_dir()
        or Path("/system/build.prop").is_file()
    )
    if is_android:
        return "android-arm64"
    arch = platform.machine().lower()
    if arch in ("aarch64", "arm64", "armv8l", "armv8b"):
        return "linux-arm64"
    return "linux-x64"


def win_no_window_kwargs() -> dict[str, Any]:
    """Return CREATE_NO_WINDOW kwargs only on Windows hosts (empty dict on POSIX)."""
    if sys.platform == "win32" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def ensure_executable(path: Path) -> Path:
    """Ensure executable mode bits are set on POSIX binaries extracted from archives."""
    if not _host_is_windows() and path.is_file():
        mode = path.stat().st_mode
        if not (mode & stat.S_IXUSR):
            try:
                path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
    return path


def resolve_tool(
    name: str,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    *,
    platform_id: str | None = None,
    prefer_variant: str | None = None,
) -> Path:
    """Resolve bundled per-platform or system PATH executable (spd_dump, adb, etc.)."""
    plat = platform_id or detect_host_platform()
    if name == "spd_dump":
        android_cands = (
            [
                tools_dir / "host-tools-android-arm64/bin/spd_dump-termux-usb",
                tools_dir / "host-tools-android-arm64/bin/spd_dump-su",
            ]
            if prefer_variant == "termux-usb"
            else [
                tools_dir / "host-tools-android-arm64/bin/spd_dump-su",
                tools_dir / "host-tools-android-arm64/bin/spd_dump",
                tools_dir / "host-tools-android-arm64/bin/spd_dump-termux-usb",
            ]
        )
        per_plat = {
            "win64": [
                tools_dir / "host-tools-win64/spd_dump_251/spd_dump.exe",
                tools_dir / "spd_dump_251/spd_dump.exe",
            ],
            "linux-x64": [
                tools_dir / "host-tools-linux-x64/bin/spd_dump",
                tools_dir / "host-tools-linux-x64/spd_dump",
            ],
            "linux-arm64": [
                tools_dir / "host-tools-linux-arm64/bin/spd_dump",
                tools_dir / "host-tools-linux-arm64/spd_dump",
            ],
            "macos": [
                tools_dir / "host-tools-macos/bin/spd_dump",
                tools_dir / "host-tools-macos/spd_dump",
            ],
            "android-arm64": android_cands,
        }
        cands = per_plat.get(plat, [])
    elif name == "adb":
        per_plat = {
            "win64": [
                tools_dir / "host-tools-win64/platform-tools/adb.exe",
                tools_dir / "platform-tools/adb.exe",
            ],
            "linux-x64": [
                tools_dir / "host-tools-linux-x64/platform-tools/adb",
                tools_dir / "platform-tools/adb",
            ],
            "linux-arm64": [
                tools_dir / "host-tools-linux-arm64/bin/adb",
            ],
            "macos": [
                tools_dir / "host-tools-macos/platform-tools/adb",
                tools_dir / "platform-tools/adb",
            ],
            "android-arm64": [
                tools_dir / "host-tools-android-arm64/bin/adb",
            ],
        }
        cands = per_plat.get(plat, [])
    else:
        cands = []

    for cand in cands:
        if cand.is_file():
            return ensure_executable(cand)

    which_names = [name]
    if name == "adb" and plat == "android-arm64":
        which_names = ["termux-adb", "adb"] if prefer_variant == "termux-adb" else ["adb", "termux-adb"]
    if _host_is_windows():
        if not getattr(sys, "frozen", False):
            cwd_res = Path.cwd().resolve()
            raw_entries = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p.strip() and p.strip() != "."]
            safe_entries: list[str] = []
            explicit_cwd_in_path = False
            for ent in raw_entries:
                try:
                    ent_res = Path(ent).resolve()
                except OSError:
                    continue
                if ent_res == cwd_res:
                    explicit_cwd_in_path = True
                else:
                    safe_entries.append(ent)
            search_path = os.pathsep.join(safe_entries)
            if search_path:
                old_ndc = os.environ.get("NoDefaultCurrentDirectoryInExePath")
                os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
                try:
                    for wname in which_names:
                        found = shutil.which(wname, path=search_path)
                        if found:
                            found_p = Path(found).resolve()
                            if explicit_cwd_in_path or found_p.parent != cwd_res:
                                return Path(found)
                finally:
                    if old_ndc is None:
                        os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
                    else:
                        os.environ["NoDefaultCurrentDirectoryInExePath"] = old_ndc
    else:
        for wname in which_names:
            found = shutil.which(wname)
            if found:
                return Path(found)

    raise FileNotFoundError(
        f"Tool '{name}' not found for platform '{plat}' in {tools_dir} or PATH. "
        f"Run scripts/bootstrap.sh (POSIX/Android) or scripts/bootstrap.ps1 (Windows), or fetch_assets.py."
    )
