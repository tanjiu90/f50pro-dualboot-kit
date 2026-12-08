#!/usr/bin/env python3
"""F50 Pro in-device OpenWrt patch updater (usign Ed25519 verify, O_NOFOLLOW I/O, transactional apply/rollback, supervised async jobs)."""
from __future__ import annotations

import argparse
import datetime
try:
    import fcntl
except ImportError:  # Windows host testing / build_patch inspection
    fcntl = None  # type: ignore[assignment]
import hashlib
import gzip
import io
import json
import os
import py_compile
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zlib
from pathlib import Path
from typing import Any

DEFAULT_REPO = "tanjiu90/f50pro-dualboot-kit"
DEFAULT_VERSION = "v1.1.5"
OPTIONAL_PACKS_ENABLED = False
MAX_META_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIG_BYTES = 4096
MAX_PATCH_BYTES = 20 * 1024 * 1024
MAX_PATCH_FILES = 512
MAX_PATCH_ENTRIES = 1024
RUNTIME_REL = "tmp/run/f50pro-updater"
INBOX_UPLOAD_REL = "etc/f50pro-updater/inbox/upload.tar.gz"

_TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
_SHA_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$")
_DIGEST_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$", re.I)
_BACKUP_NAME_RE = re.compile(r"^backup-[A-Za-z0-9._+-]+\.tar\.gz$")


def _is_valid_backup_name(name: str) -> bool:
    return bool(name and ".." not in name and _BACKUP_NAME_RE.fullmatch(name))

# Exact allowlist for core hot-patches: never touches /etc/config/*, partitions, or rootfs resize hooks.
CORE_ALLOWED_FILES: frozenset[str] = frozenset(
    {
        "usr/share/ucode/mu300/f50pro-capacity.uc",
        "opt/mu300/bin/f50pro-key-action",
        "usr/libexec/unisoc-modem/buttons",
        "www/luci-static/resources/mu300/buttons.js",
        "usr/libexec/f50pro-wifi-repeater.sh",
        "etc/hotplug.d/iface/95-f50pro-wwan-ap",
        "etc/init.d/f50pro-repeater",
        "usr/libexec/rpcd/f50pro-repeater",
        "usr/share/luci/menu.d/luci-app-f50pro-repeater.json",
        "usr/share/rpcd/acl.d/luci-app-f50pro-repeater.json",
        "www/luci-static/resources/view/network/wifi-repeater.js",
        "usr/libexec/f50pro-patch-updater.py",
        "etc/init.d/f50pro-updater",
        "usr/libexec/rpcd/f50pro-updater",
        "usr/share/luci/menu.d/luci-app-f50pro-updater.json",
        "usr/share/rpcd/acl.d/luci-app-f50pro-updater.json",
        "www/luci-static/resources/view/system/f50pro-updater.js",
    }
)

OPTIONAL_ALLOWED_PREFIXES: tuple[str, ...] = (
    "www/luci-static/f50pro-opt/",
    "www/luci-static/resources/view/f50pro-opt/",
    "usr/share/luci/menu.d/luci-opt-f50pro-",
    "usr/share/rpcd/acl.d/luci-opt-f50pro-",
    "usr/libexec/f50pro-opt-",
    "usr/libexec/rpcd/f50pro-opt-",
)

ALLOWED_RELOAD_SERVICES: frozenset[str] = frozenset(
    {"f50pro-repeater", "f50pro-updater", "f50pro-leds", "rpcd"}
)


def _sys_root() -> Path:
    raw = os.environ.get("F50PRO_UPDATER_ROOT", "/").strip() or "/"
    return Path(raw).resolve()


def _is_live_system() -> bool:
    return _sys_root() == Path("/").resolve() and os.name != "nt"


def _posix_nofollow_supported() -> bool:
    return os.name != "nt" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _root_path(rel: str) -> Path:
    root = _sys_root()
    clean = rel.lstrip("/")
    p = (root / clean).resolve()
    p.relative_to(root)
    return p


def _cfg_dir() -> Path:
    return _root_path("etc/f50pro-updater")


def _backup_dir() -> Path:
    return _cfg_dir() / "backups"


def _runtime_dir() -> Path:
    return _root_path(RUNTIME_REL)


def _state_file() -> Path:
    return _runtime_dir() / "state.json"


def _job_file() -> Path:
    return _runtime_dir() / "job.json"


def _jobs_file() -> Path:
    return _runtime_dir() / "jobs.json"


def _job_log_file() -> Path:
    return _runtime_dir() / "job.log"


def _uploads_dir() -> Path:
    return _runtime_dir() / "uploads"


def _lock_file() -> Path:
    return _runtime_dir() / "updater.lock"


def _split_clean_rel(rel_path: str) -> list[str]:
    clean = rel_path.lstrip("/")
    if not clean or "\x00" in clean or "\\" in clean or any(ord(c) < 32 for c in clean):
        raise ValueError(f"Unsafe relative path: {rel_path!r}")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Invalid relative path components: {rel_path!r}")
    return parts


def _open_parent_dir_nofollow(rel_path: str, *, create: bool = False, dir_mode: int = 0o755) -> tuple[int, str]:
    """Traverse from `_sys_root()` down to parent of `rel_path` strictly via O_DIRECTORY | O_NOFOLLOW."""
    parts = _split_clean_rel(rel_path)
    cur_fd = os.open(str(_sys_root()), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for comp in parts[:-1]:
            try:
                nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(comp, dir_mode, dir_fd=cur_fd)
                nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise ValueError(f"Refusing symlink/non-directory path component {comp!r} in {rel_path!r}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd, parts[-1]
    except Exception:
        os.close(cur_fd)
        raise


def _ensure_dir_nofollow(rel_dir: str, *, mode: int = 0o755) -> Path:
    parts = _split_clean_rel(rel_dir)
    if _posix_nofollow_supported():
        cur_fd = os.open(str(_sys_root()), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            uid_now = os.geteuid()
            for idx, comp in enumerate(parts):
                dmode = mode if idx == len(parts) - 1 else 0o755
                try:
                    nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                except FileNotFoundError:
                    os.mkdir(comp, dmode, dir_fd=cur_fd)
                    nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt_fd
                st = os.fstat(cur_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"Path component is not a directory: {comp!r} in {rel_dir}")
                if st.st_uid != uid_now:
                    raise RuntimeError(f"Directory component {comp!r} in {rel_dir} not owned by current user")
            os.fchmod(cur_fd, mode)
        finally:
            os.close(cur_fd)
        return _root_path("/".join(parts))

    cur = _sys_root()
    for comp in parts:
        cur = cur / comp
        if cur.exists():
            if _is_link_or_reparse(cur) or not cur.is_dir():
                raise ValueError(f"Refusing symlink/non-directory component: {cur}")
        else:
            cur.mkdir(parents=False, exist_ok=True)
    return cur


def _ensure_private_runtime_dir() -> Path:
    rdir = _ensure_dir_nofollow(RUNTIME_REL, mode=0o700)
    _ensure_dir_nofollow(f"{RUNTIME_REL}/uploads", mode=0o700)
    _ensure_dir_nofollow("etc/f50pro-updater", mode=0o755)
    _ensure_dir_nofollow("etc/f50pro-updater/inbox", mode=0o700)
    return rdir


def _windows_check_ancestry_no_reparse(rel_path: str) -> Path:
    cur = _sys_root()
    if _is_link_or_reparse(cur):
        raise ValueError(f"Refusing symlink root: {cur}")
    for comp in _split_clean_rel(rel_path):
        cur = cur / comp
        if cur.exists() and _is_link_or_reparse(cur):
            raise ValueError(f"Refusing symlink/reparse component: {cur}")
    dest = _root_path(rel_path)
    return dest


def _safe_stat_regular_nofollow(rel_path: str) -> tuple[bool, int]:
    """Return `(exists_regular, mode)` under `_sys_root()`, refusing symlinks or non-regular files."""
    if _posix_nofollow_supported():
        try:
            dfd, leaf = _open_parent_dir_nofollow(rel_path, create=False)
        except FileNotFoundError:
            return False, 0
        try:
            try:
                st = os.lstat(leaf, dir_fd=dfd)
            except FileNotFoundError:
                return False, 0
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing symlink or non-regular destination: {rel_path}")
            return True, stat.S_IMODE(st.st_mode)
        finally:
            os.close(dfd)

    dest = _windows_check_ancestry_no_reparse(rel_path)
    if not dest.exists():
        return False, 0
    if _is_link_or_reparse(dest) or not dest.is_file():
        raise ValueError(f"Refusing symlink or non-regular destination: {dest}")
    return True, stat.S_IMODE(dest.stat().st_mode)


def _safe_read_regular_nofollow(rel_path: str, *, max_bytes: int = MAX_PATCH_BYTES) -> bytes:
    if _posix_nofollow_supported():
        dfd, leaf = _open_parent_dir_nofollow(rel_path, create=False)
        try:
            rfd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
            try:
                st = os.fstat(rfd)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing non-regular file read: {rel_path}")
                if st.st_size > max_bytes:
                    raise ValueError(f"File exceeds size limit ({st.st_size} > {max_bytes}): {rel_path}")
                chunks: list[bytes] = []
                done = 0
                while True:
                    buf = os.read(rfd, 65536)
                    if not buf:
                        break
                    done += len(buf)
                    if done > max_bytes:
                        raise ValueError(f"File read exceeded size limit: {rel_path}")
                    chunks.append(buf)
                return b"".join(chunks)
            finally:
                os.close(rfd)
        finally:
            os.close(dfd)

    dest = _windows_check_ancestry_no_reparse(rel_path)
    if not dest.is_file() or dest.stat().st_size > max_bytes:
        raise ValueError(f"Invalid or oversized file: {dest}")
    return dest.read_bytes()


def _safe_atomic_write_nofollow(rel_path: str, data: bytes, *, mode: int = 0o644) -> None:
    if _posix_nofollow_supported():
        dfd, leaf = _open_parent_dir_nofollow(rel_path, create=True, dir_mode=0o755)
        tmp_name = f".{leaf}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        replaced = False
        try:
            try:
                st = os.lstat(leaf, dir_fd=dfd)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing overwriting symlink or non-regular destination: {rel_path}")
            except FileNotFoundError:
                pass
            tfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(tfd, view[written:])
                    if n <= 0:
                        raise OSError("Short write")
                    written += n
                os.fchmod(tfd, mode)
                os.fsync(tfd)
            finally:
                os.close(tfd)
            os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
            replaced = True
        finally:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except FileNotFoundError:
                pass
            except OSError:
                pass
            try:
                os.close(dfd)
            except OSError:
                if not replaced and sys.exc_info()[0] is None:
                    raise
        return

    dest = _windows_check_ancestry_no_reparse(rel_path)
    if dest.exists() and (_is_link_or_reparse(dest) or not dest.is_file()):
        raise ValueError(f"Refusing overwriting symlink or non-regular destination: {dest}")
    _atomic_write_bytes(dest, data, mode=mode)


def _safe_unlink_nofollow(rel_path: str) -> None:
    if _posix_nofollow_supported():
        try:
            dfd, leaf = _open_parent_dir_nofollow(rel_path, create=False)
        except FileNotFoundError:
            return
        try:
            try:
                st = os.lstat(leaf, dir_fd=dfd)
            except FileNotFoundError:
                return
            if stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing to unlink directory: {rel_path}")
            os.unlink(leaf, dir_fd=dfd)
        finally:
            os.close(dfd)
        return

    dest = _windows_check_ancestry_no_reparse(rel_path)
    if dest.exists() and not _is_link_or_reparse(dest) and dest.is_dir():
        raise ValueError(f"Refusing to unlink directory: {dest}")
    dest.unlink(missing_ok=True)


def parse_semver(tag: str) -> tuple[int, int, int, int, tuple[tuple[int, Any], ...]] | None:
    m = _TAG_RE.match((tag or "").strip())
    if not m:
        return None
    pre = (m.group(4) or "").strip()
    if not pre:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 1, ())
    parts = tuple(
        (0, int(tok)) if tok.isdigit() else (1, tok)
        for tok in pre.split(".")
    )
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0, parts)


def _max_semver_tag(*cands: str) -> str:
    best_tag = ""
    best_sv = None
    for c in cands:
        t = str(c or "").strip()
        sv = parse_semver(t)
        if sv is not None and (best_sv is None or sv > best_sv):
            best_sv = sv
            best_tag = t
    return best_tag


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file() or _is_link_or_reparse(path):
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _normalize_mirror_prefix(mirror: str) -> str:
    m = (mirror or "").strip()
    if not m:
        return ""
    if not m.startswith("https://") or any(c.isspace() or ord(c) < 32 for c in m):
        raise ValueError(f"镜像地址无效（必须为 https:// 开头且不含空白字符）: {m!r}")
    return m.rstrip("/") + "/"


def load_config() -> dict[str, Any]:
    cfg = _read_json(_cfg_dir() / "config.json", {})
    if not isinstance(cfg, dict):
        cfg = {}
    repo = str(cfg.get("repo") or DEFAULT_REPO).strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        repo = DEFAULT_REPO
    try:
        mirror = _normalize_mirror_prefix(str(cfg.get("mirror_prefix") or ""))
    except ValueError:
        mirror = ""
    try:
        interval_h = max(1, min(168, int(cfg.get("check_interval_hours", 12))))
    except Exception:
        interval_h = 12
    return {
        "repo": repo,
        "auto_check": bool(cfg.get("auto_check", True)),
        "check_interval_hours": interval_h,
        "mirror_prefix": mirror,
        "channel": "stable",
    }


def save_config(cfg: dict[str, Any]) -> dict[str, Any]:
    repo = str(cfg.get("repo") or DEFAULT_REPO).strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        raise ValueError(f"Invalid repo slug: {repo!r}")
    mirror = _normalize_mirror_prefix(str(cfg.get("mirror_prefix") or ""))
    interval_h = max(1, min(168, int(cfg.get("check_interval_hours", 12))))
    clean = {
        "repo": repo,
        "auto_check": bool(cfg.get("auto_check", True)),
        "check_interval_hours": interval_h,
        "mirror_prefix": mirror,
        "channel": "stable",
    }
    _ensure_dir_nofollow("etc/f50pro-updater", mode=0o755)
    _safe_atomic_write_nofollow("etc/f50pro-updater/config.json", (json.dumps(clean, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), mode=0o644)
    return clean


def load_version_state() -> dict[str, Any]:
    ver = _read_json(_cfg_dir() / "version.json", {})
    if not isinstance(ver, dict):
        ver = {}
    core = str(ver.get("core_version") or DEFAULT_VERSION).strip()
    if not _TAG_RE.match(core):
        core = DEFAULT_VERSION
    core_floor = _max_semver_tag(str(ver.get("core_floor") or ""), core, DEFAULT_VERSION) or DEFAULT_VERSION
    opt = ver.get("optional_packs")
    if not isinstance(opt, dict):
        opt = {}
    opt_clean = {str(k): str(v) for k, v in opt.items()}
    raw_floors = ver.get("optional_floors")
    if not isinstance(raw_floors, dict):
        raw_floors = {}
    opt_floors: dict[str, str] = {}
    for k in set(opt_clean.keys()) | set(raw_floors.keys()):
        m = _max_semver_tag(str(raw_floors.get(k) or ""), str(opt_clean.get(k) or ""))
        if m:
            opt_floors[str(k)] = m
    raw_opt_files = ver.get("optional_pack_files")
    if not isinstance(raw_opt_files, dict):
        raw_opt_files = {}
    opt_files: dict[str, list[str]] = {}
    for k, v in raw_opt_files.items():
        pid_k = str(k).strip()
        if not _PACK_ID_RE.match(pid_k) or not isinstance(v, list):
            continue
        clean_list = sorted(
            {
                str(p).strip()
                for p in v
                if isinstance(p, str) and _is_allowed_relpath(str(p).strip(), pack=pid_k)
            }
        )
        if clean_list:
            opt_files[pid_k] = clean_list
    return {
        "core_version": core,
        "core_floor": core_floor,
        "optional_packs": opt_clean,
        "optional_floors": opt_floors,
        "optional_pack_files": opt_files,
        "updated_at": str(ver.get("updated_at") or ""),
    }


def save_version_state(state: dict[str, Any]) -> None:
    _ensure_dir_nofollow("etc/f50pro-updater", mode=0o755)
    _safe_atomic_write_nofollow(
        "etc/f50pro-updater/version.json",
        (json.dumps(state, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o644,
    )


_LOCK_STATE_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, dict[str, Any]] = {}


class _ReentrantLockHandle:
    def __init__(self, key: str) -> None:
        self._key = key
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        raw_to_close = None
        with _LOCK_STATE_GUARD:
            st = _PROCESS_LOCKS.get(self._key)
            if st is not None:
                st["depth"] -= 1
                if st["depth"] <= 0:
                    raw_to_close = st.get("fh")
                    _PROCESS_LOCKS.pop(self._key, None)
        if raw_to_close is not None:
            try:
                raw_to_close.close()
            except Exception:
                pass


def _acquire_lock(*, wait_seconds: float = 0.0):
    _ensure_private_runtime_dir()
    lp = _lock_file()
    lock_key = str(lp)
    tid = threading.get_ident()
    deadline = time.monotonic() + max(0.0, wait_seconds)
    while True:
        with _LOCK_STATE_GUARD:
            cur_st = _PROCESS_LOCKS.get(lock_key)
            if cur_st is not None and cur_st.get("tid") == tid:
                cur_st["depth"] += 1
                return _ReentrantLockHandle(lock_key)
        if cur_st is not None:
            if time.monotonic() < deadline:
                time.sleep(0.05)
                continue
            raise RuntimeError("另一个补丁更新任务正在运行，请稍后重试。")

        if _posix_nofollow_supported():
            fd = os.open(lock_key, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            fh = os.fdopen(fd, "a+", encoding="utf-8")
        else:
            if lp.exists() and _is_link_or_reparse(lp):
                raise ValueError("Refusing symlink lock file")
            fh = lp.open("a+", encoding="utf-8")

        try:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            fh.close()
            if time.monotonic() < deadline:
                time.sleep(0.05)
                continue
            raise RuntimeError("另一个补丁更新任务正在运行，请稍后重试。") from exc

        registered = False
        with _LOCK_STATE_GUARD:
            if lock_key not in _PROCESS_LOCKS:
                _PROCESS_LOCKS[lock_key] = {"tid": tid, "depth": 1, "fh": fh}
                registered = True
        if registered:
            return _ReentrantLockHandle(lock_key)
        fh.close()
        if time.monotonic() >= deadline:
            raise RuntimeError("另一个补丁更新任务正在运行，请稍后重试。")
        time.sleep(0.05)


def _publish_remote_state_serialized(build_state_fn: Any) -> dict[str, Any]:
    """Serialize cached remote-state publication under the updater lock against the latest version.json."""
    lock_fh = _acquire_lock(wait_seconds=30.0)
    try:
        fresh_ver = load_version_state()
        state = build_state_fn(fresh_ver)
        _safe_atomic_write_nofollow(
            f"{RUNTIME_REL}/state.json",
            (json.dumps(state, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
            mode=0o600,
        )
        return state
    finally:
        lock_fh.close()


def _http_get_bytes(url: str, *, timeout: float = 15.0, accept: str = "*/*", max_bytes: int = MAX_PATCH_BYTES) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "f50pro-openwrt-updater/1.0",
            "Accept": accept,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        cl = resp.headers.get("Content-Length")
        if cl and cl.isdigit() and int(cl) > max_bytes:
            raise ValueError(f"Far file size {cl} exceeds limit {max_bytes}")
        chunks: list[bytes] = []
        done = 0
        while buf := resp.read(1 << 16):
            done += len(buf)
            if done > max_bytes:
                raise ValueError(f"Download exceeded safety limit {max_bytes} B")
            chunks.append(buf)
        return b"".join(chunks)


def _candidate_urls(url: str, mirror_prefix: str) -> list[str]:
    if mirror_prefix and url.startswith("https://github.com/"):
        return [f"{mirror_prefix}{url}", url]
    return [url]


def _require_usign_state() -> tuple[bool, str | None, Path]:
    pubkey_path = _cfg_dir() / "pubkey.usign"
    if pubkey_path.exists() and (_is_link_or_reparse(pubkey_path) or not pubkey_path.is_file()):
        raise ValueError("Invalid pubkey.usign file")
    has_pub = pubkey_path.is_file()
    usign_bin = shutil.which("usign")
    if has_pub and not usign_bin:
        raise RuntimeError("已安装发布者公钥 pubkey.usign，但系统缺少 /usr/bin/usign 验签程序，已拒绝执行。")
    return has_pub, usign_bin, pubkey_path


def _verify_usign_bytes(msg_bytes: bytes, sig_bytes: bytes, pubkey_path: Path) -> bool:
    usign_bin = shutil.which("usign")
    if not usign_bin or not pubkey_path.is_file() or _is_link_or_reparse(pubkey_path):
        return False
    with tempfile.TemporaryDirectory(prefix="f50usign_") as td:
        msg_p = Path(td) / "msg"
        sig_p = Path(td) / "msg.sig"
        msg_p.write_bytes(msg_bytes)
        sig_p.write_bytes(sig_bytes)
        try:
            res = subprocess.run(
                [usign_bin, "-V", "-q", "-p", str(pubkey_path), "-x", str(sig_p), "-m", str(msg_p)],
                capture_output=True,
                timeout=10,
            )
            return res.returncode == 0
        except Exception:
            return False


def _parse_sha256sums(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        m = _SHA_LINE_RE.match(ln)
        if m:
            out[Path(m.group(2)).name] = m.group(1).lower()
    return out


def _annotate_manifest(manifest: dict[str, Any], ver_state: dict[str, Any], *, trust_channel: str, mirror_used: str = "") -> dict[str, Any]:
    tag = str(manifest.get("tag") or "").strip()
    if not _TAG_RE.match(tag):
        raise ValueError(f"Invalid manifest release tag: {tag!r}")
    core = manifest.get("core") if isinstance(manifest.get("core"), dict) else {}
    remote_core_ver = str(core.get("version") or tag).strip()
    cur_core_ver = ver_state["core_version"]
    cur_sv = parse_semver(cur_core_ver)
    rem_sv = parse_semver(remote_core_ver)
    update_avail = bool(rem_sv is not None and (cur_sv is None or rem_sv > cur_sv))

    installed_opts = ver_state.get("optional_packs") or {}
    opt_out: list[dict[str, Any]] = []
    if OPTIONAL_PACKS_ENABLED:
        for item in manifest.get("optional_packs") or []:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or "").strip()
            pver = str(item.get("version") or "").strip()
            if not _PACK_ID_RE.match(pid) or not _TAG_RE.match(pver):
                continue
            inst_ver = installed_opts.get(pid, "")
            inst_sv = parse_semver(inst_ver)
            p_sv = parse_semver(pver)
            opt_update = bool(p_sv is not None and (inst_sv is None or p_sv > inst_sv))
            opt_out.append(
                {
                    "id": pid,
                    "name": str(item.get("name") or pid),
                    "description": str(item.get("description") or ""),
                    "version": pver,
                    "installed_version": inst_ver or None,
                    "update_available": opt_update,
                    "archive": str(item.get("archive") or ""),
                    "url": str(item.get("url") or ""),
                    "sha256": str(item.get("sha256") or "").lower(),
                    "bytes": int(item.get("bytes") or 0),
                    "reload_services": list(item.get("reload_services") or []),
                }
            )

    return {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ok": True,
        "error": "",
        "trust_channel": trust_channel,
        "mirror_used": mirror_used,
        "current_version": cur_core_ver,
        "latest_version": remote_core_ver,
        "update_available": update_avail,
        "changelog": str(core.get("changelog") or manifest.get("changelog") or ""),
        "published_at": str(manifest.get("published_at") or ""),
        "core": {
            "version": remote_core_ver,
            "archive": str(core.get("archive") or f"f50pro-openwrt-patch-{tag}.tar.gz"),
            "url": str(core.get("url") or ""),
            "sha256": str(core.get("sha256") or "").lower(),
            "bytes": int(core.get("bytes") or 0),
            "reload_services": list(core.get("reload_services") or []),
        },
        "optional_packs": opt_out,
    }


def check_for_updates() -> dict[str, Any]:
    _ensure_private_runtime_dir()
    cfg = load_config()
    ver_state = load_version_state()
    repo = cfg["repo"]
    mirror = cfg["mirror_prefix"]
    has_pubkey, _usign_bin, pubkey_path = _require_usign_state()

    manifest_base = f"https://github.com/{repo}/releases/latest/download/openwrt-patch-latest.json"
    sig_base = f"{manifest_base}.sig"
    errors: list[str] = []

    if has_pubkey:
        for url_m, url_s in zip(_candidate_urls(manifest_base, mirror), _candidate_urls(sig_base, mirror)):
            try:
                m_raw = _http_get_bytes(url_m, timeout=12.0, max_bytes=MAX_META_BYTES)
                s_raw = _http_get_bytes(url_s, timeout=12.0, max_bytes=MAX_SIG_BYTES)
                if not _verify_usign_bytes(m_raw, s_raw, pubkey_path):
                    raise ValueError("usign signature verification failed")
                manifest = json.loads(m_raw.decode("utf-8"))
                used_mirror = mirror if mirror and url_m.startswith(mirror) else "github_direct"
                return _publish_remote_state_serialized(
                    lambda fv, m=manifest, mu=used_mirror: _annotate_manifest(
                        m,
                        fv,
                        trust_channel="usign_ed25519",
                        mirror_used=mu,
                    )
                )
            except Exception as exc:
                errors.append(f"{url_m}: {exc}")

    # Direct official GitHub Releases API fallback (never via mirror for metadata/digests)
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        raw_api = _http_get_bytes(api_url, timeout=12.0, accept="application/vnd.github+json", max_bytes=MAX_META_BYTES)
        rel = json.loads(raw_api.decode("utf-8"))
        tag = str(rel.get("tag_name") or "").strip()
        if not _TAG_RE.match(tag):
            raise ValueError(f"Unexpected tag from GitHub API: {tag!r}")
        dl_prefix = f"https://github.com/{repo}/releases/download/{tag}/"
        assets: dict[str, dict[str, Any]] = {}
        for item in rel.get("assets") or []:
            nm = str(item.get("name") or "")
            u = str(item.get("browser_download_url") or "")
            if not nm or not u.startswith(dl_prefix):
                continue
            dm = _DIGEST_RE.match(str(item.get("digest") or "").strip())
            assets[nm] = {
                "name": nm,
                "url": u,
                "size": int(item.get("size") or 0),
                "sha256": dm.group(1).lower() if dm else "",
            }

        sums: dict[str, str] = {}
        if "SHA256SUMS.txt" in assets:
            sums_raw = _http_get_bytes(assets["SHA256SUMS.txt"]["url"], timeout=12.0, max_bytes=512 * 1024)
            sums = _parse_sha256sums(sums_raw.decode("utf-8", errors="replace"))

        if "openwrt-patch-latest.json" in assets:
            lat_meta = assets["openwrt-patch-latest.json"]
            lat_sha = lat_meta["sha256"] or sums.get("openwrt-patch-latest.json", "")
            if len(lat_sha) != 64:
                raise ValueError("Missing trusted SHA-256 for openwrt-patch-latest.json")
            if has_pubkey and "openwrt-patch-latest.json.sig" not in assets:
                raise ValueError("Missing openwrt-patch-latest.json.sig required by local pubkey.usign")
            lat_bytes = _http_get_bytes(lat_meta["url"], timeout=12.0, max_bytes=MAX_META_BYTES)
            if _sha256_bytes(lat_bytes) != lat_sha:
                raise ValueError("openwrt-patch-latest.json SHA-256 mismatch")
            if has_pubkey:
                sig_bytes = _http_get_bytes(assets["openwrt-patch-latest.json.sig"]["url"], timeout=12.0, max_bytes=MAX_SIG_BYTES)
                if not _verify_usign_bytes(lat_bytes, sig_bytes, pubkey_path):
                    raise ValueError("usign signature verification failed on GitHub release manifest")
            manifest = json.loads(lat_bytes.decode("utf-8"))
            return _publish_remote_state_serialized(
                lambda fv, m=manifest, hp=has_pubkey: _annotate_manifest(
                    m,
                    fv,
                    trust_channel=("usign_ed25519" if hp else "github_direct_api"),
                    mirror_used="github_direct",
                )
            )

        patch_name = f"f50pro-openwrt-patch-{tag}.tar.gz"
        if patch_name not in assets:
            raise ValueError(f"Release {tag} 尚未包含 OpenWrt 补丁包 ({patch_name})")
        if has_pubkey:
            raise ValueError(f"已启用 pubkey.usign 强制验签，但 Release {tag} 缺少签名清单")
        p_meta = assets[patch_name]
        p_sha = p_meta["sha256"] or sums.get(patch_name, "")
        if len(p_sha) != 64:
            raise ValueError(f"Missing trusted SHA-256 for {patch_name}")
        synthetic_manifest = {
            "schema_version": 1,
            "tag": tag,
            "published_at": str(rel.get("published_at") or ""),
            "changelog": str(rel.get("body") or f"GitHub Release {tag}")[:1000],
            "core": {
                "version": tag,
                "archive": patch_name,
                "url": p_meta["url"],
                "sha256": p_sha,
                "bytes": p_meta["size"],
            },
            "optional_packs": [],
        }
        return _publish_remote_state_serialized(
            lambda fv, sm=synthetic_manifest: _annotate_manifest(
                sm,
                fv,
                trust_channel="github_direct_api",
                mirror_used="github_direct",
            )
        )
    except Exception as exc:
        errors.append(f"github_api: {exc}")

    err_state = _publish_remote_state_serialized(
        lambda fv, errs=list(errors): {
            "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ok": False,
            "error": "; ".join(errs),
            "current_version": fv["core_version"],
            "latest_version": fv["core_version"],
            "update_available": False,
            "changelog": "",
            "optional_packs": [],
        }
    )
    raise RuntimeError(err_state["error"])


def _is_allowed_relpath(rel_path: str, *, pack: str) -> bool:
    if not rel_path or "\x00" in rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    if any(ord(c) < 32 for c in rel_path):
        return False
    parts = [p for p in rel_path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    norm = "/".join(parts)
    if norm.startswith("etc/config/") or norm == "etc/config" or norm.startswith("dev/"):
        return False
    if pack == "core":
        return norm in CORE_ALLOWED_FILES
    if not _PACK_ID_RE.match(pack):
        return False
    scoped_dir_prefixes = (
        f"www/luci-static/f50pro-opt/{pack}/",
        f"www/luci-static/resources/view/f50pro-opt/{pack}/",
        f"usr/libexec/f50pro-opt-{pack}/",
        f"usr/libexec/rpcd/f50pro-opt-{pack}/",
    )
    scoped_exact = {
        f"usr/share/luci/menu.d/luci-opt-f50pro-{pack}.json",
        f"usr/share/rpcd/acl.d/luci-opt-f50pro-{pack}.json",
        f"usr/libexec/f50pro-opt-{pack}",
        f"usr/libexec/rpcd/f50pro-opt-{pack}",
    }
    if norm in scoped_exact or any(norm.startswith(pref) for pref in scoped_dir_prefixes):
        return True
    for base in (f"usr/libexec/f50pro-opt-{pack}.", f"usr/libexec/rpcd/f50pro-opt-{pack}."):
        if norm.startswith(base) and "/" not in norm[len(base) :]:
            return True
    return False


def _validate_archive_member_rel(name: str) -> str:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise ValueError(f"Unsafe tar member path: {name!r}")
    if any(ord(c) < 32 for c in name):
        raise ValueError(f"Control character in tar path: {name!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Path traversal in tar path: {name!r}")
    return "/".join(parts)


def _read_bounded_tar_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    max_item_bytes: int,
    budget_remaining: int,
) -> bytes:
    eff_limit = min(max_item_bytes, budget_remaining)
    if member.size < 0 or member.size > eff_limit:
        raise ValueError(f"Patch member exceeds safety size limit: {member.name} ({member.size} > {eff_limit})")
    fh = tf.extractfile(member)
    if fh is None:
        raise ValueError(f"Cannot extract patch member: {member.name}")
    chunks: list[bytes] = []
    done = 0
    while buf := fh.read(65536):
        done += len(buf)
        if done > eff_limit:
            raise ValueError(f"Extracted patch stream exceeded limit: {member.name}")
        chunks.append(buf)
    return b"".join(chunks)


def _posix_open_abs_parent_dir_nofollow(abs_str: str, *, err_label: str) -> tuple[int, str]:
    parts = [p for p in abs_str.split("/") if p]
    if not parts:
        raise ValueError(f"Refusing root/empty path for {err_label}: {abs_str!r}")
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for comp in parts[:-1]:
            try:
                nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                raise FileNotFoundError(f"{err_label} missing: {abs_str}") from exc
            except OSError as exc:
                raise ValueError(f"Refusing symlink or non-directory parent in {err_label} ({exc}): {abs_str}") from exc
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd, parts[-1]
    except Exception:
        os.close(cur_fd)
        raise


def _read_path_regular_nofollow(path: Path, *, max_bytes: int = MAX_PATCH_BYTES) -> bytes:
    raw_str = os.fspath(path)
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Unsafe patch archive path: {path!r}")
    if _posix_nofollow_supported():
        abs_str = os.path.abspath(raw_str)
        dfd, leaf = _posix_open_abs_parent_dir_nofollow(abs_str, err_label="Patch archive")
        try:
            open_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
            try:
                rfd = os.open(leaf, open_flags, dir_fd=dfd)
            except FileNotFoundError as exc:
                raise FileNotFoundError(f"Patch archive missing: {path}") from exc
            except OSError as exc:
                raise ValueError(f"Refusing symlink or inaccessible patch archive ({exc}): {path}") from exc
        finally:
            os.close(dfd)

        try:
            st = os.fstat(rfd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular patch archive: {path}")
            if st.st_size > max_bytes:
                raise ValueError(f"Patch archive exceeds maximum size limit ({st.st_size} > {max_bytes})")
            chunks: list[bytes] = []
            done = 0
            while True:
                buf = os.read(rfd, 65536)
                if not buf:
                    break
                done += len(buf)
                if done > max_bytes:
                    raise ValueError(f"Patch archive exceeds maximum size limit ({max_bytes})")
                chunks.append(buf)
            return b"".join(chunks)
        finally:
            os.close(rfd)

    abs_p = Path(os.path.abspath(raw_str))
    for anc in (abs_p, *abs_p.parents):
        if _is_link_or_reparse(anc):
            raise ValueError(f"Refusing symlink/reparse point in patch archive path: {anc}")
    if not abs_p.exists():
        raise FileNotFoundError(f"Patch archive missing: {path}")
    if not abs_p.is_file():
        raise ValueError(f"Refusing non-regular patch archive: {path}")
    st = abs_p.stat()
    if st.st_size > max_bytes:
        raise ValueError("Patch archive exceeds maximum size limit")
    with abs_p.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Patch archive exceeds maximum size limit")
    return raw


def _decompress_gzip_bounded(gz_bytes: bytes, *, max_uncompressed_bytes: int = MAX_PATCH_BYTES) -> bytes:
    if not gz_bytes:
        raise ValueError("Empty gzip archive")
    out = bytearray()
    view = memoryview(gz_bytes)
    pos = 0
    try:
        while pos < len(view):
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            while not decomp.eof:
                remaining_budget = max_uncompressed_bytes - len(out)
                if remaining_budget < 0:
                    raise ValueError("Decompressed archive exceeds maximum safety limit")
                if decomp.unconsumed_tail:
                    chunk = decomp.decompress(decomp.unconsumed_tail, remaining_budget + 1)
                else:
                    if pos >= len(view):
                        raise ValueError("Truncated gzip archive stream")
                    nxt = view[pos : pos + 65536]
                    pos += len(nxt)
                    chunk = decomp.decompress(nxt, remaining_budget + 1)
                if len(out) + len(chunk) > max_uncompressed_bytes:
                    raise ValueError(f"Decompressed archive exceeds maximum uncompressed size limit ({max_uncompressed_bytes} bytes)")
                out.extend(chunk)
            if decomp.unused_data:
                pos -= len(decomp.unused_data)
    except zlib.error as exc:
        raise ValueError(f"Invalid gzip archive stream: {exc}") from exc
    return bytes(out)


def _validate_syntax(staged_path: Path, rel_path: str, *, require_live_tools: bool | None = None) -> None:
    need_live = _is_live_system() if require_live_tools is None else bool(require_live_tools)
    if rel_path.endswith(".sh") or rel_path.startswith("etc/init.d/") or rel_path.startswith("etc/hotplug.d/"):
        sh_bin = shutil.which("sh")
        if sh_bin:
            r = subprocess.run([sh_bin, "-n", str(staged_path)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                raise ValueError(f"Shell syntax error in {rel_path}: {r.stderr.strip()}")
        elif need_live:
            raise RuntimeError(f"Missing 'sh' binary for live shell syntax check: {rel_path}")
    elif rel_path.endswith(".uc") or rel_path.startswith("usr/libexec/rpcd/"):
        is_sh_rpcd = False
        if not rel_path.endswith(".uc"):
            head = staged_path.read_bytes()[:128].lstrip()
            first_line = head.splitlines()[0] if head.splitlines() else b""
            if first_line.startswith(b"#!") and b"ucode" not in first_line and (
                b"/sh" in first_line or b" sh" in first_line or b"/ash" in first_line
            ):
                is_sh_rpcd = True
        if is_sh_rpcd:
            sh_bin = shutil.which("sh")
            if sh_bin:
                r = subprocess.run([sh_bin, "-n", str(staged_path)], capture_output=True, text=True, timeout=10)
                if r.returncode != 0:
                    raise ValueError(f"Shell rpcd syntax error in {rel_path}: {r.stderr.strip()}")
            elif need_live:
                raise RuntimeError(f"Missing 'sh' binary for live rpcd syntax check: {rel_path}")
        else:
            uc_bin = shutil.which("ucode")
            if uc_bin:
                r = subprocess.run([uc_bin, "-c", "-o", "/dev/null", str(staged_path)], capture_output=True, text=True, timeout=10)
                if r.returncode != 0:
                    raise ValueError(f"ucode syntax error in {rel_path}: {r.stderr.strip()}")
            elif need_live:
                raise RuntimeError(f"Missing 'ucode' binary for live ucode syntax check: {rel_path}")
    elif rel_path.endswith(".js"):
        node_bin = shutil.which("node")
        if node_bin:
            r = subprocess.run([node_bin, "--check", str(staged_path)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                raise ValueError(f"JavaScript syntax error in {rel_path}: {r.stderr.strip()}")
    elif rel_path.endswith(".py"):
        with tempfile.TemporaryDirectory(prefix="f50pyc_") as pyc_td:
            py_compile.compile(str(staged_path), cfile=str(Path(pyc_td) / "check.pyc"), doraise=True)
    elif rel_path.endswith(".json"):
        json.loads(staged_path.read_text(encoding="utf-8"))


def _default_mode_for_rel(rel_path: str, declared: str | None = None) -> int:
    if declared:
        mode = int(str(declared), 8) & 0o777
        if mode:
            return mode
    if (
        rel_path.endswith((".sh", ".py"))
        or rel_path.startswith(("etc/init.d/", "etc/hotplug.d/", "usr/libexec/rpcd/", "usr/libexec/unisoc-modem/", "usr/sbin/", "opt/mu300/bin/"))
    ):
        return 0o755
    return 0o644


def _reload_services_if_live(services: list[str], *, synchronous_rpcd: bool = False) -> None:
    if not _is_live_system():
        return
    sh_bin = shutil.which("sh")
    if not sh_bin:
        raise RuntimeError("Missing /bin/sh for live service reload")
    cmds: list[str] = []
    clean_svcs: list[str] = []
    for svc in services:
        if svc in ALLOWED_RELOAD_SERVICES and svc not in clean_svcs:
            clean_svcs.append(svc)
    if "rpcd" not in clean_svcs:
        clean_svcs.append("rpcd")
    for svc in clean_svcs:
        if svc == "rpcd":
            if synchronous_rpcd:
                cmds.append("( [ ! -x /etc/init.d/rpcd ] || /etc/init.d/rpcd reload )")
            else:
                cmds.append("(sleep 1 && /etc/init.d/rpcd reload) >/dev/null 2>&1 </dev/null &")
        elif svc == "f50pro-updater":
            # Delay updater daemon restart slightly so in-flight apply/rollback workers finish persisting state first.
            cmds.append("( [ ! -x /etc/init.d/f50pro-updater ] || ((sleep 1 && /etc/init.d/f50pro-updater restart) >/dev/null 2>&1 </dev/null &) )")
        else:
            cmds.append(f"( [ ! -x /etc/init.d/{svc} ] || /etc/init.d/{svc} restart )")
    res = subprocess.run([sh_bin, "-c", " && ".join(cmds)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    if res.returncode != 0:
        raise RuntimeError(f"Service reload failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}")


def _verify_live_updater_health() -> None:
    if not _is_live_system():
        return
    ubus_bin = shutil.which("ubus")
    if not ubus_bin:
        raise RuntimeError("Missing ubus CLI for post-OTA health verification")
    listed = False
    for _ in range(16):
        chk = subprocess.run([ubus_bin, "list", "f50pro-updater"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
        if chk.returncode == 0 and "f50pro-updater" in chk.stdout:
            listed = True
            break
        time.sleep(0.5)
    if not listed:
        raise RuntimeError("Post-reload ubus health check failed: f50pro-updater not registered")
    st_res = subprocess.run(
        [ubus_bin, "call", "f50pro-updater", "status"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if st_res.returncode != 0:
        raise RuntimeError(f"Post-reload ubus status failed (rc={st_res.returncode}): {st_res.stderr.strip()}")
    try:
        doc = json.loads(st_res.stdout)
    except Exception as exc:
        raise RuntimeError(f"Post-reload ubus status returned invalid JSON: {st_res.stdout!r}") from exc
    if not isinstance(doc, dict) or doc.get("ok") is not True:
        raise RuntimeError(f"Post-reload ubus status unhealthy: {doc!r}")


def _iter_valid_backup_files(bdir: Path) -> list[Path]:
    items: list[tuple[float, Path]] = []
    for p in bdir.glob("backup-*.tar.gz"):
        if _is_link_or_reparse(p) or not _is_valid_backup_name(p.name):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        items.append((st.st_mtime, p))
    items.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in items]


def _prune_backups(bdir: Path, keep: int = 5, *, protect_names: set[str] | None = None) -> None:
    protected = protect_names or set()
    items = _iter_valid_backup_files(bdir)
    protected_present = [p for p in items if p.name in protected]
    other_items = [p for p in items if p.name not in protected]
    allow_other = max(0, keep - len(protected_present))
    for stale in other_items[allow_other:]:
        if not _is_link_or_reparse(stale):
            _safe_unlink_nofollow(f"etc/f50pro-updater/backups/{stale.name}")


def _read_backup_pack(bp: Path) -> str:
    if _is_link_or_reparse(bp) or not bp.is_file():
        return ""
    try:
        with tarfile.open(bp, "r:gz") as tf:
            meta_m = tf.getmember("backup-meta.json")
            if not meta_m.isfile() or meta_m.size <= 0 or meta_m.size > MAX_MANIFEST_BYTES:
                return ""
            meta_bytes = _read_bounded_tar_member(tf, meta_m, max_item_bytes=MAX_MANIFEST_BYTES, budget_remaining=MAX_MANIFEST_BYTES)
        meta = json.loads(meta_bytes.decode("utf-8"))
        if not isinstance(meta, dict):
            return ""
        return str(meta.get("pack") or "core").strip()
    except Exception:
        return ""


def list_backups() -> list[dict[str, Any]]:
    bdir = _backup_dir()
    if not bdir.is_dir() or _is_link_or_reparse(bdir):
        return []
    out: list[dict[str, Any]] = []
    for p in _iter_valid_backup_files(bdir):
        pack = _read_backup_pack(p)
        if not pack or (not OPTIONAL_PACKS_ENABLED and pack != "core"):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        out.append({"name": p.name, "pack": pack, "size": st.st_size, "mtime": int(st.st_mtime)})
    return out


def _collect_live_pack_snapshot(cand_paths: list[str]) -> tuple[list[tuple[str, bytes, int]], list[str]]:
    existing: list[tuple[str, bytes, int]] = []
    absent: list[str] = []
    total_bytes = 0
    for target_rel in cand_paths:
        exists_reg, old_mode = _safe_stat_regular_nofollow(target_rel)
        if exists_reg:
            old_bytes = _safe_read_regular_nofollow(target_rel, max_bytes=MAX_PATCH_BYTES - total_bytes)
            total_bytes += len(old_bytes)
            if total_bytes > MAX_PATCH_BYTES:
                raise ValueError("Live full-pack snapshot exceeds maximum size limit")
            existing.append((target_rel, old_bytes, old_mode))
        else:
            absent.append(target_rel)
    return existing, absent


def _inspect_backup_tar(backup_name: str, *, cur_ver_state: dict[str, Any]) -> tuple[dict[str, Any], list[tuple[str, bytes, int]], list[str]]:
    if not _is_valid_backup_name(backup_name):
        raise ValueError(f"Invalid backup filename: {backup_name!r}")
    raw_bak = _safe_read_regular_nofollow(f"etc/f50pro-updater/backups/{backup_name}", max_bytes=MAX_PATCH_BYTES)
    tar_bak = _decompress_gzip_bounded(raw_bak, max_uncompressed_bytes=MAX_PATCH_BYTES)
    with tarfile.open(fileobj=io.BytesIO(tar_bak), mode="r:") as tf:
        meta_m = tf.getmember("backup-meta.json")
        if not meta_m.isfile():
            raise ValueError("Corrupt backup-meta.json entry")
        meta_bytes = _read_bounded_tar_member(tf, meta_m, max_item_bytes=MAX_MANIFEST_BYTES, budget_remaining=MAX_PATCH_BYTES)
        meta = json.loads(meta_bytes.decode("utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("Invalid backup-meta.json payload")
        pack = str(meta.get("pack") or "core").strip()
        if pack != "core" and not _PACK_ID_RE.match(pack):
            raise ValueError(f"Invalid pack in backup metadata: {pack!r}")
        if pack != "core" and not OPTIONAL_PACKS_ENABLED:
            raise ValueError("可选扩展包更新暂未启用，当前仅允许回滚核心补丁 (core)")

        snapshot_mode = str(meta.get("snapshot_mode") or "").strip()
        if snapshot_mode != "full_pack":
            expected_cur = cur_ver_state["core_version"] if pack == "core" else (cur_ver_state["optional_packs"].get(pack) or "")
            bak_new_ver = str(meta.get("new_version") or "").strip()
            if not bak_new_ver or bak_new_ver != expected_cur:
                raise ValueError(
                    f"Refusing non-adjacent legacy delta backup {backup_name}: backup new_version={bak_new_ver!r} != current={expected_cur!r}"
                )

        # Validate & load EVERY entry in memory before mutating any destination file on disk.
        total_budget = MAX_PATCH_BYTES
        staged_restore: list[tuple[str, bytes, int]] = []
        overwritten_set: set[str] = set()
        for item in meta.get("overwritten") or []:
            if not isinstance(item, dict) or not isinstance(item.get("path"), str):
                raise ValueError("Invalid overwritten entry in backup metadata")
            rel = str(item["path"])
            if not _is_allowed_relpath(rel, pack=pack):
                raise ValueError(f"Disallowed restore path in backup metadata: {rel!r}")
            member = tf.getmember(f"files/{rel}")
            if not member.isfile():
                raise ValueError(f"Non-regular entry in backup archive: {member.name}")
            blob = _read_bounded_tar_member(tf, member, max_item_bytes=MAX_PATCH_BYTES, budget_remaining=total_budget)
            total_budget -= len(blob)
            mode = int(str(item.get("mode") or "0o644"), 8) & 0o777
            staged_restore.append((rel, blob, mode or 0o644))
            overwritten_set.add(rel)

        unlink_candidates: set[str] = set()
        for added_rel in meta.get("added") or []:
            rel = str(added_rel)
            if not _is_allowed_relpath(rel, pack=pack):
                raise ValueError(f"Disallowed added-cleanup path in backup metadata: {rel!r}")
            unlink_candidates.add(rel)
        if snapshot_mode == "full_pack":
            for abs_rel in meta.get("absent") or []:
                rel = str(abs_rel)
                if not _is_allowed_relpath(rel, pack=pack):
                    raise ValueError(f"Disallowed absent-cleanup path in backup metadata: {rel!r}")
                unlink_candidates.add(rel)
            if pack == "core":
                unlink_candidates.update(CORE_ALLOWED_FILES)
            else:
                for tracked_rel in cur_ver_state.get("optional_pack_files", {}).get(pack, []):
                    if _is_allowed_relpath(tracked_rel, pack=pack):
                        unlink_candidates.add(tracked_rel)
        staged_unlink = sorted(p for p in unlink_candidates if p not in overwritten_set)
    return meta, staged_restore, staged_unlink


def _restore_backup_tar(
    backup_name: str,
    *,
    restore_floor: bool = False,
    parsed: tuple[dict[str, Any], list[tuple[str, bytes, int]], list[str]] | None = None,
    cur_ver_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ver_state = load_version_state() if cur_ver_state is None else cur_ver_state
    if parsed is None:
        meta, staged_restore, staged_unlink = _inspect_backup_tar(backup_name, cur_ver_state=ver_state)
    else:
        meta, staged_restore, staged_unlink = parsed
    cur_ver_state = ver_state
    pack = str(meta.get("pack") or "core").strip()
    overwritten_set = {rel for rel, _, _ in staged_restore}

    for rel, blob, mode in staged_restore:
        _safe_atomic_write_nofollow(rel, blob, mode=mode)
    for rel in staged_unlink:
        _safe_unlink_nofollow(rel)

    prev_state = meta.get("previous_version_state")
    prev_ver = str(meta.get("previous_version") or "").strip()
    if pack == "core":
        cand_core = str(prev_state.get("core_version") or prev_ver).strip() if isinstance(prev_state, dict) else prev_ver
        if parse_semver(cand_core) is not None:
            cur_ver_state["core_version"] = cand_core
        if restore_floor and isinstance(prev_state, dict):
            cand_floor = str(prev_state.get("core_floor") or "").strip()
            if parse_semver(cand_floor) is not None:
                cur_ver_state["core_floor"] = _max_semver_tag(cand_floor, cur_ver_state["core_version"], DEFAULT_VERSION) or DEFAULT_VERSION
    else:
        opts = dict(cur_ver_state.get("optional_packs") or {})
        prev_opts = prev_state.get("optional_packs") if isinstance(prev_state, dict) and isinstance(prev_state.get("optional_packs"), dict) else {}
        cand_opt = str(prev_opts.get(pack) or prev_ver).strip()
        if cand_opt in ("", "none"):
            opts.pop(pack, None)
        else:
            opts[pack] = cand_opt
        cur_ver_state["optional_packs"] = opts

        opt_files = dict(cur_ver_state.get("optional_pack_files") or {})
        prev_opt_files = (
            prev_state.get("optional_pack_files")
            if isinstance(prev_state, dict) and isinstance(prev_state.get("optional_pack_files"), dict)
            else None
        )
        if prev_opt_files is not None:
            restored_list = [
                str(p).strip()
                for p in (prev_opt_files.get(pack) or [])
                if isinstance(p, str) and _is_allowed_relpath(str(p).strip(), pack=pack)
            ]
        elif cand_opt in ("", "none"):
            restored_list = []
        else:
            restored_list = sorted(overwritten_set)
        if restored_list:
            opt_files[pack] = sorted(set(restored_list))
        else:
            opt_files.pop(pack, None)
        cur_ver_state["optional_pack_files"] = opt_files

        if restore_floor and isinstance(prev_state, dict):
            opt_floors = dict(cur_ver_state.get("optional_floors") or {})
            prev_floors = prev_state.get("optional_floors") if isinstance(prev_state.get("optional_floors"), dict) else {}
            cand_pf = str(prev_floors.get(pack) or "").strip()
            if parse_semver(cand_pf) is not None:
                opt_floors[pack] = cand_pf
            else:
                opt_floors.pop(pack, None)
            cur_ver_state["optional_floors"] = opt_floors

    cur_ver_state["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    save_version_state(cur_ver_state)
    _refresh_cached_remote_state_file(cur_ver_state)
    return meta


def _recompute_cached_remote_state(cached: Any, ver_state: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(cached, dict):
        return None
    out = dict(cached)
    cur_core_ver = str(ver_state.get("core_version") or DEFAULT_VERSION)
    out["current_version"] = cur_core_ver
    if out.get("ok") is True:
        latest_ver = str(out.get("latest_version") or "")
        cur_sv = parse_semver(cur_core_ver)
        rem_sv = parse_semver(latest_ver)
        out["update_available"] = bool(rem_sv is not None and (cur_sv is None or rem_sv > cur_sv))
    if not OPTIONAL_PACKS_ENABLED:
        out["optional_packs"] = []
    else:
        inst_opts = ver_state.get("optional_packs") or {}
        refreshed_opts: list[dict[str, Any]] = []
        for item in out.get("optional_packs") or []:
            if not isinstance(item, dict):
                continue
            cp = dict(item)
            pid = str(cp.get("id") or "")
            pver = str(cp.get("version") or "")
            inst_ver = str(inst_opts.get(pid) or "")
            inst_sv = parse_semver(inst_ver)
            p_sv = parse_semver(pver)
            cp["installed_version"] = inst_ver or None
            cp["update_available"] = bool(p_sv is not None and (inst_sv is None or p_sv > inst_sv))
            refreshed_opts.append(cp)
        out["optional_packs"] = refreshed_opts
    return out


def _refresh_cached_remote_state_file(ver_state: dict[str, Any]) -> bool:
    try:
        sf = _state_file()
        if _is_link_or_reparse(sf) or not sf.is_file():
            return True
        cached = _read_json(sf, None)
        updated = _recompute_cached_remote_state(cached, ver_state)
        if isinstance(updated, dict):
            _safe_atomic_write_nofollow(
                f"{RUNTIME_REL}/state.json",
                (json.dumps(updated, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                mode=0o600,
            )
        return True
    except Exception as exc:
        print(f"[WARN] Failed refreshing cached remote state: {exc}", file=sys.stderr, flush=True)
        try:
            _safe_unlink_nofollow(f"{RUNTIME_REL}/state.json")
        except Exception:
            pass
        return False


def apply_patch_archive(
    archive_path: Path,
    *,
    expected_pack: str = "core",
    expected_version: str = "",
    expected_sha256: str = "",
    allow_unsigned_local: bool = False,
    enforce_floor: bool = True,
) -> dict[str, Any]:
    if expected_pack != "core" and not OPTIONAL_PACKS_ENABLED:
        raise ValueError("可选扩展包更新暂未启用，当前仅允许核心补丁 (core)")
    if allow_unsigned_local and (_is_live_system() or os.environ.get("F50PRO_UPDATER_ROOT", "").strip() in ("", "/")):
        raise ValueError("Live OpenWrt system strictly forbids unsigned local patches")
    archive_raw = _read_path_regular_nofollow(archive_path, max_bytes=MAX_PATCH_BYTES)
    if expected_sha256 and _sha256_bytes(archive_raw) != expected_sha256.lower():
        raise ValueError("Patch archive SHA-256 mismatch against trusted manifest")
    tar_bytes = _decompress_gzip_bounded(archive_raw, max_uncompressed_bytes=MAX_PATCH_BYTES)

    has_pubkey, _usign_bin, pubkey_path = _require_usign_state()
    if not has_pubkey and not allow_unsigned_local:
        raise ValueError("未安装 pubkey.usign 公钥，拒绝应用未签名的补丁包。")

    seen_entries = 0
    seen_files = 0
    budget = MAX_PATCH_BYTES
    payload_blobs: dict[str, bytes] = {}
    manifest_bytes: bytes | None = None
    sig_bytes: bytes | None = None

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        while (member := tf.next()) is not None:
            seen_entries += 1
            if seen_entries > MAX_PATCH_ENTRIES:
                raise ValueError(f"Patch archive entry count exceeds safety limit ({MAX_PATCH_ENTRIES})")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Forbidden non-regular tar entry (symlink/hardlink/device): {member.name}")
            rel = _validate_archive_member_rel(member.name)
            if member.isdir():
                continue
            seen_files += 1
            if seen_files > MAX_PATCH_FILES:
                raise ValueError("Patch archive contains too many files")
            if rel == "patch-manifest.json":
                if manifest_bytes is not None:
                    raise ValueError("Duplicate patch-manifest.json in patch archive")
                data = _read_bounded_tar_member(tf, member, max_item_bytes=MAX_MANIFEST_BYTES, budget_remaining=budget)
                manifest_bytes = data
            elif rel == "patch-manifest.json.sig":
                if sig_bytes is not None:
                    raise ValueError("Duplicate patch-manifest.json.sig in patch archive")
                data = _read_bounded_tar_member(tf, member, max_item_bytes=MAX_SIG_BYTES, budget_remaining=budget)
                sig_bytes = data
            elif rel.startswith("files/"):
                data = _read_bounded_tar_member(tf, member, max_item_bytes=MAX_PATCH_BYTES, budget_remaining=budget)
                target_rel = rel[len("files/") :]
                if target_rel in payload_blobs:
                    raise ValueError(f"Duplicate file in patch archive: {target_rel}")
                payload_blobs[target_rel] = data
            else:
                raise ValueError(f"Unexpected entry outside files/ in patch archive: {rel}")
            budget -= len(data)

    if manifest_bytes is None:
        raise ValueError("Patch archive missing patch-manifest.json")
    if has_pubkey:
        if sig_bytes is None:
            raise ValueError("Patch archive missing patch-manifest.json.sig")
        if not _verify_usign_bytes(manifest_bytes, sig_bytes, pubkey_path):
            raise ValueError("Offline/local patch signature verification failed (usign)")

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("Invalid patch-manifest.json format")
    pack = str(manifest.get("pack") or "core").strip()
    if pack != expected_pack:
        raise ValueError(f"Patch pack mismatch: got {pack!r}, expected {expected_pack!r}")
    if pack != "core" and not OPTIONAL_PACKS_ENABLED:
        raise ValueError("可选扩展包更新暂未启用，当前仅允许核心补丁 (core)")
    if pack != "core" and not _PACK_ID_RE.match(pack):
        raise ValueError(f"Invalid optional pack id: {pack!r}")
    version = str(manifest.get("version") or "").strip()
    ver_sv = parse_semver(version)
    if ver_sv is None:
        raise ValueError(f"Invalid patch version: {version!r}")
    if expected_version and version != expected_version:
        raise ValueError(f"Patch inner version {version!r} does not match expected {expected_version!r}")

    ver_state = load_version_state()
    if enforce_floor:
        floor_str = ver_state["core_floor"] if pack == "core" else ver_state["optional_floors"].get(pack, "")
        floor_sv = parse_semver(floor_str)
        if floor_sv is not None and ver_sv < floor_sv:
            raise ValueError(f"Refusing patch downgrade: {version} < floor {floor_str}")

    declared_files = manifest.get("files")
    if not isinstance(declared_files, dict) or not declared_files:
        raise ValueError("patch-manifest.json missing non-empty 'files' map")
    if set(declared_files.keys()) != set(payload_blobs.keys()):
        raise ValueError("Patch payload files do not exactly match patch-manifest.json")

    validated_specs: list[tuple[str, bytes, int]] = []
    for target_rel, spec in sorted(declared_files.items()):
        if not _is_allowed_relpath(target_rel, pack=pack):
            raise ValueError(f"Refusing disallowed target path in patch: {target_rel!r}")
        if not isinstance(spec, dict):
            raise ValueError(f"Invalid file metadata for {target_rel}")
        exp_fsha = str(spec.get("sha256") or "").lower()
        raw = payload_blobs[target_rel]
        if len(exp_fsha) != 64 or _sha256_bytes(raw) != exp_fsha:
            raise ValueError(f"File SHA-256 mismatch inside patch: {target_rel}")
        mode = _default_mode_for_rel(target_rel, spec.get("mode"))
        validated_specs.append((target_rel, raw, mode))

    # Validate pre-apply backup metadata size BEFORE constructing backup tar OR touching staging/backup dirs on disk
    prev_ver_state_snapshot = json.loads(json.dumps(ver_state))
    prev_ver = ver_state["core_version"] if pack == "core" else (ver_state["optional_packs"].get(pack) or "none")
    safe_prev = re.sub(r"[^A-Za-z0-9._-]", "_", prev_ver) or "unknown"
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    backup_name = f"backup-{stamp}-{pack}-{safe_prev}-{uuid.uuid4().hex[:6]}.tar.gz"
    staged_targets = {t for t, _, _ in validated_specs}
    if pack == "core":
        cand_paths = sorted(set(CORE_ALLOWED_FILES) | staged_targets)
    else:
        tracked_prev = set(ver_state.get("optional_pack_files", {}).get(pack, []))
        cand_paths = sorted(tracked_prev | staged_targets)

    live_existing, absent = _collect_live_pack_snapshot(cand_paths)
    overwritten = [{"path": target_rel, "mode": oct(old_mode)} for target_rel, _, old_mode in live_existing]
    added = sorted(t for t in staged_targets if t in absent)
    meta_b = json.dumps(
        {
            "pack": pack,
            "snapshot_mode": "full_pack",
            "previous_version": prev_ver,
            "new_version": version,
            "previous_version_state": prev_ver_state_snapshot,
            "overwritten": overwritten,
            "absent": absent,
            "added": added,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(meta_b) > MAX_MANIFEST_BYTES:
        raise ValueError(f"Pre-apply backup metadata exceeds maximum size limit ({len(meta_b)} > {MAX_MANIFEST_BYTES})")

    with tempfile.TemporaryDirectory(prefix="f50patch_") as td:
        stage = Path(td)
        staged_meta: list[tuple[str, Path, bytes, int]] = []
        for target_rel, raw, mode in validated_specs:
            staged_p = stage / "staged" / target_rel
            staged_p.parent.mkdir(parents=True, exist_ok=True)
            staged_p.write_bytes(raw)
            _validate_syntax(staged_p, target_rel)
            staged_meta.append((target_rel, staged_p, raw, mode))

        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:") as bf:
            for target_rel, old_bytes, old_mode in live_existing:
                ti = tarfile.TarInfo(f"files/{target_rel}")
                ti.size = len(old_bytes)
                ti.mode = old_mode
                bf.addfile(ti, io.BytesIO(old_bytes))
                if tar_buf.tell() > MAX_PATCH_BYTES:
                    raise ValueError("Pre-apply full-pack uncompressed tar exceeds maximum size limit")
            mti = tarfile.TarInfo("backup-meta.json")
            mti.size = len(meta_b)
            mti.mode = 0o644
            bf.addfile(mti, io.BytesIO(meta_b))
        tar_bytes = tar_buf.getvalue()
        if len(tar_bytes) > MAX_PATCH_BYTES:
            raise ValueError("Pre-apply full-pack uncompressed tar exceeds maximum size limit")
        gz_bak = gzip.compress(tar_bytes, compresslevel=6, mtime=0)
        if len(gz_bak) > MAX_PATCH_BYTES:
            raise ValueError("Pre-apply full-pack backup exceeds maximum size limit")
        bdir = _ensure_dir_nofollow("etc/f50pro-updater/backups", mode=0o755)
        _safe_atomic_write_nofollow(f"etc/f50pro-updater/backups/{backup_name}", gz_bak, mode=0o600)
        _prune_backups(bdir, keep=5, protect_names={backup_name})

        try:
            for target_rel, _, raw, mode in staged_meta:
                _safe_atomic_write_nofollow(target_rel, raw, mode=mode)

            now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if pack == "core":
                ver_state["core_version"] = version
                ver_state["core_floor"] = _max_semver_tag(ver_state.get("core_floor", ""), version) or version
            else:
                ver_state["optional_packs"][pack] = version
                cur_pf = ver_state["optional_floors"].get(pack, "")
                ver_state["optional_floors"][pack] = _max_semver_tag(cur_pf, version) or version
                opt_files = dict(ver_state.get("optional_pack_files") or {})
                opt_files[pack] = sorted(set(opt_files.get(pack, [])) | staged_targets)
                ver_state["optional_pack_files"] = opt_files
            ver_state["updated_at"] = now_iso
            save_version_state(ver_state)
            _refresh_cached_remote_state_file(ver_state)

            svcs = [str(s) for s in (manifest.get("reload_services") or ["rpcd"]) if str(s) in ALLOWED_RELOAD_SERVICES]
            _reload_services_if_live(svcs, synchronous_rpcd=True)
            _verify_live_updater_health()
        except BaseException as orig_exc:
            try:
                _restore_backup_tar(backup_name, restore_floor=True)
                _reload_services_if_live(["f50pro-repeater", "f50pro-updater", "rpcd"], synchronous_rpcd=True)
                _verify_live_updater_health()
            except BaseException as rb_exc:
                if isinstance(orig_exc, Exception):
                    raise RuntimeError(f"补丁应用失败 ({orig_exc})，且自动回滚失败 ({rb_exc})") from orig_exc
                raise orig_exc from None
            raise

        return {
            "ok": True,
            "pack": pack,
            "previous_version": prev_ver,
            "version": version,
            "updated_files": [t for t, _, _, _ in staged_meta],
            "backup": backup_name,
            "version_state": ver_state,
        }


def apply_online_pack(pack: str = "core") -> dict[str, Any]:
    if pack != "core" and not OPTIONAL_PACKS_ENABLED:
        raise ValueError("可选扩展包更新暂未启用，当前仅允许核心补丁 (core)")
    state = check_for_updates()
    cfg = load_config()
    mirror = cfg["mirror_prefix"]
    ver_state = load_version_state()
    if pack == "core":
        spec = state["core"]
        cur_inst = ver_state["core_version"]
    else:
        spec = next((x for x in state.get("optional_packs") or [] if x.get("id") == pack), None)
        if spec is None:
            raise ValueError(f"未在远端补丁清单中找到可选包: {pack}")
        cur_inst = ver_state["optional_packs"].get(pack, "")

    target_ver = str(spec.get("version") or "").strip()
    if not target_ver or parse_semver(target_ver) is None:
        raise ValueError("远端清单缺少有效补丁版本号")
    cur_sv = parse_semver(cur_inst)
    tgt_sv = parse_semver(target_ver)
    if cur_sv is not None and tgt_sv is not None and tgt_sv < cur_sv:
        raise ValueError(f"拒绝降级安装 {pack}: {target_ver} < {cur_inst}")

    dl_url = str(spec.get("url") or "")
    exp_sha = str(spec.get("sha256") or "").lower()
    if not dl_url.startswith("https://") or len(exp_sha) != 64:
        raise ValueError("远端清单缺少有效 HTTPS 下载地址或 SHA-256")

    last_exc: Exception | None = None
    with tempfile.TemporaryDirectory(prefix="f50dl_") as td:
        arc = Path(td) / "download.tar.gz"
        downloaded = False
        for cand in _candidate_urls(dl_url, mirror):
            try:
                blob = _http_get_bytes(cand, timeout=30.0, max_bytes=MAX_PATCH_BYTES)
                arc.write_bytes(blob)
                if _sha256_file(arc) != exp_sha:
                    raise ValueError("下载补丁 SHA-256 校验失败")
                downloaded = True
                break
            except Exception as exc:
                last_exc = exc
                arc.unlink(missing_ok=True)
        if not downloaded:
            raise RuntimeError(f"下载或校验补丁失败：{last_exc}")
        return apply_patch_archive(
            arc,
            expected_pack=pack,
            expected_version=target_ver,
            expected_sha256=exp_sha,
            enforce_floor=True,
        )


def rollback_backup(backup_name: str = "") -> dict[str, Any]:
    bdir = _backup_dir()
    if backup_name:
        if not _is_valid_backup_name(backup_name):
            raise ValueError(f"Invalid backup filename: {backup_name!r}")
        bp = bdir / backup_name
        if _is_link_or_reparse(bp):
            raise ValueError(f"Refusing symlink backup file: {backup_name}")
        if not bp.is_file():
            raise FileNotFoundError(f"未找到指定补丁备份：{backup_name}")
    else:
        cands = [
            p
            for p in _iter_valid_backup_files(bdir)
            if OPTIONAL_PACKS_ENABLED or _read_backup_pack(p) == "core"
        ]
        if not cands:
            raise FileNotFoundError("未找到可回滚的补丁备份。")
        bp = cands[0]

    pre_rb_ver_state = json.loads(json.dumps(load_version_state()))
    parsed_bak = _inspect_backup_tar(bp.name, cur_ver_state=pre_rb_ver_state)
    meta_preview, staged_restore, staged_unlink = parsed_bak
    pack = str(meta_preview.get("pack") or "core").strip()
    snap_paths: set[str] = {rel for rel, _, _ in staged_restore} | set(staged_unlink)
    if pack == "core":
        snap_paths.update(CORE_ALLOWED_FILES)
    else:
        for tracked_rel in pre_rb_ver_state.get("optional_pack_files", {}).get(pack, []):
            if _is_allowed_relpath(tracked_rel, pack=pack):
                snap_paths.add(tracked_rel)
    pre_existing, pre_absent = _collect_live_pack_snapshot(sorted(snap_paths))

    try:
        meta = _restore_backup_tar(
            bp.name,
            parsed=parsed_bak,
            cur_ver_state=json.loads(json.dumps(pre_rb_ver_state)),
        )
        _reload_services_if_live(["f50pro-repeater", "f50pro-updater", "rpcd"], synchronous_rpcd=True)
        _verify_live_updater_health()
    except BaseException as orig_exc:
        try:
            for rel, blob, mode in pre_existing:
                _safe_atomic_write_nofollow(rel, blob, mode=mode)
            for rel in pre_absent:
                _safe_unlink_nofollow(rel)
            save_version_state(pre_rb_ver_state)
            _refresh_cached_remote_state_file(pre_rb_ver_state)
            _reload_services_if_live(["f50pro-repeater", "f50pro-updater", "rpcd"], synchronous_rpcd=True)
        except BaseException as rec_exc:
            if isinstance(orig_exc, Exception):
                raise RuntimeError(f"回滚失败 ({orig_exc})，且回滚前状态恢复失败 ({rec_exc})") from orig_exc
            raise orig_exc from None
        raise

    return {
        "ok": True,
        "restored_backup": bp.name,
        "pack": meta.get("pack"),
        "restored_version": meta.get("previous_version"),
        "version_state": load_version_state(),
    }


def _pid_is_alive(pid: Any) -> bool:
    try:
        pid_int = int(pid)
    except (TypeError, ValueError, OverflowError):
        return False
    if pid_int <= 0:
        return False
    if os.name == "nt":
        return False
    try:
        os.kill(pid_int, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _try_probe_lock_free() -> bool:
    try:
        fh = _acquire_lock(wait_seconds=0.0)
        fh.close()
        return True
    except Exception:
        return False


MAX_RECENT_JOBS = 16


def _load_recent_jobs() -> dict[str, dict[str, Any]]:
    raw = _read_json(_jobs_file(), {})
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for k, v in raw.items():
        if isinstance(k, str) and k and isinstance(v, dict):
            out[k] = v
    return out


def _save_recent_jobs(jobs: dict[str, dict[str, Any]]) -> None:
    _ensure_private_runtime_dir()
    _safe_atomic_write_nofollow(
        f"{RUNTIME_REL}/jobs.json",
        (json.dumps(jobs, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        mode=0o600,
    )


def _restore_job_file_best_effort(prev_job_obj: dict[str, Any] | None) -> None:
    """Restore previous job.json content (or remove job.json when previously absent) without erasing an intact record."""
    if isinstance(prev_job_obj, dict):
        if _read_json(_job_file(), None) == prev_job_obj:
            return
        try:
            _safe_atomic_write_nofollow(
                f"{RUNTIME_REL}/job.json",
                (json.dumps(prev_job_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                mode=0o600,
            )
        except BaseException:
            if _read_json(_job_file(), None) != prev_job_obj:
                try:
                    _safe_unlink_nofollow(f"{RUNTIME_REL}/job.json")
                except BaseException:
                    pass
        return
    try:
        _safe_unlink_nofollow(f"{RUNTIME_REL}/job.json")
    except BaseException:
        pass


def _write_job_state(
    payload: dict[str, Any],
    *,
    best_effort: bool = False,
    defer_recent: bool = False,
    sync_source_job: dict[str, Any] | None = None,
) -> list[str]:
    errs: list[str] = []
    try:
        _ensure_private_runtime_dir()
    except Exception as exc:
        errs.append(f"runtime_dir: {exc}")
        if not best_effort:
            raise
    jid = str(payload.get("job_id") or "").strip()
    prev_job = _read_json(_job_file(), None)
    raw_jobs = _load_recent_jobs()
    sync_src = prev_job if sync_source_job is None else sync_source_job
    prev_jid = str(sync_src.get("job_id") or "").strip() if isinstance(sync_src, dict) else ""
    prev_sole_terminal = bool(
        prev_jid
        and prev_jid != jid
        and isinstance(sync_src, dict)
        and not sync_src.get("running")
        and (prev_jid not in raw_jobs or bool(raw_jobs[prev_jid].get("running")))
    )
    _, synced_prev_jobs, _, prev_recent_dirty = _sync_job_and_recent(sync_src, raw_jobs)

    is_new_running_start = bool(jid and payload.get("running") is True and jid not in synced_prev_jobs)
    prev_jobs_snapshot = dict(raw_jobs)
    job_bytes = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    if is_new_running_start:
        # Stage job.json FIRST with _uncommitted_start=True so Ctrl-C or triple-fault cannot promote it into jobs.json later.
        staged_payload = {**payload, "_uncommitted_start": True}
        staged_bytes = (json.dumps(staged_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        try:
            _safe_atomic_write_nofollow(f"{RUNTIME_REL}/job.json", staged_bytes, mode=0o600)
        except BaseException as exc:
            if not isinstance(exc, Exception):
                _restore_job_file_best_effort(prev_job)
                raise
            errs.append(f"job.json: {exc}")
            if not best_effort:
                raise RuntimeError("; ".join(errs)) from exc
            return errs

        if defer_recent:
            return errs

        history_committed = False
        try:
            jobs = dict(synced_prev_jobs)
            jobs[jid] = dict(payload)
            while len(jobs) > MAX_RECENT_JOBS:
                jobs.pop(next(iter(jobs)))
            _save_recent_jobs(jobs)
            history_committed = True
            try:
                _safe_atomic_write_nofollow(f"{RUNTIME_REL}/job.json", job_bytes, mode=0o600)
            except Exception:
                pass
        except BaseException as exc:
            if not isinstance(exc, Exception) or not best_effort:
                need_jobs_restore = history_committed or not isinstance(exc, Exception)
                if not need_jobs_restore:
                    try:
                        need_jobs_restore = _load_recent_jobs() != prev_jobs_snapshot
                    except BaseException:
                        need_jobs_restore = True
                if need_jobs_restore:
                    try:
                        _save_recent_jobs(prev_jobs_snapshot)
                    except BaseException:
                        pass
                _restore_job_file_best_effort(prev_job)
                if not isinstance(exc, Exception):
                    raise
                errs.append(f"jobs.json: {exc}")
                raise RuntimeError("; ".join(errs)) from exc
            errs.append(f"jobs.json: {exc}")
        return errs

    deferred_non_exc: BaseException | None = None
    prev_promoted = True
    if prev_recent_dirty:
        try:
            _save_recent_jobs(synced_prev_jobs)
        except BaseException as exc:
            if not isinstance(exc, Exception) and deferred_non_exc is None:
                deferred_non_exc = exc
            prev_promoted = False
            errs.append(f"jobs.json: {exc or type(exc).__name__}")
            if prev_sole_terminal:
                errs.append(f"job.json: skipped overwrite to preserve unsynced terminal state for {prev_jid}")
                if deferred_non_exc is not None:
                    raise deferred_non_exc
                if not best_effort:
                    raise RuntimeError("; ".join(errs)) from exc
                return errs

    jobs_saved = prev_promoted
    if jid:
        try:
            jobs = dict(synced_prev_jobs)
            jobs.pop(jid, None)
            jobs[jid] = dict(payload)
            while len(jobs) > MAX_RECENT_JOBS:
                jobs.pop(next(iter(jobs)))
            _save_recent_jobs(jobs)
            jobs_saved = True
        except BaseException as exc:
            if not isinstance(exc, Exception) and deferred_non_exc is None:
                deferred_non_exc = exc
            jobs_saved = False
            errs.append(f"jobs.json: {exc or type(exc).__name__}")
    if prev_sole_terminal and not jobs_saved:
        # Never erase the only surviving terminal record for an earlier job when jobs.json promotion fails.
        errs.append(f"job.json: skipped overwrite to preserve unsynced terminal state for {prev_jid}")
    else:
        try:
            _safe_atomic_write_nofollow(f"{RUNTIME_REL}/job.json", job_bytes, mode=0o600)
        except BaseException as exc:
            if not isinstance(exc, Exception) and deferred_non_exc is None:
                deferred_non_exc = exc
            errs.append(f"job.json: {exc or type(exc).__name__}")
    if deferred_non_exc is not None:
        raise deferred_non_exc
    if errs and not best_effort:
        raise RuntimeError("; ".join(errs))
    return errs


def _claim_uploaded_file(upload_path: Path | None, job_id: str) -> Path:
    rdir = _ensure_private_runtime_dir()
    inbox_resolved = _root_path(INBOX_UPLOAD_REL)
    if upload_path is None or upload_path.resolve() == inbox_resolved:
        data = _safe_read_regular_nofollow(INBOX_UPLOAD_REL, max_bytes=MAX_PATCH_BYTES)
        if len(data) <= 0:
            raise ValueError("Uploaded patch file is empty")
        _safe_unlink_nofollow(INBOX_UPLOAD_REL)
    else:
        data = _read_path_regular_nofollow(upload_path, max_bytes=MAX_PATCH_BYTES)
        if len(data) <= 0:
            raise ValueError("Uploaded patch file is empty")
        if _posix_nofollow_supported():
            dfd, leaf = _posix_open_abs_parent_dir_nofollow(os.path.abspath(os.fspath(upload_path)), err_label="Uploaded patch")
            try:
                try:
                    os.unlink(leaf, dir_fd=dfd)
                except FileNotFoundError:
                    pass
            finally:
                os.close(dfd)
        else:
            upload_path.unlink(missing_ok=True)

    claimed_rel = f"{RUNTIME_REL}/uploads/{job_id}.tar.gz"
    _safe_atomic_write_nofollow(claimed_rel, data, mode=0o600)
    return rdir / "uploads" / f"{job_id}.tar.gz"


def _prepare_job_slot_locked() -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]]]:
    """Inspect concurrent job slot purely in memory without mutating or evicting 16-entry history."""
    raw_job = _read_json(_job_file(), None)
    raw_jobs = _load_recent_jobs()
    cur_job, _, _, _ = _sync_job_and_recent(raw_job, raw_jobs)
    if isinstance(cur_job, dict) and cur_job.get("running"):
        handoff_live = float(cur_job.get("handoff_until") or 0) > time.time()
        pid_live = _pid_is_alive(cur_job.get("pid"))
        if handoff_live or pid_live:
            raise RuntimeError("另一个补丁任务正在运行中，请稍后重试。")
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cur_job = _reconcile_stale_job_dict(cur_job, now_iso=now_iso)
    return (cur_job if isinstance(cur_job, dict) else None), raw_jobs


def _cleanup_aborted_start_job(job_id: str, *, restore_jobs: dict[str, dict[str, Any]] | None = None) -> None:
    """Best-effort removal or full snapshot restoration if initial start persistence fails."""
    try:
        if restore_jobs is not None:
            _save_recent_jobs(restore_jobs)
            return
        rj = _load_recent_jobs()
        rec = rj.get(job_id)
        if isinstance(rec, dict) and rec.get("running"):
            rj.pop(job_id, None)
            _save_recent_jobs(rj)
    except BaseException:
        pass


def _rollback_aborted_start(prev_job_snap: dict[str, Any] | None, claimed_file: str) -> None:
    """Restore previous job.json (if any) and drop temporary upload artifact when a start fails before worker launch."""
    try:
        if isinstance(prev_job_snap, dict):
            _safe_atomic_write_nofollow(
                f"{RUNTIME_REL}/job.json",
                (json.dumps(prev_job_snap, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                mode=0o600,
            )
        else:
            _safe_unlink_nofollow(f"{RUNTIME_REL}/job.json")
    except Exception:
        pass
    if claimed_file:
        try:
            Path(claimed_file).unlink(missing_ok=True)
        except OSError:
            pass


def _cmd_start_job(
    *,
    op: str,
    pack: str = "core",
    backup: str = "",
    upload_path: Path | None = None,
) -> dict[str, Any]:
    if op not in ("check", "apply", "apply-upload", "rollback"):
        raise ValueError(f"Unsupported job operation: {op!r}")
    if pack != "core" and not _PACK_ID_RE.match(pack):
        raise ValueError(f"Invalid pack id: {pack!r}")
    if pack != "core" and not OPTIONAL_PACKS_ENABLED:
        raise ValueError("可选扩展包更新暂未启用，当前仅允许核心补丁 (core)")
    if backup and not _is_valid_backup_name(backup):
        raise ValueError(f"Invalid backup name: {backup!r}")
    if op == "rollback" and backup and not OPTIONAL_PACKS_ENABLED:
        bp_chk = _backup_dir() / backup
        if not _is_link_or_reparse(bp_chk) and bp_chk.is_file() and _read_backup_pack(bp_chk) != "core":
            raise ValueError("可选扩展包更新暂未启用，当前仅允许回滚核心补丁 (core)")

    lock_fh = _acquire_lock()
    try:
        prev_job_snap, prev_jobs_snap = _prepare_job_slot_locked()
        prev_raw_job = _read_json(_job_file(), None)

        job_id = uuid.uuid4().hex[:16]
        claimed_file = ""
        expected_claimed = (
            str(_ensure_private_runtime_dir() / "uploads" / f"{job_id}.tar.gz")
            if op == "apply-upload"
            else ""
        )
        log_fd: int | None = None
        proc: subprocess.Popen[Any] | None = None
        state_write_started = False
        try:
            if op == "apply-upload":
                src_up = upload_path or _root_path(INBOX_UPLOAD_REL)
                claimed_file = str(_claim_uploaded_file(src_up, job_id))

            log_p = _job_log_file()
            _ensure_private_runtime_dir()
            if _posix_nofollow_supported():
                log_fd = os.open(str(log_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            else:
                log_fd = os.open(str(log_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)

            base_job: dict[str, Any] = {
                "job_id": job_id,
                "op": op,
                "pack": pack,
                "backup": backup,
                "upload_blob": claimed_file,
                "pid": 0,
                "running": True,
                "ok": None,
                "error": "",
                "handoff_until": time.time() + 5.0,
                "started_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            proc = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "run-job", "--job-id", job_id],
                stdin=subprocess.DEVNULL,
                stdout=log_fd,
                stderr=subprocess.STDOUT,
                close_fds=(os.name != "nt"),
                start_new_session=(os.name != "nt"),
            )
            os.close(log_fd)
            log_fd = None

            pid_val = int(getattr(proc, "pid", 0) or 0) if isinstance(getattr(proc, "pid", 0), int) else 0
            early_rc = proc.poll() if hasattr(proc, "poll") else None
            if isinstance(early_rc, int) and early_rc != 0:
                raise RuntimeError(f"后台任务启动后立即退出（rc={early_rc}）")

            base_job["pid"] = pid_val
            # Persist job state ONLY after spawn succeeds while holding lock_fh so aborted starts never touch or evict history.
            state_write_started = True
            _write_job_state(base_job, best_effort=False, sync_source_job=prev_job_snap)
            return {"ok": True, "started": True, "job_id": job_id, "op": op, "pack": pack, "pid": pid_val}
        except BaseException:
            if state_write_started:
                try:
                    _save_recent_jobs(prev_jobs_snap)
                except BaseException:
                    pass
                _restore_job_file_best_effort(prev_raw_job)
            if log_fd is not None:
                try:
                    os.close(log_fd)
                except BaseException:
                    pass
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except BaseException:
                    try:
                        proc.kill()
                    except BaseException:
                        pass
            for up_cand in {claimed_file, expected_claimed}:
                if up_cand:
                    try:
                        Path(up_cand).unlink(missing_ok=True)
                    except BaseException:
                        pass
            raise
    finally:
        try:
            lock_fh.close()
        except Exception:
            pass
        except BaseException:
            try:
                lock_fh.close()
            except BaseException:
                pass
            raise


def _cmd_run_job(job_id: str) -> int:
    lock_fh = _acquire_lock(wait_seconds=4.0)
    claimed_p: Path | None = None
    try:
        raw_job = _read_json(_job_file(), None)
        synced_job, synced_recent, job_dirty, recent_dirty = _sync_job_and_recent(raw_job, _load_recent_jobs())

        term_rec: dict[str, Any] | None = None
        hist_cand = synced_recent.get(job_id)
        if isinstance(hist_cand, dict) and hist_cand.get("job_id") == job_id and not hist_cand.get("running"):
            term_rec = hist_cand
        elif isinstance(synced_job, dict) and synced_job.get("job_id") == job_id and not synced_job.get("running"):
            term_rec = synced_job
        if term_rec is not None:
            # Never replay an already-completed job even if one job state file retained running=True.
            if recent_dirty:
                try:
                    _save_recent_jobs(synced_recent)
                except Exception as exc:
                    print(f"[WARN] Failed syncing recent jobs on duplicate run {job_id}: {exc}", file=sys.stderr, flush=True)
            if job_dirty and isinstance(synced_job, dict):
                try:
                    _safe_atomic_write_nofollow(
                        f"{RUNTIME_REL}/job.json",
                        (json.dumps(synced_job, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                        mode=0o600,
                    )
                except Exception as exc:
                    print(f"[WARN] Failed syncing job record on duplicate run {job_id}: {exc}", file=sys.stderr, flush=True)
            if term_rec.get("ok") is True:
                res_obj = term_rec.get("result")
                if not isinstance(res_obj, dict):
                    res_obj = {"ok": True, "already_completed": True}
                print(json.dumps(res_obj, ensure_ascii=False))
                return 0
            print(json.dumps({"ok": False, "error": str(term_rec.get("error") or "job already finished")}, ensure_ascii=False))
            return 1

        job: Any = None
        if isinstance(synced_job, dict) and synced_job.get("job_id") == job_id and synced_job.get("running") is True:
            job = synced_job
        elif (not isinstance(raw_job, dict) or not raw_job.get("job_id")) and isinstance(hist_cand, dict) and hist_cand.get("running") is True:
            job = hist_cand
        if not isinstance(job, dict) or job.get("job_id") != job_id:
            raise RuntimeError(f"Job record not found or superseded: {job_id}")
        op = str(job.get("op") or "")
        pack = str(job.get("pack") or "core")
        backup = str(job.get("backup") or "")
        up_str = str(job.get("upload_blob") or "")
        if up_str:
            claimed_p = Path(up_str)

        op_ok = False
        res: dict[str, Any] = {}
        op_err = ""
        op_non_exc: BaseException | None = None
        try:
            if op == "check":
                res = check_for_updates()
            elif op == "apply":
                res = apply_online_pack(pack=pack)
            elif op == "apply-upload":
                if claimed_p is None:
                    raise FileNotFoundError("Claimed upload archive missing")
                res = apply_patch_archive(claimed_p, expected_pack=pack, allow_unsigned_local=False, enforce_floor=True)
            elif op == "rollback":
                res = rollback_backup(backup)
            else:
                raise ValueError(f"Unsupported job operation: {op!r}")
            op_ok = True
        except BaseException as exc:
            op_err = str(exc) or type(exc).__name__
            if not isinstance(exc, Exception):
                op_non_exc = exc

        finished_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        terminal_payload = (
            {
                "job_id": job_id,
                "op": op,
                "pack": pack,
                "pid": os.getpid(),
                "running": False,
                "ok": True,
                "error": "",
                "result": res,
                "finished_at": finished_iso,
            }
            if op_ok
            else {
                "job_id": job_id,
                "op": op,
                "pack": pack,
                "pid": os.getpid(),
                "running": False,
                "ok": False,
                "error": op_err,
                "finished_at": finished_iso,
            }
        )
        try:
            persist_errs = _write_job_state(terminal_payload, best_effort=True)
            if persist_errs:
                # Never overwrite an already committed operation outcome on secondary status write errors.
                print(
                    f"[WARN] Failed persisting job state for {job_id}: {'; '.join(persist_errs)}",
                    file=sys.stderr,
                    flush=True,
                )
        except BaseException:
            if op_non_exc is not None:
                raise op_non_exc from None
            raise

        if op_non_exc is not None:
            raise op_non_exc
        if op_ok:
            print(json.dumps(res, ensure_ascii=False))
            return 0
        print(json.dumps({"ok": False, "error": op_err}, ensure_ascii=False))
        return 1
    finally:
        if claimed_p is not None and not _is_link_or_reparse(claimed_p):
            claimed_p.unlink(missing_ok=True)
        lock_fh.close()


def _is_stale_running_job(rec: Any, *, now_ts: float | None = None) -> bool:
    if not isinstance(rec, dict) or not rec.get("running"):
        return False
    cur_t = time.time() if now_ts is None else now_ts
    return cur_t > float(rec.get("handoff_until") or 0) and not _pid_is_alive(rec.get("pid"))


def _reconcile_stale_job_dict(rec: dict[str, Any], *, now_iso: str) -> dict[str, Any]:
    out = dict(rec)
    out["running"] = False
    out["ok"] = False
    out["error"] = str(out.get("error") or "后台补丁任务异常退出（进程已终止）")
    out["finished_at"] = now_iso
    return out


def _sync_job_and_recent(
    job_obj: Any,
    recent_map: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], bool, bool]:
    job_dirty = False
    recent_dirty = False
    out_job = dict(job_obj) if isinstance(job_obj, dict) else None
    out_recent = dict(recent_map)
    if isinstance(out_job, dict) and out_job.get("_uncommitted_start"):
        u_jid = str(out_job.get("job_id") or "").strip()
        if u_jid and u_jid in out_recent:
            out_job.pop("_uncommitted_start", None)
            job_dirty = True
        else:
            out_job = dict(next(reversed(out_recent.values()))) if out_recent else None
            job_dirty = True
    if out_job is None and out_recent and not job_dirty:
        last_rec = next(reversed(out_recent.values()))
        if isinstance(last_rec, dict) and str(last_rec.get("job_id") or "").strip():
            out_job = dict(last_rec)
            job_dirty = True
    if out_job is not None:
        jid = str(out_job.get("job_id") or "").strip()
        if jid:
            hist = out_recent.get(jid)
            if hist is None:
                out_recent.pop(jid, None)
                out_recent[jid] = dict(out_job)
                while len(out_recent) > MAX_RECENT_JOBS:
                    out_recent.pop(next(iter(out_recent)))
                recent_dirty = True
            elif not out_job.get("running") and hist.get("running"):
                out_recent.pop(jid, None)
                out_recent[jid] = dict(out_job)
                while len(out_recent) > MAX_RECENT_JOBS:
                    out_recent.pop(next(iter(out_recent)))
                recent_dirty = True
            elif out_job.get("running") and not hist.get("running"):
                out_job = dict(hist)
                job_dirty = True
    return out_job, out_recent, job_dirty, recent_dirty


def _cmd_status() -> dict[str, Any]:
    _ensure_private_runtime_dir()
    cfg = load_config()
    ver = load_version_state()
    cached = _recompute_cached_remote_state(_read_json(_state_file(), None), ver)
    job = _read_json(_job_file(), None)
    recent_jobs = _load_recent_jobs()
    job, recent_jobs, pre_job_dirty, pre_recent_dirty = _sync_job_and_recent(job, recent_jobs)
    now_ts = time.time()
    needs_reconcile = (
        pre_job_dirty
        or pre_recent_dirty
        or _is_stale_running_job(job, now_ts=now_ts)
        or any(_is_stale_running_job(rj, now_ts=now_ts) for rj in recent_jobs.values())
    )
    if needs_reconcile:
        try:
            lock_fh = _acquire_lock(wait_seconds=0.0)
        except Exception:
            lock_fh = None
        if lock_fh is not None:
            try:
                now_ts2 = time.time()
                now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                fresh_job, fresh_recent, job_dirty, recent_dirty = _sync_job_and_recent(
                    _read_json(_job_file(), None),
                    _load_recent_jobs(),
                )
                if _is_stale_running_job(fresh_job, now_ts=now_ts2):
                    reconciled = _reconcile_stale_job_dict(fresh_job, now_iso=now_iso)
                    fresh_job = reconciled
                    job_dirty = True
                    r_jid = str(reconciled.get("job_id") or "").strip()
                    if r_jid:
                        fresh_recent.pop(r_jid, None)
                        fresh_recent[r_jid] = dict(reconciled)
                        while len(fresh_recent) > MAX_RECENT_JOBS:
                            fresh_recent.pop(next(iter(fresh_recent)))
                        recent_dirty = True

                for rjid, rrec in list(fresh_recent.items()):
                    if _is_stale_running_job(rrec, now_ts=now_ts2):
                        fresh_recent[rjid] = _reconcile_stale_job_dict(rrec, now_iso=now_iso)
                        recent_dirty = True
                if recent_dirty:
                    try:
                        _save_recent_jobs(fresh_recent)
                    except Exception as exc:
                        print(f"[WARN] Failed reconciling recent jobs history: {exc}", file=sys.stderr, flush=True)
                if job_dirty:
                    try:
                        if isinstance(fresh_job, dict):
                            _safe_atomic_write_nofollow(
                                f"{RUNTIME_REL}/job.json",
                                (json.dumps(fresh_job, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
                                mode=0o600,
                            )
                        else:
                            _safe_unlink_nofollow(f"{RUNTIME_REL}/job.json")
                    except Exception as exc:
                        print(f"[WARN] Failed reconciling active job record: {exc}", file=sys.stderr, flush=True)
                job = fresh_job
                recent_jobs = fresh_recent
            finally:
                lock_fh.close()
    pubkey_installed = (_cfg_dir() / "pubkey.usign").is_file()
    return {
        "ok": True,
        "config": cfg,
        "version": ver,
        "pubkey_installed": pubkey_installed,
        "remote": cached if isinstance(cached, dict) else None,
        "job": job if isinstance(job, dict) else None,
        "recent_jobs": recent_jobs,
        "backups": list_backups(),
    }


def _run_daemon() -> int:
    _ensure_private_runtime_dir()
    time.sleep(45)
    last_check = 0.0
    while True:
        cfg = load_config()
        if cfg["auto_check"]:
            now = time.monotonic()
            if last_check == 0.0 or (now - last_check) >= cfg["check_interval_hours"] * 3600.0:
                last_check = now
                try:
                    check_for_updates()
                except Exception:
                    pass
        time.sleep(300)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("check")
    sub.add_parser("daemon")

    p_cfg = sub.add_parser("set-config")
    p_cfg.add_argument("--auto-check", choices=("0", "1", "true", "false"))
    p_cfg.add_argument("--interval-hours", type=int)
    p_cfg.add_argument("--mirror-prefix")

    p_app = sub.add_parser("apply")
    p_app.add_argument("--pack", default="core")
    p_app.add_argument("--file", type=Path)
    p_app.add_argument("--track-job", action="store_true")

    p_rb = sub.add_parser("rollback")
    p_rb.add_argument("--backup", default="")

    p_sj = sub.add_parser("start-job")
    p_sj.add_argument("--op", required=True, choices=("check", "apply", "apply-upload", "rollback"))
    p_sj.add_argument("--pack", default="core")
    p_sj.add_argument("--backup", default="")
    p_sj.add_argument("--upload-path", type=Path, default=None)

    p_rj = sub.add_parser("run-job")
    p_rj.add_argument("--job-id", required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "status":
            print(json.dumps(_cmd_status(), ensure_ascii=False))
            return 0
        if args.cmd == "daemon":
            return _run_daemon()
        if args.cmd == "check":
            res = check_for_updates()
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "set-config":
            cur = load_config()
            if args.auto_check is not None:
                cur["auto_check"] = args.auto_check.lower() in ("1", "true")
            if args.interval_hours is not None:
                cur["check_interval_hours"] = args.interval_hours
            if args.mirror_prefix is not None:
                cur["mirror_prefix"] = args.mirror_prefix
            saved = save_config(cur)
            print(json.dumps({"ok": True, "config": saved}, ensure_ascii=False))
            return 0
        if args.cmd == "start-job":
            res = _cmd_start_job(
                op=args.op,
                pack=args.pack,
                backup=args.backup,
                upload_path=args.upload_path,
            )
            print(json.dumps(res, ensure_ascii=False))
            return 0
        if args.cmd == "run-job":
            return _cmd_run_job(args.job_id)
        if args.cmd == "apply":
            lock_fh = _acquire_lock()
            job_id = uuid.uuid4().hex[:16]
            op_ok = False
            res: dict[str, Any] = {}
            op_err = ""
            op_non_exc: BaseException | None = None
            try:
                if args.track_job:
                    prev_apply_snap, prev_apply_jobs = _prepare_job_slot_locked()
                    prev_apply_raw_job = _read_json(_job_file(), None)
                    try:
                        _write_job_state(
                            {"job_id": job_id, "op": "apply", "running": True, "pack": args.pack, "pid": os.getpid(), "ok": None, "error": ""},
                            sync_source_job=prev_apply_snap,
                        )
                    except BaseException:
                        _cleanup_aborted_start_job(job_id, restore_jobs=prev_apply_jobs)
                        _restore_job_file_best_effort(prev_apply_raw_job)
                        raise
                try:
                    if args.file is not None:
                        res = apply_patch_archive(
                            args.file,
                            expected_pack=args.pack,
                            allow_unsigned_local=False,
                        )
                    else:
                        res = apply_online_pack(pack=args.pack)
                    op_ok = True
                except BaseException as exc:
                    op_err = str(exc) or type(exc).__name__
                    if not isinstance(exc, Exception):
                        op_non_exc = exc

                if args.track_job:
                    finished_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    terminal_payload = (
                        {
                            "job_id": job_id,
                            "op": "apply",
                            "pack": args.pack,
                            "pid": os.getpid(),
                            "running": False,
                            "ok": True,
                            "error": "",
                            "result": res,
                            "finished_at": finished_iso,
                        }
                        if op_ok
                        else {
                            "job_id": job_id,
                            "op": "apply",
                            "pack": args.pack,
                            "pid": os.getpid(),
                            "running": False,
                            "ok": False,
                            "error": op_err,
                            "finished_at": finished_iso,
                        }
                    )
                    try:
                        persist_errs = _write_job_state(terminal_payload, best_effort=True)
                        if persist_errs:
                            print(
                                f"[WARN] Failed persisting job state for {job_id}: {'; '.join(persist_errs)}",
                                file=sys.stderr,
                                flush=True,
                            )
                    except BaseException:
                        if op_non_exc is not None:
                            raise op_non_exc from None
                        raise

                if op_non_exc is not None:
                    raise op_non_exc
                if op_ok:
                    print(json.dumps(res, ensure_ascii=False))
                    return 0
                raise RuntimeError(op_err)
            finally:
                lock_fh.close()
        if args.cmd == "rollback":
            lock_fh = _acquire_lock()
            try:
                res = rollback_backup(args.backup)
                print(json.dumps(res, ensure_ascii=False))
                return 0
            finally:
                lock_fh.close()
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
