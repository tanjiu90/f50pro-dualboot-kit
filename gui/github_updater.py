"""GitHub Release auto-updater with direct-GitHub trust anchor, protocol/policy gates, cross-process locking, and strict SHA-256 verification."""
from __future__ import annotations

import contextlib
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from pathlib import Path
from typing import Any, Callable, Iterator

GITHUB_REPO = "tanjiu90/f50pro-dualboot-kit"
GITHUB_API_LATEST = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"

KIT_MIN_PROTOCOL_VERSION = 2
KIT_MAX_PROTOCOL_VERSION = 2
EXPECTED_OPENWRT_ROOTFS = "openwrt-f50pro-25.12.6-base-rootfs.ext4"
PINNED_PUBLIC_OPENWRT_BASE_SHA256 = "a7b45618bc6cc6afc8b5b77dcc01a142c4661c6e7be83cc3e5f7e12355f645b4"
FORBIDDEN_PERSONAL_MARKERS: tuple[str, ...] = ("theme-f50v3", "vowifi")

PRESET_MIRRORS: tuple[tuple[str, str], ...] = (
    ("直连 GitHub (推荐有代理/海外)", ""),
    ("国内镜像 1 (ghfast.top，仅加速大包正文)", "https://ghfast.top/"),
    ("国内镜像 2 (gh-proxy.com，仅加速大包正文)", "https://gh-proxy.com/"),
    ("仅离线本地模式 (不联网)", "__OFFLINE__"),
)

_TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_SHA_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$")
_DIGEST_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$", re.I)

MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_EXTRACTED_BYTES = 64 * 1024 * 1024
MAX_EXTRACTED_FILES = 2000
MAX_EXTRACTED_ENTRIES = 2500

_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(0, 10)}
    | {f"LPT{i}" for i in range(0, 10)}
)
_WIN_INVALID_CHARS = frozenset('<>:"|?*')

_TAG_LOCKS_GUARD = threading.Lock()
_TAG_LOCKS: dict[tuple[str, str], threading.RLock] = {}
_TAG_LOCK_STATE = threading.local()


def _get_patch_manager_mod():
    if __name__ == "_f50_shell_upd":
        return importlib.import_module("_f50_shell_pm")
    return importlib.import_module("gui.patch_manager")


def parse_semver(tag: str) -> tuple[int, int, int, int, tuple[tuple[int, Any], ...]] | None:
    """Parse strict SemVer 2.0.0 `vX.Y.Z[-pre]` tag where pre-releases sort strictly below final releases."""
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


def _shared_lock_registry() -> dict[str, Any]:
    reg = getattr(sys, "_f50_tag_lock_registry", None)
    if not isinstance(reg, dict):
        reg = {
            "guard": threading.Lock(),
            "locks": {},
            "local": threading.local(),
        }
        setattr(sys, "_f50_tag_lock_registry", reg)
    return reg


def _get_tag_lock(store_key: str, tag: str) -> threading.RLock:
    reg = _shared_lock_registry()
    key = (store_key, tag)
    with reg["guard"]:
        lock = reg["locks"].get(key)
        if lock is None:
            lock = threading.RLock()
            reg["locks"][key] = lock
        return lock


@contextlib.contextmanager
def _cross_process_tag_lock(kit_store_dir: Path, tag: str) -> Iterator[None]:
    """Serialize tag cache extraction/swap across threads (reentrant across module reloads) AND separate OS processes."""
    reg = _shared_lock_registry()
    tlocal = reg["local"]
    store_key = str(kit_store_dir.resolve()).lower()
    lock_key = (store_key, tag)
    depths = getattr(tlocal, "depths", None)
    if depths is None:
        depths = {}
        tlocal.depths = depths
    with _get_tag_lock(store_key, tag):
        cur_depth = int(depths.get(lock_key, 0))
        if cur_depth > 0:
            depths[lock_key] = cur_depth + 1
            try:
                yield
            finally:
                depths[lock_key] = cur_depth
            return

        kit_store_dir.mkdir(parents=True, exist_ok=True)
        lock_file = kit_store_dir / f".lock-{tag}"
        fh = lock_file.open("a+b")
        locked = False
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                if fh.tell() == 0 and lock_file.stat().st_size == 0:
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            locked = True
            depths[lock_key] = 1
            yield
        finally:
            if depths.get(lock_key) == 1:
                depths.pop(lock_key, None)
            if locked:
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
            fh.close()


@contextlib.contextmanager
def _cross_process_store_lock(kit_store_dir: Path) -> Iterator[None]:
    """Serialize patch/floor/active-state mutations across the entire kit_store_dir."""
    with _cross_process_tag_lock(kit_store_dir, "__store__"):
        yield


def _read_bounded_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    max_bytes: int,
    label: str = "",
) -> bytes:
    """Stream-read a regular tar member in 64 KiB chunks enforcing exact byte limits before and during decompression."""
    nm = label or member.name
    if member.size < 0 or member.size > max_bytes:
        raise ValueError(f"压缩包条目体积超过安全上限 ({nm}: {member.size} > {max_bytes})")
    fh = tf.extractfile(member)
    if fh is None:
        raise ValueError(f"无法读取压缩包条目：{nm}")
    chunks: list[bytes] = []
    done = 0
    while buf := fh.read(65536):
        done += len(buf)
        if done > max_bytes:
            raise ValueError(f"压缩包解压流超过安全上限 ({nm}: > {max_bytes})")
        chunks.append(buf)
    return b"".join(chunks)


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _read_bounded_file_bytes(path: Path, max_bytes: int = MAX_ARCHIVE_BYTES) -> bytes:
    """Open regular non-link `path` ONCE and read bounded bytes in 64 KiB chunks."""
    if _is_link_or_reparse(path) or not path.is_file():
        raise ValueError(f"Refusing missing, symlink, or non-regular archive: {path}")
    with path.open("rb") as fh:
        chunks: list[bytes] = []
        done = 0
        while buf := fh.read(65536):
            done += len(buf)
            if done > max_bytes:
                raise ValueError(f"Archive exceeds maximum byte limit ({max_bytes}): {path}")
            chunks.append(buf)
        return b"".join(chunks)


def _decompress_gzip_bounded(gz_bytes: bytes, *, max_uncompressed_bytes: int) -> bytes:
    """Stream-decompress gzip payload up to `max_uncompressed_bytes` BEFORE tar header parsing."""
    if not gz_bytes:
        raise ValueError("Empty gzip archive")
    chunks: list[bytes] = []
    total = 0
    view = memoryview(gz_bytes)
    pos = 0
    total_len = len(view)
    try:
        while pos < total_len:
            dc = zlib.decompressobj(16 + zlib.MAX_WBITS)
            while pos < total_len and not dc.eof:
                step = view[pos : pos + 65536]
                pos += len(step)
                out = dc.decompress(step, max(0, max_uncompressed_bytes - total) + 1)
                total += len(out)
                if total > max_uncompressed_bytes:
                    raise ValueError(f"Tarball extracted size exceeds safety limit ({max_uncompressed_bytes} B)")
                chunks.append(out)
                while dc.unconsumed_tail and total <= max_uncompressed_bytes and not dc.eof:
                    out2 = dc.decompress(dc.unconsumed_tail, max(0, max_uncompressed_bytes - total) + 1)
                    total += len(out2)
                    if total > max_uncompressed_bytes:
                        raise ValueError(f"Tarball extracted size exceeds safety limit ({max_uncompressed_bytes} B)")
                    chunks.append(out2)
            if not dc.eof:
                raise ValueError("Truncated gzip archive stream")
            pos -= len(dc.unused_data)
            if pos < total_len and not any(view[pos:]):
                break
    except zlib.error as exc:
        raise ValueError(f"Invalid gzip archive stream: {exc}") from exc
    return b"".join(chunks)


def normalize_mirror_prefix(mirror: str) -> str:
    """Validate and normalize an optional HTTPS GitHub mirror prefix (never echoes rejected URLs)."""
    m = (mirror or "").strip()
    if not m or m == "__OFFLINE__":
        return m
    if any(c.isspace() or ord(c) < 32 for c in m):
        raise ValueError("镜像地址无效：不能包含空白或控制字符")
    try:
        parts = urllib.parse.urlsplit(m)
        _ = parts.port
    except ValueError:
        raise ValueError("镜像地址无效：URL 或端口格式不合法") from None
    if parts.scheme != "https" or not m.startswith("https://") or not parts.hostname:
        raise ValueError("镜像地址必须以 https:// 开头且包含有效主机名")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("镜像地址不能包含凭据、查询参数或片段")
    return m.rstrip("/") + "/"


def build_candidate_urls(url: str, mirror_prefix: str = "") -> list[str]:
    """Return ordered HTTPS download URLs for file content (mirror first, direct GitHub fallback)."""
    m = normalize_mirror_prefix(mirror_prefix)
    if m == "__OFFLINE__":
        raise RuntimeError("离线模式下已禁止访问网络或 GitHub。")
    if m and url.startswith("https://github.com/"):
        return [f"{m}{url}", url]
    return [url]


def _http_get_bytes(
    url: str,
    *,
    timeout: float = 30.0,
    accept: str = "*/*",
    max_bytes: int = MAX_ARCHIVE_BYTES,
    progress_cb: Callable[[int, int], None] | None = None,
) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "f50pro-dualboot-kit-gui/1.1.5",
            "Accept": accept,
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        cl_hdr = resp.headers.get("Content-Length")
        total = int(cl_hdr) if cl_hdr and cl_hdr.isdigit() else 0
        if total > max_bytes:
            raise ValueError(f"远端文件体积 ({total} B) 超过安全上限 ({max_bytes} B)")
        chunks: list[bytes] = []
        done = 0
        while True:
            buf = resp.read(1 << 18)
            if not buf:
                break
            done += len(buf)
            if done > max_bytes:
                raise ValueError(f"下载流超过安全上限 ({max_bytes} B)，已中止。")
            chunks.append(buf)
            if progress_cb:
                progress_cb(done, total)
        if cl_hdr and cl_hdr.isdigit() and done != total:
            raise ValueError(f"下载长度不符，预期 {total} B，实际 {done} B")
        return b"".join(chunks)


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse standard `SHA256SUMS.txt` into `{filename: lowercase_sha256}`."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _SHA_LINE_RE.match(line)
        if m:
            out[Path(m.group(2)).name] = m.group(1).lower()
    return out


def fetch_latest_release_info(
    *,
    repo: str = GITHUB_REPO,
    mirror_prefix: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Query GitHub REST API DIRECTLY (never through an untrusted mirror) to obtain release tag & trusted digests."""
    if normalize_mirror_prefix(mirror_prefix) == "__OFFLINE__":
        raise RuntimeError("离线模式下已禁止访问网络或 GitHub。")
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        raw = _http_get_bytes(api_url, timeout=timeout, accept="application/vnd.github+json", max_bytes=2 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8"))
        tag = str(data.get("tag_name") or "").strip()
        if not _TAG_RE.match(tag):
            raise ValueError(f"Unexpected release tag from GitHub API: {tag!r}")
        expected_prefix = f"https://github.com/{repo}/releases/download/{tag}/"
        assets: dict[str, dict[str, Any]] = {}
        for item in data.get("assets") or []:
            name = str(item.get("name") or "")
            dl_url = str(item.get("browser_download_url") or "")
            if not name or not dl_url.startswith(expected_prefix):
                continue
            raw_digest = str(item.get("digest") or "").strip()
            dm = _DIGEST_RE.match(raw_digest)
            assets[name] = {
                "name": name,
                "size": int(item.get("size") or 0),
                "url": dl_url,
                "sha256": dm.group(1).lower() if dm else "",
            }
        return {
            "source": "github_api_direct",
            "repo": repo,
            "tag": tag,
            "name": str(data.get("name") or tag),
            "published_at": str(data.get("published_at") or ""),
            "html_url": f"https://github.com/{repo}/releases/tag/{tag}",
            "assets": assets,
        }
    except Exception as exc:
        raise RuntimeError(
            "无法直连官方 GitHub API 获取可信版本与摘要（出于安全红线，禁止从第三方镜像信任代码摘要；"
            f"将自动使用内置已校验脚本）：{exc}"
        ) from exc


def _validate_tar_member_path(name: str) -> tuple[str, ...]:
    if not name or "\x00" in name:
        raise ValueError(f"Refusing empty or NUL tar path: {name!r}")
    if any(ord(c) < 32 for c in name):
        raise ValueError(f"Refusing control character in tar path: {name!r}")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise ValueError(f"Refusing absolute or drive-prefixed tar path: {name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts:
        raise ValueError(f"Refusing root-only tar entry: {name!r}")
    for part in parts:
        if part == "..":
            raise ValueError(f"Refusing path traversal in tar entry: {name!r}")
        if part.startswith(" ") or part.endswith(" ") or part.endswith("."):
            raise ValueError(f"Refusing Windows leading/trailing space or trailing dot component: {name!r}")
        if any(c in _WIN_INVALID_CHARS for c in part):
            raise ValueError(f"Refusing Windows forbidden filename character in tar entry: {name!r}")
        stem = part.split(".", 1)[0].strip().upper()
        if stem in _WIN_RESERVED_NAMES:
            raise ValueError(f"Refusing Windows reserved device name in tar entry: {name!r}")
    return tuple(parts)


def _safe_extract_tar_gz(archive: Path | bytes, dst_dir: Path) -> Path:
    """Safely stream-extract release source tarball: regular files & dirs ONLY, pre-bounded gzip, data filter required."""
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    root = dst_dir.resolve()
    top_dirs: set[str] = set()
    seen_entries: dict[str, str] = {}  # lower rel path -> 'file' | 'dir'
    total_entries = 0
    total_files = 0
    total_bytes = 0

    gz_bytes = archive if isinstance(archive, bytes) else _read_bounded_file_bytes(archive, max_bytes=MAX_ARCHIVE_BYTES)
    if len(gz_bytes) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive exceeds safety limit")
    raw_tar = _decompress_gzip_bounded(gz_bytes, max_uncompressed_bytes=MAX_EXTRACTED_BYTES)
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        while (member := tf.next()) is not None:
            total_entries += 1
            if total_entries > MAX_EXTRACTED_ENTRIES:
                raise ValueError(f"Tarball entry count exceeds safety limit ({MAX_EXTRACTED_ENTRIES})")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"Refusing non-regular tar entry (symlinks/hardlinks/devices forbidden): {member.name}")
            parts = _validate_tar_member_path(member.name)
            rel_key = "/".join(parts).lower()
            kind = "file" if member.isfile() else "dir"
            if rel_key in seen_entries:
                raise ValueError(f"Refusing duplicate or conflicting tar entry ({seen_entries[rel_key]} vs {kind}): {member.name}")
            # Reject file colliding with an already-created parent directory or vice versa
            for depth in range(1, len(parts)):
                ancestor_key = "/".join(parts[:depth]).lower()
                if seen_entries.get(ancestor_key) == "file":
                    raise ValueError(f"Refusing tar entry colliding with file ancestor: {member.name}")
            seen_entries[rel_key] = kind

            if member.isfile():
                total_files += 1
                total_bytes += max(0, int(member.size))
                if total_files > MAX_EXTRACTED_FILES:
                    raise ValueError(f"Tarball file count exceeds safety limit ({MAX_EXTRACTED_FILES})")
                if total_bytes > MAX_EXTRACTED_BYTES:
                    raise ValueError(f"Tarball extracted size exceeds safety limit ({MAX_EXTRACTED_BYTES} B)")

            dest = (root / Path(*parts)).resolve()
            dest.relative_to(root)
            top_dirs.add(parts[0])
            # Extract using the exact validated normalized path so tarfile never diverges from validation.
            member.name = "/".join(parts)
            member.mode &= 0o777
            # Strictly require Python 3.11.4+ / 3.12+ `filter="data"` with zero unfiltered fallback.
            tf.extract(member, root, filter="data")

    if len(top_dirs) == 1:
        nested = root / next(iter(top_dirs))
        if nested.is_dir() and (nested / "scripts" / "kit.py").is_file():
            return nested
    if (root / "scripts" / "kit.py").is_file():
        return root
    raise RuntimeError(f"解压后的源码包缺少 scripts/kit.py：{root}")


def verify_kit_compatibility(
    kit_root: Path,
    *,
    min_protocol_version: int = KIT_MIN_PROTOCOL_VERSION,
    max_protocol_version: int = KIT_MAX_PROTOCOL_VERSION,
    expected_openwrt_base_sha256: str = PINNED_PUBLIC_OPENWRT_BASE_SHA256,
    allow_openwrt_base_sha256: str | None = None,
    verified_blobs: dict[str, bytes] | None = None,
) -> dict[str, Any]:
    """Ensure a kit tree implements exact supported GUI worker protocol (AST-checked) AND pins public OpenWrt 25.12.6 pack."""
    import ast

    kit_py = kit_root / "scripts" / "kit.py"
    manifest_p = kit_root / "assets" / "release-manifest.json"
    build_py = kit_root / "scripts" / "build_images.py"
    flasher_py = kit_root / "gui" / "flasher_app.py"
    if verified_blobs is not None:
        if (
            "scripts/kit.py" not in verified_blobs
            or "assets/release-manifest.json" not in verified_blobs
            or "scripts/build_images.py" not in verified_blobs
            or "gui/flasher_app.py" not in verified_blobs
        ):
            raise ValueError(
                f"Kit tree incomplete in verified archive blobs (missing kit.py, build_images.py, flasher_app.py, or release-manifest.json): {kit_root}"
            )
        kit_txt = verified_blobs["scripts/kit.py"].decode("utf-8", errors="replace")
        build_txt = verified_blobs["scripts/build_images.py"].decode("utf-8", errors="replace")
        manifest_raw = verified_blobs["assets/release-manifest.json"].decode("utf-8", errors="replace")
        flasher_txt = verified_blobs["gui/flasher_app.py"].decode("utf-8", errors="replace")
    else:
        if not kit_py.is_file() or not manifest_p.is_file() or not build_py.is_file() or not flasher_py.is_file():
            raise ValueError(
                f"Kit tree incomplete (missing kit.py, build_images.py, flasher_app.py, or release-manifest.json): {kit_root}"
            )
        kit_txt = kit_py.read_text(encoding="utf-8", errors="replace")
        build_txt = build_py.read_text(encoding="utf-8", errors="replace")
        manifest_raw = manifest_p.read_text(encoding="utf-8", errors="replace")
        flasher_txt = flasher_py.read_text(encoding="utf-8", errors="replace")

    try:
        flasher_tree = ast.parse(flasher_txt, filename=str(flasher_py))
    except SyntaxError as exc:
        raise ValueError("Kit tree missing valid gui/flasher_app.py main() entry point") from exc
    if not any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in flasher_tree.body):
        raise ValueError("Kit tree missing valid gui/flasher_app.py main() entry point")

    tree = ast.parse(kit_txt, filename=str(kit_py))
    proto_ver: int | None = None
    str_literals: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "KIT_PROTOCOL_VERSION" and isinstance(node.value, ast.Constant) and isinstance(node.value.value, int):
                    proto_ver = node.value.value
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            str_literals.add(node.value)

    if proto_ver is None or not (min_protocol_version <= proto_ver <= max_protocol_version):
        raise ValueError(
            f"Incompatible worker kit protocol version {proto_ver!r} outside supported [{min_protocol_version}, {max_protocol_version}]"
        )
    for req_flag in ("--secrets-stdin", "--expected-plan-sha256", "rollback-a"):
        if req_flag not in str_literals:
            raise ValueError(f"Incompatible worker kit missing required CLI capability literal {req_flag!r}")

    if EXPECTED_OPENWRT_ROOTFS not in build_txt:
        raise ValueError(f"Kit build_images.py does not pin public {EXPECTED_OPENWRT_ROOTFS}")

    manifest = json.loads(manifest_raw)
    ow_pack = (manifest.get("packs") or {}).get("openwrt_base") or {}
    got_ow_sha = str(ow_pack.get("sha256") or "").lower()
    want_ow_sha = (allow_openwrt_base_sha256 or expected_openwrt_base_sha256).lower()
    if got_ow_sha != want_ow_sha:
        raise ValueError(
            f"Kit release-manifest.json openwrt_base SHA-256 mismatch ({got_ow_sha[:16]} != {want_ow_sha[:16]}); "
            "refusing non-pinned OpenWrt firmware catalog."
        )

    combined_low = (kit_txt + "\n" + build_txt + "\n" + manifest_raw).lower()
    for bad in FORBIDDEN_PERSONAL_MARKERS:
        if bad in combined_low:
            raise ValueError(f"Kit violates pure public 25.12.6 policy (matched {bad!r})")

    return {"protocol_version": proto_ver, "openwrt_rootfs": EXPECTED_OPENWRT_ROOTFS, "openwrt_base_sha256": got_ow_sha}


def _build_kit_file_manifest(kit_root: Path) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    for p in sorted(kit_root.rglob("*")):
        if _is_link_or_reparse(p):
            raise ValueError(f"Unexpected symlink/reparse point inside extracted kit: {p}")
        if not p.is_file():
            continue
        rel = p.relative_to(kit_root).as_posix()
        files[rel] = {"size": p.stat().st_size, "sha256": sha256_file(p)}
    return files


def _verify_disk_tree_matches_tar_bytes(
    tar_bytes: bytes,
    kit_root: Path,
    *,
    tag_dir: Path,
    ignored_root_meta: set[Path] | None = None,
    expected_kit_root_rel: str | None = None,
    collect_blobs_out: dict[str, bytes] | None = None,
) -> bool:
    """Verify every file under `kit_root` matches `tar_bytes` byte-for-byte with zero extras or links."""
    top_dirs: set[str] = set()
    seen_entries: dict[str, str] = {}
    raw_file_digests: dict[str, tuple[int, str]] = {}
    raw_file_blobs: dict[str, bytes] = {}
    total_entries = 0
    total_files = 0
    total_bytes = 0

    raw_tar = _decompress_gzip_bounded(tar_bytes, max_uncompressed_bytes=MAX_EXTRACTED_BYTES)
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        while (member := tf.next()) is not None:
            total_entries += 1
            if total_entries > MAX_EXTRACTED_ENTRIES:
                return False
            if not (member.isfile() or member.isdir()):
                return False
            parts = _validate_tar_member_path(member.name)
            norm = "/".join(parts)
            rel_key = norm.lower()
            kind = "file" if member.isfile() else "dir"
            if rel_key in seen_entries:
                return False
            for depth in range(1, len(parts)):
                if seen_entries.get("/".join(parts[:depth]).lower()) == "file":
                    return False
            seen_entries[rel_key] = kind
            top_dirs.add(parts[0])
            if member.isfile():
                total_files += 1
                if total_files > MAX_EXTRACTED_FILES:
                    return False
                if member.size < 0 or member.size > MAX_EXTRACTED_BYTES:
                    return False
                fh = tf.extractfile(member)
                if fh is None:
                    return False
                h = hashlib.sha256()
                fsize = 0
                chunks: list[bytes] | None = [] if collect_blobs_out is not None else None
                while chunk := fh.read(65536):
                    fsize += len(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > MAX_EXTRACTED_BYTES:
                        return False
                    h.update(chunk)
                    if chunks is not None:
                        chunks.append(chunk)
                raw_file_digests[norm] = (fsize, h.hexdigest())
                if chunks is not None:
                    raw_file_blobs[norm] = b"".join(chunks)

    for dp_rel in seen_entries:
        if "__pycache__" in dp_rel.split("/") or dp_rel.endswith((".pyc", ".pyo")):
            return False

    expected_files = raw_file_digests
    expected_blobs = raw_file_blobs
    expected_rel_str = ""
    if len(top_dirs) == 1:
        top = next(iter(top_dirs))
        if f"{top}/scripts/kit.py" in raw_file_digests:
            prefix = f"{top}/"
            expected_files = {k[len(prefix) :]: v for k, v in raw_file_digests.items() if k.startswith(prefix)}
            if collect_blobs_out is not None:
                expected_blobs = {k[len(prefix) :]: v for k, v in raw_file_blobs.items() if k.startswith(prefix)}
            expected_rel_str = top
    if expected_kit_root_rel is not None and expected_kit_root_rel != expected_rel_str:
        return False
    if "scripts/kit.py" not in expected_files or "assets/release-manifest.json" not in expected_files:
        return False

    tag_resolved = tag_dir.resolve()
    kit_resolved = kit_root.resolve()
    try:
        kit_resolved.relative_to(tag_resolved)
    except ValueError:
        return False
    if expected_rel_str:
        cur = tag_resolved
        for part in Path(expected_rel_str).parts:
            cur = cur / part
            if _is_link_or_reparse(cur):
                return False

    for rel_key in expected_files:
        parts = Path(rel_key).parts
        if any(part.lower() == "__pycache__" for part in parts) or rel_key.lower().endswith((".pyc", ".pyo")):
            return False

    for tp in tag_resolved.rglob("*"):
        if _is_link_or_reparse(tp):
            return False
        tp_parts = tp.relative_to(tag_resolved).parts
        if any(part.lower() == "__pycache__" for part in tp_parts) or tp.suffix.lower() in (".pyc", ".pyo"):
            return False

    allowed_tag_top = {".kit_verified.json", "patch-manifest.json", "patch-manifest.sig"}
    if expected_rel_str:
        allowed_tag_top.add(Path(expected_rel_str).parts[0])
        for child in tag_resolved.iterdir():
            if child.name not in allowed_tag_top:
                return False

    expected_dirs: set[str] = set()
    if expected_rel_str:
        prefix_dot = f"{expected_rel_str.lower()}/"
        for dp_low, d_kind in seen_entries.items():
            if d_kind == "dir" and dp_low.startswith(prefix_dot):
                sub_d = dp_low[len(prefix_dot) :].strip("/")
                if sub_d:
                    expected_dirs.add(sub_d)
    else:
        for dp_low, d_kind in seen_entries.items():
            if d_kind == "dir" and dp_low:
                expected_dirs.add(dp_low.strip("/"))
    for rel_key in expected_files:
        rel_p = Path(rel_key)
        for par in rel_p.parents:
            ps = par.as_posix()
            if ps and ps != ".":
                expected_dirs.add(ps.lower())

    ignore_resolved = {p.resolve() for p in (ignored_root_meta or set())}
    actual_rels: set[str] = set()
    actual_dirs: set[str] = set()
    for p in kit_resolved.rglob("*"):
        if _is_link_or_reparse(p):
            return False
        if p.resolve() in ignore_resolved:
            continue
        if p.is_dir():
            actual_dirs.add(p.relative_to(kit_resolved).as_posix().lower())
        elif p.is_file():
            actual_rels.add(p.relative_to(kit_resolved).as_posix())
    if actual_rels != set(expected_files.keys()):
        return False
    if not actual_dirs.issubset(expected_dirs):
        return False

    for rel, (exp_size, exp_sha) in expected_files.items():
        cur = kit_resolved
        for part in rel.split("/"):
            cur = cur / part
            if _is_link_or_reparse(cur):
                return False
        if not cur.is_file() or cur.stat().st_size != exp_size or sha256_file(cur) != exp_sha:
            return False
    if collect_blobs_out is not None:
        collect_blobs_out.clear()
        for rel, blob in expected_blobs.items():
            if rel.split("/", 1)[0] in ("gui", "scripts", "assets", "docs"):
                collect_blobs_out[rel] = blob
    return True


def verify_cached_kit_tree(
    tag_dir: Path,
    *,
    expected_src_sha256: str | None = None,
    min_tag: str = "",
    pubkey_hex: str | None = None,
    require_ed25519: bool | None = None,
    include_verified_blobs: bool = False,
    report_io_error: bool = False,
) -> dict[str, Any] | None:
    """Verify cached kit directly against its signed `.f50patch` (or caller-anchored archive digest), zero links/extras."""
    marker = tag_dir / ".kit_verified.json"
    try:
        if _is_link_or_reparse(tag_dir) or not tag_dir.is_dir():
            return None
        if _is_link_or_reparse(marker) or not marker.is_file():
            return None
        rec = json.loads(marker.read_text(encoding="utf-8"))
        if not isinstance(rec, dict):
            return None
        tag = str(rec.get("tag") or "")
        rec_sha = str(rec.get("src_sha256") or "").strip().lower()
        if not _TAG_RE.match(tag):
            return None
        is_content_addressed = "@" in tag_dir.name
        if is_content_addressed:
            if len(rec_sha) != 64 or tag_dir.name != f"{tag}@{rec_sha}":
                return None
        elif tag != tag_dir.name:
            return None
        if min_tag:
            min_sv = parse_semver(min_tag)
            cur_sv = parse_semver(tag)
            if min_sv is not None and (cur_sv is None or cur_sv < min_sv):
                return None

        pm = _get_patch_manager_mod()
        pub = pm.resolve_patch_signing_pubkey(pubkey_hex)
        must_ed25519 = (pub is not None) if require_ed25519 is None else bool(require_ed25519)
        trust_src = rec.get("trust_source")
        if is_content_addressed and trust_src != "ed25519_signed_patch":
            return None
        if must_ed25519 and trust_src != "ed25519_signed_patch":
            return None

        signed_manifest: dict[str, Any] | None = None
        payload_tar_bytes: bytes | None = None
        if trust_src == "ed25519_signed_patch":
            if not is_content_addressed or pub is None:
                return None
            arc_path = tag_dir.parent / f"f50pro-patch-{tag_dir.name}.f50patch"
            verified_arc = pm.verify_signed_patch_archive_integrity(
                arc_path,
                expected_tag=tag,
                expected_archive_sha256=expected_src_sha256,
                pubkey_hex=pubkey_hex,
                report_io_error=report_io_error,
            )
            if verified_arc is None:
                return None
            signed_manifest, payload_tar_bytes, actual_arc_sha = verified_arc
            if actual_arc_sha != rec_sha or tag_dir.name != f"{tag}@{actual_arc_sha}":
                return None
        elif trust_src in ("github_api_digest", "github_direct_sha256sums"):
            if not expected_src_sha256 or len(expected_src_sha256) != 64:
                return None
            arc_path = tag_dir.parent / f"f50pro-dualboot-kit-{tag}-src.tar.gz"
            payload_tar_bytes = _read_bounded_file_bytes(arc_path, max_bytes=MAX_ARCHIVE_BYTES)
            actual_arc_sha = hashlib.sha256(payload_tar_bytes).hexdigest()
            if actual_arc_sha != expected_src_sha256.lower():
                return None
        else:
            return None

        rel_root = str(rec.get("kit_root_rel") or "")
        if rel_root:
            _validate_tar_member_path(rel_root)
        kit_root = (tag_dir / rel_root).resolve() if rel_root else tag_dir.resolve()
        kit_root.relative_to(tag_dir.resolve())
        if _is_link_or_reparse(kit_root) or not kit_root.is_dir():
            return None

        ignored_root_meta = {marker}
        if trust_src == "ed25519_signed_patch" and kit_root == tag_dir.resolve():
            ignored_root_meta.add(tag_dir / "patch-manifest.json")
            ignored_root_meta.add(tag_dir / "patch-manifest.sig")

        assert payload_tar_bytes is not None
        archive_blobs: dict[str, bytes] = {}
        if not _verify_disk_tree_matches_tar_bytes(
            payload_tar_bytes,
            kit_root,
            tag_dir=tag_dir,
            ignored_root_meta=ignored_root_meta,
            expected_kit_root_rel=rel_root,
            collect_blobs_out=archive_blobs,
        ):
            return None

        allow_ow = str(signed_manifest.get("openwrt_base_sha256") or "") if signed_manifest else None
        compat = verify_kit_compatibility(
            kit_root,
            allow_openwrt_base_sha256=allow_ow or None,
            verified_blobs=archive_blobs,
        )
        out_res: dict[str, Any] = {
            "tag": tag,
            "cache_dir": tag_dir.name,
            "kit_root": kit_root,
            "src_sha256": actual_arc_sha,
            "trust_source": trust_src,
            "protocol_version": compat["protocol_version"],
            "openwrt_base_sha256": compat["openwrt_base_sha256"],
        }
        if include_verified_blobs:
            out_res["verified_blobs"] = archive_blobs
        return out_res
    except FileNotFoundError:
        return None
    except OSError:
        if report_io_error:
            raise
        return None
    except Exception:
        return None


def _resolve_trusted_source_digest(
    release_info: dict[str, Any],
    src_name: str,
    *,
    log_cb: Callable[[str], None] | None = None,
) -> tuple[str, str, str]:
    """Resolve (src_url, expected_sha256, trust_source) DIRECTLY from official GitHub (never via mirror)."""
    tag = str(release_info.get("tag") or "")
    assets = release_info.get("assets") or {}
    if src_name not in assets:
        raise RuntimeError(f"Release {tag} 缺少 {src_name}。")
    src_meta = assets[src_name]
    src_url = str(src_meta.get("url") or "")
    if not src_url.startswith(f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/"):
        raise RuntimeError(f"源码包 URL 不在官方仓库发布路径下：{src_url}")

    expected_sha = str(src_meta.get("sha256") or "").lower()
    if len(expected_sha) == 64:
        return src_url, expected_sha, "github_api_digest"

    if "SHA256SUMS.txt" not in assets:
        raise RuntimeError(f"Release {tag} 既无 GitHub API 原生摘要也无 SHA256SUMS.txt，拒绝拉取。")
    sums_url = str(assets["SHA256SUMS.txt"].get("url") or "")
    if not sums_url.startswith(f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/"):
        raise RuntimeError(f"SHA256SUMS.txt URL 不在官方仓库发布路径下：{sums_url}")
    if log_cb:
        log_cb(f"直连官方 GitHub 获取可信校验清单（禁止走镜像）：{sums_url}")
    sums_bytes = _http_get_bytes(sums_url, timeout=30.0, max_bytes=512 * 1024)
    sums = parse_sha256sums(sums_bytes.decode("utf-8", errors="replace"))
    expected_sha = sums.get(src_name, "")
    if len(expected_sha) != 64:
        raise RuntimeError(f"官方 SHA256SUMS.txt 中未包含 {src_name} 的有效 SHA-256 校验值。")
    return src_url, expected_sha, "github_direct_sha256sums"


def download_and_verify_kit_release(
    release_info: dict[str, Any],
    *,
    kit_store_dir: Path,
    mirror_prefix: str = "",
    min_tag: str = "",
    log_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Download latest compatible source tarball via mirror/direct, strictly anchored to direct official GitHub SHA-256."""
    if normalize_mirror_prefix(mirror_prefix) == "__OFFLINE__":
        raise RuntimeError("离线模式下已禁止访问网络或 GitHub。")
    tag = str(release_info.get("tag") or "")
    if not _TAG_RE.match(tag):
        raise ValueError(f"Invalid release tag: {tag!r}")
    if release_info.get("source") != "github_api_direct":
        raise RuntimeError("拒绝从未通过官方 GitHub API 直连验证的发布元数据拉取代码。")

    if min_tag:
        min_sv = parse_semver(min_tag)
        cur_sv = parse_semver(tag)
        if min_sv is not None and (cur_sv is None or cur_sv < min_sv):
            raise RuntimeError(
                f"远端 Release {tag} 低于当前内置安全基线版本 {min_tag}，拒绝降级（将继续使用内置脚本）。"
            )

    pm = _get_patch_manager_mod()
    if pm.resolve_patch_signing_pubkey(None) is not None:
        raise RuntimeError("当前程序启用了发布者 Ed25519 公钥验签，拒绝安装未签名的源码归档。")

    src_name = f"f50pro-dualboot-kit-{tag}-src.tar.gz"
    # ALWAYS anchor expected_sha directly from GitHub BEFORE inspecting any local cache!
    src_url, expected_sha, trust_source = _resolve_trusted_source_digest(release_info, src_name, log_cb=log_cb)

    with _cross_process_store_lock(kit_store_dir):
        eff_min = pm.effective_min_tag(kit_store_dir, min_tag)
        if eff_min:
            eff_sv = parse_semver(eff_min)
            cur_sv = parse_semver(tag)
            if eff_sv is not None and (cur_sv is None or cur_sv < eff_sv):
                raise RuntimeError(f"远端 Release {tag} 低于持久化安全基线 {eff_min}，拒绝降级。")

        target_wrap = kit_store_dir / tag
        cached = verify_cached_kit_tree(
            target_wrap,
            expected_src_sha256=expected_sha,
            min_tag=eff_min,
            require_ed25519=False,
        )
        if cached is not None:
            pm.update_version_floor(kit_store_dir, tag)
            if log_cb:
                log_cb(f"[OK] 本地可信缓存的 {tag} 脚本与官方摘要及协议完全一致，直接使用。")
            return {"status": "cached", **cached}

        kit_store_dir.mkdir(parents=True, exist_ok=True)
        stage_id = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        archive_part = kit_store_dir / f".{src_name}.{stage_id}.part"
        stage_dir = kit_store_dir / f".stage-{tag}-{stage_id}"
        old_archive: Path | None = None
        old_tmp: Path | None = None
        arc_moved_aside = False
        arc_swapped = False
        dir_moved_aside = False
        dir_swapped = False

        verified = False
        last_err: Exception | None = None
        try:
            with tempfile.TemporaryDirectory(prefix="f50src_dl_") as dl_td:
                dl_arc = Path(dl_td) / "download.tar.gz"
                for cand in build_candidate_urls(src_url, mirror_prefix):
                    if log_cb:
                        log_cb(f"下载 {tag} 刷机脚本包正文：{cand}")
                    try:
                        data = _http_get_bytes(cand, timeout=90.0, max_bytes=MAX_ARCHIVE_BYTES)
                        dl_arc.write_bytes(data)
                        actual_sha = hashlib.sha256(data).hexdigest()
                        if actual_sha != expected_sha:
                            dl_arc.unlink(missing_ok=True)
                            raise ValueError(
                                f"SHA-256 校验不匹配（镜像文件可能已被篡改或损坏）：{actual_sha[:16]} != {expected_sha[:16]}"
                            )
                        shutil.copy2(dl_arc, archive_part)
                        verified = True
                        break
                    except Exception as exc:
                        last_err = exc
                        dl_arc.unlink(missing_ok=True)
                        archive_part.unlink(missing_ok=True)
                        if log_cb:
                            log_cb(f"[WARN] 下载/校验失败（自动回退备用地址）：{exc}")
            if not verified:
                raise RuntimeError(f"无法获取通过官方 SHA-256 校验的 {src_name}：{last_err}")

            if log_cb:
                log_cb(f"[OK] {src_name} 官方摘要校验通过（{trust_source}: {expected_sha[:12]}...），安全解压与协议核验中...")
            staged_kit_root = _safe_extract_tar_gz(archive_part, stage_dir)
            compat = verify_kit_compatibility(staged_kit_root)

            files_manifest = _build_kit_file_manifest(staged_kit_root)
            rel_root = staged_kit_root.relative_to(stage_dir.resolve()).as_posix()
            (stage_dir / ".kit_verified.json").write_text(
                json.dumps(
                    {
                        "tag": tag,
                        "kit_root_rel": "" if rel_root == "." else rel_root,
                        "src_sha256": expected_sha,
                        "trust_source": trust_source,
                        "protocol_version": compat["protocol_version"],
                        "files": files_manifest,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )

            final_archive = kit_store_dir / src_name
            floor_p = kit_store_dir / "version_floor.json"
            prev_floor_bytes = floor_p.read_bytes() if floor_p.is_file() and not _is_link_or_reparse(floor_p) else None
            floor_mutated = False
            try:
                if final_archive.exists():
                    old_archive = kit_store_dir / f".old-{src_name}.{stage_id}"
                    os.replace(final_archive, old_archive)
                    arc_moved_aside = True
                os.replace(archive_part, final_archive)
                arc_swapped = True

                if target_wrap.exists():
                    old_tmp = kit_store_dir / f".old-{tag}-{stage_id}"
                    os.replace(target_wrap, old_tmp)
                    dir_moved_aside = True
                os.replace(stage_dir, target_wrap)
                dir_swapped = True

                final_check = verify_cached_kit_tree(
                    target_wrap,
                    expected_src_sha256=expected_sha,
                    min_tag=eff_min,
                    require_ed25519=False,
                )
                if final_check is None:
                    raise RuntimeError(f"落盘后复核 {tag} 缓存完整性或协议兼容性失败。")
                floor_mutated = True
                pm.update_version_floor(kit_store_dir, tag)
                if old_archive is not None:
                    old_archive.unlink(missing_ok=True)
                if old_tmp is not None:
                    shutil.rmtree(old_tmp, ignore_errors=True)
                return {"status": "downloaded", **final_check}
            except Exception as orig_exc:
                rb_errors: list[str] = []
                if floor_mutated:
                    try:
                        if prev_floor_bytes is None:
                            if not _is_link_or_reparse(floor_p):
                                floor_p.unlink(missing_ok=True)
                        else:
                            tmp_fl = floor_p.with_name(f".{floor_p.name}.{stage_id}.rb")
                            tmp_fl.write_bytes(prev_floor_bytes)
                            os.replace(tmp_fl, floor_p)
                    except Exception as rbe:
                        rb_errors.append(f"version_floor restore: {rbe}")
                try:
                    if dir_swapped and target_wrap.exists():
                        shutil.rmtree(target_wrap)
                    if dir_moved_aside and old_tmp is not None and old_tmp.exists():
                        os.replace(old_tmp, target_wrap)
                    if arc_swapped and not arc_moved_aside:
                        final_archive.unlink(missing_ok=True)
                    if arc_moved_aside and old_archive is not None and old_archive.exists():
                        os.replace(old_archive, final_archive)
                except Exception as rbe:
                    rb_errors.append(f"file swap restore: {rbe}")
                if rb_errors:
                    raise RuntimeError(f"缓存更新失败 ({orig_exc})，且回滚恢复异常 ({'; '.join(rb_errors)})") from orig_exc
                raise
        finally:
            archive_part.unlink(missing_ok=True)
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)


def _read_guide_text_verified(kit_root: Path, guide: Path) -> str | None:
    """Read docs/beginner-guide.md via verified RAM bytes when inside an authenticated frozen/patched runtime."""
    is_frozen = bool(getattr(sys, "frozen", False))
    rt_root = getattr(sys, "_f50_verified_runtime_root", None)
    rt_blobs = getattr(sys, "_f50_verified_runtime_blobs", None)
    roots: list[tuple[Any, Any]] = []
    if rt_root is not None:
        roots.append((rt_root, rt_blobs))
    if is_frozen:
        roots.append((getattr(sys, "_f50_verified_bundled_root", None), getattr(sys, "_f50_verified_bundled_blobs", None)))

    g_norm = os.path.normpath(os.path.abspath(os.fspath(guide)))
    g_cmp = os.path.normcase(g_norm)
    allow_disk_resolve = not (is_frozen or rt_root is not None)
    for root, blobs in roots:
        if root is None:
            continue
        r_norm = os.path.normpath(os.path.abspath(os.fspath(root)))
        r_cmp = os.path.normcase(r_norm)
        prefix = r_cmp if r_cmp.endswith(os.sep) else (r_cmp + os.sep)
        matched = False
        rel = ""
        if g_cmp != r_cmp and g_cmp.startswith(prefix):
            rel = g_norm[len(r_norm) :].lstrip("\\/").replace("\\", "/")
            if rel and rel != ".":
                matched = True
        if not matched and allow_disk_resolve:
            try:
                rel_res = guide.resolve().relative_to(Path(root).resolve()).as_posix()
                if rel_res and rel_res != ".":
                    rel = rel_res
                    matched = True
            except ValueError:
                pass
        if matched:
            if not isinstance(blobs, dict) or rel not in blobs:
                raise RuntimeError(f"Missing verified guide blob in authenticated runtime: {rel}")
            return blobs[rel].decode("utf-8", errors="ignore")

    if is_frozen:
        raise RuntimeError(f"Refusing unauthenticated guide read outside verified RAM store: {guide}")

    if guide.is_file() and not _is_link_or_reparse(guide):
        return guide.read_text(encoding="utf-8", errors="ignore")
    return None


def resolve_kit_version(kit_root: Path, *, prefer_cache_marker: bool = False) -> str:
    """Read version label; bundled roots anchor on sealed `docs/beginner-guide.md` before any cache marker."""
    guide = kit_root / "docs" / "beginner-guide.md"
    if not prefer_cache_marker:
        guide_txt = _read_guide_text_verified(kit_root, guide)
        if guide_txt:
            m = re.search(
                r"f50pro-dualboot-kit\s+(v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))",
                guide_txt,
            )
            if m:
                return m.group(1)

    search_dirs = (kit_root, kit_root.parent) if prefer_cache_marker else (kit_root,)
    for candidate_dir in search_dirs:
        marker = candidate_dir / ".kit_verified.json"
        if marker.is_file() and not _is_link_or_reparse(marker):
            try:
                tag = str(json.loads(marker.read_text(encoding="utf-8")).get("tag") or "").strip()
                if _TAG_RE.match(tag):
                    return tag
            except Exception:
                pass

    guide_txt = _read_guide_text_verified(kit_root, guide)
    if guide_txt:
        m = re.search(
            r"f50pro-dualboot-kit\s+(v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))",
            guide_txt,
        )
        if m:
            return m.group(1)
    return "bundled"
