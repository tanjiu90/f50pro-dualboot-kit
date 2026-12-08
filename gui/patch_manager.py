"""Ed25519 signed hot-patch verification, dual-channel GitHub update checks, offline `.f50patch` install, and crash circuit-breaker."""
from __future__ import annotations

import base64
import datetime
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

SHELL_ABI_VERSION = 2
PATCH_SIGNING_PUBLIC_KEY_HEX = ""

_TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_ALLOWED_PATCH_ARCHIVE_MEMBERS = frozenset({"patch-manifest.json", "patch-manifest.sig", "payload.tar.gz"})
_MAX_MANIFEST_BYTES = 256 * 1024
_MAX_SIG_BYTES = 4096


def _get_updater_mod():
    if __name__ == "_f50_shell_pm":
        return importlib.import_module("_f50_shell_upd")
    return importlib.import_module("gui.github_updater")


def _load_build_embedded_pubkey_meta() -> tuple[str, bool]:
    try:
        import _f50_build_pubkey  # type: ignore[import-not-found]

        val = str(getattr(_f50_build_pubkey, "EMBEDDED_PATCH_PUBKEY_HEX", "") or "").strip()
        frozen_flag = bool(getattr(_f50_build_pubkey, "FROZEN_BUILD", False))
        clean = val.lower() if _HEX64_RE.match(val) else ""
        return clean, frozen_flag
    except Exception:
        return "", False


def resolve_patch_signing_pubkey(pubkey_hex: str | None = None) -> bytes | None:
    """Resolve 32-byte Ed25519 public key. Frozen builds lock strictly to the build-time embedded key."""
    mod_embedded = (PATCH_SIGNING_PUBLIC_KEY_HEX or "").strip()
    build_embedded, frozen_flag = _load_build_embedded_pubkey_meta()
    embedded = mod_embedded or build_embedded
    is_frozen = bool(getattr(sys, "frozen", False)) or frozen_flag

    if is_frozen:
        if not embedded:
            if pubkey_hex is not None and pubkey_hex.strip():
                raise ValueError("Frozen build without embedded key forbids runtime pubkey overrides")
            return None
        if not _HEX64_RE.match(embedded):
            raise ValueError("Invalid embedded Ed25519 public key hex")
        if pubkey_hex is not None:
            cand = pubkey_hex.strip()
            if not cand or cand.lower() != embedded.lower():
                raise ValueError("Frozen build forbids overriding embedded Ed25519 public key")
        return bytes.fromhex(embedded)

    if pubkey_hex is not None:
        cand = pubkey_hex.strip()
        if not cand:
            return None
        if not _HEX64_RE.match(cand):
            raise ValueError("Invalid Ed25519 public key hex (expected 64 hex chars)")
        return bytes.fromhex(cand)

    if embedded:
        if not _HEX64_RE.match(embedded):
            raise ValueError("Invalid embedded Ed25519 public key hex")
        return bytes.fromhex(embedded)

    env_val = os.environ.get("F50PRO_PATCH_PUBKEY_HEX", "").strip()
    if not env_val:
        return None
    if not _HEX64_RE.match(env_val):
        raise ValueError("Invalid F50PRO_PATCH_PUBKEY_HEX (expected 64 hex chars)")
    return bytes.fromhex(env_val)


def generate_ed25519_keypair() -> tuple[str, str]:
    """Return raw hex `(private_hex_64, public_hex_64)` without PEM formatting."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw.hex(), pub_raw.hex()


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_ed25519(priv_hex: str, payload: bytes) -> str:
    clean = priv_hex.strip()
    if not _HEX64_RE.match(clean):
        raise ValueError("Invalid Ed25519 private key hex (expected 64 hex chars)")
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(clean))
    return key.sign(payload).hex()


def verify_ed25519(pub_bytes: bytes, payload: bytes, sig_hex: str) -> bool:
    clean_sig = (sig_hex or "").strip()
    if len(pub_bytes) != 32 or not _HEX128_RE.match(clean_sig):
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(bytes.fromhex(clean_sig), payload)
        return True
    except (InvalidSignature, ValueError):
        return False
    except Exception:
        return False


def usign_key_fingerprint_bytes(pub_bytes: bytes) -> bytes:
    """Return deterministic 8-byte key identifier matching OpenWrt usign/signify layout."""
    if len(pub_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(pub_bytes).digest()[:8]


def ed25519_pubkey_to_usign(pub_hex: str, comment: str = "f50pro-dualboot-kit release key") -> bytes:
    """Encode a 64-hex Ed25519 public key into OpenWrt `usign` / OpenBSD `signify` format."""
    clean = pub_hex.strip()
    if not _HEX64_RE.match(clean):
        raise ValueError("Invalid Ed25519 public key hex (expected 64 hex chars)")
    pub_bytes = bytes.fromhex(clean)
    raw = b"Ed" + usign_key_fingerprint_bytes(pub_bytes) + pub_bytes
    b64 = base64.b64encode(raw).decode("ascii")
    return f"untrusted comment: {comment}\n{b64}\n".encode("utf-8")


def sign_usign_ed25519(
    priv_hex: str,
    pub_hex: str,
    message: bytes,
    comment: str = "signed by f50pro-dualboot-kit",
) -> bytes:
    """Create an OpenWrt `usign`-compatible signature file using Ed25519."""
    clean_priv = priv_hex.strip()
    clean_pub = pub_hex.strip()
    if not _HEX64_RE.match(clean_priv) or not _HEX64_RE.match(clean_pub):
        raise ValueError("Invalid Ed25519 keypair hex")
    pub_bytes = bytes.fromhex(clean_pub)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(clean_priv))
    sig_bytes = key.sign(message)
    raw = b"Ed" + usign_key_fingerprint_bytes(pub_bytes) + sig_bytes
    b64 = base64.b64encode(raw).decode("ascii")
    return f"untrusted comment: {comment}\n{b64}\n".encode("utf-8")


def verify_usign_ed25519_bytes(pub_bytes: bytes, message: bytes, usign_sig_bytes: bytes) -> bool:
    """Verify an OpenWrt `usign` signature file against raw `pub_bytes` and exact `message` bytes."""
    try:
        lines = [ln.strip() for ln in usign_sig_bytes.decode("utf-8", errors="strict").splitlines() if ln.strip()]
        if len(lines) < 2 or not lines[0].startswith("untrusted comment:"):
            return False
        raw = base64.b64decode(lines[1], validate=True)
        if len(raw) != 74 or raw[:2] != b"Ed":
            return False
        if raw[2:10] != usign_key_fingerprint_bytes(pub_bytes):
            return False
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(raw[10:], message)
        return True
    except Exception:
        return False


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    import stat

    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read_json_safe(path: Path, default: Any = None) -> Any:
    if _is_link_or_reparse(path) or not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def read_active_patch(kit_store_dir: Path) -> dict[str, Any] | None:
    rec = _read_json_safe(kit_store_dir / "active_patch.json", None)
    return rec if isinstance(rec, dict) and isinstance(rec.get("tag"), str) else None


def write_active_patch(
    kit_store_dir: Path,
    rec: dict[str, Any],
    *,
    _pre_staged_path: Path | None = None,
) -> None:
    dest = kit_store_dir / "active_patch.json"
    if _pre_staged_path is not None:
        os.replace(_pre_staged_path, dest)
        return
    _atomic_write_json(dest, rec)


_DEFAULT_WRITE_ACTIVE_PATCH = write_active_patch


def _pid_is_alive_cross_platform(pid: Any) -> bool:
    if type(pid) is not int or pid <= 0 or pid > 0x7FFFFFFF:
        return False
    if os.name == "nt":
        import ctypes
        import ctypes.wintypes as wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = kernel32.OpenProcess(0x1000, False, pid)
        if not h:
            return ctypes.get_last_error() == 5
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(h, ctypes.byref(exit_code)):
                return False
            return exit_code.value == 259
        finally:
            kernel32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _is_dir_pinned_by_live_session(kit_store_dir: Path, target_dir: Path) -> bool:
    sess_dir = kit_store_dir / ".active_sessions"
    if _is_link_or_reparse(sess_dir):
        return True
    if not sess_dir.is_dir():
        return False
    target_resolved = target_dir.resolve()
    for p in sess_dir.glob("*.json"):
        pid_hint = int(p.stem) if p.stem.isdigit() else None
        pid_hint_alive = _pid_is_alive_cross_platform(pid_hint) if pid_hint is not None else False
        if _is_link_or_reparse(p):
            if pid_hint_alive:
                return True
            continue
        if not p.is_file():
            if pid_hint_alive:
                return True
            continue
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            if pid_hint_alive:
                return True
            continue
        if not isinstance(rec, dict):
            if pid_hint_alive:
                return True
            continue
        rec_pid = rec.get("pid")
        if not (_pid_is_alive_cross_platform(rec_pid) or pid_hint_alive):
            continue
        kstr = str(rec.get("kit_root") or "").strip()
        if not kstr:
            return True
        try:
            kres = Path(kstr).resolve()
            if kres == target_resolved or kres.is_relative_to(target_resolved):
                return True
        except Exception:
            return True
    return False


def _write_and_fsync_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), open_flags, 0o600)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write writing metadata file {path}")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def _activate_patch_metadata_atomic(
    kit_store_dir: Path,
    *,
    tag: str,
    gen_key: str,
    patch_sha: str,
    stage_id: str,
    pubkey_hex: str | None = None,
) -> None:
    """Pre-stage fsynced .bak/.new metadata before committing so ENOSPC rollback uses zero fresh allocations."""
    upd = _get_updater_mod()
    clean_tag = (tag or "").strip()
    clean_sha = (patch_sha or "").strip().lower()
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Refuse starting a new activation while a previous interrupted/failed journal remains unresolved.
    tx_p = kit_store_dir / ".activation_tx.json"
    if tx_p.exists() or _is_link_or_reparse(tx_p):
        _recover_interrupted_activation(kit_store_dir, pubkey_hex=pubkey_hex)
        if tx_p.exists() or _is_link_or_reparse(tx_p):
            raise RuntimeError("检测到上次未完成的补丁激活事务日志 (.activation_tx.json) 仍未恢复，拒绝覆盖并中止本次激活。")

    floor_p = kit_store_dir / "version_floor.json"
    bad_p = kit_store_dir / "bad_patches.json"
    guard_p = kit_store_dir / "boot_guard.json"
    active_p = kit_store_dir / "active_patch.json"
    meta_paths = [floor_p, bad_p, guard_p, active_p]

    # Compute pending helper updates completely in memory before touching disk
    new_helper_bytes: dict[Path, bytes] = {}
    new_sv = upd.parse_semver(clean_tag)
    cur_floor = read_version_floor(kit_store_dir)
    cur_floor_sv = upd.parse_semver(cur_floor)
    if new_sv is not None and (cur_floor_sv is None or new_sv > cur_floor_sv):
        new_helper_bytes[floor_p] = (
            json.dumps({"min_tag": clean_tag, "updated_at": now_iso}, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")

    bad_map = read_bad_patches(kit_store_dir)
    bad_changed = False
    if gen_key in bad_map:
        bad_map.pop(gen_key, None)
        bad_changed = True
    if clean_tag in bad_map:
        entry = bad_map.get(clean_tag)
        entry_sha = str(entry.get("src_sha256") or "").strip().lower() if isinstance(entry, dict) else ""
        if (clean_sha and entry_sha == clean_sha) or (not clean_sha and not entry_sha):
            bad_map.pop(clean_tag, None)
            bad_changed = True
    if bad_changed:
        new_helper_bytes[bad_p] = (json.dumps(bad_map, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    new_helper_bytes[guard_p] = (
        json.dumps(
            {
                "tag": clean_tag,
                "src_sha256": clean_sha,
                "attempts": 0,
                "confirmed": False,
                "updated_at": now_iso,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    ).encode("utf-8")

    active_payload = {
        "tag": clean_tag,
        "cache_dir": gen_key,
        "src_sha256": clean_sha,
        "trust_source": "ed25519_signed_patch",
        "shell_abi": SHELL_ABI_VERSION,
        "activation_tx_id": stage_id,
        "activated_at": now_iso,
    }
    new_helper_bytes[active_p] = (json.dumps(active_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    # Phase 1: pre-allocate & fsync .bak/.new files + activation journal BEFORE mutating any live metadata file
    tx_tmp = kit_store_dir / f".activation_tx.{stage_id}.tmp"
    bak_files: dict[Path, Path | None] = {}
    new_files: dict[Path, Path] = {}
    try:
        for mp in meta_paths:
            if mp.is_file() and not _is_link_or_reparse(mp):
                bak_p = mp.with_name(f".{mp.name}.{stage_id}.bak")
                _write_and_fsync_bytes(bak_p, mp.read_bytes())
                bak_files[mp] = bak_p
            else:
                bak_files[mp] = None
        for mp, payload_b in new_helper_bytes.items():
            new_p = mp.with_name(f".{mp.name}.{stage_id}.new")
            _write_and_fsync_bytes(new_p, payload_b)
            new_files[mp] = new_p
        tx_doc = {
            "stage_id": stage_id,
            "tag": clean_tag,
            "src_sha256": clean_sha,
            "cache_dir": gen_key,
            "expected_floor": clean_tag if floor_p in new_files else None,
            "baks": {mp.name: (bak_files[mp].name if bak_files[mp] is not None else None) for mp in meta_paths},
            "news": {mp.name: (new_files[mp].name if mp in new_files else None) for mp in meta_paths},
        }
        _write_and_fsync_bytes(
            tx_tmp,
            (json.dumps(tx_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        )
        os.replace(tx_tmp, tx_p)
    except (Exception, KeyboardInterrupt):
        for extra in [*bak_files.values(), *new_files.values(), tx_tmp]:
            if extra is not None:
                try:
                    extra.unlink(missing_ok=True)
                except OSError:
                    pass
        raise

    # Phase 2: commit via atomic directory rename (`os.replace`) in crash-safe order
    # (boot_guard -> bad_patches -> active_patch -> version_floor LAST so interruption never leaves old patch below new floor).
    try:
        for mp in (guard_p, bad_p):
            if mp in new_files:
                os.replace(new_files[mp], mp)
        if write_active_patch is _DEFAULT_WRITE_ACTIVE_PATCH:
            write_active_patch(kit_store_dir, active_payload, _pre_staged_path=new_files[active_p])
        else:
            write_active_patch(kit_store_dir, active_payload)
        if floor_p in new_files:
            os.replace(new_files[floor_p], floor_p)
    except (Exception, KeyboardInterrupt) as orig_exc:
        rb_errors: list[str] = []
        failed_baks: set[Path] = set()
        tx_still_committed = False
        for mp in (active_p, guard_p, bad_p, floor_p):
            bak_p = bak_files.get(mp)
            try:
                if bak_p is None:
                    if _is_link_or_reparse(mp):
                        rb_errors.append(f"{mp.name}: refused unlink of symlink/reparse path")
                    else:
                        mp.unlink(missing_ok=True)
                elif _is_link_or_reparse(mp):
                    rb_errors.append(f"{mp.name}: refused restore over symlink/reparse path")
                    failed_baks.add(bak_p)
                else:
                    os.replace(bak_p, mp)
            except (Exception, KeyboardInterrupt) as rbe:
                rb_errors.append(f"{mp.name}: {rbe}")
                if bak_p is not None:
                    failed_baks.add(bak_p)
            if mp == active_p:
                cur_active_rb = read_active_patch(kit_store_dir)
                tx_still_committed = bool(
                    isinstance(cur_active_rb, dict)
                    and str(cur_active_rb.get("tag") or "").strip() == clean_tag
                    and str(cur_active_rb.get("src_sha256") or "").strip().lower() == clean_sha
                    and str(cur_active_rb.get("activation_tx_id") or "").strip() == stage_id
                )
                if tx_still_committed:
                    break
        cur_active = read_active_patch(kit_store_dir)
        tx_still_committed = bool(
            isinstance(cur_active, dict)
            and str(cur_active.get("tag") or "").strip() == clean_tag
            and str(cur_active.get("src_sha256") or "").strip().lower() == clean_sha
            and str(cur_active.get("activation_tx_id") or "").strip() == stage_id
        )
        preserve_tx_state = bool(rb_errors and tx_still_committed)
        if not preserve_tx_state:
            for np in new_files.values():
                try:
                    np.unlink(missing_ok=True)
                except OSError:
                    pass
            for bak_p in bak_files.values():
                if bak_p is not None and bak_p not in failed_baks:
                    try:
                        bak_p.unlink(missing_ok=True)
                    except OSError:
                        pass
        if not rb_errors:
            try:
                tx_p.unlink(missing_ok=True)
            except OSError:
                pass
        if rb_errors:
            if isinstance(orig_exc, Exception):
                raise RuntimeError(f"补丁元数据提交失败 ({orig_exc})，且回滚异常 ({'; '.join(rb_errors)})") from orig_exc
            raise orig_exc from None
        raise

    for extra in [*bak_files.values(), *new_files.values(), tx_p]:
        if extra is not None:
            try:
                extra.unlink(missing_ok=True)
            except OSError:
                pass


def _is_plain_store_filename(name: Any) -> bool:
    return isinstance(name, str) and bool(name) and "/" not in name and "\\" not in name and name not in (".", "..")


def _verify_committed_generation_usable(
    kit_store_dir: Path,
    gen_name: str,
    *,
    tx_tag: str,
    tx_sha: str,
    pubkey_hex: str | None = None,
) -> bool:
    if not _is_plain_store_filename(gen_name) or gen_name != f"{tx_tag}@{tx_sha}":
        return False
    upd = _get_updater_mod()
    gen_dir = kit_store_dir / gen_name
    arc_file = kit_store_dir / f"f50pro-patch-{gen_name}.f50patch"
    if _is_link_or_reparse(gen_dir) or not gen_dir.is_dir():
        return False
    if _is_link_or_reparse(arc_file) or not arc_file.is_file():
        return False
    try:
        pub_resolved = resolve_patch_signing_pubkey(pubkey_hex)
    except Exception:
        return False
    if pub_resolved is None:
        return False
    try:
        chk = upd.verify_cached_kit_tree(
            gen_dir,
            expected_src_sha256=tx_sha,
            min_tag="",
            pubkey_hex=pubkey_hex,
            require_ed25519=True,
        )
        return bool(
            chk is not None
            and str(chk.get("tag") or "").strip() == tx_tag
            and str(chk.get("src_sha256") or "").strip().lower() == tx_sha
        )
    except Exception:
        return False


def _recover_interrupted_activation(kit_store_dir: Path, *, pubkey_hex: str | None = None) -> bool:
    """Replay or roll back an interrupted `_activate_patch_metadata_atomic` transaction; return True iff resolved."""
    if _is_link_or_reparse(kit_store_dir) or not kit_store_dir.is_dir():
        return False
    tx_p = kit_store_dir / ".activation_tx.json"
    if _is_link_or_reparse(tx_p):
        return False
    if not tx_p.exists():
        return True
    if not tx_p.is_file():
        return False
    try:
        tx = json.loads(tx_p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(tx, dict):
        return False
    tx_stage_id = str(tx.get("stage_id") or "").strip()
    tx_tag = str(tx.get("tag") or "").strip()
    tx_sha = str(tx.get("src_sha256") or "").strip().lower()
    baks = tx.get("baks") if isinstance(tx.get("baks"), dict) else {}
    news = tx.get("news") if isinstance(tx.get("news"), dict) else {}
    if not tx_stage_id or not tx_tag or not _HEX64_RE.match(tx_sha):
        return False

    expected_gen = patch_generation_key(tx_tag, tx_sha)
    active = read_active_patch(kit_store_dir)
    committed = bool(
        isinstance(active, dict)
        and str(active.get("tag") or "").strip() == tx_tag
        and str(active.get("src_sha256") or "").strip().lower() == tx_sha
        and str(active.get("activation_tx_id") or "").strip() == tx_stage_id
    )
    if committed:
        tx_cache_dir = str(tx.get("cache_dir") or "").strip()
        active_cache_dir = str(active.get("cache_dir") or "").strip() if isinstance(active, dict) else ""
        if tx_cache_dir != expected_gen or active_cache_dir not in ("", expected_gen):
            committed = False
        else:
            try:
                pub_resolved = resolve_patch_signing_pubkey(pubkey_hex)
            except Exception:
                pub_resolved = None
            if pub_resolved is None:
                # Fail closed without advancing floor or rolling back an unauthenticated key.
                return False
            if not _verify_committed_generation_usable(
                kit_store_dir,
                expected_gen,
                tx_tag=tx_tag,
                tx_sha=tx_sha,
                pubkey_hex=pubkey_hex,
            ):
                committed = False
    keep_files: set[Path] = set()
    incomplete_ops = False
    if committed:
        guard_new = news.get("boot_guard.json")
        g_live_p = kit_store_dir / "boot_guard.json"
        replayed_guard = False
        if _is_link_or_reparse(g_live_p):
            incomplete_ops = True
            if _is_plain_store_filename(guard_new):
                keep_files.add(kit_store_dir / str(guard_new))
        elif _is_plain_store_filename(guard_new):
            g_new_p = kit_store_dir / str(guard_new)
            if g_new_p.is_file() and not _is_link_or_reparse(g_new_p):
                try:
                    os.replace(g_new_p, g_live_p)
                    replayed_guard = True
                except OSError:
                    incomplete_ops = True
                    keep_files.add(g_new_p)
        if not incomplete_ops and not replayed_guard:
            cur_guard = _read_json_safe(g_live_p, None)
            if not (
                isinstance(cur_guard, dict)
                and str(cur_guard.get("tag") or "").strip() == tx_tag
                and str(cur_guard.get("src_sha256") or "").strip().lower() == tx_sha
            ):
                try:
                    _atomic_write_json(
                        g_live_p,
                        {
                            "tag": tx_tag,
                            "src_sha256": tx_sha,
                            "attempts": 0,
                            "confirmed": False,
                            "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        },
                    )
                except OSError:
                    incomplete_ops = True
        if not incomplete_ops:
            bad_new = news.get("bad_patches.json")
            if _is_plain_store_filename(bad_new):
                b_new_p = kit_store_dir / str(bad_new)
                b_live_p = kit_store_dir / "bad_patches.json"
                if b_new_p.is_file() and not _is_link_or_reparse(b_new_p):
                    if _is_link_or_reparse(b_live_p):
                        incomplete_ops = True
                        keep_files.add(b_new_p)
                    else:
                        try:
                            os.replace(b_new_p, b_live_p)
                        except OSError:
                            incomplete_ops = True
                            keep_files.add(b_new_p)
        if not incomplete_ops:
            floor_new = news.get("version_floor.json")
            if _is_plain_store_filename(floor_new):
                f_new_p = kit_store_dir / str(floor_new)
                f_live_p = kit_store_dir / "version_floor.json"
                if f_new_p.is_file() and not _is_link_or_reparse(f_new_p):
                    if _is_link_or_reparse(f_live_p):
                        incomplete_ops = True
                        keep_files.add(f_new_p)
                    else:
                        try:
                            os.replace(f_new_p, f_live_p)
                        except OSError:
                            incomplete_ops = True
                            keep_files.add(f_new_p)
        exp_floor = str(tx.get("expected_floor") or "").strip()
        if exp_floor and not incomplete_ops:
            try:
                _upd = _get_updater_mod()
                exp_sv = _upd.parse_semver(exp_floor)
                cur_sv = _upd.parse_semver(read_version_floor(kit_store_dir))
                if exp_sv is not None and (cur_sv is None or cur_sv < exp_sv):
                    update_version_floor(kit_store_dir, exp_floor)
            except Exception:
                incomplete_ops = True
    else:
        for fname in ("active_patch.json", "boot_guard.json", "bad_patches.json", "version_floor.json"):
            live_p = kit_store_dir / fname
            new_name = news.get(fname)
            bak_name = baks.get(fname)
            if _is_plain_store_filename(bak_name):
                bak_p = kit_store_dir / str(bak_name)
                if bak_p.is_file() and not _is_link_or_reparse(bak_p):
                    if _is_link_or_reparse(live_p):
                        incomplete_ops = True
                        keep_files.add(bak_p)
                    else:
                        try:
                            os.replace(bak_p, live_p)
                        except OSError:
                            incomplete_ops = True
                            keep_files.add(bak_p)
            elif _is_plain_store_filename(new_name):
                if _is_link_or_reparse(live_p):
                    incomplete_ops = True
                else:
                    try:
                        live_p.unlink(missing_ok=True)
                    except OSError:
                        incomplete_ops = True
            if fname == "active_patch.json":
                cur_active_rb = read_active_patch(kit_store_dir)
                if incomplete_ops or (
                    isinstance(cur_active_rb, dict)
                    and str(cur_active_rb.get("tag") or "").strip() == tx_tag
                    and str(cur_active_rb.get("src_sha256") or "").strip().lower() == tx_sha
                    and str(cur_active_rb.get("activation_tx_id") or "").strip() == tx_stage_id
                ):
                    incomplete_ops = True
                    break

    if not incomplete_ops and not keep_files:
        for mapping in (news, baks):
            for rel_name in mapping.values():
                if not _is_plain_store_filename(rel_name):
                    continue
                p = kit_store_dir / str(rel_name)
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
        try:
            tx_p.unlink(missing_ok=True)
        except OSError:
            pass
    return bool(not incomplete_ops and not keep_files and not (tx_p.exists() or _is_link_or_reparse(tx_p)))


def patch_generation_key(tag: str, src_sha256: str = "") -> str:
    clean_tag = (tag or "").strip()
    clean_sha = (src_sha256 or "").strip().lower()
    if len(clean_sha) == 64:
        return f"{clean_tag}@{clean_sha}"
    return clean_tag


def _clear_active_patch_locked(
    kit_store_dir: Path,
    *,
    expected_tag: str = "",
    expected_src_sha256: str = "",
    force: bool = False,
    allow_invalid_record: bool = False,
) -> bool:
    if not force:
        if not expected_tag and not expected_src_sha256:
            return False
        active = read_active_patch(kit_store_dir)
        if active is None:
            return False
        act_tag = str(active.get("tag") or "")
        act_sha = str(active.get("src_sha256") or "").strip().lower()
        exp_sha = expected_src_sha256.strip().lower()
        if allow_invalid_record and (not _TAG_RE.match(act_tag) or not _HEX64_RE.match(act_sha)):
            if act_tag != expected_tag or act_sha != exp_sha:
                return False
        else:
            if not expected_tag or act_tag != expected_tag:
                return False
            if not _HEX64_RE.match(act_sha) or exp_sha != act_sha:
                return False
    p = kit_store_dir / "active_patch.json"
    if not _is_link_or_reparse(p):
        p.unlink(missing_ok=True)
    return True


def clear_active_patch(
    kit_store_dir: Path,
    *,
    expected_tag: str = "",
    expected_src_sha256: str = "",
    force: bool = False,
    allow_invalid_record: bool = False,
) -> bool:
    upd = _get_updater_mod()
    with upd._cross_process_store_lock(kit_store_dir):
        return _clear_active_patch_locked(
            kit_store_dir,
            expected_tag=expected_tag,
            expected_src_sha256=expected_src_sha256,
            force=force,
            allow_invalid_record=allow_invalid_record,
        )


def read_bad_patches(kit_store_dir: Path) -> dict[str, Any]:
    rec = _read_json_safe(kit_store_dir / "bad_patches.json", {})
    return rec if isinstance(rec, dict) else {}


def is_patch_quarantined(kit_store_dir: Path, tag: str, *, src_sha256: str = "") -> bool:
    clean_sha = (src_sha256 or "").strip().lower()
    if not _HEX64_RE.match(clean_sha):
        return False
    bad = read_bad_patches(kit_store_dir)
    gen_key = patch_generation_key(tag, clean_sha)
    for cand in (bad.get(gen_key), bad.get(tag)):
        if isinstance(cand, dict) and str(cand.get("src_sha256") or "").strip().lower() == clean_sha:
            return True
    return False


def quarantine_bad_patch(kit_store_dir: Path, tag: str, reason: str, *, src_sha256: str = "") -> bool:
    clean_sha = (src_sha256 or "").strip().lower()
    if not tag or not _HEX64_RE.match(clean_sha):
        return False
    upd = _get_updater_mod()
    with upd._cross_process_store_lock(kit_store_dir):
        key = patch_generation_key(tag, clean_sha)
        bad = read_bad_patches(kit_store_dir)
        bad[key] = {
            "tag": tag,
            "src_sha256": clean_sha,
            "reason": str(reason)[:300],
            "quarantined_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        _atomic_write_json(kit_store_dir / "bad_patches.json", bad)
        _clear_active_patch_locked(kit_store_dir, expected_tag=tag, expected_src_sha256=clean_sha)
        return True


def _clear_bad_patch(kit_store_dir: Path, tag: str, *, src_sha256: str = "") -> None:
    upd = _get_updater_mod()
    clean_sha = (src_sha256 or "").strip().lower()
    with upd._cross_process_store_lock(kit_store_dir):
        bad = read_bad_patches(kit_store_dir)
        changed = False
        gen_key = patch_generation_key(tag, clean_sha)
        if gen_key in bad:
            bad.pop(gen_key, None)
            changed = True
        if tag in bad:
            entry = bad.get(tag)
            entry_sha = str(entry.get("src_sha256") or "").strip().lower() if isinstance(entry, dict) else ""
            if clean_sha and entry_sha == clean_sha:
                bad.pop(tag, None)
                changed = True
            elif not clean_sha and not entry_sha:
                bad.pop(tag, None)
                changed = True
        if changed:
            _atomic_write_json(kit_store_dir / "bad_patches.json", bad)


def record_boot_attempt(kit_store_dir: Path, tag: str, *, src_sha256: str = "") -> int:
    clean_sha = (src_sha256 or "").strip().lower()
    if not tag or not _HEX64_RE.match(clean_sha):
        return 0
    upd = _get_updater_mod()
    with upd._cross_process_store_lock(kit_store_dir):
        tx_p = kit_store_dir / ".activation_tx.json"
        if tx_p.exists() or _is_link_or_reparse(tx_p):
            return 0
        active = read_active_patch(kit_store_dir)
        if not isinstance(active, dict) or active.get("tag") != tag:
            return 0
        active_sha = str(active.get("src_sha256") or "").strip().lower()
        if not _HEX64_RE.match(active_sha) or clean_sha != active_sha:
            return 0
        guard_p = kit_store_dir / "boot_guard.json"
        cur = _read_json_safe(guard_p, {})
        cur_sha = str(cur.get("src_sha256") or "").strip().lower() if isinstance(cur, dict) else ""
        if not isinstance(cur, dict) or cur.get("tag") != tag or cur_sha != active_sha:
            attempts = 1
        else:
            try:
                prev_attempts = int(cur.get("attempts") or 0)
            except (TypeError, ValueError, OverflowError):
                prev_attempts = 0
            attempts = max(0, prev_attempts) + 1
        _atomic_write_json(
            guard_p,
            {
                "tag": tag,
                "src_sha256": active_sha,
                "attempts": attempts,
                "confirmed": False,
                "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        return attempts


def confirm_boot_healthy(kit_store_dir: Path, tag: str, *, src_sha256: str = "") -> bool:
    clean_sha = (src_sha256 or "").strip().lower()
    if not tag or tag in ("bundled", "local") or not _HEX64_RE.match(clean_sha):
        return False
    upd = _get_updater_mod()
    with upd._cross_process_store_lock(kit_store_dir):
        tx_p = kit_store_dir / ".activation_tx.json"
        if tx_p.exists() or _is_link_or_reparse(tx_p):
            return False
        active = read_active_patch(kit_store_dir)
        if not active or active.get("tag") != tag:
            return False
        active_sha = str(active.get("src_sha256") or "").strip().lower()
        if not _HEX64_RE.match(active_sha) or clean_sha != active_sha:
            return False
        cur_guard = _read_json_safe(kit_store_dir / "boot_guard.json", {})
        if isinstance(cur_guard, dict) and cur_guard.get("tag") == tag:
            guard_sha = str(cur_guard.get("src_sha256") or "").strip().lower()
            if guard_sha != active_sha:
                return False
        _atomic_write_json(
            kit_store_dir / "boot_guard.json",
            {
                "tag": tag,
                "src_sha256": active_sha,
                "attempts": 0,
                "confirmed": True,
                "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        # Self-heal version floor if an interrupted activation committed active_patch before floor.
        update_version_floor(kit_store_dir, tag)
        return True


def reset_boot_guard(kit_store_dir: Path, tag: str, *, src_sha256: str = "") -> None:
    _atomic_write_json(
        kit_store_dir / "boot_guard.json",
        {
            "tag": tag,
            "src_sha256": (src_sha256 or "").strip().lower(),
            "attempts": 0,
            "confirmed": False,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )


def read_version_floor(kit_store_dir: Path) -> str:
    rec = _read_json_safe(kit_store_dir / "version_floor.json", {})
    if not isinstance(rec, dict):
        return ""
    val = str(rec.get("min_tag") or "").strip()
    return val if _TAG_RE.match(val) else ""


def update_version_floor(kit_store_dir: Path, tag: str) -> str:
    """Persist monotonically non-decreasing anti-downgrade floor inside `kit_store_dir`."""
    upd = _get_updater_mod()
    clean = (tag or "").strip()
    new_sv = upd.parse_semver(clean)
    if new_sv is None:
        return read_version_floor(kit_store_dir)
    cur = read_version_floor(kit_store_dir)
    cur_sv = upd.parse_semver(cur)
    if cur_sv is not None and new_sv <= cur_sv:
        return cur
    _atomic_write_json(
        kit_store_dir / "version_floor.json",
        {
            "min_tag": clean,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )
    return clean


def effective_min_tag(kit_store_dir: Path, *candidates: str) -> str:
    """Return highest valid semver tag across caller candidates and persisted `version_floor.json`."""
    upd = _get_updater_mod()
    best_tag = ""
    best_sv = None
    all_cands = [*candidates, read_version_floor(kit_store_dir)]
    for cand in all_cands:
        t = str(cand or "").strip()
        sv = upd.parse_semver(t)
        if sv is not None and (best_sv is None or sv > best_sv):
            best_sv = sv
            best_tag = t
    return best_tag


def _read_f50patch_envelope_bytes(arc_bytes: bytes) -> tuple[dict[str, Any], str, bytes]:
    """Parse `.f50patch` buffer enforcing pre-tar bounded gzip decompression, exact entry names, no links, and byte limits."""
    upd = _get_updater_mod()
    if len(arc_bytes) > upd.MAX_ARCHIVE_BYTES:
        raise ValueError("补丁包体积超过安全上限。")

    raw_tar = upd._decompress_gzip_bounded(arc_bytes, max_uncompressed_bytes=upd.MAX_ARCHIVE_BYTES + 512 * 1024)
    members_data: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
        entry_count = 0
        while (m := tf.next()) is not None:
            entry_count += 1
            if entry_count > 16:
                raise ValueError("补丁包条目数量超出预期。")
            if m.isdir():
                continue
            if not m.isfile():
                raise ValueError(f"拒绝包含非常规文件项（链接/设备）的补丁包：{m.name}")
            if m.name not in _ALLOWED_PATCH_ARCHIVE_MEMBERS or m.name in members_data:
                raise ValueError(f"补丁包内包含非预期或重复条目：{m.name}")
            limit = (
                _MAX_MANIFEST_BYTES
                if m.name == "patch-manifest.json"
                else (_MAX_SIG_BYTES if m.name == "patch-manifest.sig" else upd.MAX_ARCHIVE_BYTES)
            )
            members_data[m.name] = upd._read_bounded_member(tf, m, max_bytes=limit, label=m.name)

    if set(members_data.keys()) != _ALLOWED_PATCH_ARCHIVE_MEMBERS:
        raise ValueError("补丁包结构不完整（缺少 patch-manifest.json / .sig / payload.tar.gz）。")

    manifest = json.loads(members_data["patch-manifest.json"].decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("无效的 patch-manifest.json 格式。")
    sig_hex = members_data["patch-manifest.sig"].decode("utf-8", errors="replace").strip()
    return manifest, sig_hex, members_data["payload.tar.gz"]


def _read_f50patch_envelope(patch_file: Path) -> tuple[dict[str, Any], str, bytes]:
    upd = _get_updater_mod()
    arc_bytes = upd._read_bounded_file_bytes(patch_file, max_bytes=upd.MAX_ARCHIVE_BYTES)
    return _read_f50patch_envelope_bytes(arc_bytes)


def verify_signed_patch_archive_integrity(
    patch_file: Path,
    *,
    expected_tag: str = "",
    expected_archive_sha256: str | None = None,
    pubkey_hex: str | None = None,
) -> tuple[dict[str, Any], bytes, str] | None:
    """Verify `.f50patch` Ed25519 signature, tag, shell ABI, and payload digest via a single bounded read."""
    upd = _get_updater_mod()
    try:
        pub = resolve_patch_signing_pubkey(pubkey_hex)
        if pub is None:
            return None
        arc_bytes = upd._read_bounded_file_bytes(patch_file, max_bytes=upd.MAX_ARCHIVE_BYTES)
        actual_arc_sha = hashlib.sha256(arc_bytes).hexdigest()
        if expected_archive_sha256 and actual_arc_sha != expected_archive_sha256.lower():
            return None
        manifest, sig_hex, payload_bytes = _read_f50patch_envelope_bytes(arc_bytes)
        if not verify_ed25519(pub, canonical_manifest_bytes(manifest), sig_hex):
            return None
        tag = str(manifest.get("tag") or "").strip()
        if not _TAG_RE.match(tag) or (expected_tag and tag != expected_tag):
            return None
        min_abi = int(manifest.get("min_shell_abi", 1))
        max_abi = int(manifest.get("max_shell_abi", min_abi))
        if not (min_abi <= SHELL_ABI_VERSION <= max_abi):
            return None
        payload_sha = hashlib.sha256(payload_bytes).hexdigest()
        exp_payload_sha = str(manifest.get("payload_sha256") or "").lower()
        if payload_sha != exp_payload_sha:
            return None
        return manifest, payload_bytes, actual_arc_sha
    except Exception:
        return None


def verify_patch_manifest_in_dir(
    tag_dir: Path,
    *,
    expected_tag: str = "",
    pubkey_hex: str | None = None,
) -> dict[str, Any] | None:
    """Verify Ed25519 signature + shell ABI bounds on `tag_dir/patch-manifest.json` & `.sig`."""
    try:
        pub = resolve_patch_signing_pubkey(pubkey_hex)
    except ValueError:
        return None
    if pub is None:
        return None
    man_p = tag_dir / "patch-manifest.json"
    sig_p = tag_dir / "patch-manifest.sig"
    if _is_link_or_reparse(man_p) or _is_link_or_reparse(sig_p) or not man_p.is_file() or not sig_p.is_file():
        return None
    try:
        manifest = json.loads(man_p.read_text(encoding="utf-8"))
        sig_hex = sig_p.read_text(encoding="utf-8").strip()
    except Exception:
        return None
    if not isinstance(manifest, dict):
        return None
    if not verify_ed25519(pub, canonical_manifest_bytes(manifest), sig_hex):
        return None
    tag = str(manifest.get("tag") or "")
    if not _TAG_RE.match(tag) or (expected_tag and tag != expected_tag):
        return None
    min_abi = int(manifest.get("min_shell_abi", 1))
    max_abi = int(manifest.get("max_shell_abi", min_abi))
    if not (min_abi <= SHELL_ABI_VERSION <= max_abi):
        return None
    return manifest


def resolve_startup_kit_root(
    bundled_root: Path,
    kit_store_dir: Path,
    *,
    bundled_version: str = "",
    pubkey_hex: str | None = None,
    read_only: bool = False,
) -> dict[str, Any]:
    """Select Ed25519-verified active patch root or safely fall back to immutable `bundled_root`."""
    upd = _get_updater_mod()
    parse_semver = upd.parse_semver
    resolve_kit_version = upd.resolve_kit_version
    verify_cached_kit_tree = upd.verify_cached_kit_tree

    fallback_tag = bundled_version or resolve_kit_version(bundled_root)
    try:
        pub = resolve_patch_signing_pubkey(pubkey_hex)
    except ValueError:
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "invalid_signing_pubkey"}
    if pub is None:
        # Security rule (P0-1): keyless builds NEVER execute cached patches anchored only on mutable local metadata.
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "no_signing_pubkey"}

    tx_clean = True
    tx_pending_p = kit_store_dir / ".activation_tx.json"
    if not read_only:
        with upd._cross_process_store_lock(kit_store_dir):
            tx_clean = _recover_interrupted_activation(kit_store_dir, pubkey_hex=pubkey_hex)
            if tx_pending_p.exists() or _is_link_or_reparse(tx_pending_p) or not tx_clean:
                return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "incomplete_activation_recovery"}
    elif tx_pending_p.exists() or _is_link_or_reparse(tx_pending_p):
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "incomplete_activation_recovery"}

    active = read_active_patch(kit_store_dir)
    if active is None:
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "no_active_patch"}

    tag = str(active.get("tag") or "")
    active_sha = str(active.get("src_sha256") or "").strip().lower()
    if not _TAG_RE.match(tag) or not _HEX64_RE.match(active_sha):
        if not read_only:
            clear_active_patch(kit_store_dir, expected_tag=tag, expected_src_sha256=active_sha, allow_invalid_record=True)
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "invalid_active_tag"}

    expected_gen = patch_generation_key(tag, active_sha)
    raw_cache_dir = str(active.get("cache_dir") or "").strip()
    if raw_cache_dir:
        if "/" in raw_cache_dir or "\\" in raw_cache_dir or raw_cache_dir in (".", "..") or raw_cache_dir != expected_gen:
            if not read_only:
                clear_active_patch(kit_store_dir, expected_tag=tag, expected_src_sha256=active_sha)
            return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "invalid_cache_dir"}
        cache_dir_name = raw_cache_dir
    else:
        cache_dir_name = expected_gen

    floor_tag = effective_min_tag(kit_store_dir, fallback_tag)
    if floor_tag and parse_semver(floor_tag) is not None:
        tag_sv = parse_semver(tag)
        base_sv = parse_semver(floor_tag)
        if tag_sv is None or tag_sv < base_sv:
            if not read_only:
                clear_active_patch(kit_store_dir, expected_tag=tag, expected_src_sha256=active_sha)
            return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "older_than_floor"}

    if is_patch_quarantined(kit_store_dir, tag, src_sha256=active_sha):
        if not read_only:
            clear_active_patch(kit_store_dir, expected_tag=tag, expected_src_sha256=active_sha)
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "quarantined_bad_patch"}

    guard = _read_json_safe(kit_store_dir / "boot_guard.json", {})
    guard_sha = str(guard.get("src_sha256") or "").strip().lower() if isinstance(guard, dict) else ""
    if (
        isinstance(guard, dict)
        and guard.get("tag") == tag
        and guard_sha == active_sha
        and guard.get("confirmed") is False
    ):
        try:
            attempts = int(guard.get("attempts") or 0)
        except (TypeError, ValueError, OverflowError):
            attempts = 99
        if attempts >= 2:
            if not read_only:
                quarantine_bad_patch(kit_store_dir, tag, "unconfirmed_startup_crash", src_sha256=active_sha)
            return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "boot_guard_tripped"}

    verified = verify_cached_kit_tree(
        kit_store_dir / cache_dir_name,
        expected_src_sha256=active_sha or None,
        min_tag=floor_tag if parse_semver(floor_tag) else "",
        pubkey_hex=pubkey_hex,
        require_ed25519=True,
        include_verified_blobs=True,
    )
    if verified is None:
        if not read_only:
            clear_active_patch(kit_store_dir, expected_tag=tag, expected_src_sha256=active_sha)
        return {"kit_root": bundled_root, "tag": fallback_tag, "is_patched": False, "reason": "cache_verification_failed"}

    return {
        "kit_root": Path(verified["kit_root"]),
        "tag": str(verified["tag"]),
        "is_patched": True,
        "trust_source": verified["trust_source"],
        "src_sha256": verified["src_sha256"],
        "verified_blobs": verified.get("verified_blobs"),
    }


def install_signed_patch_archive(
    patch_file: Path,
    *,
    kit_store_dir: Path,
    min_tag: str = "",
    expected_tag: str = "",
    pubkey_hex: str | None = None,
    log_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature, anti-downgrade floor, shell ABI, and payload contents, then activate `.f50patch`."""
    upd = _get_updater_mod()
    _build_kit_file_manifest = upd._build_kit_file_manifest
    _cross_process_store_lock = upd._cross_process_store_lock
    _safe_extract_tar_gz = upd._safe_extract_tar_gz
    parse_semver = upd.parse_semver
    verify_cached_kit_tree = upd.verify_cached_kit_tree
    verify_kit_compatibility = upd.verify_kit_compatibility

    pub = resolve_patch_signing_pubkey(pubkey_hex)
    if pub is None:
        raise RuntimeError("当前程序未内置发布者 Ed25519 公钥，拒绝导入未验签的离线补丁包。")

    with tempfile.TemporaryDirectory(prefix="f50patch_in_") as td:
        td_p = Path(td)
        arc_bytes = upd._read_bounded_file_bytes(patch_file, max_bytes=upd.MAX_ARCHIVE_BYTES)
        patch_sha = hashlib.sha256(arc_bytes).hexdigest()
        manifest, sig_hex, payload_bytes = _read_f50patch_envelope_bytes(arc_bytes)
        if not verify_ed25519(pub, canonical_manifest_bytes(manifest), sig_hex):
            raise ValueError("补丁签名校验失败（Ed25519 签名无效或文件已被篡改）。")

        tag = str(manifest.get("tag") or "").strip()
        if not _TAG_RE.match(tag):
            raise ValueError(f"补丁版本标签格式无效：{tag!r}")
        if expected_tag and tag != expected_tag:
            raise ValueError(f"补丁版本 {tag} 与所选目标版本 {expected_tag} 不一致，拒绝激活。")

        min_abi = int(manifest.get("min_shell_abi", 1))
        max_abi = int(manifest.get("max_shell_abi", min_abi))
        if not (min_abi <= SHELL_ABI_VERSION <= max_abi):
            raise RuntimeError(
                f"补丁 {tag} 需要运行壳 ABI [{min_abi}..{max_abi}]（当前底座 ABI={SHELL_ABI_VERSION}），请下载最新版完整程序。"
            )

        payload_sha = hashlib.sha256(payload_bytes).hexdigest()
        exp_payload_sha = str(manifest.get("payload_sha256") or "").lower()
        if payload_sha != exp_payload_sha:
            raise ValueError("补丁 payload.tar.gz SHA-256 与签名清单不一致。")

        payload_arc = td_p / "payload.tar.gz"
        payload_arc.write_bytes(payload_bytes)

        with _cross_process_store_lock(kit_store_dir):
            _recover_interrupted_activation(kit_store_dir, pubkey_hex=pubkey_hex)
            tx_rem = kit_store_dir / ".activation_tx.json"
            if tx_rem.exists() or _is_link_or_reparse(tx_rem):
                raise RuntimeError("检测到上次未完成的补丁激活事务日志 (.activation_tx.json) 仍未恢复，请先解除文件占用后重试。")
            floor_tag = effective_min_tag(kit_store_dir, min_tag)
            if floor_tag and parse_semver(floor_tag) is not None:
                cur_sv = parse_semver(tag)
                min_sv = parse_semver(floor_tag)
                if cur_sv is None or cur_sv < min_sv:
                    raise RuntimeError(f"补丁版本 {tag} 低于当前安全基线 {floor_tag}，拒绝降级。")

            gen_key = patch_generation_key(tag, patch_sha)
            kit_store_dir.mkdir(parents=True, exist_ok=True)
            target_wrap = kit_store_dir / gen_key
            final_arc = kit_store_dir / f"f50pro-patch-{gen_key}.f50patch"
            stage_id = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
            if (
                target_wrap.is_dir()
                and final_arc.is_file()
                and not _is_link_or_reparse(target_wrap)
                and not _is_link_or_reparse(final_arc)
            ):
                existing_chk = verify_cached_kit_tree(
                    target_wrap,
                    expected_src_sha256=patch_sha,
                    min_tag=floor_tag,
                    pubkey_hex=pubkey_hex,
                    require_ed25519=True,
                )
                if existing_chk is not None:
                    _activate_patch_metadata_atomic(
                        kit_store_dir,
                        tag=tag,
                        gen_key=gen_key,
                        patch_sha=patch_sha,
                        stage_id=stage_id,
                        pubkey_hex=pubkey_hex,
                    )
                    if log_cb:
                        log_cb(f"[OK] 已验签并激活不可变补丁生成版本 {gen_key}。")
                    return {
                        "status": "installed",
                        "tag": tag,
                        "kit_root": existing_chk["kit_root"],
                        "src_sha256": patch_sha,
                        "trust_source": "ed25519_signed_patch",
                        "changelog": str(manifest.get("changelog") or ""),
                    }

            if (target_wrap.exists() or _is_link_or_reparse(target_wrap)) and _is_dir_pinned_by_live_session(kit_store_dir, target_wrap):
                raise RuntimeError(f"补丁生成目录 {gen_key} 正被活动会话进程使用，拒绝覆盖或清理。")

            stage_dir = kit_store_dir / f".stage-{tag}-{stage_id}"
            staged_arc = kit_store_dir / f".f50pro-patch-{tag}.{stage_id}.part"
            old_arc: Path | None = None
            old_tmp: Path | None = None
            arc_moved_aside = False
            arc_swapped = False
            dir_moved_aside = False
            dir_swapped = False
            try:
                staged_root = _safe_extract_tar_gz(payload_arc, stage_dir)
                compat = verify_kit_compatibility(
                    staged_root,
                    allow_openwrt_base_sha256=str(manifest.get("openwrt_base_sha256") or "") or None,
                )
                files_manifest = _build_kit_file_manifest(staged_root)
                rel_root = staged_root.relative_to(stage_dir.resolve()).as_posix()

                (stage_dir / "patch-manifest.json").write_text(
                    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
                )
                (stage_dir / "patch-manifest.sig").write_text(sig_hex + "\n", encoding="utf-8")
                (stage_dir / ".kit_verified.json").write_text(
                    json.dumps(
                        {
                            "tag": tag,
                            "kit_root_rel": "" if rel_root == "." else rel_root,
                            "src_sha256": patch_sha,
                            "trust_source": "ed25519_signed_patch",
                            "archive_format": "f50patch",
                            "shell_abi": SHELL_ABI_VERSION,
                            "protocol_version": compat["protocol_version"],
                            "files": files_manifest,
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                    + "\n",
                    encoding="utf-8",
                )

                staged_arc.write_bytes(arc_bytes)
                try:
                    if final_arc.exists():
                        old_arc = kit_store_dir / f".old-arc-{tag}.{stage_id}"
                        arc_moved_aside = True
                        os.replace(final_arc, old_arc)
                    arc_swapped = True
                    os.replace(staged_arc, final_arc)

                    if target_wrap.exists():
                        old_tmp = kit_store_dir / f".old-{tag}-{stage_id}"
                        dir_moved_aside = True
                        os.replace(target_wrap, old_tmp)
                    dir_swapped = True
                    os.replace(stage_dir, target_wrap)

                    final_chk = verify_cached_kit_tree(
                        target_wrap,
                        expected_src_sha256=patch_sha,
                        min_tag=floor_tag,
                        pubkey_hex=pubkey_hex,
                        require_ed25519=True,
                    )
                    if final_chk is None:
                        raise RuntimeError(f"落盘后复核补丁 {tag} 完整性失败。")

                    _activate_patch_metadata_atomic(
                        kit_store_dir,
                        tag=tag,
                        gen_key=gen_key,
                        patch_sha=patch_sha,
                        stage_id=stage_id,
                        pubkey_hex=pubkey_hex,
                    )
                except (Exception, KeyboardInterrupt) as orig_exc:
                    cur_active_after = read_active_patch(kit_store_dir)
                    active_committed_this_tx = bool(
                        isinstance(cur_active_after, dict)
                        and str(cur_active_after.get("tag") or "").strip() == tag
                        and str(cur_active_after.get("src_sha256") or "").strip().lower() == patch_sha
                        and str(cur_active_after.get("activation_tx_id") or "").strip() == stage_id
                    )
                    if not active_committed_this_tx:
                        rb_errors: list[str] = []
                        try:
                            if old_tmp is not None and old_tmp.exists():
                                if target_wrap.exists():
                                    shutil.rmtree(target_wrap)
                                os.replace(old_tmp, target_wrap)
                            elif not dir_moved_aside and dir_swapped and target_wrap.exists():
                                shutil.rmtree(target_wrap)
                            if old_arc is not None and old_arc.exists():
                                os.replace(old_arc, final_arc)
                            elif not arc_moved_aside and arc_swapped:
                                final_arc.unlink(missing_ok=True)
                        except (Exception, KeyboardInterrupt) as rbe:
                            rb_errors.append(f"file swap: {rbe}")
                        if rb_errors:
                            if isinstance(orig_exc, Exception):
                                raise RuntimeError(f"补丁安装失败 ({orig_exc})，且回滚恢复异常 ({'; '.join(rb_errors)})") from orig_exc
                            raise orig_exc from None
                    raise
                # Post-commit cleanup after active_patch.json has committed must never revert committed patch files.
                try:
                    if old_arc is not None:
                        old_arc.unlink(missing_ok=True)
                except OSError:
                    pass
                try:
                    if old_tmp is not None:
                        shutil.rmtree(old_tmp, ignore_errors=True)
                except OSError:
                    pass
                if log_cb:
                    log_cb(f"[OK] 已验签并安装补丁 {tag}（Ed25519 签名与协议校验全部通过）。")
                return {
                    "status": "installed",
                    "tag": tag,
                    "kit_root": final_chk["kit_root"],
                    "src_sha256": patch_sha,
                    "trust_source": "ed25519_signed_patch",
                    "changelog": str(manifest.get("changelog") or ""),
                }
            finally:
                staged_arc.unlink(missing_ok=True)
                if stage_dir.exists():
                    shutil.rmtree(stage_dir, ignore_errors=True)


def check_for_patch_update(
    current_version: str,
    *,
    mirror_prefix: str = "",
    repo: str = "",
    pubkey_hex: str | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Check GitHub (via Ed25519-signed `patch-latest.json` OR direct GitHub API fallback) for newer compatible patch."""
    upd = _get_updater_mod()
    GITHUB_REPO = upd.GITHUB_REPO
    _http_get_bytes = upd._http_get_bytes
    build_candidate_urls = upd.build_candidate_urls
    fetch_latest_release_info = upd.fetch_latest_release_info
    parse_semver = upd.parse_semver

    if upd.normalize_mirror_prefix(mirror_prefix) == "__OFFLINE__":
        raise RuntimeError("离线模式下已禁止访问网络或 GitHub。")

    eff_repo = repo or GITHUB_REPO
    pub = resolve_patch_signing_pubkey(pubkey_hex)
    cur_sv = parse_semver(current_version)
    checked_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mirror_errors: list[str] = []

    if pub is not None:
        latest_url = f"https://github.com/{eff_repo}/releases/latest/download/patch-latest.json"
        for cand in build_candidate_urls(latest_url, mirror_prefix):
            try:
                raw = _http_get_bytes(cand, timeout=timeout, max_bytes=512 * 1024)
                doc = json.loads(raw.decode("utf-8"))
                if not isinstance(doc, dict) or not isinstance(doc.get("manifest"), dict):
                    raise ValueError("Invalid patch-latest.json shape")
                man = doc["manifest"]
                sig = str(doc.get("signature") or "")
                if not verify_ed25519(pub, canonical_manifest_bytes(man), sig):
                    raise ValueError("Ed25519 signature invalid on patch-latest.json")
                tag = str(man.get("tag") or "").strip()
                if not _TAG_RE.match(tag):
                    raise ValueError(f"Invalid tag {tag!r}")
                rem_sv = parse_semver(tag)
                avail = bool(rem_sv is not None and (cur_sv is None or rem_sv > cur_sv))
                min_abi = int(man.get("min_shell_abi", 1))
                max_abi = int(man.get("max_shell_abi", min_abi))
                abi_ok = min_abi <= SHELL_ABI_VERSION <= max_abi
                kind = ("hot_patch" if abi_ok else "full_installer") if avail else "up_to_date"
                arc_name = str(man.get("archive_name") or f"f50pro-patch-{tag}.f50patch")
                arc_url = str(man.get("archive_url") or f"https://github.com/{eff_repo}/releases/download/{tag}/{arc_name}")
                return {
                    "ok": True,
                    "checked_at": checked_at,
                    "current_version": current_version,
                    "latest_version": tag,
                    "update_available": avail,
                    "update_kind": kind,
                    "trust_channel": "ed25519_signed_patch",
                    "changelog": str(man.get("changelog") or ""),
                    "archive_size": int(man.get("archive_size") or 0),
                    "release_url": f"https://github.com/{eff_repo}/releases/tag/{tag}",
                    "download_info": {
                        "archive_name": arc_name,
                        "archive_url": arc_url,
                        "archive_sha256": str(man.get("archive_sha256") or "").lower(),
                        "manifest": man,
                    },
                }
            except Exception as exc:
                mirror_errors.append(f"{cand}: {exc}")

    # Direct GitHub API fallback (official metadata, never via mirror)
    rel = fetch_latest_release_info(repo=eff_repo, timeout=timeout)
    tag = str(rel["tag"])
    rem_sv = parse_semver(tag)
    avail = bool(rem_sv is not None and (cur_sv is None or rem_sv > cur_sv))
    assets = rel.get("assets") or {}
    patch_name = f"f50pro-patch-{tag}.f50patch"
    src_name = f"f50pro-dualboot-kit-{tag}-src.tar.gz"
    win_zip = "F50Pro-Flasher-win64.zip"

    if pub is not None and patch_name in assets:
        p_meta = assets[patch_name]
        return {
            "ok": True,
            "checked_at": checked_at,
            "current_version": current_version,
            "latest_version": tag,
            "update_available": avail,
            "update_kind": "hot_patch" if avail else "up_to_date",
            "trust_channel": "ed25519_signed_patch",
            "changelog": str(rel.get("name") or tag),
            "archive_size": int(p_meta.get("size") or 0),
            "release_url": rel.get("html_url") or "",
            "download_info": {
                "archive_name": patch_name,
                "archive_url": p_meta["url"],
                "archive_sha256": str(p_meta.get("sha256") or "").lower(),
                "release_info": rel,
            },
        }

    # Security rule (P0-1): NEVER activate unauthenticated source tarballs as hot-patches without an Ed25519 publisher key.
    # Keyless builds direct users to download the signed full GitHub Release package instead.
    return {
        "ok": True,
        "checked_at": checked_at,
        "current_version": current_version,
        "latest_version": tag,
        "update_available": avail,
        "update_kind": ("full_installer" if avail else "up_to_date"),
        "trust_channel": "github_api_direct",
        "changelog": str(rel.get("name") or tag),
        "archive_size": int((assets.get(win_zip) or {}).get("size") or 0),
        "release_url": rel.get("html_url") or "",
        "download_info": {},
    }


def apply_online_patch_update(
    check_result: dict[str, Any],
    *,
    kit_store_dir: Path,
    mirror_prefix: str = "",
    min_tag: str = "",
    pubkey_hex: str | None = None,
    log_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Download, Ed25519-verify, and activate a signed `.f50patch` update returned by `check_for_patch_update()`."""
    upd = _get_updater_mod()
    if upd.normalize_mirror_prefix(mirror_prefix) == "__OFFLINE__":
        raise RuntimeError("离线模式下已禁止在线下载补丁。")
    GITHUB_REPO = upd.GITHUB_REPO
    MAX_ARCHIVE_BYTES = upd.MAX_ARCHIVE_BYTES
    _http_get_bytes = upd._http_get_bytes
    build_candidate_urls = upd.build_candidate_urls

    if not check_result.get("update_available"):
        raise RuntimeError("当前已是最新版本，无需下载更新。")
    kind = check_result.get("update_kind")
    if kind != "hot_patch":
        raise RuntimeError(f"版本 {check_result.get('latest_version')} 需要更新完整安装包，不支持热补丁直装。")

    if resolve_patch_signing_pubkey(pubkey_hex) is None:
        raise RuntimeError("当前运行环境未配置发布者 Ed25519 公钥，拒绝在线下载或激活热补丁。")

    channel = check_result.get("trust_channel")
    info = check_result.get("download_info") or {}
    expected_tag = str(check_result.get("latest_version") or "").strip()
    if channel == "ed25519_signed_patch":
        arc_url = str(info.get("archive_url") or "")
        exp_sha = str(info.get("archive_sha256") or "").lower()
        dl_prefix = f"https://github.com/{GITHUB_REPO}/releases/download/{expected_tag}/"
        if not expected_tag or not arc_url.startswith(dl_prefix):
            raise RuntimeError(f"补丁下载链接不在官方仓库对应版本路径下：{arc_url}")
        with tempfile.TemporaryDirectory(prefix="f50patch_dl_") as td:
            dst = Path(td) / "download.f50patch"
            last_err: Exception | None = None
            downloaded = False
            for cand in build_candidate_urls(arc_url, mirror_prefix):
                if log_cb:
                    log_cb(f"正在下载签名补丁包：{cand}")
                try:
                    data = _http_get_bytes(cand, timeout=90.0, max_bytes=MAX_ARCHIVE_BYTES)
                    if exp_sha and len(exp_sha) == 64:
                        got = hashlib.sha256(data).hexdigest()
                        if got != exp_sha:
                            raise ValueError(f"补丁包 SHA-256 不匹配：{got[:16]} != {exp_sha[:16]}")
                    dst.write_bytes(data)
                    if (
                        verify_signed_patch_archive_integrity(
                            dst,
                            expected_tag=expected_tag,
                            expected_archive_sha256=(exp_sha or None),
                            pubkey_hex=pubkey_hex,
                        )
                        is None
                    ):
                        dst.unlink(missing_ok=True)
                        raise ValueError("补丁包 Ed25519 签名或载荷完整性校验失败")
                    downloaded = True
                    break
                except Exception as exc:
                    last_err = exc
                    if log_cb:
                        log_cb(f"[WARN] 下载失败，尝试备用通道：{exc}")
            if not downloaded:
                raise RuntimeError(f"补丁下载失败：{last_err}")
            return install_signed_patch_archive(
                dst,
                kit_store_dir=kit_store_dir,
                min_tag=min_tag,
                expected_tag=expected_tag,
                pubkey_hex=pubkey_hex,
                log_cb=log_cb,
            )

    raise RuntimeError(f"不支持或未认证的补丁可信渠道：{channel!r}")
