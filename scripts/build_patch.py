"""Maintainer packager for Ed25519-signed PC GUI patches (`.f50patch`) and OpenWrt in-device patches."""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wintypes
import datetime
import hashlib
import io
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from build_windows_gui import (  # noqa: E402
    FORBIDDEN_BUNDLE_FILENAMES,
    SANITIZE_PATTERNS,
    _audit_staged_tree_sanitization,
    _git_working_tree_dirty,
    audit_source_tarball,
    sha256_file,
)
from common import is_link_or_reparse  # noqa: E402
from gui.github_updater import GITHUB_REPO, _TAG_RE  # noqa: E402
from gui.patch_manager import (  # noqa: E402
    SHELL_ABI_VERSION,
    canonical_manifest_bytes,
    ed25519_pubkey_to_usign,
    generate_ed25519_keypair,
    install_signed_patch_archive,
    sign_ed25519,
    sign_usign_ed25519,
    verify_usign_ed25519_bytes,
)

OPENWRT_CORE_PATCH_MAP: tuple[tuple[str, str, int], ...] = (
    ("assets/openwrt-patch/f50pro-capacity.uc", "usr/share/ucode/mu300/f50pro-capacity.uc", 0o644),
    ("assets/openwrt-patch/buttons/f50pro-key-action", "opt/mu300/bin/f50pro-key-action", 0o755),
    ("assets/openwrt-patch/buttons/buttons", "usr/libexec/unisoc-modem/buttons", 0o755),
    ("assets/openwrt-patch/buttons/buttons.js", "www/luci-static/resources/mu300/buttons.js", 0o644),
    ("assets/openwrt-patch/wifi-repeater/f50pro-wifi-repeater.sh", "usr/libexec/f50pro-wifi-repeater.sh", 0o755),
    ("assets/openwrt-patch/wifi-repeater/95-f50pro-wwan-ap", "etc/hotplug.d/iface/95-f50pro-wwan-ap", 0o755),
    ("assets/openwrt-patch/wifi-repeater/f50pro-repeater.init", "etc/init.d/f50pro-repeater", 0o755),
    ("assets/openwrt-patch/wifi-repeater/f50pro-repeater.rpcd", "usr/libexec/rpcd/f50pro-repeater", 0o755),
    ("assets/openwrt-patch/wifi-repeater/luci-app-f50pro-repeater.menu.json", "usr/share/luci/menu.d/luci-app-f50pro-repeater.json", 0o644),
    ("assets/openwrt-patch/wifi-repeater/luci-app-f50pro-repeater.acl.json", "usr/share/rpcd/acl.d/luci-app-f50pro-repeater.json", 0o644),
    ("assets/openwrt-patch/wifi-repeater/wifi-repeater.js", "www/luci-static/resources/view/network/wifi-repeater.js", 0o644),
    ("assets/openwrt-patch/updater/f50pro-patch-updater.py", "usr/libexec/f50pro-patch-updater.py", 0o755),
    ("assets/openwrt-patch/updater/f50pro-updater.init", "etc/init.d/f50pro-updater", 0o755),
    ("assets/openwrt-patch/updater/f50pro-updater.rpcd", "usr/libexec/rpcd/f50pro-updater", 0o755),
    ("assets/openwrt-patch/updater/luci-app-f50pro-updater.menu.json", "usr/share/luci/menu.d/luci-app-f50pro-updater.json", 0o644),
    ("assets/openwrt-patch/updater/luci-app-f50pro-updater.acl.json", "usr/share/rpcd/acl.d/luci-app-f50pro-updater.json", 0o644),
    ("assets/openwrt-patch/updater/f50pro-updater.js", "www/luci-static/resources/view/system/f50pro-updater.js", 0o644),
)


def _windows_current_user_sid() -> str:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
        raise OSError("OpenProcessToken failed")
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))  # TokenUser = 1
        if needed.value <= 0:
            raise OSError("GetTokenInformation sizing failed")
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
            raise OSError("GetTokenInformation(TokenUser) failed")
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            raise OSError("ConvertSidToStringSidW failed")
        try:
            sid = str(sid_ptr.value or "").strip()
            if not sid.startswith("S-1-"):
                raise OSError(f"Unexpected current user SID: {sid!r}")
            return sid
        finally:
            kernel32.LocalFree(sid_ptr)
    finally:
        kernel32.CloseHandle(tok)


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _has_reparse_in_ancestry(target: Path) -> bool:
    cur = Path(os.path.abspath(str(target)))
    chain: list[Path] = []
    while True:
        chain.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for comp in reversed(chain):
        if comp.exists() and _is_link_or_reparse(comp):
            return True
    return False


def _verify_windows_sd_owner_and_dacl(
    advapi32: Any,
    kernel32: Any,
    sd: Any,
    owner: Any,
    dacl: Any,
    expected_sid: str,
) -> bool:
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

    def _sid_str(psid: int) -> str:
        ptr = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(ptr)):
            return ""
        try:
            return str(ptr.value or "")
        finally:
            kernel32.LocalFree(ptr)

    if not owner.value or not dacl.value or not sd.value:
        return False
    ctrl = wintypes.WORD()
    rev = wintypes.DWORD()
    if not advapi32.GetSecurityDescriptorControl(sd, ctypes.byref(ctrl), ctypes.byref(rev)):
        return False
    if (ctrl.value & 0x1000) != 0x1000:  # SE_DACL_PROTECTED
        return False
    if _sid_str(owner.value) != expected_sid:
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
        if _sid_str(sid_ptr) != expected_sid:
            return False
    return True


def _verify_windows_private_key_acl_handle(handle: Any, expected_sid: str) -> bool:
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    rc = advapi32.GetSecurityInfo(handle, 1, 0x00000005, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd))
    if rc != 0 or not owner.value or not dacl.value or not sd.value:
        if sd.value:
            kernel32.LocalFree(sd)
        return False
    try:
        return _verify_windows_sd_owner_and_dacl(advapi32, kernel32, sd, owner, dacl, expected_sid)
    finally:
        kernel32.LocalFree(sd)


def _apply_windows_private_key_acl_handle(handle: Any, expected_sid: str) -> None:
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
    advapi32.SetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetSecurityInfo.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    sd = ctypes.c_void_p()
    sddl = f"O:{expected_sid}D:P(A;;FA;;;{expected_sid})"
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
        raise RuntimeError(f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed ({ctypes.get_last_error()})")
    try:
        owner = ctypes.c_void_p()
        owner_def = wintypes.BOOL()
        dacl_pres = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_def = wintypes.BOOL()
        if not advapi32.GetSecurityDescriptorOwner(sd, ctypes.byref(owner), ctypes.byref(owner_def)):
            raise RuntimeError("GetSecurityDescriptorOwner failed")
        if not advapi32.GetSecurityDescriptorDacl(sd, ctypes.byref(dacl_pres), ctypes.byref(dacl), ctypes.byref(dacl_def)):
            raise RuntimeError("GetSecurityDescriptorDacl failed")
        if not dacl_pres.value or not owner.value or not dacl.value:
            raise RuntimeError("Private key SDDL missing owner or DACL")
        sec_info = 0x00000001 | 0x00000004 | 0x80000000  # OWNER | DACL | PROTECTED_DACL
        rc = advapi32.SetSecurityInfo(handle, 1, sec_info, owner.value, None, dacl.value, None)
        if rc != 0:
            raise RuntimeError(f"SetSecurityInfo failed securing private key handle (rc={rc})")
    finally:
        kernel32.LocalFree(sd)


def _verify_windows_private_key_acl(path: Path, expected_sid: str) -> bool:
    if _is_link_or_reparse(path):
        return False
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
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
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    sd = ctypes.c_void_p()
    rc = advapi32.GetNamedSecurityInfoW(str(path), 1, 0x00000005, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd))
    if rc != 0 or not owner.value or not dacl.value or not sd.value:
        if sd.value:
            kernel32.LocalFree(sd)
        return False
    try:
        return _verify_windows_sd_owner_and_dacl(advapi32, kernel32, sd, owner, dacl, expected_sid)
    finally:
        kernel32.LocalFree(sd)


def cmd_keygen(out_dir: Path) -> dict[str, Any]:
    if _has_reparse_in_ancestry(out_dir):
        raise RuntimeError(f"Refusing symlink/reparse signing key directory: {out_dir}")
    out_resolved = out_dir.resolve()
    repo_resolved = REPO_ROOT.resolve()
    try:
        out_resolved.relative_to(repo_resolved)
        in_repo = True
    except ValueError:
        in_repo = False
    if in_repo:
        raise RuntimeError(
            f"Refusing to write private Ed25519 signing key inside Git repository ({out_dir}); "
            "choose an external folder (e.g. ~/.f50pro-signing-keys)."
        )

    out_resolved.mkdir(parents=True, exist_ok=True)
    if _has_reparse_in_ancestry(out_resolved):
        raise RuntimeError(f"Refusing symlink/reparse signing key directory: {out_resolved}")
    priv_hex, pub_hex = generate_ed25519_keypair()
    key_path = out_resolved / "ed25519.key.json"
    pub_path = out_resolved / "ed25519.pub.txt"
    usign_pub_path = out_resolved / "pubkey.usign"
    for target_p in (key_path, pub_path, usign_pub_path):
        if _is_link_or_reparse(target_p):
            raise RuntimeError(f"Refusing symlink/reparse target file: {target_p}")
        if target_p.exists() and not target_p.is_file():
            raise RuntimeError(f"Refusing non-regular target path: {target_p}")

    key_payload = (
        json.dumps({"algorithm": "ed25519", "private_hex": priv_hex, "public_hex": pub_hex}, indent=2) + "\n"
    ).encode("utf-8")
    # Create exclusively, harden + verify ACL directly on the open descriptor/handle BEFORE writing private key bytes (zero reopen race).
    if os.name == "nt":
        class _SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        user_sid = _windows_current_user_sid()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        kernel32.WriteFile.restype = wintypes.BOOL
        kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        kernel32.FlushFileBuffers.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        init_sd = ctypes.c_void_p()
        init_sddl = f"O:{user_sid}D:P(A;;FA;;;{user_sid})"
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(init_sddl, 1, ctypes.byref(init_sd), None):
            raise RuntimeError(f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed ({ctypes.get_last_error()})")

        sa = _SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = init_sd
        sa.bInheritHandle = False

        desired_access = 0x40000000 | 0x00020000 | 0x00040000 | 0x00080000  # GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER
        share_mode = 0  # Strictly exclusive access on creation (no concurrent reader/writer/delete handles)
        invalid_handle = wintypes.HANDLE(-1).value
        h: Any = None
        closed = False
        key_created = False
        try:
            try:
                h = kernel32.CreateFileW(str(key_path), desired_access, share_mode, ctypes.byref(sa), 1, 0x00000080, None)  # CREATE_NEW
            finally:
                if h and h != invalid_handle:
                    key_created = True
                kernel32.LocalFree(init_sd)
            if not h or h == invalid_handle:
                err = ctypes.get_last_error()
                raise OSError(err, f"CreateFileW(CREATE_NEW) failed for {key_path}")
            _apply_windows_private_key_acl_handle(h, user_sid)
            if not _verify_windows_private_key_acl_handle(h, user_sid):
                raise RuntimeError(f"Private key handle DACL verification failed for {key_path}")
            buf = ctypes.create_string_buffer(key_payload, len(key_payload))
            total_written = 0
            while total_written < len(key_payload):
                chunk_written = wintypes.DWORD(0)
                ptr = ctypes.c_void_p(ctypes.addressof(buf) + total_written)
                if not kernel32.WriteFile(h, ptr, len(key_payload) - total_written, ctypes.byref(chunk_written), None):
                    raise OSError(ctypes.get_last_error(), f"WriteFile failed for {key_path}")
                if chunk_written.value <= 0:
                    raise OSError(f"Short write writing key payload to {key_path}")
                total_written += chunk_written.value
            if not kernel32.FlushFileBuffers(h):
                raise OSError(ctypes.get_last_error(), f"FlushFileBuffers failed for {key_path}")
            if not kernel32.CloseHandle(h):
                closed = True
                raise OSError(ctypes.get_last_error(), f"CloseHandle failed for {key_path}")
            closed = True
        except BaseException:
            if h and h != invalid_handle and not closed:
                try:
                    kernel32.CloseHandle(h)
                except BaseException:
                    pass
                closed = True
            if key_created:
                try:
                    key_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
    else:
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(key_path), open_flags, 0o600)
        closed = False
        try:
            os.fchmod(fd, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o777) != 0o600:
                raise RuntimeError(f"Private key descriptor mode verification failed for {key_path}")
            view = memoryview(key_payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write writing key payload")
                written += n
            os.fsync(fd)
            os.close(fd)
            closed = True
        except BaseException:
            if not closed:
                try:
                    os.close(fd)
                except BaseException:
                    pass
                closed = True
            try:
                key_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _write_temp_public(target_p: Path, payload: bytes) -> Path:
        tmp_p = target_p.with_name(f".{target_p.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd_pub = os.open(str(tmp_p), flags, 0o644)
        closed_pub = False
        try:
            view_pub = memoryview(payload)
            done_pub = 0
            while done_pub < len(view_pub):
                n_pub = os.write(fd_pub, view_pub[done_pub:])
                if n_pub <= 0:
                    raise OSError(f"Short write writing public key temp file {tmp_p}")
                done_pub += n_pub
            os.fsync(fd_pub)
            os.close(fd_pub)
            closed_pub = True
        except BaseException:
            if not closed_pub:
                try:
                    os.close(fd_pub)
                except BaseException:
                    pass
                closed_pub = True
            tmp_p.unlink(missing_ok=True)
            raise
        return tmp_p

    tmp_files: list[Path] = []
    pre_backups: dict[Path, Path] = {}
    replaced_targets: list[Path] = []
    try:
        for target_p in (pub_path, usign_pub_path):
            if _is_link_or_reparse(target_p):
                raise RuntimeError(f"Refusing symlink/reparse public key path: {target_p}")
            if target_p.exists() and not target_p.is_file():
                raise RuntimeError(f"Refusing non-regular target path: {target_p}")
            if target_p.is_file():
                pre_backups[target_p] = _write_temp_public(target_p, target_p.read_bytes())
        pub_tmp = _write_temp_public(pub_path, (pub_hex + "\n").encode("utf-8"))
        tmp_files.append(pub_tmp)
        usign_tmp = _write_temp_public(usign_pub_path, ed25519_pubkey_to_usign(pub_hex))
        tmp_files.append(usign_tmp)
        replaced_targets.append(pub_path)
        os.replace(pub_tmp, pub_path)
        replaced_targets.append(usign_pub_path)
        os.replace(usign_tmp, usign_pub_path)
    except BaseException as orig_exc:
        rb_errors: list[str] = []
        failed_baks: set[Path] = set()
        for target_p in reversed(replaced_targets):
            bak_p = pre_backups.get(target_p)
            try:
                if bak_p is not None and bak_p.is_file():
                    os.replace(bak_p, target_p)
                elif target_p.exists() and not _is_link_or_reparse(target_p) and target_p.is_file():
                    target_p.unlink(missing_ok=True)
            except OSError as rbe:
                rb_errors.append(f"{target_p.name}: {rbe}")
                if bak_p is not None:
                    failed_baks.add(bak_p)
        for tf in [*tmp_files, *pre_backups.values()]:
            if tf in failed_baks:
                continue
            try:
                tf.unlink(missing_ok=True)
            except OSError:
                pass
        if rb_errors:
            raise RuntimeError(
                f"公钥文件发布失败 ({orig_exc})，且公钥回滚失败 ({'; '.join(rb_errors)})；已保留 {key_path.name} 及备份文件供人工核对。"
            ) from orig_exc
        try:
            key_path.unlink(missing_ok=True)
        except OSError as k_exc:
            raise RuntimeError(
                f"公钥文件发布失败 ({orig_exc})，且删除新建私钥 {key_path.name} 失败 ({k_exc})"
            ) from orig_exc
        raise
    for bak_p in pre_backups.values():
        try:
            bak_p.unlink(missing_ok=True)
        except OSError:
            pass
    return {
        "key_file": str(key_path),
        "pub_file": str(pub_path),
        "usign_pub_file": str(usign_pub_path),
        "public_hex": pub_hex,
    }


def _collect_gui_patch_files(repo_root: Path, *, allow_dirty: bool) -> list[tuple[str, bytes]]:
    dirty = _git_working_tree_dirty(repo_root)
    if dirty and not allow_dirty:
        raise RuntimeError(
            f"Refusing to package dirty working tree ({len(dirty)} modified/untracked bundle files); commit first or pass --allow-dirty."
        )
    cmd = ["git", "-C", str(repo_root), "ls-files"]
    if allow_dirty:
        cmd.extend(["--cached", "--others", "--exclude-standard"])
    cmd.extend(["-z", "--", "gui", "scripts", "assets", "docs/beginner-guide.md"])
    res = subprocess.run(cmd, capture_output=True, check=True)
    rels: set[str] = set()
    for raw in res.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8")
        if rel in ("scripts/build_windows_gui.py", "scripts/build_patch.py"):
            continue
        if "/__pycache__/" in f"/{rel}" or rel.endswith((".pyc", ".pyo")):
            continue
        rels.add(rel)

    out: list[tuple[str, bytes]] = []
    for rel in sorted(rels):
        if not dirty and not allow_dirty:
            blob = subprocess.run(["git", "-C", str(repo_root), "show", f"HEAD:{rel}"], capture_output=True, check=True).stdout
        else:
            p = repo_root / rel
            if not p.is_file():
                continue
            blob = p.read_bytes()
        out.append((rel, blob))
    if not out:
        raise RuntimeError("No files collected for GUI patch payload.")
    return out


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, *, mode: int = 0o644) -> None:
    ti = tarfile.TarInfo(arcname)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 1735689600
    ti.uid = 0
    ti.gid = 0
    tf.addfile(ti, io.BytesIO(data))


def build_gui_patch(
    *,
    tag: str,
    key_file: Path,
    out_dir: Path,
    changelog: str = "",
    min_shell_abi: int = SHELL_ABI_VERSION,
    max_shell_abi: int = SHELL_ABI_VERSION,
    allow_dirty: bool = False,
    repo: str = GITHUB_REPO,
) -> dict[str, Any]:
    if not _TAG_RE.match(tag):
        raise ValueError(f"Invalid release tag: {tag!r}")
    key_data = json.loads(key_file.read_text(encoding="utf-8"))
    priv_hex = str(key_data["private_hex"])
    pub_hex = str(key_data["public_hex"])

    items = _collect_gui_patch_files(REPO_ROOT, allow_dirty=allow_dirty)
    with tempfile.TemporaryDirectory(prefix="f50stage_") as td:
        stage = Path(td) / "staged"
        for rel, data in items:
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        _audit_staged_tree_sanitization(stage)

    manifest_raw = json.loads((REPO_ROOT / "assets" / "release-manifest.json").read_text(encoding="utf-8"))
    ow_sha = str(((manifest_raw.get("packs") or {}).get("openwrt_base") or {}).get("sha256") or "").lower()

    payload_buf = io.BytesIO()
    top_dir = f"f50pro-dualboot-kit-{tag}"
    with tarfile.open(fileobj=payload_buf, mode="w:gz", compresslevel=9) as tf:
        for rel, data in items:
            _add_tar_bytes(tf, f"{top_dir}/{rel}", data, mode=0o755 if rel.endswith(".sh") else 0o644)
    payload_bytes = payload_buf.getvalue()
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()

    out_dir.mkdir(parents=True, exist_ok=True)
    src_tar = out_dir / f"f50pro-dualboot-kit-{tag}-src.tar.gz"
    src_tar.write_bytes(payload_bytes)
    audit_source_tarball(src_tar)

    arc_name = f"f50pro-patch-{tag}.f50patch"
    arc_url = f"https://github.com/{repo}/releases/download/{tag}/{arc_name}"
    published_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    man = {
        "schema_version": 1,
        "tag": tag,
        "min_shell_abi": min_shell_abi,
        "max_shell_abi": max_shell_abi,
        "changelog": changelog or f"Patch release {tag}",
        "payload_sha256": payload_sha,
        "openwrt_base_sha256": ow_sha,
        "published_at": published_at,
        "archive_name": arc_name,
        "archive_url": arc_url,
    }
    man_bytes = json.dumps(man, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    sig_hex = sign_ed25519(priv_hex, canonical_manifest_bytes(man))

    f50_path = out_dir / arc_name
    with tarfile.open(f50_path, "w:gz", compresslevel=9) as tf:
        _add_tar_bytes(tf, "patch-manifest.json", man_bytes, mode=0o644)
        _add_tar_bytes(tf, "patch-manifest.sig", (sig_hex + "\n").encode("utf-8"), mode=0o644)
        _add_tar_bytes(tf, "payload.tar.gz", payload_bytes, mode=0o644)

    f50_sha = sha256_file(f50_path)
    latest_man = {**man, "archive_sha256": f50_sha, "archive_size": f50_path.stat().st_size}
    latest_sig = sign_ed25519(priv_hex, canonical_manifest_bytes(latest_man))
    latest_path = out_dir / "patch-latest.json"
    latest_path.write_text(
        json.dumps({"manifest": latest_man, "signature": latest_sig}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_lines = [
        f"{f50_sha}  {arc_name}",
        f"{sha256_file(src_tar)}  {src_tar.name}",
        f"{sha256_file(latest_path)}  {latest_path.name}",
    ]
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    # End-to-end self-verification into ephemeral temp store
    with tempfile.TemporaryDirectory(prefix="f50selfchk_") as chk_td:
        install_signed_patch_archive(
            f50_path,
            kit_store_dir=Path(chk_td),
            min_tag=tag,
            pubkey_hex=pub_hex,
        )

    return {
        "tag": tag,
        "patch_archive": str(f50_path),
        "patch_sha256": f50_sha,
        "patch_latest_json": str(latest_path),
        "src_tar": str(src_tar),
        "sha256sums": str(sums_path),
        "public_hex": pub_hex,
    }


def _audit_modular_tree_sanitization(staged_root: Path) -> None:
    """Audit modular addon files for leaked secrets, keys, PII, and forbidden raw backups."""
    violations: list[str] = []
    for p in sorted(staged_root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(staged_root).as_posix()
        fname = p.name.lower()
        txt = p.read_bytes().decode("utf-8", errors="ignore")
        is_public_ca_pem = (
            fname.endswith(".pem")
            and rel.startswith("usr/share/unisoc-euicc/ca/")
            and "BEGIN CERTIFICATE" in txt
            and "PRIVATE KEY" not in txt
        )
        if fname in FORBIDDEN_BUNDLE_FILENAMES or fname.endswith(".key") or (fname.endswith(".pem") and not is_public_ca_pem):
            violations.append(f"{rel}: forbidden raw backup or secret filename")
        for label, pat in SANITIZE_PATTERNS:
            if pat.search(txt):
                violations.append(f"{rel}: matched {label}")
    if violations:
        raise RuntimeError(f"Refusing to package modular addon due to sanitization violations: {violations}")


def _build_modular_addon_archives(
    modular_root: Path,
    *,
    tag: str,
    priv_hex: str,
    pub_hex: str,
    pub_bytes: bytes,
    out_dir: Path,
    repo: str,
    changelog: str,
    store_mod: Any | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str], Path | None]:
    """Package and usign-sign every L4 modular addon from `f50pro-openwrt-modular`."""
    m_root = modular_root.resolve()
    cat_path = m_root / "src" / "addon_catalog.py"
    addons_dir = m_root / "layers" / "04-addons"
    if not cat_path.is_file() or not addons_dir.is_dir():
        raise FileNotFoundError(f"Invalid f50pro-openwrt-modular root: {m_root}")

    if store_mod is None:
        store_src = m_root / "src" / "f50pro-addon-store.py"
        if store_src.is_file():
            import importlib.util

            st_spec = importlib.util.spec_from_file_location("_f50_addon_store_bld", store_src)
            if st_spec and st_spec.loader:
                store_mod = importlib.util.module_from_spec(st_spec)
                st_spec.loader.exec_module(store_mod)

    import importlib.util

    cat_spec = importlib.util.spec_from_file_location("_f50_addon_cat_bld", cat_path)
    assert cat_spec and cat_spec.loader
    cat_mod = importlib.util.module_from_spec(cat_spec)
    cat_spec.loader.exec_module(cat_mod)

    ordered_ids: list[str] = list(getattr(cat_mod, "ALL_ADDON_IDS_ORDERED"))
    meta_map: dict[str, dict[str, Any]] = dict(getattr(cat_mod, "ADDON_META"))
    if not ordered_ids:
        raise ValueError("addon_catalog.py returned empty ALL_ADDON_IDS_ORDERED")

    addons_meta: dict[str, dict[str, Any]] = {}
    checksum_lines: list[str] = []
    sample_arc: Path | None = None

    for aid in ordered_ids:
        pack_dir = addons_dir / aid
        man_path = pack_dir / "manifest.json"
        files_dir = pack_dir / "files"
        if not man_path.is_file() or not files_dir.is_dir():
            raise FileNotFoundError(f"Missing modular addon pack directory or manifest: {pack_dir}")
        disk_man = json.loads(man_path.read_text(encoding="utf-8"))
        cat_meta = meta_map.get(aid) or {}
        ver = str(cat_meta.get("version") or disk_man.get("version") or "").strip()
        if not ver:
            raise ValueError(f"Modular addon {aid} missing version")
        default_in_base = bool(cat_meta.get("default_in_base", disk_man.get("default_in_base", False)))

        declared_entries: list[dict[str, Any]] = list(disk_man.get("files") or [])
        if not declared_entries:
            raise ValueError(f"Modular addon {aid} has empty files manifest")

        blobs: dict[str, tuple[bytes, int]] = {}
        norm_entries: list[dict[str, Any]] = []
        total_bytes = 0
        with tempfile.TemporaryDirectory(prefix=f"f50mod_{aid}_") as td:
            stage_root = Path(td)
            for ent in declared_entries:
                rel = str(ent.get("path") or "").lstrip("/")
                if not rel or "\x00" in rel or "\\" in rel or any(ord(c) < 32 for c in rel):
                    raise ValueError(f"Modular addon {aid} contains unsafe file path {rel!r}")
                parts = [p for p in rel.split("/") if p not in ("", ".")]
                if not parts or any(p == ".." for p in parts):
                    raise ValueError(f"Modular addon {aid} path traversal forbidden: {rel!r}")
                rel = "/".join(parts)
                if store_mod is not None and not store_mod._is_allowed_addon_relpath(rel):
                    raise ValueError(f"Modular addon {aid} path {rel!r} outside store allowlist")
                src_f = files_dir / rel
                if not src_f.is_file() or is_link_or_reparse(src_f):
                    raise FileNotFoundError(f"Modular addon {aid} missing file {src_f}")
                raw = src_f.read_bytes()
                got_sha = hashlib.sha256(raw).hexdigest()
                exp_sha = str(ent.get("sha256") or "").lower()
                if exp_sha and got_sha != exp_sha:
                    raise ValueError(f"Modular addon {aid} SHA-256 mismatch on {rel}: {got_sha} != {exp_sha}")
                raw_mode = ent.get("mode", "0644")
                if isinstance(raw_mode, int) and not isinstance(raw_mode, bool):
                    mode_int = raw_mode & 0o777
                else:
                    mode_str = str(raw_mode or "0644").strip()
                    if mode_str.startswith(("0o", "0O")):
                        mode_str = mode_str[2:]
                    if not mode_str or any(c not in "01234567" for c in mode_str):
                        raise ValueError(f"Modular addon {aid} invalid mode {raw_mode!r} on {rel}")
                    mode_int = int(mode_str, 8) & 0o777
                st_p = stage_root / rel
                st_p.parent.mkdir(parents=True, exist_ok=True)
                st_p.write_bytes(raw)
                if store_mod is not None:
                    store_mod._validate_syntax(st_p, rel)
                blobs[rel] = (raw, mode_int)
                total_bytes += len(raw)
                norm_entries.append(
                    {
                        "path": rel,
                        "type": "file",
                        "sha256": got_sha,
                        "size": len(raw),
                        "mode": f"0{mode_int:03o}",
                    }
                )
            _audit_modular_tree_sanitization(stage_root)

        def _pick(key: str, default: Any) -> Any:
            return cat_meta[key] if key in cat_meta else disk_man.get(key, default)

        pack_manifest = {
            "schema_version": 1,
            "addon": aid,
            "name": str(_pick("name", aid) or aid),
            "description": str(_pick("description", "") or ""),
            "version": ver,
            "category": str(_pick("category", "custom") or "custom"),
            "default_in_base": default_in_base,
            "priority": int(_pick("priority", 50)),
            "protected_ui": bool(_pick("protected_ui", False)),
            "protected_reason": str(_pick("protected_reason", "") or ""),
            "requires_model": str(_pick("requires_model", "f50pro") or "f50pro"),
            "requires_paths": list(_pick("requires_paths", []) or []),
            "requires_addons": list(_pick("requires_addons", []) or []),
            "overrides_base_files": list(_pick("overrides_base_files", []) or []),
            "own_services": list(_pick("own_services", []) or []),
            "boot_only_services": list(_pick("boot_only_services", []) or []),
            "conditional_start": dict(_pick("conditional_start", {}) or {}),
            "restart_services": list(_pick("restart_services", []) or []),
            "reload_services": list(_pick("reload_services", []) or []),
            "uci_configs": list(_pick("uci_configs", []) or []),
            "hotplug_safe": bool(_pick("hotplug_safe", True)),
            "menus": dict(_pick("menus", {}) or {}),
            "changelog": changelog or f"{aid} {ver} ({tag})",
            "file_count": len(norm_entries),
            "total_bytes": total_bytes,
            "files": norm_entries,
        }
        pman_bytes = json.dumps(pack_manifest, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        psig_bytes = sign_usign_ed25519(priv_hex, pub_hex, pman_bytes, comment=f"addon {aid} {ver}")
        if not verify_usign_ed25519_bytes(pub_bytes, pman_bytes, psig_bytes):
            raise RuntimeError(f"Self-verification of {aid} pack-manifest.json.sig failed")

        arc_name = f"f50pro-addon-{aid}-{ver}.tar.gz"
        arc_path = out_dir / arc_name
        with tarfile.open(arc_path, "w:gz", compresslevel=9) as tf:
            _add_tar_bytes(tf, "pack-manifest.json", pman_bytes, mode=0o644)
            _add_tar_bytes(tf, "pack-manifest.json.sig", psig_bytes, mode=0o644)
            for rel, (raw, mode_int) in sorted(blobs.items()):
                _add_tar_bytes(tf, f"files/{rel}", raw, mode=mode_int)

        arc_sha = sha256_file(arc_path)
        checksum_lines.append(f"{arc_sha}  {arc_name}")
        addons_meta[aid] = {
            "id": aid,
            "name": pack_manifest["name"],
            "description": pack_manifest["description"],
            "category": pack_manifest["category"],
            "default_in_base": default_in_base,
            "version": ver,
            "archive": arc_name,
            "url": f"https://github.com/{repo}/releases/download/{tag}/{arc_name}",
            "sha256": arc_sha,
            "bytes": arc_path.stat().st_size,
            "changelog": pack_manifest["changelog"],
            "requires_addons": pack_manifest["requires_addons"],
            # Lets the store warn before an update restarts the network or redials.
            "restart_services": pack_manifest["restart_services"],
        }
        if aid == "addon-ui":
            sample_arc = arc_path
    return addons_meta, checksum_lines, sample_arc


def build_openwrt_patch(
    *,
    tag: str,
    key_file: Path,
    out_dir: Path,
    changelog: str = "",
    allow_dirty: bool = False,
    repo: str = GITHUB_REPO,
    modular_root: Path | None = None,
) -> dict[str, Any]:
    if not _TAG_RE.match(tag):
        raise ValueError(f"Invalid release tag: {tag!r}")
    dirty = _git_working_tree_dirty(REPO_ROOT)
    if dirty and not allow_dirty:
        raise RuntimeError(f"Refusing dirty working tree ({len(dirty)} files); pass --allow-dirty to override.")

    key_data = json.loads(key_file.read_text(encoding="utf-8"))
    priv_hex = str(key_data["private_hex"])
    pub_hex = str(key_data["public_hex"])
    pub_bytes = bytes.fromhex(pub_hex)

    import importlib.util

    upd_spec = importlib.util.spec_from_file_location(
        "_f50_ow_upd_chk",
        REPO_ROOT / "assets" / "openwrt-patch" / "updater" / "f50pro-patch-updater.py",
    )
    assert upd_spec and upd_spec.loader
    upd_mod = importlib.util.module_from_spec(upd_spec)
    upd_spec.loader.exec_module(upd_mod)

    files_meta: dict[str, dict[str, str]] = {}
    blobs: dict[str, tuple[bytes, int]] = {}
    with tempfile.TemporaryDirectory(prefix="f50ow_stage_") as td:
        stage_root = Path(td)
        for src_rel, target_rel, mode in OPENWRT_CORE_PATCH_MAP:
            src_p = REPO_ROOT / src_rel
            if not src_p.is_file():
                raise FileNotFoundError(f"Missing OpenWrt patch source file: {src_p}")
            if not upd_mod._is_allowed_relpath(target_rel, pack="core"):
                raise ValueError(f"Target path {target_rel!r} failed updater allowlist")
            raw = src_p.read_bytes().replace(b"\r\n", b"\n")
            st_p = stage_root / target_rel
            st_p.parent.mkdir(parents=True, exist_ok=True)
            st_p.write_bytes(raw)
            upd_mod._validate_syntax(st_p, target_rel, require_live_tools=False)
            files_meta[target_rel] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "mode": f"0{mode:03o}",
            }
            blobs[target_rel] = (raw, mode)
        _audit_staged_tree_sanitization(stage_root)

    arc_name = f"f50pro-openwrt-patch-{tag}.tar.gz"
    manifest = {
        "pack": "core",
        "version": tag,
        "changelog": changelog or f"OpenWrt patch {tag}",
        "reload_services": ["f50pro-repeater", "f50pro-updater", "rpcd"],
        "files": files_meta,
    }
    man_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    man_sig_bytes = sign_usign_ed25519(priv_hex, pub_hex, man_bytes, comment=f"openwrt core {tag}")
    if not verify_usign_ed25519_bytes(pub_bytes, man_bytes, man_sig_bytes):
        raise RuntimeError("Self-verification of patch-manifest.json.sig failed")

    out_dir.mkdir(parents=True, exist_ok=True)
    arc_path = out_dir / arc_name
    with tarfile.open(arc_path, "w:gz", compresslevel=9) as tf:
        _add_tar_bytes(tf, "patch-manifest.json", man_bytes, mode=0o644)
        _add_tar_bytes(tf, "patch-manifest.json.sig", man_sig_bytes, mode=0o644)
        for target_rel, (raw, mode) in sorted(blobs.items()):
            _add_tar_bytes(tf, f"files/{target_rel}", raw, mode=mode)

    arc_sha = sha256_file(arc_path)
    sums_lines = [f"{arc_sha}  {arc_name}"]

    addons_meta: dict[str, dict[str, Any]] = {}
    sample_addon_arc: Path | None = None
    store_mod = None
    if modular_root is not None:
        m_root = Path(modular_root)
        st_src = m_root / "src" / "f50pro-addon-store.py"
        if st_src.is_file():
            import importlib.util

            st_spec = importlib.util.spec_from_file_location("_f50_addon_store_chk", st_src)
            if st_spec and st_spec.loader:
                store_mod = importlib.util.module_from_spec(st_spec)
                st_spec.loader.exec_module(store_mod)
        addons_meta, addon_sum_lines, sample_addon_arc = _build_modular_addon_archives(
            m_root,
            tag=tag,
            priv_hex=priv_hex,
            pub_hex=pub_hex,
            pub_bytes=pub_bytes,
            out_dir=out_dir,
            repo=repo,
            changelog=changelog,
            store_mod=store_mod,
        )
        sums_lines.extend(addon_sum_lines)

    latest_doc: dict[str, Any] = {
        "schema_version": 2 if addons_meta else 1,
        "tag": tag,
        "published_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "changelog": changelog or f"OpenWrt patch {tag}",
        "core": {
            "version": tag,
            "archive": arc_name,
            "url": f"https://github.com/{repo}/releases/download/{tag}/{arc_name}",
            "sha256": arc_sha,
            "bytes": arc_path.stat().st_size,
            "changelog": changelog or f"OpenWrt patch {tag}",
            "reload_services": ["f50pro-repeater", "f50pro-updater", "rpcd"],
        },
        "optional_packs": [],
    }
    if addons_meta:
        latest_doc["addons"] = addons_meta
    latest_bytes = json.dumps(latest_doc, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    latest_sig_bytes = sign_usign_ed25519(priv_hex, pub_hex, latest_bytes, comment=f"openwrt latest {tag}")
    if not verify_usign_ed25519_bytes(pub_bytes, latest_bytes, latest_sig_bytes):
        raise RuntimeError("Self-verification of openwrt-patch-latest.json.sig failed")

    latest_path = out_dir / "openwrt-patch-latest.json"
    latest_sig_path = out_dir / "openwrt-patch-latest.json.sig"
    usign_pub_path = out_dir / "pubkey.usign"
    latest_path.write_bytes(latest_bytes)
    latest_sig_path.write_bytes(latest_sig_bytes)
    usign_pub_path.write_bytes(ed25519_pubkey_to_usign(pub_hex))

    sums_path = out_dir / "SHA256SUMS.openwrt.txt"
    sums_lines.extend(
        [
            f"{sha256_file(latest_path)}  {latest_path.name}",
            f"{sha256_file(latest_sig_path)}  {latest_sig_path.name}",
            f"{sha256_file(usign_pub_path)}  {usign_pub_path.name}",
        ]
    )
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    # End-to-end self-verification into an ephemeral fake root (uses native usign when installed on build host)
    with tempfile.TemporaryDirectory(prefix="f50ow_chk_") as fake_root:
        prev_env = os.environ.get("F50PRO_UPDATER_ROOT")
        os.environ["F50PRO_UPDATER_ROOT"] = fake_root
        native_usign = bool(shutil.which("usign"))
        try:
            if native_usign:
                cfg_d = Path(fake_root) / "etc" / "f50pro-updater"
                cfg_d.mkdir(parents=True, exist_ok=True)
                shutil.copy2(usign_pub_path, cfg_d / "pubkey.usign")
            upd_mod.apply_patch_archive(
                arc_path,
                expected_pack="core",
                expected_sha256=arc_sha,
                allow_unsigned_local=not native_usign,
            )
            if sample_addon_arc is not None and store_mod is not None:
                store_mod._decompress_gzip_bounded(sample_addon_arc.read_bytes())
        finally:
            if prev_env is None:
                os.environ.pop("F50PRO_UPDATER_ROOT", None)
            else:
                os.environ["F50PRO_UPDATER_ROOT"] = prev_env

    out_res: dict[str, Any] = {
        "tag": tag,
        "openwrt_patch": str(arc_path),
        "openwrt_patch_sha256": arc_sha,
        "openwrt_patch_sig_verified": True,
        "openwrt_latest_json": str(latest_path),
        "openwrt_latest_sig": str(latest_sig_path),
        "usign_pub_file": str(usign_pub_path),
        "sha256sums": str(sums_path),
        "public_hex": pub_hex,
        "file_count": len(blobs),
    }
    if addons_meta:
        out_res["addons"] = addons_meta
        out_res["modular_addon_count"] = len(addons_meta)
    return out_res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen")
    p_kg.add_argument("--out-dir", type=Path, required=True)

    p_gui = sub.add_parser("build-gui-patch")
    p_gui.add_argument("--tag", required=True)
    p_gui.add_argument("--key", type=Path, required=True)
    p_gui.add_argument("--out-dir", type=Path, required=True)
    p_gui.add_argument("--changelog", default="")
    p_gui.add_argument("--min-shell-abi", type=int, default=SHELL_ABI_VERSION)
    p_gui.add_argument("--max-shell-abi", type=int, default=SHELL_ABI_VERSION)
    p_gui.add_argument("--allow-dirty", action="store_true")
    p_gui.add_argument("--repo", default=GITHUB_REPO)

    p_ow = sub.add_parser("build-openwrt-patch")
    p_ow.add_argument("--tag", required=True)
    p_ow.add_argument("--key", type=Path, required=True)
    p_ow.add_argument("--out-dir", type=Path, required=True)
    p_ow.add_argument("--changelog", default="")
    p_ow.add_argument("--allow-dirty", action="store_true")
    p_ow.add_argument("--repo", default=GITHUB_REPO)
    p_ow.add_argument("--modular-root", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "keygen":
        res = cmd_keygen(args.out_dir)
    elif args.cmd == "build-gui-patch":
        res = build_gui_patch(
            tag=args.tag,
            key_file=args.key,
            out_dir=args.out_dir,
            changelog=args.changelog,
            min_shell_abi=args.min_shell_abi,
            max_shell_abi=args.max_shell_abi,
            allow_dirty=args.allow_dirty,
            repo=args.repo,
        )
    else:
        res = build_openwrt_patch(
            tag=args.tag,
            key_file=args.key,
            out_dir=args.out_dir,
            changelog=args.changelog,
            allow_dirty=args.allow_dirty,
            repo=args.repo,
            modular_root=args.modular_root,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
