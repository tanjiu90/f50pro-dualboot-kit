"""Immutable thin-shell bootstrapper for F50 Pro Dual-Boot Kit (frozen verifier, baseline integrity, hot-load & rollback)."""
from __future__ import annotations

import contextlib
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

# Embedded maintainer Ed25519 public key (64-hex); empty in unsigned source checkouts.
EMBEDDED_PATCH_PUBKEY_HEX = ""
_SAFE_ADMIN_SIDS = frozenset({"S-1-5-18", "S-1-5-32-544"})


def _resolve_bundled_root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent


def _is_frozen_exec() -> bool:
    return bool(getattr(sys, "frozen", False))


def _resolve_embedded_pubkey(explicit: str | None = None) -> str | None:
    is_frozen = _is_frozen_exec()
    embedded = ""
    try:
        import _f50_build_pubkey  # type: ignore[import-not-found]

        embedded = str(getattr(_f50_build_pubkey, "EMBEDDED_PATCH_PUBKEY_HEX", "") or "").strip()
        if getattr(_f50_build_pubkey, "FROZEN_BUILD", False):
            is_frozen = True
    except Exception:
        pass
    if not embedded:
        embedded = EMBEDDED_PATCH_PUBKEY_HEX.strip()

    if is_frozen:
        if explicit is not None:
            cand = explicit.strip()
            if embedded and cand.lower() != embedded.lower():
                raise ValueError("Frozen build forbids overriding embedded public key")
            if not embedded and cand:
                raise ValueError("Frozen build without embedded key forbids runtime pubkey override")
        return embedded or None

    if explicit is not None:
        return explicit
    return embedded or None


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
        if _is_link_or_reparse(comp):
            return True
    return False


def _abort_walk_error(exc: OSError) -> None:
    raise exc


def _has_reparse_in_subtree(root: Path) -> bool:
    if _is_link_or_reparse(root):
        return True
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_abort_walk_error):
            dp = Path(dirpath)
            for nm in list(dirnames) + list(filenames):
                if _is_link_or_reparse(dp / nm):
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


def _verify_windows_admin_acl(path: Path) -> bool:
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
        # SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION = 0x5
        rc = advapi32.GetNamedSecurityInfoW(
            str(path), 1, 0x00000005, ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(sd)
        )
        if rc != 0 or not owner.value or not dacl.value:
            return False
        try:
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
                # Require strictly ACCESS_ALLOWED_ACE_TYPE (0) entries restricted to SYSTEM or Administrators.
                if hdr.AceType != 0:
                    return False
                sid_ptr = p_ace.value + _ACCESS_ALLOWED_ACE.SidStart.offset
                if _sid_str(sid_ptr) not in _SAFE_ADMIN_SIDS:
                    return False
            return True
        finally:
            kernel32.LocalFree(sd)
    except Exception:
        return False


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
        if not sys_dir.is_absolute() or _is_link_or_reparse(sys_dir) or not sys_dir.is_dir():
            return None
        cur = sys_dir
        for part in parts[:-1]:
            cur = cur / part
            if _is_link_or_reparse(cur) or not cur.is_dir():
                return None
        cand = cur / parts[-1]
        if _is_link_or_reparse(cand) or not cand.is_file():
            return None
        return str(cand)
    except Exception:
        return None


def _run_icacls(args: list[str]) -> bool:
    icacls_exe = _windows_system_exe("icacls.exe")
    if icacls_exe is None:
        return False
    kw: dict[str, Any] = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace", "timeout": 10.0}
    if sys.platform == "win32":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        return subprocess.run([icacls_exe, *args], **kw).returncode == 0
    except Exception:
        return False


def _apply_windows_admin_root_sddl(path: Path) -> bool:
    """Atomically set owner=Administrators and a protected SYSTEM+Administrators DACL via Win32 SDDL."""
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
        # O:BA = Owner Administrators; D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA) = Protected DACL, Full Control SYSTEM+Admins only
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 1, ctypes.byref(sd), None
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
            # SE_FILE_OBJECT=1, OWNER_SECURITY_INFORMATION(0x1)|DACL_SECURITY_INFORMATION(0x4)|PROTECTED_DACL_SECURITY_INFORMATION(0x80000000)
            sec_info = 0x00000001 | 0x00000004 | 0x80000000
            rc = advapi32.SetNamedSecurityInfoW(str(path), 1, sec_info, owner.value, None, dacl.value, None)
            if rc != 0:
                _run_icacls([str(path), "/setowner", "*S-1-5-32-544"])
                rc = advapi32.SetNamedSecurityInfoW(str(path), 1, sec_info, owner.value, None, dacl.value, None)
            return rc == 0
        finally:
            kernel32.LocalFree(sd)
    except Exception:
        return False


def _ensure_verified_admin_programdata_root() -> Path | None:
    prog_data = _known_program_data_dir()
    root = prog_data / "F50Pro-Flasher"
    store = root / "trusted-kits"
    if _has_reparse_in_ancestry(root):
        return None
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    if _has_reparse_in_ancestry(root) or _is_link_or_reparse(root):
        return None
    # Atomically replace owner + protected DACL on `root` BEFORE creating `store` or touching any descendants.
    if not _apply_windows_admin_root_sddl(root) or not _verify_windows_admin_acl(root):
        return None
    try:
        store.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    if _has_reparse_in_subtree(root):
        return None
    try:
        children = sorted(root.iterdir())
    except OSError:
        return None
    for child in children:
        if _is_link_or_reparse(child):
            return None
        if not _run_icacls([str(child), "/setowner", "*S-1-5-32-544", "/T", "/C"]):
            return None
        if not _run_icacls([str(child), "/reset", "/T", "/C"]):
            return None
    if _has_reparse_in_subtree(root):
        return None
    if not _verify_windows_admin_acl(root) or not _verify_windows_admin_acl(store):
        return None
    try:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_abort_walk_error):
            dp = Path(dirpath)
            for nm in list(dirnames) + list(filenames):
                node = dp / nm
                if _is_link_or_reparse(node) or not _verify_windows_admin_acl(node):
                    return None
    except OSError:
        return None
    return root


def _resolve_kit_store_dir(bundled_root: Path) -> tuple[Path | None, str | None]:
    del bundled_root
    is_frozen = _is_frozen_exec()
    env_override = os.environ.get("F50PRO_KIT_STORE_DIR", "").strip()
    if env_override and not is_frozen:
        return Path(env_override).resolve(), None

    if is_frozen and sys.platform == "win32":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
        if is_admin:
            verified_root = _ensure_verified_admin_programdata_root()
            if verified_root is None:
                # Fail closed: NEVER fall back to executable-relative patch store when elevated ACL hardening fails.
                return None, "admin_programdata_hardening_failed"
            return verified_root / "trusted-kits", None
        return Path(sys.executable).resolve().parent / "workspace" / "trusted-kits", None

    if is_frozen:
        return Path(sys.executable).resolve().parent / "workspace" / "trusted-kits", None

    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        return Path(local_app) / "F50Pro-Flasher" / "trusted-kits", None
    return Path.home() / ".f50pro-flasher" / "trusted-kits", None


def _authenticate_bundled_root(bundled_root: Path) -> dict[str, bytes]:
    """In frozen builds, verify all `_internal` data files against PYZ manifest and retain authenticated bytes in RAM."""
    if not _is_frozen_exec():
        return {}
    manifest_mod = importlib.import_module("_f50_build_manifest")
    expected_map: dict[str, str] = dict(getattr(manifest_mod, "BUNDLED_FILES_SHA256", {}))
    if not expected_map or "gui/flasher_app.py" not in expected_map or "scripts/kit.py" not in expected_map:
        raise RuntimeError("Frozen build baseline manifest missing or incomplete.")
    if _is_link_or_reparse(bundled_root):
        raise RuntimeError("Refusing symlink/reparse bundled root.")
    root_resolved = bundled_root.resolve()
    if _is_link_or_reparse(root_resolved) or not root_resolved.is_dir():
        raise RuntimeError("Refusing symlink/reparse resolved bundled root.")

    actual_files: dict[str, Path] = {}
    for top_dir in ("gui", "scripts", "assets", "docs"):
        sub = root_resolved / top_dir
        if sub.exists():
            if _is_link_or_reparse(sub):
                raise RuntimeError(f"Refusing symlink/reparse bundled subdir: {sub}")
            for p in sorted(sub.rglob("*")):
                if _is_link_or_reparse(p):
                    raise RuntimeError(f"Refusing symlink/reparse bundled file: {p}")
                if p.is_file():
                    actual_files[p.relative_to(root_resolved).as_posix()] = p

    if set(actual_files.keys()) != set(expected_map.keys()):
        raise RuntimeError("Bundled runtime file set diverges from signed/built PYZ manifest.")
    verified_blobs: dict[str, bytes] = {}
    for rel, exp_sha in expected_map.items():
        data = actual_files[rel].read_bytes()
        if hashlib.sha256(data).hexdigest() != str(exp_sha).lower():
            raise RuntimeError(f"Bundled baseline integrity check failed for {rel}.")
        verified_blobs[rel] = data
    sys._f50_verified_bundled_root = root_resolved  # type: ignore[attr-defined]
    sys._f50_verified_bundled_blobs = verified_blobs  # type: ignore[attr-defined]
    return verified_blobs


class _VerifiedMemoryLoader(importlib.abc.Loader):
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


_KIT_SCRIPT_MODULES = frozenset(
    {
        "brom_backup",
        "build_images",
        "common",
        "fetch_assets",
        "flash_images",
        "host_network",
        "inspect_backup",
        "kit",
        "provision_android",
        "provision_openwrt",
        "verify_e2e",
    }
)


def _lexical_path(path: Path) -> Path:
    return Path(os.path.normpath(os.path.abspath(os.fspath(path))))


class _VerifiedMemoryFinder(importlib.abc.MetaPathFinder):
    _f50_verified_mem_finder = True

    def __init__(
        self,
        bundled_root: Path,
        blobs: dict[str, bytes],
        *,
        allow_scripts_bare: bool = False,
        strict_gui: bool | None = None,
    ) -> None:
        self._root = _lexical_path(bundled_root)
        self._blobs = blobs
        self._allow_scripts_bare = allow_scripts_bare
        self._has_gui_blobs = any(k.startswith("gui/") for k in blobs)
        self._strict_gui = bool(strict_gui) if strict_gui is not None else (self._has_gui_blobs or _is_frozen_exec())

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
                    _VerifiedMemoryLoader(self._blobs[pkg_rel], origin, is_package=True),
                    origin=origin,
                    is_package=True,
                )
                spec.submodule_search_locations = [str(Path(origin).parent)]
                return spec
            if mod_rel in self._blobs:
                origin = str(self._root / mod_rel)
                return importlib.machinery.ModuleSpec(
                    fullname,
                    _VerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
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
                    _VerifiedMemoryLoader(self._blobs[pkg_rel], origin, is_package=True),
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
                    _VerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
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
                        _VerifiedMemoryLoader(self._blobs[mod_rel], origin, is_package=False),
                        origin=origin,
                    )
                if fullname in _KIT_SCRIPT_MODULES:
                    raise ModuleNotFoundError(f"Unverified scripts module blocked: {fullname}")
            elif fullname in _KIT_SCRIPT_MODULES:
                raise ModuleNotFoundError(f"Bare script module blocked while allow_scripts_bare=False: {fullname}")
        return None


def _remove_verified_memory_finders() -> None:
    sys.meta_path[:] = [f for f in sys.meta_path if not getattr(f, "_f50_verified_mem_finder", False)]


def _install_verified_memory_finder(
    bundled_root: Path,
    blobs: dict[str, bytes] | None = None,
    *,
    allow_scripts_bare: bool = False,
    strict_gui: bool | None = None,
) -> None:
    _remove_verified_memory_finders()
    use_blobs = blobs if blobs is not None else getattr(sys, "_f50_verified_bundled_blobs", None)
    if isinstance(use_blobs, dict):
        sys.meta_path.insert(
            0,
            _VerifiedMemoryFinder(
                bundled_root,
                use_blobs,
                allow_scripts_bare=allow_scripts_bare,
                strict_gui=strict_gui,
            ),
        )


sys._f50_install_verified_memory_finder = _install_verified_memory_finder  # type: ignore[attr-defined]


def _load_verifier_module(bundled_root: Path) -> Any:
    if _is_frozen_exec():
        return importlib.import_module("_f50_shell_pm")
    pm_path = bundled_root / "gui" / "patch_manager.py"
    spec = importlib.util.spec_from_file_location("_f50_bootstrap_pm", pm_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load bundled patch_manager from {pm_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _purge_gui_modules(extra_root: Path | None = None) -> None:
    extra_resolved = extra_root.resolve() if extra_root is not None else None
    extra_lex_cmp = os.path.normcase(str(_lexical_path(extra_root))) if extra_root is not None else ""
    extra_lex_prefix = (
        (extra_lex_cmp if extra_lex_cmp.endswith(os.sep) else (extra_lex_cmp + os.sep))
        if extra_lex_cmp
        else ""
    )
    for name, mod in list(sys.modules.items()):
        if (
            name == "gui"
            or name.startswith("gui.")
            or name == "scripts"
            or name.startswith("scripts.")
        ):
            sys.modules.pop(name, None)
            continue
        if extra_resolved is not None and mod is not None:
            mfile = getattr(mod, "__file__", None)
            if isinstance(mfile, str) and mfile:
                matched_extra = False
                m_lex = os.path.normcase(os.path.normpath(os.path.abspath(mfile)))
                if extra_lex_prefix and (m_lex == extra_lex_cmp or m_lex.startswith(extra_lex_prefix)):
                    matched_extra = True
                else:
                    try:
                        Path(mfile).resolve().relative_to(extra_resolved)
                        matched_extra = True
                    except ValueError:
                        pass
                if matched_extra:
                    sys.modules.pop(name, None)
    if extra_resolved is not None:
        e_str = str(extra_resolved)
        while e_str in sys.path:
            sys.path.remove(e_str)
    importlib.invalidate_caches()


def _session_pin_path(store_dir: Path, pid: int) -> Path:
    return store_dir / ".active_sessions" / f"{pid}.json"


def _write_session_pin(store_dir: Path | None, *, tag: str, kit_root: Path, src_sha256: str) -> Path:
    clean_sha = (src_sha256 or "").strip().lower()
    if store_dir is None or len(clean_sha) != 64:
        raise RuntimeError("Missing protected store dir or 64-hex src_sha256 for session pin")
    if _is_link_or_reparse(store_dir):
        raise RuntimeError(f"Refusing symlink/reparse store dir for session pin: {store_dir}")
    sess_dir = store_dir / ".active_sessions"
    sess_dir.mkdir(parents=True, exist_ok=True)
    if _is_link_or_reparse(sess_dir):
        raise RuntimeError(f"Refusing symlink/reparse .active_sessions dir: {sess_dir}")
    p = _session_pin_path(store_dir, os.getpid())
    if _is_link_or_reparse(p):
        raise RuntimeError(f"Refusing symlink/reparse session pin file: {p}")
    tmp = p.with_name(f".{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    tmp.write_text(
        json.dumps({"pid": os.getpid(), "tag": tag, "kit_root": str(kit_root.resolve()), "src_sha256": clean_sha}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, p)
    return p


def _snapshot_runtime_assets_to_ram(root_dir: Path) -> dict[str, bytes]:
    """Read authenticated runtime code/assets/docs into RAM under lock (never trust mutable disk re-reads after lock release)."""
    if _is_link_or_reparse(root_dir):
        raise RuntimeError(f"Refusing symlink/reparse runtime root: {root_dir}")
    resolved = root_dir.resolve()
    if _is_link_or_reparse(resolved) or not resolved.is_dir():
        raise RuntimeError(f"Refusing symlink/reparse resolved runtime root: {resolved}")
    blobs: dict[str, bytes] = {}
    for top in ("gui", "scripts", "assets", "docs"):
        sub = resolved / top
        if not sub.exists():
            continue
        if _is_link_or_reparse(sub) or not sub.is_dir():
            raise RuntimeError(f"Refusing symlink/reparse runtime asset dir: {sub}")
        for item in sorted(sub.rglob("*")):
            if _is_link_or_reparse(item):
                raise RuntimeError(f"Refusing symlink/reparse runtime asset entry: {item}")
            if item.is_file():
                rel = item.relative_to(resolved).as_posix()
                blobs[rel] = item.read_bytes()
    return blobs


def _matches_parent_session_pin(store_dir: Path, *, req_root: Path, src_sha256: str) -> bool:
    try:
        ppid = os.getppid()
    except OSError:
        return False
    p = _session_pin_path(store_dir, ppid)
    if _is_link_or_reparse(p) or not p.is_file():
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


def _launch_from_root(
    root_dir: Path,
    argv: list[str],
    *,
    record_boot: bool,
    tag: str,
    src_sha256: str = "",
    bundled_root: Path,
    kit_store_dir: Path | None,
    shell_abi: int,
    pm: Any,
    preserve_parent_pin: bool = False,
    import_lock_stack: contextlib.ExitStack | None = None,
    verified_blobs: dict[str, bytes] | None = None,
) -> int:
    _purge_gui_modules()
    b_lex = _lexical_path(bundled_root)
    b_vroot = getattr(sys, "_f50_verified_bundled_root", None)
    if (
        _is_frozen_exec()
        and b_vroot is not None
        and os.path.normcase(str(b_lex)) == os.path.normcase(str(_lexical_path(Path(os.fspath(b_vroot)))))
    ):
        b_pinned = _lexical_path(Path(os.fspath(b_vroot)))
    else:
        b_pinned = b_lex
    r_pinned = _lexical_path(root_dir)
    b_str = str(b_pinned)
    r_str = str(r_pinned)
    same_lex_root = os.path.normcase(r_str) == os.path.normcase(b_str)

    wants_patched = bool((src_sha256 or "").strip() or verified_blobs is not None)
    if wants_patched:
        if same_lex_root:
            raise RuntimeError("Refusing patched launch whose root aliases bundled baseline.")
        if not (src_sha256 or "").strip() or not isinstance(verified_blobs, dict) or not verified_blobs:
            raise RuntimeError("Refusing patched launch without archive-verified RAM blobs.")
        use_patched_mem = True
        use_bundled_mem = False
    else:
        use_patched_mem = False
        use_bundled_mem = bool(
            _is_frozen_exec()
            and same_lex_root
            and isinstance(getattr(sys, "_f50_verified_bundled_blobs", None), dict)
        )
    use_mem_finder = use_patched_mem or use_bundled_mem
    if _is_frozen_exec() and not use_mem_finder:
        raise RuntimeError("Refusing unauthenticated disk GUI import in frozen mode without verified RAM snapshot.")
    if not use_mem_finder:
        if b_str not in sys.path:
            sys.path.append(b_str)
        while r_str in sys.path:
            sys.path.remove(r_str)
        sys.path.insert(0, r_str)

    _env_keys = (
        "F50PRO_ACTIVE_PATCH_ROOT",
        "F50PRO_ACTIVE_PATCH_TAG",
        "F50PRO_ACTIVE_PATCH_SHA256",
        "F50PRO_BUNDLED_ROOT",
        "F50PRO_SHELL_ABI",
        "F50PRO_KIT_STORE_DISABLED",
    )
    saved_env = {k: os.environ.get(k) for k in _env_keys}

    if not preserve_parent_pin:
        os.environ["F50PRO_ACTIVE_PATCH_ROOT"] = r_str
        os.environ["F50PRO_ACTIVE_PATCH_TAG"] = tag
        if src_sha256:
            os.environ["F50PRO_ACTIVE_PATCH_SHA256"] = src_sha256.lower()
        else:
            os.environ.pop("F50PRO_ACTIVE_PATCH_SHA256", None)
    os.environ["F50PRO_BUNDLED_ROOT"] = b_str
    os.environ["F50PRO_SHELL_ABI"] = str(shell_abi)
    if kit_store_dir is None:
        os.environ["F50PRO_KIT_STORE_DISABLED"] = "1"
    else:
        os.environ.pop("F50PRO_KIT_STORE_DISABLED", None)

    prev_bc = sys.dont_write_bytecode
    prev_rt_root = getattr(sys, "_f50_verified_runtime_root", None)
    prev_rt_blobs = getattr(sys, "_f50_verified_runtime_blobs", None)
    has_boot_auth = hasattr(sys, "_f50_bootstrap_worker_auth")
    prev_boot_auth = getattr(sys, "_f50_bootstrap_worker_auth", None)
    prev_mem_finders = [f for f in sys.meta_path if getattr(f, "_f50_verified_mem_finder", False)]
    active_mem_blobs = (
        verified_blobs
        if use_patched_mem and isinstance(verified_blobs, dict)
        else (getattr(sys, "_f50_verified_bundled_blobs", None) if use_bundled_mem else None)
    )
    bare_script_names = set(_KIT_SCRIPT_MODULES)
    if isinstance(active_mem_blobs, dict):
        for rel_k in active_mem_blobs:
            if rel_k.startswith("scripts/") and rel_k.endswith(".py"):
                stem = rel_k[len("scripts/") : -3]
                if stem and "/" not in stem and stem != "__init__":
                    bare_script_names.add(stem)
    saved_bare_scripts = {k: sys.modules.pop(k) for k in bare_script_names if k in sys.modules}
    pin_file: Path | None = None
    try:
        if record_boot and kit_store_dir is not None:
            pm.record_boot_attempt(kit_store_dir, tag, src_sha256=src_sha256)

        if r_str != b_str or _is_frozen_exec():
            # Never materialize __pycache__/*.pyc inside sealed cache dirs or _internal baseline.
            sys.dont_write_bytecode = True

        _remove_verified_memory_finders()
        if use_patched_mem:
            if not isinstance(verified_blobs, dict) or not verified_blobs:
                raise RuntimeError("Refusing patched launch without archive-verified RAM blobs.")
            if kit_store_dir is not None:
                pin_file = _write_session_pin(kit_store_dir, tag=tag, kit_root=r_pinned, src_sha256=src_sha256)
            sys._f50_verified_runtime_root = r_pinned  # type: ignore[attr-defined]
            sys._f50_verified_runtime_blobs = verified_blobs  # type: ignore[attr-defined]
            if preserve_parent_pin:
                sys._f50_bootstrap_worker_auth = {  # type: ignore[attr-defined]
                    "kit_root": r_pinned,
                    "store_dir": _lexical_path(kit_store_dir) if kit_store_dir is not None else None,
                    "tag": tag,
                    "src_sha256": src_sha256.lower(),
                    "verified_blobs": verified_blobs,
                }
            else:
                sys._f50_bootstrap_worker_auth = None  # type: ignore[attr-defined]
            _install_verified_memory_finder(r_pinned, verified_blobs, allow_scripts_bare=True)
        elif use_bundled_mem:
            sys._f50_verified_runtime_root = None  # type: ignore[attr-defined]
            sys._f50_verified_runtime_blobs = None  # type: ignore[attr-defined]
            sys._f50_bootstrap_worker_auth = None  # type: ignore[attr-defined]
            _install_verified_memory_finder(b_pinned, allow_scripts_bare=True)
        else:
            sys._f50_verified_runtime_root = None  # type: ignore[attr-defined]
            sys._f50_verified_runtime_blobs = None  # type: ignore[attr-defined]
            sys._f50_bootstrap_worker_auth = None  # type: ignore[attr-defined]
        try:
            app_mod = importlib.import_module("gui.flasher_app")
        finally:
            if import_lock_stack is not None:
                import_lock_stack.close()
        return int(app_mod.main(argv) or 0)
    finally:
        _remove_verified_memory_finders()
        for mf in reversed(prev_mem_finders):
            sys.meta_path.insert(0, mf)
        sys._f50_verified_runtime_root = prev_rt_root  # type: ignore[attr-defined]
        sys._f50_verified_runtime_blobs = prev_rt_blobs  # type: ignore[attr-defined]
        if has_boot_auth:
            sys._f50_bootstrap_worker_auth = prev_boot_auth  # type: ignore[attr-defined]
        elif hasattr(sys, "_f50_bootstrap_worker_auth"):
            delattr(sys, "_f50_bootstrap_worker_auth")
        if pin_file is not None:
            try:
                pin_file.unlink(missing_ok=True)
            except OSError:
                pass
        for _k, _v in saved_env.items():
            if _v is None:
                os.environ.pop(_k, None)
            else:
                os.environ[_k] = _v
        if not _is_frozen_exec():
            if r_str != b_str:
                _purge_gui_modules(extra_root=root_dir)
            sys.dont_write_bytecode = prev_bc
        for _k in bare_script_names:
            sys.modules.pop(_k, None)
        for _k, _mod in saved_bare_scripts.items():
            sys.modules[_k] = _mod


def _ensure_bootstrap_worker_streams() -> None:
    for attr in ("stdout", "stderr"):
        if getattr(sys, attr, None) is None:
            try:
                setattr(sys, attr, open(os.devnull, "w", encoding="utf-8"))
            except OSError:
                pass


def _emit_bootstrap_worker_error(err_type: str, message: str) -> None:
    _ensure_bootstrap_worker_streams()
    envelope = json.dumps({"worker_error": True, "error_type": err_type, "message": message}, ensure_ascii=False)
    target = sys.stderr if sys.stderr is not None else sys.__stderr__
    if target is None:
        return
    try:
        print(f"[ERR] {err_type}: {message}", file=target, flush=True)
        print(envelope, file=target, flush=True)
    except OSError:
        pass


def run_bootstrap(
    argv: list[str] | None = None,
    *,
    bundled_root: Path | None = None,
    kit_store_dir: Path | None = None,
    pubkey_hex: str | None = None,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    is_worker_call = bool(args and args[0] in ("--run-kit", "--run-host-network"))
    if is_worker_call:
        _ensure_bootstrap_worker_streams()
    prev_entry_bc = sys.dont_write_bytecode
    if _is_frozen_exec() or is_worker_call:
        sys.dont_write_bytecode = True

    try:
        try:
            b_root = (bundled_root or _resolve_bundled_root()).resolve()
            _authenticate_bundled_root(b_root)

            store_err: str | None = None
            if kit_store_dir is not None:
                store_dir: Path | None = kit_store_dir.resolve()
            else:
                store_dir, store_err = _resolve_kit_store_dir(b_root)
            eff_pubkey = _resolve_embedded_pubkey(pubkey_hex)

            b_str = str(b_root)
            if not _is_frozen_exec():
                _purge_gui_modules()
                while b_str in sys.path:
                    sys.path.remove(b_str)
                sys.path.insert(0, b_str)
            pm = _load_verifier_module(b_root)
            upd = importlib.import_module("_f50_shell_upd") if _is_frozen_exec() else importlib.import_module("gui.github_updater")

            try:
                bundled_ver = upd.resolve_kit_version(b_root)
            except Exception:
                bundled_ver = "bundled"

            shell_abi = int(getattr(pm, "SHELL_ABI_VERSION", 1))
        except Exception as exc:
            if is_worker_call:
                _emit_bootstrap_worker_error("UntrustedKitRoot", f"Worker bootstrap validation failed: {exc}")
                return 2
            raise

        if is_worker_call:
            # Security rules: exhaustive worker validation (never fall back to startup selection on missing/nonexistent roots),
            # emit UntrustedKitRoot envelope on every worker rejection branch, and hold store lock across verification + GUI import.
            launch_target: dict[str, Any] | None = None
            verify_stack: contextlib.ExitStack | None = None
            try:
                if store_dir is None or os.environ.get("F50PRO_KIT_STORE_DISABLED") == "1":
                    _emit_bootstrap_worker_error(
                        "UntrustedKitRoot",
                        "Refusing elevated worker execution while protected store is disabled or untrusted.",
                    )
                    return 2

                if len(args) < 2 or not str(args[1] or "").strip():
                    _emit_bootstrap_worker_error(
                        "UntrustedKitRoot",
                        f"Missing worker kit_root argument for {args[0]}.",
                    )
                    return 2

                req_path = Path(str(args[1]).strip())
                env_pin_root = os.environ.get("F50PRO_ACTIVE_PATCH_ROOT", "").strip()
                env_pin_sha = os.environ.get("F50PRO_ACTIVE_PATCH_SHA256", "").strip().lower()
                b_lex_cmp = os.path.normcase(str(_lexical_path(b_root)))
                req_lex = _lexical_path(req_path)
                req_lex_cmp = os.path.normcase(str(req_lex))
                env_wants_patched = bool(
                    env_pin_sha
                    or (env_pin_root and os.path.normcase(str(_lexical_path(Path(env_pin_root)))) != b_lex_cmp)
                )
                if _is_frozen_exec() and req_lex_cmp == b_lex_cmp:
                    if env_wants_patched or _is_link_or_reparse(req_path) or _has_reparse_in_ancestry(req_lex):
                        _emit_bootstrap_worker_error(
                            "UntrustedKitRoot",
                            "Refusing bundled worker fallback for patched or aliased worker request.",
                        )
                        return 2
                    launch_target = {
                        "root_dir": b_root,
                        "tag": bundled_ver,
                        "src_sha256": "",
                        "verified_blobs": None,
                        "import_lock_stack": None,
                    }
                else:
                    if _is_link_or_reparse(req_path) or not req_path.exists():
                        _emit_bootstrap_worker_error(
                            "UntrustedKitRoot",
                            "Refusing missing, non-existent, or untrusted patched worker path.",
                        )
                        return 2

                    req_root = req_path.resolve()
                    if req_root == b_root:
                        if req_lex_cmp != b_lex_cmp or env_wants_patched or _has_reparse_in_ancestry(req_lex):
                            _emit_bootstrap_worker_error(
                                "UntrustedKitRoot",
                                "Refusing bundled worker fallback for patched or aliased worker request.",
                            )
                            return 2
                        if env_pin_root and Path(env_pin_root).resolve() != b_root:
                            _emit_bootstrap_worker_error(
                                "UntrustedKitRoot",
                                "Worker root mismatches inherited active GUI generation pin.",
                            )
                            return 2
                        launch_target = {
                            "root_dir": b_root,
                            "tag": bundled_ver,
                            "src_sha256": "",
                            "verified_blobs": None,
                            "import_lock_stack": None,
                        }
                    else:
                        if req_lex_cmp == b_lex_cmp:
                            _emit_bootstrap_worker_error(
                                "UntrustedKitRoot",
                                "Refusing ambiguous worker path resolving away from bundled root.",
                            )
                            return 2
                        if pm.resolve_patch_signing_pubkey(eff_pubkey) is None:
                            _emit_bootstrap_worker_error(
                                "UntrustedKitRoot",
                                "Refusing unkeyed or disabled-store patched worker execution.",
                            )
                            return 2
                        if _has_reparse_in_ancestry(req_root):
                            _emit_bootstrap_worker_error("UntrustedKitRoot", "Refusing symlink/reparse patched worker path.")
                            return 2
                        if env_pin_root and Path(env_pin_root).resolve() != req_root:
                            _emit_bootstrap_worker_error("UntrustedKitRoot", "Worker root mismatches parent GUI generation pin.")
                            return 2
                        try:
                            req_root.relative_to(store_dir.resolve())
                        except ValueError:
                            _emit_bootstrap_worker_error("UntrustedKitRoot", "Worker root outside trusted patch store.")
                            return 2

                        verify_stack = contextlib.ExitStack()
                        verify_stack.enter_context(upd._cross_process_store_lock(store_dir))
                        verified_hit: dict[str, Any] | None = None
                        floor_tag = pm.effective_min_tag(store_dir, bundled_ver)
                        for cand_tag_dir in (req_root, req_root.parent):
                            if cand_tag_dir.parent == store_dir.resolve():
                                cand_tag = cand_tag_dir.name.split("@", 1)[0]
                                active_rec = pm.read_active_patch(store_dir)
                                active_sha = str(active_rec.get("src_sha256") or "").strip().lower() if isinstance(active_rec, dict) else ""
                                same_session = bool(
                                    env_pin_root
                                    and len(env_pin_sha) == 64
                                    and _matches_parent_session_pin(store_dir, req_root=req_root, src_sha256=env_pin_sha)
                                )
                                if same_session:
                                    exp_sha = env_pin_sha
                                    eff_min = bundled_ver
                                else:
                                    expected_cache = pm.patch_generation_key(cand_tag, active_sha)
                                    if (
                                        not active_rec
                                        or active_rec.get("tag") != cand_tag
                                        or (active_rec.get("cache_dir") or expected_cache) != cand_tag_dir.name
                                        or len(active_sha) != 64
                                    ):
                                        break
                                    if env_pin_root and (len(env_pin_sha) != 64 or env_pin_sha != active_sha):
                                        break
                                    exp_sha = active_sha
                                    eff_min = floor_tag
                                if pm.is_patch_quarantined(store_dir, cand_tag, src_sha256=exp_sha):
                                    break
                                chk = upd.verify_cached_kit_tree(
                                    cand_tag_dir,
                                    expected_src_sha256=exp_sha,
                                    min_tag=eff_min,
                                    pubkey_hex=eff_pubkey,
                                    require_ed25519=True,
                                    include_verified_blobs=True,
                                )
                                if chk is not None and Path(chk["kit_root"]).resolve() == req_root:
                                    verified_hit = chk
                                break
                        if verified_hit is None:
                            _emit_bootstrap_worker_error(
                                "UntrustedKitRoot",
                                "Patched worker signature/digest/floor check failed.",
                            )
                            return 2
                        launch_target = {
                            "root_dir": req_root,
                            "tag": str(verified_hit["tag"]),
                            "src_sha256": str(verified_hit["src_sha256"]),
                            "verified_blobs": verified_hit.get("verified_blobs"),
                            "import_lock_stack": verify_stack,
                        }
            except Exception as exc:
                _emit_bootstrap_worker_error("UntrustedKitRoot", f"Worker trust validation failed: {exc}")
                return 2
            finally:
                if verify_stack is not None and (launch_target is None or launch_target.get("import_lock_stack") is None):
                    verify_stack.close()

            try:
                return _launch_from_root(
                    launch_target["root_dir"],
                    args,
                    record_boot=False,
                    tag=launch_target["tag"],
                    src_sha256=launch_target["src_sha256"],
                    bundled_root=b_root,
                    kit_store_dir=store_dir,
                    shell_abi=shell_abi,
                    pm=pm,
                    preserve_parent_pin=True,
                    import_lock_stack=launch_target["import_lock_stack"],
                    verified_blobs=launch_target.get("verified_blobs"),
                )
            except SystemExit as exc:
                code = exc.code
                if code is None:
                    return 0
                if isinstance(code, int):
                    if code != 0:
                        _emit_bootstrap_worker_error(
                            "UsageError" if code == 2 else "SystemExit",
                            f"Worker exited with status {code}",
                        )
                    return code
                _emit_bootstrap_worker_error("SystemExit", str(code))
                return 1
            except BaseException as exc:
                if isinstance(exc, KeyboardInterrupt):
                    raise
                _emit_bootstrap_worker_error("UntrustedKitRoot", f"Worker bootstrap execution failed: {exc}")
                return 2
            finally:
                if verify_stack is not None:
                    verify_stack.close()

        startup_stack = contextlib.ExitStack()
        try:
            if store_dir is None:
                if store_err:
                    print(
                        f"[WARN] 安全存储区权限校验未通过（{store_err}），本次将仅运行内置已校验基线。",
                        file=sys.stderr,
                        flush=True,
                    )
                sel: dict[str, Any] = {
                    "kit_root": b_root,
                    "tag": bundled_ver,
                    "is_patched": False,
                    "src_sha256": "",
                    "reason": store_err or "store_disabled",
                }
            else:
                startup_stack.enter_context(upd._cross_process_store_lock(store_dir))
                sel = pm.resolve_startup_kit_root(
                    b_root,
                    store_dir,
                    bundled_version=bundled_ver,
                    pubkey_hex=eff_pubkey,
                )
                if not bool(sel.get("is_patched")):
                    startup_stack.close()

            is_patched = bool(sel.get("is_patched"))
            # Keep lexical/verified root without post-auth .resolve() so disk redirection cannot force RAM bypass.
            active_root = _lexical_path(Path(sel["kit_root"])) if is_patched else b_root
            active_tag = str(sel["tag"])
            active_sha = str(sel.get("src_sha256") or "")
            active_blobs = sel.get("verified_blobs") if is_patched else None
        except BaseException:
            startup_stack.close()
            raise

        try:
            rc = _launch_from_root(
                active_root,
                args,
                record_boot=is_patched,
                tag=active_tag,
                src_sha256=active_sha,
                bundled_root=b_root,
                kit_store_dir=store_dir,
                shell_abi=shell_abi,
                pm=pm,
                import_lock_stack=startup_stack if is_patched else None,
                verified_blobs=active_blobs,
            )
            if is_patched and rc != 0 and store_dir is not None:
                guard = pm._read_json_safe(store_dir / "boot_guard.json", {})
                guard_sha = str(guard.get("src_sha256") or "").strip().lower() if isinstance(guard, dict) else ""
                confirmed = bool(
                    isinstance(guard, dict)
                    and guard.get("tag") == active_tag
                    and guard_sha == active_sha.lower()
                    and guard.get("confirmed")
                )
                if not confirmed:
                    raise RuntimeError(f"Patched GUI exited non-zero on startup (rc={rc})")
            return rc
        except BaseException as exc:
            startup_stack.close()
            if isinstance(exc, KeyboardInterrupt):
                raise
            if isinstance(exc, SystemExit):
                if not is_patched or exc.code in (None, 0):
                    raise
            if not is_patched:
                raise
            if store_dir is not None:
                pm.quarantine_bad_patch(store_dir, active_tag, f"{type(exc).__name__}: {exc}", src_sha256=active_sha)
            _purge_gui_modules(extra_root=active_root)
            print(
                f"[WARN] 补丁 {active_tag} 启动异常已触发熔断隔离并自动回退到内置基线：{exc}",
                file=sys.stderr,
                flush=True,
            )
            return _launch_from_root(
                b_root,
                args,
                record_boot=False,
                tag=bundled_ver,
                src_sha256="",
                bundled_root=b_root,
                kit_store_dir=store_dir,
                shell_abi=shell_abi,
                pm=pm,
            )
        finally:
            startup_stack.close()
    finally:
        if not _is_frozen_exec():
            sys.dont_write_bytecode = prev_entry_bc


def main(argv: list[str] | None = None) -> int:
    return run_bootstrap(argv)


if __name__ == "__main__":
    raise SystemExit(main())
