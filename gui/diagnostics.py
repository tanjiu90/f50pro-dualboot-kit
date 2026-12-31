"""Automated Windows diagnostics, USB device radar, authenticated driver checks, and strict PII-sanitized reporting."""
from __future__ import annotations

import ctypes
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
# Shapes of ZTE model and firmware names that may appear in an exported or public report.
EXPORT_MODEL_RE = re.compile(r"^[A-Z]{1,4}\d{2,5}[A-Z]{0,2}$")
EXPORT_FIRMWARE_RE = re.compile(r"^(?:(?:BD_|CR_)?[A-Z]{1,6}\d{3,5}|F50Pro)[A-Za-z0-9._-]{0,36}$")


def _no_window_kwargs() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def _popen_process_group_kwargs() -> dict[str, Any]:
    """Ensure child subprocesses spawn in an isolated process group on POSIX or CREATE_NO_WINDOW on Windows."""
    if sys.platform == "win32":
        return _no_window_kwargs()
    return {"start_new_session": True}


def is_windows_admin() -> bool:
    """Return True if running with Administrator privileges on Windows (or root on POSIX)."""
    if sys.platform != "win32":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def extract_last_json_object(text: str) -> dict[str, Any] | None:
    """Parse the final top-level JSON object from mixed stdout/logs (handles nested dicts accurately)."""
    if not text:
        return None
    decoder = json.JSONDecoder()
    pos = 0
    n = len(text)
    last_obj: dict[str, Any] | None = None
    while pos < n:
        idx = text.find("{", pos)
        if idx < 0:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
            if isinstance(obj, dict) and obj.get("worker_error") is not True:
                last_obj = obj
            pos = end
        except json.JSONDecodeError:
            pos = idx + 1
    return last_obj


def check_disk_space(target_path: Path, *, min_gb: float = 15.0) -> dict[str, Any]:
    """Verify target drive has enough free space for ~7 GiB BROM backup + derived images."""
    probe = target_path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    free_gb = round(usage.free / (1024**3), 2)
    return {
        "ok": usage.free >= min_gb * (1024**3),
        "path": str(probe),
        "free_gb": free_gb,
        "required_gb": min_gb,
    }


def check_native_tool_path_compat(path: Path) -> dict[str, Any]:
    """Verify Windows path is safe for narrow-char C tools (qmk_driver_installer / spd_dump fopen) without over-rejecting valid paths."""
    raw = str(path)
    if "\x00" in raw or any(ord(c) < 32 for c in raw):
        return {"ok": False, "path": raw, "reason": "路径包含非法控制字符，请选择正常本地路径（如 D:\\F50Pro-Flasher）。"}
    # Strip drive prefix before checking Windows forbidden path characters
    tail = raw[2:] if (len(raw) >= 2 and raw[1] == ":") else raw
    if any(ch in tail for ch in ('*', '?', '"', '<', '>', '|')):
        return {"ok": False, "path": raw, "reason": "路径包含 Windows 非法文件名字符（* ? \" < > |）。"}
    if sys.platform == "win32":
        try:
            raw.encode("mbcs", errors="strict")
        except UnicodeEncodeError:
            return {
                "ok": False,
                "path": raw,
                "reason": "路径包含当前 Windows 系统代码页无法编码的字符，原生刷机/驱动工具可能无法打开文件；请将程序和工作目录移至纯英文短路径（如 D:\\F50Pro-Flasher）。",
            }
    return {"ok": True, "path": raw}


def _windows_system_dir() -> Path:
    """Resolve the genuine Windows System32 directory via kernel32!GetSystemDirectoryW."""
    if sys.platform != "win32":
        raise RuntimeError("windows_system_exe called on non-Windows host")
    for mod_name in ("scripts.common", "common"):
        try:
            mod = __import__(mod_name, fromlist=["windows_system_dir"])
            fn = getattr(mod, "windows_system_dir", None)
            if callable(fn):
                return fn()
        except ImportError:
            continue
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
    if not sys_dir.is_absolute() or _is_link_or_reparse(sys_dir) or not sys_dir.is_dir():
        raise RuntimeError(f"Unsafe or invalid Windows system directory: {sys_dir}")
    return sys_dir


def _windows_system_exe(rel_exe: str) -> str:
    """Resolve a Windows system executable strictly inside System32 (never PATH/CWD/app-dir bare names)."""
    if sys.platform != "win32":
        raise RuntimeError("windows_system_exe called on non-Windows host")
    for mod_name in ("scripts.common", "common"):
        try:
            mod = __import__(mod_name, fromlist=["windows_system_exe"])
            fn = getattr(mod, "windows_system_exe", None)
            if callable(fn):
                return fn(rel_exe)
        except ImportError:
            continue
    raw = str(rel_exe or "").strip()
    if not raw or "\x00" in raw or any(ord(c) < 32 for c in raw):
        raise ValueError(f"Invalid system executable relative path: {rel_exe!r}")
    if raw.startswith(("/", "\\")) or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError(f"Expected relative path under System32, got: {rel_exe!r}")
    parts = [p for p in raw.replace("/", "\\").split("\\") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe system executable relative path: {rel_exe!r}")
    sys_dir = _windows_system_dir()
    cur = sys_dir
    for part in parts[:-1]:
        cur = cur / part
        if _is_link_or_reparse(cur) or not cur.is_dir():
            raise RuntimeError(f"Unsafe System32 subdirectory component: {cur}")
    cand = cur / parts[-1]
    if _is_link_or_reparse(cand) or not cand.is_file():
        raise FileNotFoundError(f"Trusted Windows system executable missing or unsafe: {cand}")
    return str(cand)


def _run_powershell(script: str, *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    wrapped = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); " + script
    ps_exe = _windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
    return subprocess.run(
        [ps_exe, "-NoProfile", "-Command", wrapped],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        **_no_window_kwargs(),
    )


def _default_windows_inf_dir() -> Path:
    if sys.platform == "win32":
        try:
            return _windows_system_dir().parent / "INF"
        except Exception:
            pass
    return Path(os.environ.get("WINDIR") or r"C:\Windows") / "INF"


def _read_inf_text(inf_path: Path) -> str:
    """Read Windows INF text supporting UTF-16LE/BE BOM, NUL-interleaved UTF-16, UTF-8, and local ANSI."""
    data = inf_path.read_bytes()
    if data.startswith(b"\xff\xfe"):
        return data.decode("utf-16-le", errors="ignore")
    if data.startswith(b"\xfe\xff"):
        return data.decode("utf-16-be", errors="ignore")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="ignore")
    if b"\x00" in data[:256]:
        return data.decode("utf-16-le", errors="ignore")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1", errors="ignore")


def parse_pnputil_unisoc_drivers(pnputil_output: str, inf_dir: Path | None = None) -> dict[str, Any]:
    """Inspect `pnputil /enum-drivers` + Windows INF headers (UTF-8 & UTF-16) for 1782:4D00/4D03 WinUSB & serial conflicts."""
    target_inf_dir = inf_dir if inf_dir is not None else _default_windows_inf_dir()
    oem_files = sorted(set(re.findall(r"\boem\d+\.inf\b", pnputil_output, re.I)))
    has_4d00_winusb = False
    has_4d03_winusb = False
    winusb_infs: list[str] = []
    conflicting_serial_infs: list[str] = []

    for inf_name in oem_files:
        inf_path = target_inf_dir / inf_name
        if not inf_path.is_file():
            continue
        try:
            txt = _read_inf_text(inf_path)
        except OSError:
            continue
        upper = txt.upper()
        if "VID_1782" not in upper:
            continue
        is_winusb = ("WINUSB.INF" in upper) or ("LIBWDI" in upper) or ("WINUSB.NT" in upper)
        is_serial = ("SPRDVCOM" in upper) or ("U2S DIAG" in upper) or ("USBSER" in upper) or ("MODEM" in upper and not is_winusb)
        if is_winusb:
            winusb_infs.append(inf_name)
            if "VID_1782&PID_4D00" in upper:
                has_4d00_winusb = True
            if "VID_1782&PID_4D03" in upper:
                has_4d03_winusb = True
        elif is_serial and ("VID_1782&PID_4D00" in upper or "VID_1782&PID_4D03" in upper):
            conflicting_serial_infs.append(inf_name)

    return {
        "installed": has_4d00_winusb and has_4d03_winusb,
        "has_4d00_winusb": has_4d00_winusb,
        "has_4d03_winusb": has_4d03_winusb,
        "winusb_infs": winusb_infs,
        "conflicting_serial_infs": conflicting_serial_infs,
    }


def inspect_unisoc_drivers() -> dict[str, Any]:
    """Check whether Windows Driver Store already has WinUSB drivers for BOTH 1782:4D00 and 1782:4D03."""
    if sys.platform != "win32":
        return {"installed": True, "has_4d00_winusb": True, "has_4d03_winusb": True, "winusb_infs": [], "conflicting_serial_infs": []}
    try:
        pnputil_exe = _windows_system_exe("pnputil.exe")
        res = subprocess.run(
            [pnputil_exe, "/enum-drivers"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            **_no_window_kwargs(),
        )
        return parse_pnputil_unisoc_drivers(res.stdout or "")
    except Exception as exc:
        return {
            "installed": False,
            "has_4d00_winusb": False,
            "has_4d03_winusb": False,
            "winusb_infs": [],
            "conflicting_serial_infs": [],
            "error": str(exc),
        }


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _read_verified_manifest_bytes(path: Path) -> bytes:
    """Read manifest bytes via verified RAM store when inside an authenticated runtime/frozen bundle."""
    for mod_name in ("scripts.common", "common"):
        try:
            mod = __import__(mod_name, fromlist=["read_verified_asset_bytes"])
            fn = getattr(mod, "read_verified_asset_bytes", None)
            if callable(fn):
                return fn(path)
        except ImportError:
            continue
    if getattr(sys, "frozen", False) or getattr(sys, "_f50_verified_runtime_root", None) is not None:
        raise RuntimeError("安全拦截：已认证/冻结运行环境下缺少已认证清单读取器。")
    return path.read_bytes()


def _sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _open_verified_win64_zip_spool(
    manifest_path: Path,
    cache_dir: Path,
) -> tuple[tempfile.SpooledTemporaryFile[bytes] | None, str, str]:
    """Read manifest safely and spool SHA-256-verified host-tools-win64.zip once (zero check/use reopen race)."""
    try:
        manifest_raw = _read_verified_manifest_bytes(manifest_path)
    except FileNotFoundError:
        return None, "", f"缺少官方资产校验清单：{manifest_path}"
    except Exception as exc:
        return None, "", f"读取官方资产清单失败：{exc}"
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
        pack = (manifest.get("packs") or {}).get("host_tools_win64") or {}
        fname = str(pack.get("filename") or "")
        exp_zip_sha = str(pack.get("sha256") or "").lower()
    except Exception as exc:
        return None, "", f"读取官方资产清单失败：{exc}"
    if not fname or len(exp_zip_sha) != 64:
        return None, "", "官方资产清单缺少 host_tools_win64 有效 SHA-256"

    arc_cands = [cache_dir / fname, manifest_path.parents[1] / "dist" / f"release-{manifest.get('release_tag', '')}" / fname]
    for cand in arc_cands:
        if _is_link_or_reparse(cand) or not cand.is_file():
            continue
        spool = tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024)
        try:
            h = hashlib.sha256()
            with cand.open("rb") as fh:
                while chunk := fh.read(1 << 20):
                    h.update(chunk)
                    spool.write(chunk)
            if h.hexdigest().lower() == exp_zip_sha:
                spool.seek(0)
                return spool, exp_zip_sha, ""
            spool.close()
        except Exception:
            spool.close()
    return None, "", f"未找到通过官方 SHA-256 校验的 {fname}，拒绝执行未认证的本地工具。"


def verify_win64_driver_installer_integrity(
    tools_dir: Path,
    *,
    manifest_path: Path,
    cache_dir: Path,
) -> dict[str, Any]:
    """Bind qmk_driver_installer.exe and unisoc_drivers.txt byte-for-byte to the manifest-verified host-tools-win64.zip."""
    spool, exp_zip_sha, err = _open_verified_win64_zip_spool(manifest_path, cache_dir)
    if spool is None:
        return {"ok": False, "error": err or "未找到通过官方 SHA-256 校验的 host-tools-win64 压缩包，拒绝执行未认证的本地驱动安装程序。"}

    try:
        pack_dir = tools_dir / "host-tools-win64"
        qmk_dir = pack_dir / "qmk_driver_installer"
        installer = qmk_dir / "qmk_driver_installer.exe"
        drv_list = qmk_dir / "unisoc_drivers.txt"
        for p in (pack_dir, qmk_dir, installer, drv_list):
            if _is_link_or_reparse(p):
                return {"ok": False, "error": f"安全拦截：检测到符号链接或重解析点 ({p.name})，拒绝执行！"}
        if not installer.is_file() or not drv_list.is_file():
            return {"ok": False, "error": "驱动安装器或 unisoc_drivers.txt 缺失，请重新拉取并解压 host-tools-win64。"}

        try:
            spool.seek(0)
            with zipfile.ZipFile(spool) as zf:
                exp_exe = hashlib.sha256(zf.read("qmk_driver_installer/qmk_driver_installer.exe")).hexdigest()
                exp_txt = hashlib.sha256(zf.read("qmk_driver_installer/unisoc_drivers.txt")).hexdigest()
                # Companion code must be shipped in the same verified archive.
                for child in qmk_dir.rglob("*"):
                    if _is_link_or_reparse(child):
                        return {"ok": False, "error": "驱动目录含链接，拒绝执行。"}
                    if child != installer and child.suffix.lower() in {".dll", ".exe", ".sys", ".ocx", ".cpl", ".manifest"}:
                        member = child.relative_to(pack_dir).as_posix()
                        if _sha256_path(child) != hashlib.sha256(zf.read(member)).hexdigest():
                            return {"ok": False, "error": "驱动目录中存在未通过校验的附带文件。"}
        except Exception as exc:
            return {"ok": False, "error": f"读取已认证压缩包成员失败：{exc}"}

        if _sha256_path(installer) != exp_exe:
            return {"ok": False, "error": "安全拦截：qmk_driver_installer.exe 与官方认证压缩包哈希不一致，已拒绝提权运行！"}
        if _sha256_path(drv_list) != exp_txt:
            return {"ok": False, "error": "安全拦截：unisoc_drivers.txt 与官方认证压缩包哈希不一致，已拒绝运行！"}
        return {"ok": True, "archive_sha256": exp_zip_sha, "installer_sha256": exp_exe}
    finally:
        spool.close()


def verify_win64_adb_integrity(
    tools_dir: Path,
    *,
    manifest_path: Path,
    cache_dir: Path,
) -> dict[str, Any]:
    """Bind platform-tools/adb.exe and companion DLLs byte-for-byte to manifest-verified host-tools-win64.zip."""
    spool, exp_zip_sha, err = _open_verified_win64_zip_spool(manifest_path, cache_dir)
    if spool is None:
        return {"ok": False, "error": err}
    try:
        pack_dir = tools_dir / "host-tools-win64"
        pt_dir = pack_dir / "platform-tools"
        adb_exe = pt_dir / "adb.exe"
        for p in (pack_dir, pt_dir, adb_exe):
            if _is_link_or_reparse(p):
                return {"ok": False, "error": f"安全拦截：检测到 platform-tools 符号链接或重解析点 ({p.name})，拒绝执行 adb.exe！"}
        if not adb_exe.is_file():
            return {"ok": False, "error": "未找到 adb.exe，请先拉取并校验 Windows 工具包。"}

        expected_pt: dict[str, str] = {}
        try:
            spool.seek(0)
            with zipfile.ZipFile(spool) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rel = Path(info.filename).as_posix().lstrip("./")
                    if rel.startswith("platform-tools/"):
                        expected_pt[rel] = hashlib.sha256(zf.read(info)).hexdigest()
        except Exception as exc:
            return {"ok": False, "error": f"读取已认证 platform-tools 成员失败：{exc}"}

        if "platform-tools/adb.exe" not in expected_pt:
            return {"ok": False, "error": "官方认证压缩包缺少 platform-tools/adb.exe，拒绝运行。"}

        actual_pt: set[str] = set()
        for p in pt_dir.rglob("*"):
            if _is_link_or_reparse(p):
                return {"ok": False, "error": f"安全拦截：platform-tools 目录包含非法符号链接 ({p.name})！"}
            if p.is_file():
                actual_pt.add(f"platform-tools/{p.relative_to(pt_dir).as_posix()}")

        if actual_pt != set(expected_pt.keys()):
            return {"ok": False, "error": "安全拦截：platform-tools 文件集合与官方认证压缩包不一致，拒绝提权执行 adb.exe！"}

        for rel, exp_sha in expected_pt.items():
            cand = pack_dir / rel
            if _is_link_or_reparse(cand) or not cand.is_file():
                return {"ok": False, "error": f"安全拦截：缺少或非法文件 {rel}。"}
            if _sha256_path(cand) != exp_sha:
                return {"ok": False, "error": f"安全拦截：{rel} 与官方认证压缩包哈希不一致，已拒绝执行 adb.exe！"}

        return {
            "ok": True,
            "archive_sha256": exp_zip_sha,
            "adb_sha256": expected_pt["platform-tools/adb.exe"],
        }
    finally:
        spool.close()


def evaluate_driver_install_result(
    *,
    returncode: int,
    output: str,
    driver_store: dict[str, Any],
    live_usb: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Strict verdict for qmk_driver_installer --force --all: BOTH 4D00 & 4D03 must exist in Driver Store and no live binding conflict."""
    low = (output or "").lower()
    output_has_failure = any(
        tok in low
        for tok in (
            "no matching device found",
            "driver installation failed",
            "operation timed out",
            "cancelled by user",
            "canceled by user",
            "access is denied",
        )
    )
    both_in_store = bool(driver_store.get("has_4d00_winusb")) and bool(driver_store.get("has_4d03_winusb"))
    live_conflict = False
    if live_usb:
        if live_usb.get("query_ok") is False:
            live_conflict = True
        elif any(i.get("code") == "BROM_DRIVER_NOT_WINUSB" for i in (live_usb.get("issues") or [])):
            live_conflict = True

    ok = (returncode == 0) and (not output_has_failure) and both_in_store and (not live_conflict)
    reason = ""
    if not ok:
        if returncode != 0:
            reason = f"qmk_driver_installer 返回非零退出码 ({returncode})。"
        elif output_has_failure:
            reason = "驱动安装器输出包含失败或取消提示（请确认已点击驱动安装确认框中的「安装」）。"
        elif not both_in_store:
            reason = (
                f"Windows 驱动库校验未同时找到 1782:4D00 与 1782:4D03 的 WinUSB 驱动"
                f"（4D00={driver_store.get('has_4d00_winusb')}, 4D03={driver_store.get('has_4d03_winusb')}）。"
            )
        elif live_conflict:
            reason = "驱动虽已入库，但实时设备状态查询失败或已连接的 1782:4D00/4D03 设备仍绑定在冲突驱动上，请用 Zadig 替换为 WinUSB。"
    return {"ok": ok, "reason": reason}


_PROC_JOB_LOCK = threading.Lock()
_PROC_JOB_HANDLES: dict[int, list[Any]] = {}  # id(proc) -> [job_handle, terminated_once, pid]


def _attach_windows_job_object(pid: Any) -> int | None:
    """Attach a Win32 Job Object to `pid` (best-effort) so timeout/close kills parent and descendants in kernel."""
    if sys.platform != "win32" or type(pid) is not int or pid <= 0:
        return None
    import ctypes.wintypes as wintypes

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    h_job = None
    h_proc = None
    assigned = False
    try:
        h_job = kernel32.CreateJobObjectW(None, None)
        if not h_job or h_job == -1:
            h_job = None
            return None
        ext_info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ext_info.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        kernel32.SetInformationJobObject(h_job, 9, ctypes.byref(ext_info), ctypes.sizeof(ext_info))
        h_proc = kernel32.OpenProcess(0x0101, False, pid)
        if not h_proc or h_proc == -1:
            h_proc = None
            return None
        if not kernel32.AssignProcessToJobObject(h_job, h_proc):
            return None
        assigned = True
        return int(h_job)
    except Exception:
        return None
    finally:
        if h_proc and h_proc != -1:
            try:
                kernel32.CloseHandle(h_proc)
            except Exception:
                pass
        if h_job and h_job != -1 and not assigned:
            try:
                kernel32.CloseHandle(h_job)
            except Exception:
                pass


def _terminate_windows_job_object(job_handle: int | None) -> bool:
    """Terminate all processes inside `job_handle`; return True iff the kernel accepted termination."""
    if sys.platform != "win32" or not job_handle:
        return False
    import ctypes.wintypes as wintypes

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        return bool(kernel32.TerminateJobObject(job_handle, 1))
    except Exception:
        return False


def _close_windows_job_object(job_handle: int | None) -> None:
    """Close a Win32 Job Object handle safely."""
    if sys.platform != "win32" or not job_handle:
        return
    import ctypes.wintypes as wintypes

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(job_handle)
    except Exception:
        pass


def _register_windows_job_object(proc: Any) -> None:
    """Attach and register a Win32 Job Object handle keyed by `id(proc)`."""
    pid = getattr(proc, "pid", None)
    jh = _attach_windows_job_object(pid)
    if not jh:
        return
    stale_jh: int | None = None
    stored = False
    try:
        with _PROC_JOB_LOCK:
            prev = _PROC_JOB_HANDLES.get(id(proc))
            if prev is not None and prev[0] != jh:
                stale_jh = prev[0]
            _PROC_JOB_HANDLES[id(proc)] = [jh, False, pid]
            stored = True
    except BaseException:
        if not stored:
            _close_windows_job_object(jh)
        raise
    finally:
        if stale_jh:
            _close_windows_job_object(stale_jh)


def _unregister_windows_job_object(proc: Any) -> None:
    """Unregister and close any Win32 Job Object handle associated with `proc`."""
    with _PROC_JOB_LOCK:
        entry = _PROC_JOB_HANDLES.pop(id(proc), None)
    if entry and entry[0]:
        _close_windows_job_object(entry[0])


def _kill_process_tree(proc: Any) -> None:
    """Best-effort terminate a child process and all descendants without blocking on synchronous pipe close."""
    pid = getattr(proc, "pid", None)
    if sys.platform == "win32":
        job_killed = False
        with _PROC_JOB_LOCK:
            entry = _PROC_JOB_HANDLES.get(id(proc))
            if entry is not None and entry[2] == pid and not entry[1]:
                job_killed = _terminate_windows_job_object(entry[0])
                if job_killed:
                    entry[1] = True
        if not job_killed and isinstance(pid, int) and pid > 0:
            try:
                taskkill_exe = _windows_system_exe("taskkill.exe")
                if taskkill_exe:
                    subprocess.run(
                        [taskkill_exe, "/PID", str(pid), "/T", "/F"],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=5.0,
                        **_no_window_kwargs(),
                    )
            except Exception:
                pass
    elif isinstance(pid, int) and pid > 0:
        try:
            os.killpg(pid, signal.SIGTERM)
            try:
                proc.wait(timeout=0.2)
            except Exception:
                pass
            os.killpg(pid, signal.SIGKILL)
        except Exception:
            pass
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=1.0)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def install_unisoc_winusb_drivers(
    tools_dir: Path,
    *,
    manifest_path: Path | None = None,
    cache_dir: Path | None = None,
    log_cb: Callable[[str], None] | None = None,
    on_proc: Callable[[subprocess.Popen[str] | None], None] | None = None,
    timeout_sec: float = 150.0,
) -> dict[str, Any]:
    """Authenticate qmk_driver_installer.exe against manifest zip, stream `--force --all`, and strictly verify Driver Store + live binding."""
    qmk_dir = tools_dir / "host-tools-win64" / "qmk_driver_installer"
    installer = qmk_dir / "qmk_driver_installer.exe"
    drv_list = qmk_dir / "unisoc_drivers.txt"
    if not installer.is_file() or not drv_list.is_file():
        return {
            "ok": False,
            "error": "未找到驱动安装器，请先点击「一键拉取并完成全部体检」。",
        }
    if manifest_path is not None and cache_dir is not None:
        integrity = verify_win64_driver_installer_integrity(
            tools_dir, manifest_path=manifest_path, cache_dir=cache_dir
        )
        if not integrity.get("ok"):
            return {"ok": False, "error": str(integrity.get("error"))}
    elif getattr(sys, "frozen", False):
        return {
            "ok": False,
            "error": "安全拦截：受保护环境缺少官方 release-manifest.json 完整性校验上下文，拒绝以管理员权限安装驱动。",
        }
    else:
        vman = tools_dir / "host-tools-win64" / ".verified.manifest.json"
        if vman.is_file():
            try:
                vobj = json.loads(vman.read_text(encoding="utf-8"))
                fmeta = (vobj.get("files") or {}).get("qmk_driver_installer/qmk_driver_installer.exe")
                exp = str((fmeta or {}).get("sha256") or "").lower()
                if exp and hashlib.sha256(installer.read_bytes()).hexdigest() != exp:
                    return {"ok": False, "error": "安全拦截：qmk_driver_installer.exe 与本地已校验清单不匹配。"}
            except Exception as exc:
                return {"ok": False, "error": f"安全拦截：无法验证驱动安装器清单（{exc}）。"}
    for p in (installer, drv_list):
        compat = check_native_tool_path_compat(p)
        if not compat["ok"]:
            return {"ok": False, "error": compat["reason"]}
    if not is_windows_admin():
        return {
            "ok": False,
            "error": "需要管理员权限才能安装 Windows 驱动，请右键「以管理员身份运行」本程序。",
        }
    cmd = [str(installer), "--force", "--all", str(drv_list)]
    if log_cb:
        log_cb("正在以 --force --all 离线预装展锐 WinUSB 驱动（1782:4D00 / 1782:4D03），若系统弹出安全确认框请点「安装」...")
    out_lines: list[str] = []
    out_lock = threading.Lock()
    timed_out = threading.Event()
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            **_popen_process_group_kwargs(),
        )
    except OSError as exc:
        return {"ok": False, "error": f"启动驱动安装器失败：{exc}", "output": ""}

    kill_lock = threading.Lock()
    killed_tree = False
    proc_done = False

    def _kill_once(*, from_watchdog: bool = False, retry: bool = False) -> None:
        nonlocal killed_tree
        with kill_lock:
            if proc_done:
                return
            if from_watchdog:
                timed_out.set()
            if killed_tree and not retry:
                return
            killed_tree = True
            _kill_process_tree(proc)

    reader_thread: threading.Thread | None = None
    timer: threading.Timer | None = None
    rc = -1
    try:
        _register_windows_job_object(proc)
        if on_proc is not None:
            on_proc(proc)

        def _drain_stdout() -> None:
            if proc is None or proc.stdout is None:
                return
            try:
                for raw in proc.stdout:
                    line = raw.rstrip("\r\n")
                    with out_lock:
                        out_lines.append(line)
                    if log_cb and line:
                        log_cb(f"  [driver] {line}")
            except Exception:
                pass

        def _watchdog() -> None:
            _kill_once(from_watchdog=True)

        if proc.stdout is not None:
            reader_thread = threading.Thread(target=_drain_stdout, daemon=True)
            reader_thread.start()

        timer = threading.Timer(timeout_sec, _watchdog)
        timer.daemon = True
        timer.start()

        try:
            rc = proc.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out.set()
            _kill_once()
            try:
                rc = proc.wait(timeout=2.0)
            except Exception:
                rc = -1

        if reader_thread is not None:
            reader_thread.join(timeout=1.0)
            if reader_thread.is_alive():
                _kill_once(retry=True)
                reader_thread.join(timeout=0.5)
    finally:
        if timer is not None:
            timer.cancel()
        with kill_lock:
            proc_done = True
        try:
            _unregister_windows_job_object(proc)
        finally:
            if proc.stdout is not None and (reader_thread is None or not reader_thread.is_alive()):
                try:
                    proc.stdout.close()
                except Exception:
                    pass
            if on_proc is not None:
                on_proc(None)

    with out_lock:
        combined = "\n".join(out_lines).strip()
    if timed_out.is_set():
        return {
            "ok": False,
            "error": f"驱动安装超时（{int(timeout_sec)} 秒），请检查是否被系统驱动安全确认弹窗阻塞在后台。",
            "output": combined,
        }
    post_check = inspect_unisoc_drivers()
    live_usb = detect_usb_device_state(probe_network=False)
    verdict = evaluate_driver_install_result(
        returncode=rc,
        output=combined,
        driver_store=post_check,
        live_usb=live_usb,
    )
    return {
        "ok": verdict["ok"],
        "error": verdict["reason"],
        "returncode": rc,
        "output": combined,
        "driver_store": post_check,
        "live_usb": live_usb,
    }


def _sanitize_webui_identity(raw: dict[str, Any] | None) -> dict[str, str] | None:
    """Strictly classify WebUI identity into known allowlisted MU3356 schema (never echoes arbitrary strings)."""
    if not isinstance(raw, dict):
        return None
    model = str(raw.get("model_name") or "").strip()
    ver = str(raw.get("cr_version") or raw.get("wa_inner_version") or "").strip()
    if not model and not ver:
        return None
    if not model:
        safe_model = ""
    elif model.upper() == "MU3356":
        safe_model = "MU3356"
    elif _SAFE_MODEL_RE.match(model):
        safe_model = model
    else:
        safe_model = "<UNEXPECTED_MODEL>"
    safe_ver = ver if (not ver or re.match(r"^(?:BD_|CR_)?[A-Za-z0-9._-]{4,48}$", ver)) else "<NON_STANDARD_VERSION>"
    return {"model_name": safe_model, "cr_version": safe_ver}


def _import_brom_webui_helpers():
    has_mem_finder = any(getattr(f, "_f50_verified_mem_finder", False) for f in sys.meta_path)
    is_frozen = bool(getattr(sys, "frozen", False))
    has_rt_root = getattr(sys, "_f50_verified_runtime_root", None) is not None
    if is_frozen and not has_mem_finder:
        raise RuntimeError("Refusing unauthenticated scripts import in frozen mode without verified memory finder.")
    if has_rt_root and not has_mem_finder:
        raise RuntimeError("Refusing unauthenticated scripts import under verified runtime root without memory finder.")
    if not (has_mem_finder or is_frozen or has_rt_root):
        diag_path = Path(__file__).resolve()
        scripts_dir = diag_path.parents[1] / "scripts"
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
    from brom_backup import (
        candidate_explicit_webui_urls,
        discover_zte_webui_host,
        normalize_webui_host,
        probe_zte_webui_host,
        resolve_webui_host,
        verify_zte_webui_login,
    )

    return (
        discover_zte_webui_host,
        normalize_webui_host,
        probe_zte_webui_host,
        resolve_webui_host,
        verify_zte_webui_login,
        candidate_explicit_webui_urls,
    )


def discover_stock_webui_host(*, timeout: float = 1.2) -> dict[str, Any]:
    """Auto-discover stock F50 Pro WebUI URL via correlated VID_19D2 gateway (supports custom LAN IPs)."""
    discover_fn, _, _, _, _, _ = _import_brom_webui_helpers()
    res = discover_fn(timeout=timeout)
    safe_probe = _sanitize_webui_identity(res.get("probe_info"))
    return {
        "found": bool(res.get("found")),
        "reason": str(res.get("reason") or ""),
        "detail": str(res.get("detail") or ""),
        "host": str(res.get("host") or "http://192.168.0.1:8080"),
        "gateway_ip": str(res.get("gateway_ip") or "192.168.0.1"),
        "source": str(res.get("source") or "default_fallback"),
        "webui_info": safe_probe,
        "candidates_tried": list(res.get("candidates_tried") or []),
    }


def _extract_host_ip(host_or_url: str) -> str:
    raw = str(host_or_url or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        return str(parsed.hostname or "").strip()
    if "/" in raw or ":" in raw:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
        if parsed.hostname:
            return str(parsed.hostname).strip()
    return raw


def _lookup_stock_usb_adapter_for_url(cand_url: str) -> dict[str, Any] | None:
    host_ip = _extract_host_ip(cand_url)
    if not host_ip:
        return None
    _import_brom_webui_helpers()
    import brom_backup

    lookup_fn = getattr(brom_backup, "_lookup_vid19d2_adapter_for_ip", None)
    if not callable(lookup_fn):
        return None
    try:
        res = lookup_fn(host_ip, timeout_sec=1.5)
        return res if isinstance(res, dict) else None
    except Exception:
        return None


def _is_webui_usb_correlated(info: dict[str, Any] | None) -> bool:
    """Strict fail-closed USB-WebUI correlation check: only an explicit boolean True is trusted."""
    return isinstance(info, dict) and info.get("webui_usb_correlated") is True


def probe_zte_webui_identity(host: str = "auto", *, timeout: float = 1.8) -> dict[str, Any] | None:
    """Read-only probe of stock ZTE WebUI identity (auto-discovers custom LAN IP; keeps non-MU3356 visible to guard)."""
    import inspect

    discover_fn, normalize_fn, probe_fn, _, _, explicit_urls_fn = _import_brom_webui_helpers()
    try:
        norm = normalize_fn(host)
    except ValueError:
        return None
    if norm == "auto":
        # Allow any ZTE goform identity so non-MU3356 ZTE appliances are still flagged by WRONG_DEVICE_MODEL.
        disc = discover_fn(timeout=min(timeout, 1.4), require_mu3356=False)
        if not disc.get("found"):
            return None
        safe = _sanitize_webui_identity(disc.get("probe_info"))
        if safe is None:
            return None
        src = str(disc.get("source") or "default_fallback")
        safe["webui_host"] = str(disc["host"])
        safe["webui_host_source"] = src
        correlated = bool(src in ("vid_19d2_gateway", "vid_19d2_subnet") and disc.get("source_ip"))
        safe["webui_usb_correlated"] = correlated
        if correlated:
            if disc.get("adapter_name"):
                safe["stock_adapter_name"] = str(disc["adapter_name"])
            if disc.get("adapter_pnp_id"):
                safe["stock_adapter_pnp_id"] = str(disc["adapter_pnp_id"])
        return safe
    try:
        sig_params = inspect.signature(probe_fn).parameters
        accepts_source_ip = ("source_ip" in sig_params) or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
        )
    except (TypeError, ValueError):
        accepts_source_ip = False
    for cand_url in explicit_urls_fn(host):
        meta = _lookup_stock_usb_adapter_for_url(cand_url)
        kwargs: dict[str, Any] = {"timeout": timeout, "require_mu3356": False}
        bound_source_ip = False
        if meta and meta.get("source_ip") and accepts_source_ip:
            kwargs["source_ip"] = str(meta["source_ip"])
            bound_source_ip = True
        data = probe_fn(cand_url, **kwargs)
        safe = _sanitize_webui_identity(data)
        if safe is not None:
            safe["webui_host"] = cand_url
            safe["webui_host_source"] = "explicit"
            correlated = bool(
                bound_source_ip
                and meta
                and (meta.get("adapter_pnp_id") or meta.get("adapter_name") or meta.get("source_ip"))
            )
            safe["webui_usb_correlated"] = correlated
            if correlated and meta:
                if meta.get("adapter_name"):
                    safe["stock_adapter_name"] = str(meta["adapter_name"])
                if meta.get("adapter_pnp_id"):
                    safe["stock_adapter_pnp_id"] = str(meta["adapter_pnp_id"])
            return safe
    return None


def test_webui_password(password: str, host: str = "auto", *, timeout: float = 3.0) -> dict[str, Any]:
    """Verify stock ZTE WebUI login password read-only using the exact shared `brom_backup.verify_zte_webui_login` logic."""
    if password == "":
        return {"ok": False, "reason": "empty", "message": "请先输入原厂管理后台密码（通常贴在机身背面或自己修改后的后台登录密码）。"}

    _, normalize_fn, _, _, verify_fn, _ = _import_brom_webui_helpers()
    raw_host = (host or "").strip() or "auto"
    try:
        norm_host = normalize_fn(raw_host)
    except ValueError as exc:
        return {
            "ok": False,
            "reason": "invalid_host",
            "message": f"原厂后台地址格式无效：{exc}（可留空或填 auto 自动识别，或填写如 192.168.10.1:8080）。",
        }

    # Pass raw validated host so bare IPs (e.g. "192.168.10.1") preserve :8080 -> :80 retry in verify_zte_webui_login.
    res = verify_fn(password, host=raw_host, timeout=timeout)
    used_host = str(res.get("resolved_host") or (norm_host if norm_host != "auto" else "http://192.168.0.1:8080")).rstrip("/")
    if res.get("ok"):
        safe = _sanitize_webui_identity(res) or {"model_name": "MU3356", "cr_version": ""}
        return {
            "ok": True,
            "resolved_host": used_host,
            "model_name": safe["model_name"],
            "cr_version": safe["cr_version"],
            "message": f"原厂后台密码验证通过！（地址：{used_host}，机型：{safe['model_name'] or 'MU3356'}，固件：{safe['cr_version']}）",
        }
    reason = res.get("reason", "unknown")
    if reason == "wrong_model":
        return {
            "ok": False,
            "reason": "wrong_model",
            "resolved_host": used_host,
            "message": f"安全拦截：{used_host} 返回机型为 {res.get('model_name') or '未知'}（只支持 MU3356），已拒绝提交密码。",
        }
    if reason == "ambiguous_multiple_devices":
        return {
            "ok": False,
            "reason": "ambiguous_multiple_devices",
            "resolved_host": used_host,
            "message": f"检测到多个中兴管理后台同时在线，请在上方手动指定目标 F50 Pro IP 后再验证：{res.get('detail', '')}",
        }
    if reason == "unreachable":
        return {
            "ok": False,
            "reason": "unreachable",
            "resolved_host": used_host,
            "message": (
                f"无法连接原厂管理后台 {used_host}（请确认 F50 Pro 已开机插线且在原厂安卓系统；"
                f"如已修改过后台 IP 且未自动识别，请在上方手动填入实际后台地址）：{res.get('detail', '')}"
            ),
        }
    if reason == "wrong_password":
        return {
            "ok": False,
            "reason": "wrong_password",
            "resolved_host": used_host,
            "message": f"原厂后台密码错误（{used_host}，result={res.get('result_code', '')}）。请核对机身背面密码或修改后的现用密码。",
        }
    return {
        "ok": False,
        "reason": str(reason),
        "resolved_host": used_host,
        "message": f"原厂后台验证异常（{used_host}）：{res.get('detail', reason)}",
    }


def _normalize_pnp_record(dev: dict[str, Any]) -> dict[str, Any]:
    """Normalize Windows CIM (`Win32_PnPEntity`) and `Get-PnpDevice` schemas into one canonical structure."""
    pnp_id = str(dev.get("PNPDeviceID") or dev.get("InstanceId") or "").strip()
    name = str(dev.get("FriendlyName") or dev.get("Name") or "").strip()
    service = str(dev.get("Service") or "").strip()
    raw_err = dev.get("ConfigManagerErrorCode")
    try:
        err_code = int(raw_err) if raw_err is not None else 0
    except (ValueError, TypeError):
        err_code = 0
    return {
        "pnp_id": pnp_id,
        "pnp_upper": pnp_id.upper(),
        "name": name,
        "name_upper": name.upper(),
        "service": service.lower(),
        "error_code": err_code,
    }


def _wrong_model_issue(model: str) -> dict[str, str]:
    return {
        "code": "WRONG_DEVICE_MODEL",
        "severity": "error",
        "message": f"危险拦截：检测到型号为 {model}，本工具只支持 F50 Pro 的 MU3356 型号！MU3353 / MU5353（焕新版）一旦进入刷机模式就会变砖，绝对不要尝试！",
    }


def _zte_android_usb_id(pnp_id: str) -> bool:
    # MU3356 with Android's rndis,adb composition uses a different PID from stock.
    return bool(re.search(r"VID_19D2&PID_(?:024[0-9A-F]|1373)(?=&|\\|$)", pnp_id, re.I))


def parse_pnp_usb_devices(
    devices: list[dict[str, Any]],
    *,
    webui_info: dict[str, Any] | None = None,
    openwrt_ssh_open: bool = False,
    query_ok: bool = True,
) -> dict[str, Any]:
    """Classify live Windows PnP device list into F50 Pro state and report ALL present modes & binding issues."""
    brom_devs: list[dict[str, Any]] = []
    stock_devs: list[dict[str, Any]] = []
    openwrt_devs: list[dict[str, Any]] = []
    other_zte = False  # e.g. 19D2:1405, how a refresh unit (MU3353) enumerates

    for raw in devices:
        dev = _normalize_pnp_record(raw)
        pnp_u = dev["pnp_upper"]
        if "VID_1782&PID_4D00" in pnp_u or "VID_1782&PID_4D03" in pnp_u:
            brom_devs.append(dev)
        elif _zte_android_usb_id(pnp_u):
            stock_devs.append(dev)
        elif "VID_1D6B&PID_0104" in pnp_u:
            openwrt_devs.append(dev)
        elif "VID_19D2&" in pnp_u:
            other_zte = True

    present_modes: list[str] = []
    if brom_devs:
        present_modes.append("brom")
    if openwrt_devs:
        present_modes.append("openwrt")
    if stock_devs:
        present_modes.append("stock_android")
    if other_zte:
        present_modes.append("zte_other")

    issues: list[dict[str, str]] = []
    if not query_ok:
        issues.append(
            {
                "code": "PNP_QUERY_FAILED",
                "severity": "error",
                "message": "Windows PnP 设备查询失败，无法确认当前 USB 连接状态（已安全拦截敏感网络还原操作）。",
            }
        )

    if brom_devs:
        allowed_svcs = {"winusb", "libusbk", "libusb0"}
        bad_brom = [d for d in brom_devs if d["error_code"] != 0 or d["service"] not in allowed_svcs]
        if bad_brom:
            bad_svcs = sorted({d["service"] or "未安装" for d in bad_brom})
            issues.append(
                {
                    "code": "BROM_DRIVER_NOT_WINUSB",
                    "severity": "error",
                    "message": f"检测到展锐刷机口 (1782:4D00/4D03)，但存在未绑定 WinUSB 或异常的接口（当前：{', '.join(bad_svcs)}），请点击「一键修驱动」或用 Zadig 替换。",
                }
            )
        return {
            "state": "brom",
            "query_ok": query_ok,
            "present_modes": present_modes,
            "label": "已连接：展锐刷机模式 (1782:4D00 / AutoD)",
            "device_count": len(brom_devs),
            "error_codes": sorted({d["error_code"] for d in brom_devs if d["error_code"] != 0}),
            "issues": issues,
        }

    if openwrt_devs:
        ncm_err = [
            d
            for d in openwrt_devs
            if d["error_code"] != 0
            and ("MI_00" in d["pnp_upper"] or "NCM" in d["name_upper"] or "RNDIS" in d["name_upper"] or "CDC" in d["name_upper"])
        ]
        if ncm_err:
            codes = ",".join(str(d["error_code"]) for d in ncm_err)
            issues.append(
                {
                    "code": "OPENWRT_WIN10_NCM_ERROR",
                    "severity": "warn",
                    "message": f"检测到 OpenWrt USB 网卡 (1D6B:0104) 驱动异常（错误码 {codes}）；刷机配网会自动通过 MI_02 串口切为 RNDIS，也可点击「修复 USB 网卡 + 防断网隔离」。",
                }
            )
        return {
            "state": "openwrt",
            "query_ok": query_ok,
            "present_modes": present_modes,
            "label": f"已连接：F50 Pro OpenWrt ({'SSH 在线 192.168.77.1' if openwrt_ssh_open else '等待网络就绪'})",
            "openwrt_ssh_open": openwrt_ssh_open,
            "device_count": len(openwrt_devs),
            "error_codes": sorted({d["error_code"] for d in openwrt_devs if d["error_code"] != 0}),
            "issues": issues,
        }

    if stock_devs:
        nics = [d for d in stock_devs if "&MI_00" in d["pnp_upper"] or "rndis" in d["service"]]
        disabled = any(d["error_code"] == 22 for d in nics)
        rndis_err = [d for d in stock_devs if d["error_code"] != 0]
        if rndis_err:
            codes = ",".join(str(d["error_code"]) for d in rndis_err)
            issues.append(
                {
                    "code": "STOCK_RNDIS_DRIVER_ERROR",
                    "severity": "error",
                    "message": (
                        "Windows 已禁用安卓 RNDIS 网卡（代码 22）。请在设备管理器的「网络适配器」中启用对应网卡。"
                        if disabled else f"安卓 USB 网卡驱动异常（错误码 {codes}），请检查驱动或数据线。"
                    ),
                }
            )
        safe_web = _sanitize_webui_identity(webui_info)
        detected_host = str((webui_info or {}).get("webui_host") or "")
        detected_src = str((webui_info or {}).get("webui_host_source") or "")
        webui_usb_correlated = bool(safe_web) and _is_webui_usb_correlated(webui_info)
        stock_adapter_name = str((webui_info or {}).get("stock_adapter_name") or "") if webui_usb_correlated else ""
        stock_adapter_pnp_id = str((webui_info or {}).get("stock_adapter_pnp_id") or "") if webui_usb_correlated else ""
        model = str((safe_web or {}).get("model_name") or "")
        ver = str((safe_web or {}).get("cr_version") or "")
        if not webui_usb_correlated and model.upper() not in ("", "MU3356", "MU3353", "MU5353"):
            # Another ZTE device on the network answered, e.g. a home router at 192.168.0.1: not the one on the cable.
            safe_web, model, ver, detected_host = None, "", "", ""
        if model and model.upper() != "MU3356":
            issues.append(_wrong_model_issue(model))
        elif not safe_web and not rndis_err:
            issues.append(
                {
                    "code": "WEBUI_NOT_REACHABLE_YET",
                    "severity": "warn",
                    "message": (
                        "已检测到安卓 USB 设备，但暂未连上原厂管理后台"
                        "（若刚通电请等待约 20 秒；若你修改过原厂后台 IP 且未自动识别，可在「② 方案与密码设置」手动填入实际 IP；"
                        "同时检查代理软件/VPN 是否拦截局域网地址）。"
                    ),
                }
            )
        host_suffix = f" · {detected_host}" if detected_host else ""
        label = f"已连接：F50 Pro 原厂安卓 ({model or 'MU3356'}{' · ' + ver if ver else ''}{host_suffix})"
        return {
            "state": "stock_android",
            "query_ok": query_ok,
            "present_modes": present_modes,
            "label": label,
            "webui_info": safe_web,
            "webui_host": detected_host,
            "webui_host_source": detected_src,
            "webui_usb_correlated": webui_usb_correlated,
            "stock_adapter_name": stock_adapter_name,
            "stock_adapter_pnp_id": stock_adapter_pnp_id,
            "android_rndis": "disabled" if disabled else "error" if rndis_err else "present" if len(nics) == 1 else "unknown",
            "stock_pnp_ids": sorted({d["pnp_upper"] for d in stock_devs if d.get("pnp_upper")}),
            "device_count": len(stock_devs),
            "error_codes": sorted({d["error_code"] for d in stock_devs if d["error_code"] != 0}),
            "issues": issues,
        }

    if other_zte:
        model = str((_sanitize_webui_identity(webui_info) or {}).get("model_name") or "")
        issues.append(
            _wrong_model_issue(model)
            if model.upper() in ("MU3353", "MU5353")
            else {
                "code": "OTHER_ZTE_DEVICE",
                "severity": "warn",
                "message": "电脑上插着一台中兴设备，但不是 F50 Pro 平时的 USB 模式。请看机身标签：MU3353 / MU5353（焕新版）不受支持，进入刷机模式会直接变砖，请拔掉；是 MU3356 时请等它完全开机，或重新插拔。",
            }
        )
    elif query_ok:
        issues.append(
            {
                "code": "DEVICE_DISCONNECTED",
                "severity": "warn",
                "message": "未检测到 F50 Pro：请换一根确认能传数据的 USB-A 转 Type-C 线，直插电脑主板后置 USB 口（勿用纯充电线/扩展坞），通电等待约 20 秒。",
            }
        )
    return {
        "state": "disconnected" if query_ok else "query_error",
        "query_ok": query_ok,
        "present_modes": present_modes,
        "label": "USB PnP 查询异常" if not query_ok else "检测到其他中兴设备，请核对机身标签" if other_zte else "未检测到 F50 Pro 设备",
        "device_count": 0,
        "error_codes": [],
        "issues": issues,
    }


def detect_usb_device_state(*, probe_network: bool = True, webui_host: str = "auto") -> dict[str, Any]:
    """Live Windows USB PnP + optional WebUI/SSH radar for F50 Pro (tracks query_ok fail-closed)."""
    devices: list[dict[str, Any]] = []
    query_ok = True
    if sys.platform == "win32":
        ps = (
            "$devs = Get-CimInstance Win32_PnPEntity -ErrorAction Stop | "
            "Where-Object { $_.PNPDeviceID -match 'VID_(1782|19D2|1D6B)' } | "
            "Select-Object Name, PNPDeviceID, Service, Status, ConfigManagerErrorCode; "
            "if ($null -eq $devs) { '[]' } else { @($devs) | ConvertTo-Json -Compress -Depth 3 }"
        )
        try:
            res = _run_powershell(ps, timeout=8.0)
            if res.returncode == 0 and res.stdout.strip():
                parsed = json.loads(res.stdout.strip())
                devices = parsed if isinstance(parsed, list) else [parsed]
            else:
                query_ok = False
        except Exception:
            query_ok = False
            devices = []

    webui_info = None
    openwrt_ssh_open = False
    if probe_network and query_ok:
        has_stock = any("VID_19D2" in str(d.get("PNPDeviceID") or d.get("InstanceId") or "").upper() for d in devices)
        has_ow = any("VID_1D6B&PID_0104" in str(d.get("PNPDeviceID") or d.get("InstanceId") or "").upper() for d in devices)
        if has_stock:
            webui_info = probe_zte_webui_identity(host=webui_host)
        if has_ow:
            try:
                with socket.create_connection(("192.168.77.1", 22), timeout=0.6):
                    openwrt_ssh_open = True
            except OSError:
                openwrt_ssh_open = False

    return parse_pnp_usb_devices(devices, webui_info=webui_info, openwrt_ssh_open=openwrt_ssh_open, query_ok=query_ok)


def ensure_adb_pubkey(
    tools_dir: Path,
    *,
    manifest_path: Path | None = None,
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Ensure ~/.android/adbkey.pub exists (auto-generates via integrity-verified bundled adb.exe if absent)."""
    pub = Path.home() / ".android" / "adbkey.pub"
    if _is_link_or_reparse(pub.parent) or _is_link_or_reparse(pub):
        return {"ok": False, "error": "安全拦截：~/.android 目录或 adbkey.pub 为符号链接。"}
    if pub.is_file():
        return {"ok": True, "created": False, "path": str(pub)}

    adb = tools_dir / "host-tools-win64" / "platform-tools" / "adb.exe"
    if manifest_path is not None and cache_dir is not None:
        integrity = verify_win64_adb_integrity(
            tools_dir, manifest_path=manifest_path, cache_dir=cache_dir
        )
        if not integrity.get("ok"):
            return {"ok": False, "error": str(integrity.get("error"))}
    elif getattr(sys, "frozen", False):
        return {"ok": False, "error": "安全拦截：受保护环境缺少官方 release-manifest.json 校验上下文，拒绝调用未认证 adb.exe。"}
    else:
        if _is_link_or_reparse(adb) or not adb.is_file():
            # Never search Windows CWD when looking up fallback adb on PATH.
            cwd_res = Path.cwd().resolve()
            safe_dirs = [
                p for p in os.environ.get("PATH", "").split(os.pathsep)
                if p.strip() and p.strip() != "." and Path(p).resolve() != cwd_res
            ]
            old_ndc = os.environ.get("NoDefaultCurrentDirectoryInExePath")
            os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
            try:
                found = shutil.which("adb", path=os.pathsep.join(safe_dirs)) if safe_dirs else None
            finally:
                if old_ndc is None:
                    os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
                else:
                    os.environ["NoDefaultCurrentDirectoryInExePath"] = old_ndc
            adb = Path(found) if found else adb
    if _is_link_or_reparse(adb) or not adb.is_file():
        return {"ok": False, "error": "未找到 adb.exe，请先下载 Windows 工具包。"}
    pub.parent.mkdir(parents=True, exist_ok=True)
    priv = pub.parent / "adbkey"
    if _is_link_or_reparse(priv):
        return {"ok": False, "error": "安全拦截：~/.android/adbkey 为符号链接。"}
    if priv.is_file():
        res = subprocess.run(
            [str(adb), "pubkey", str(priv)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            **_no_window_kwargs(),
        )
        if res.returncode == 0 and res.stdout.strip():
            pub.write_text(res.stdout.rstrip() + "\n", encoding="utf-8")
            if pub.is_file():
                return {"ok": True, "created": True, "derived_from_existing_key": True, "path": str(pub)}
        return {"ok": False, "error": f"从现有私钥导出 adbkey.pub 失败（已禁止覆盖现有私钥）：{res.stderr or res.stdout}"}
    res = subprocess.run(
        [str(adb), "keygen", str(priv)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15.0,
        **_no_window_kwargs(),
    )
    if res.returncode == 0 and pub.is_file():
        return {"ok": True, "created": True, "path": str(pub)}
    return {"ok": False, "error": f"adb keygen 失败：{res.stderr or res.stdout}"}


def _probe_openwrt_mgmt_port(host: str = "192.168.77.1", timeout: float = 1.2) -> bool:
    for port in (22, 80):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def _isolation_readback_ok(iso_json: dict[str, Any]) -> bool:
    readback = iso_json.get("readback")
    return (
        isinstance(readback, list)
        and len(readback) >= 1
        and all(
            isinstance(rb, dict)
            and (rb.get("query_ok") is not False)
            and bool(rb.get("ip_ok"))
            and str(rb.get("dhcp") or "").lower() == "disabled"
            and int(rb.get("metric") or 0) == 5000
            and (rb.get("ipv6_enabled") is False)
            and int(rb.get("dns_count") or 0) == 0
            and (rb.get("register_dns") is False)
            for rb in readback
        )
    )


def _derive_stock_mgmt_static_ip(used_host: str) -> str:
    import ipaddress

    try:
        addr = ipaddress.IPv4Address(_extract_host_ip(used_host))
        octets = addr.packed
        host_oct = 12 if octets[3] != 12 else 13
        return f"{octets[0]}.{octets[1]}.{octets[2]}.{host_oct}"
    except Exception:
        return "192.168.0.12"


def repair_usb_network_via_worker(
    *,
    run_host_net_fn: Callable[[list[str]], tuple[int, str]],
    snapshot_path: Path | None = None,
    usb_state: dict[str, Any] | None = None,
    probe_openwrt_mgmt_fn: Callable[[], bool] | None = None,
    webui_host: str = "auto",
) -> dict[str, Any]:
    """Mode-aware USB network repair via isolated worker subprocess with nested-JSON parsing & strict postconditions."""
    notes: list[str] = []
    if sys.platform == "win32":
        try:
            pnputil_exe = _windows_system_exe("pnputil.exe")
            r = subprocess.run(
                [pnputil_exe, "/scan-devices"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20.0,
                **_no_window_kwargs(),
            )
            notes.append(f"pnputil /scan-devices rc={r.returncode}")
        except Exception as exc:
            notes.append(f"pnputil scan error: {exc}")

    cur = usb_state if usb_state is not None else detect_usb_device_state(probe_network=True, webui_host=webui_host)
    state = cur.get("state")

    if state == "stock_android":
        has_err = any(i.get("code") == "STOCK_RNDIS_DRIVER_ERROR" for i in (cur.get("issues") or []))
        web = cur.get("webui_info") or {}
        used_host = str(cur.get("webui_host") or (webui_host if webui_host != "auto" else "192.168.0.1"))
        model_ok = str(web.get("model_name") or "").upper() == "MU3356"
        usb_correlated = _is_webui_usb_correlated(cur)
        stock_iface_name = str(cur.get("stock_adapter_name") or "").strip() if usb_correlated else ""
        stock_adapter_pnp = str(cur.get("stock_adapter_pnp_id") or "").strip() if usb_correlated else ""
        stock_pnp_ids = [str(p).strip() for p in (cur.get("stock_pnp_ids") or []) if str(p).strip()]
        target_pnp = stock_adapter_pnp or (stock_pnp_ids[0] if len(stock_pnp_ids) == 1 else "")
        single_target_resolved = bool(stock_iface_name or target_pnp)
        if has_err or not model_ok or not usb_correlated or not single_target_resolved:
            return {
                "ok": False,
                "mode": "stock_android",
                "webui_host": used_host,
                "isolated_count": 0,
                "correlated_stock_adapters": 0,
                "notes": notes,
                "error": (
                    f"安卓 RNDIS 网卡驱动异常、未通过 USB 路由关联确认唯一原厂网卡，或 {used_host} 后台（MU3356）身份未确认，已停止修改网卡配置。"
                    "请更换主板后置 USB 口/数据线，或在「② 方案与密码设置」确认自定义原厂后台 IP，并确保仅连接一台目标 F50 Pro。"
                ),
            }
        stock_ip = _derive_stock_mgmt_static_ip(used_host)
        iso_cmd = ["isolate", "--mode", "management", "--zte-android-only", "--ip", stock_ip]
        aud_cmd = ["audit", "--zte-android-only"]
        if stock_iface_name:
            iso_cmd += ["--target-iface", stock_iface_name]
            aud_cmd += ["--target-iface", stock_iface_name]
        if target_pnp:
            iso_cmd += ["--target-pnp-id", target_pnp]
            aud_cmd += ["--target-pnp-id", target_pnp]
        if snapshot_path is not None:
            iso_cmd += ["--snapshot", str(snapshot_path)]
        rc_iso, out_iso = run_host_net_fn(iso_cmd)
        rc_aud, out_aud = run_host_net_fn(aud_cmd)
        iso_json = extract_last_json_object(out_iso) or {}
        aud_json = extract_last_json_object(out_aud) or {}
        isolated_list = iso_json.get("isolated")
        iso_targets = len(isolated_list) if isinstance(isolated_list, list) else 0
        iso_match = (
            isinstance(isolated_list, list)
            and iso_targets == 1
            and all(
                isinstance(item, dict)
                and (not target_pnp or not item.get("pnp_id") or str(item.get("pnp_id") or "").upper() == target_pnp.upper())
                and (not stock_iface_name or not item.get("name") or str(item.get("name") or "") == stock_iface_name)
                for item in isolated_list
            )
        )
        iso_ok = (
            (rc_iso == 0)
            and iso_match
            and _isolation_readback_ok(iso_json)
            and (not iso_json.get("target_default_routes"))
            and (not iso_json.get("query_errors"))
        )
        adapters = aud_json.get("rndis_adapters") or []
        stock_up = [
            a for a in adapters
            if isinstance(a, dict)
            and _zte_android_usb_id(str(a.get("PnpDeviceID") or a.get("pnp_id") or ""))
            and str(a.get("Status") or a.get("status") or "").lower() == "up"
            and (not target_pnp or str(a.get("PnpDeviceID") or a.get("pnp_id") or "").upper() == target_pnp.upper())
            and (not stock_iface_name or str(a.get("Name") or a.get("name") or "") == stock_iface_name)
        ]
        aud_ok = (
            (rc_aud == 0)
            and (not aud_json.get("query_errors"))
            and (not aud_json.get("audit_incomplete"))
            and (not bool(aud_json.get("ambiguous")))
            and (not aud_json.get("target_iface_not_found"))
            and (not aud_json.get("target_pnp_id_not_found"))
            and (not bool(aud_json.get("usb_default_route_leak", True)))
            and (len(stock_up) >= 1)
        )
        if iso_ok and aud_ok:
            return {
                "ok": True,
                "mode": "stock_android",
                "webui_host": used_host,
                "isolated_count": iso_targets,
                "correlated_stock_adapters": len(stock_up),
                "notes": notes,
                "message": f"F50 Pro (MU3356) 安卓 RNDIS 网卡已隔离并关联在线（{stock_ip}/24 无默认网关/DNS/IPv6），{used_host} 后台与路由审计通过。",
            }
        return {
            "ok": False,
            "mode": "stock_android",
            "webui_host": used_host,
            "isolated_count": iso_targets,
            "correlated_stock_adapters": len(stock_up),
            "notes": notes,
            "error": (
                f"安卓 RNDIS 网卡防断网隔离、{used_host} 后台（MU3356）或路由审计尚未全部通过。"
                "请更换主板后置 USB 口/数据线，或在「② 方案与密码设置」确认自定义原厂后台 IP，或在设备管理器中更新为「Microsoft -> 基于远程 NDIS 的 Internet 共享设备」。"
            ),
        }

    if state == "openwrt":
        rc_bind, out_bind = run_host_net_fn(["bind-rndis"])
        bind_json = extract_last_json_object(out_bind) or {}
        bind_ok = (rc_bind == 0) and (not bind_json.get("error"))

        iso_cmd = ["isolate", "--mode", "management"]
        if snapshot_path is not None:
            iso_cmd += ["--snapshot", str(snapshot_path)]
        rc_iso, out_iso = run_host_net_fn(iso_cmd)
        rc_aud, out_aud = run_host_net_fn(["audit"])

        iso_json = extract_last_json_object(out_iso) or {}
        aud_json = extract_last_json_object(out_aud) or {}

        isolated_list = iso_json.get("isolated")
        iso_targets = len(isolated_list) if isinstance(isolated_list, list) else 0
        iso_target_routes = iso_json.get("target_default_routes")
        iso_qerrs = iso_json.get("query_errors") or []
        readback_ok = _isolation_readback_ok(iso_json)
        leak = bool(aud_json.get("usb_default_route_leak", True))
        aud_incomplete = bool(aud_json.get("audit_incomplete", False))
        aud_qerrs = aud_json.get("query_errors") or []

        mgmt_probe = probe_openwrt_mgmt_fn if probe_openwrt_mgmt_fn is not None else _probe_openwrt_mgmt_port
        mgmt_reachable = bool(mgmt_probe()) if (rc_iso == 0 and iso_targets >= 1) else False

        ok = (
            bind_ok
            and (rc_iso == 0)
            and (rc_aud == 0)
            and (iso_targets >= 1)
            and readback_ok
            and (not iso_target_routes)
            and (not iso_qerrs)
            and (not leak)
            and (not aud_incomplete)
            and (not aud_qerrs)
            and mgmt_reachable
        )
        err_parts: list[str] = []
        if not bind_ok:
            err_parts.append(f"bind-rndis 失败 (rc={rc_bind})")
        if rc_iso != 0 or iso_targets < 1:
            err_parts.append(f"未隔离任何 1D6B:0104 网卡 (rc={rc_iso}, isolated={iso_targets})")
        if iso_target_routes or leak or aud_incomplete or iso_qerrs or aud_qerrs:
            err_parts.append("仍检测到默认路由泄露或路由审计不完整")
        if (rc_iso == 0 and iso_targets >= 1) and not mgmt_reachable:
            err_parts.append("网卡已配置为 192.168.77.12/24 防断网隔离，但 192.168.77.1 (SSH/HTTP) 暂不可达，请等待设备启动完毕后重试")
        return {
            "ok": ok,
            "mode": "openwrt",
            "notes": notes,
            "bind_rc": rc_bind,
            "isolate_rc": rc_iso,
            "audit_rc": rc_aud,
            "isolated_count": iso_targets,
            "usb_default_route_leak": leak,
            "mgmt_reachable": mgmt_reachable,
            "message": "OpenWrt (1D6B:0104) 网卡已绑定隔离（192.168.77.12/24 无默认网关）、路由无泄露且 192.168.77.1 管理口连通正常。" if ok else "",
            "error": "" if ok else ("；".join(err_parts) or "未通过 OpenWrt 网卡隔离与连通性全部验收项。"),
        }

    return {
        "ok": False,
        "mode": str(state or "disconnected"),
        "notes": notes,
        "error": "当前未检测到处于安卓 (19D2:024x / 1373) 或 OpenWrt (1D6B:0104) 模式的 F50 Pro USB 网卡，请先检查数据线与主板后置 USB 口。",
    }


def diagnose_failure(log_text: str, *, failure_report: dict[str, Any] | None = None) -> dict[str, Any]:
    """Map raw failure output / flash_failure_report.json to a human-readable Chinese diagnosis and one-click fix."""
    text = log_text or ""
    low = text.lower()

    keep_power = [
        "保持供电，保持 USB 连接，不要重启、换线或换接口。保存原工作目录和备份。",
        "在「故障修复与急救中心」只读核查中断记录和启动槽，导出脱敏诊断报告。确认安全启动目标后再操作。",
    ]

    report = failure_report if isinstance(failure_report, dict) else {}
    if (report.get("failed_stage") == "repartition" or report.get("resize_in_progress") is True
            or "repartition_state.json" in low or "保持下载模式和 USB 连接" in text):
        return {
            "code": "REPARTITION_INTERRUPTED_LOCK",
            "title": "分区调整尚未完成",
            "cause": "分区表或镜像可能只写了一部分。请保留原备份及 build/repartition-run 中的续跑记录。",
            "steps": [
                keep_power[0],
                "只读核查中断记录。使用同一台设备、原工作目录和相同的方案 3 容量，重新预览并确认原计划。",
                "续跑会核对设备身份、容量、实际分区表和已写内容。核对失败时停止，不要删记录或强制切槽。",
            ],
            "fix_action": "open_fault_interrupted_lock",
            "fix_label": "核查中断记录",
        }
    if "repartition prefix guard" in low:
        return {
            "code": "REPARTITION_PREFIX_MISMATCH",
            "title": "分区顺序或保护范围不符合要求",
            "cause": "无法保证 super 前的分区保持原位，已停止调整。",
            "steps": ["保留原始分区表，核实机型和本机备份，勿手动修改表项。"],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }
    if "repartition storage too small" in low:
        return {
            "code": "REPARTITION_INSUFFICIENT_STORAGE",
            "title": "安卓剩余空间不足 8 GiB",
            "cause": "实测可分配容量无法同时满足所选 OpenWrt 容量和安卓最低空间要求。",
            "steps": ["选择较小的 OpenWrt 容量或保持当前大小，重新核对分区预览。"],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    # Tier 1: structured failure_report (including real half-written / uncertain / prewrite states).
    if isinstance(failure_report, dict) and failure_report:
        incomplete = failure_report.get("boots_half_written") is True
        uncertain = "slot_switched" in failure_report and failure_report["slot_switched"] is None
        if not (incomplete or uncertain) and failure_report.get("safe_abort_reboot") is False:
            return {
                "code": "FLASH_SAFE_STOP",
                "title": "未能确认下次启动安全",
                "cause": "当前记录不允许自动复位。即使本次没有写入，原有启动槽也可能无法使用。",
                "steps": keep_power,
                "fix_action": "export_diag",
                "fix_label": "导出脱敏诊断报告",
            }
        if incomplete or uncertain:
            return {
                "code": "FLASH_SAFE_STOP",
                "title": "下次启动的系统没有写完整" if incomplete else "启动标记写入或读回中断，无法确认下次启动槽",
                "cause": "上次中断的写入尚未补齐。" if incomplete else "当前无法确认启动标记是否已改变。",
                "steps": [
                    "保持当前连接，不要强行重启。请先在故障修复中心只读核查中断锁与写入状态。",
                    "保留原工作目录和备份，解决报错后用原方案补写完整。如无法确认，请导出脱敏诊断报告求助。",
                ],
                "fix_action": "open_fault_interrupted_lock",
                "fix_label": "核查中断写入",
            }
        if str(failure_report.get("status")).endswith("_WRITTEN_RESET_UNCONFIRMED"):
            return {
                "code": "WRITTEN_RESET_UNCONFIRMED",
                "title": "重启指令未确认送达",
                "cause": "请核对完整的读回结果及启动状态，设备可能仍停在刷机模式。",
                "steps": keep_power,
                "fix_action": "refresh_radar",
                "fix_label": "刷新设备状态",
            }
        if failure_report.get("device_mutated") is False:
            if failure_report.get("reset_sent") is True:
                return {
                    "code": "FLASH_PREWRITE_ABORT_REBOOTED",
                    "title": "写前安全拦截（0 写入，设备已自动重启回原系统）",
                    "cause": "写前安全校验未通过，未对设备闪存写入任何字节；工具已主动发送 FDL2 reset 让设备重启回原系统，通常无需拔插 USB 线。",
                    "steps": [
                        "等待约 15 秒待设备重启回到原系统，点击下方按钮刷新设备状态（无需拔插 USB 线）。",
                        "展开下方失败详情或导出脱敏诊断报告排查写前拦截原因（如需要可点击「重新备份」后再重试）。",
                    ],
                    "fix_action": "refresh_radar",
                    "fix_label": "刷新设备状态",
                }
            return {
                "code": "FLASH_PREWRITE_STUCK_FDL2",
                "title": "写前安全拦截，未确认重启",
                "cause": "本次未写入设备，仍需确认下一启动槽和此前的写入状态。",
                "steps": keep_power,
                "fix_action": "export_diag",
                "fix_label": "导出脱敏诊断报告",
            }
        return {
            "code": "FLASH_SAFE_STOP",
            "title": "刷写或读回校验中途暂停",
            "cause": "写入或读回校验没有完成，需核实分区与启动状态。",
            "steps": keep_power,
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }
    if failure_report:
        return {
            "code": "FLASH_SAFE_STOP",
            "title": "刷写或读回校验中途暂停",
            "cause": "写入或读回校验没有完成，需核实分区与启动状态。",
            "steps": keep_power,
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    # Tier 2: explicit ADDON_* error codes (combined ADDON_COMPONENTS_BLOCKED before single-sided codes).
    for code, target in (
        ("ADDON_COMPONENTS_BLOCKED", "扩展管理器和商店"),
        ("ADDON_MANAGER_BLOCKED", "扩展管理器"),
        ("ADDON_STORE_BLOCKED", "扩展商店"),
    ):
        if code in text:
            return {
                "code": code,
                "title": target + "未通过摘要核对，扩展导入已停止",
                "cause": "完整运行环境未确认。包内容匹配、历史备份相同或另选新包都不能解除此次拦截。",
                "steps": [
                    "查看 optional-addons.json 的 component_review，分别核对管理器和商店。若有 package_errors 或 floor_review，请一并核对。",
                    "用 check-addon-components 离线比对已有证据。保留原文件和配置，交维护人员核实签名来源，不替换、不重刷。",
                ],
                "fix_action": "export_diag",
                "fix_label": "导出脱敏诊断报告",
            }

    if "ADDON_VERSION_CONFLICT" in text:
        return {
            "code": "ADDON_VERSION_CONFLICT",
            "title": "已存扩展与候选版本不同，已停止导入",
            "cause": "刷机工具不会覆盖已有扩展。请查看 optional-addons.json 的 version_conflicts。",
            "steps": [
                "保留现状，只读核对 NFS 导出文件或 IPsec 插件链接归属。请勿启用、停用、升级或回退旧包。",
                "若报告含 package_errors 或 floor_review，请一并核对包级错误、缺失下限和受影响的依赖。勿重装或重刷。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "ADDON_PROBE_FAILED" in text:
        phases = {
            "preflight": "最近一次预检失败，该次尚未开始导入。",
            "before_apply": "本包在调用商店前停止。已确认的包仍须按原报告核对。",
            "apply_unknown": "未取得可靠的商店回执，本包可能已写入。请勿重传。",
            "readback": "商店调用后的读回失败，本包可能已写入。请勿重传。",
        }
        # A worker can return joined output. A truncated final marker must
        # never inherit an earlier assurance that no write was attempted.
        latest = text.rpartition("ADDON_PROBE_FAILED")[2]
        cause = next(
            (msg for phase, msg in phases.items() if latest.startswith(f" [{phase}]")),
            "无法确认最后一次停止的阶段，本包可能已写入。请勿重传。",
        )
        return {
            "code": "ADDON_PROBE_FAILED",
            "title": "扩展导入已停止，需只读核对",
            "cause": cause + "报告只保留此前已确认的结果，不能据此判断某个包未安装或已消失。",
            "steps": [
                "查看 optional-addons.json 的 failure_phase。只读核对挂载、商店目录、事务、启用回执和版本下限。",
                "请保留原包、配置与事务，暂停重试或分批导入。不要重刷。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "ADDON_PACKAGE_ERROR" in text:
        return {
            "code": "ADDON_PACKAGE_ERROR",
            "title": "扩展包核对未通过，已停止导入",
            "cause": "请查看 optional-addons.json 的 package_errors，按包名核对本次错误。待核列表不能作为重试清单。",
            "steps": [
                "只读核对包清单、内容、启用回执和 version.json 中的版本下限。若有 floor_review，一并核对缺记录的包及受阻依赖。",
                "保留原包和配置。勿另选批次、补写下限、重装、清事务或重刷。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "ADDON_FLOOR_MISSING" in text:
        return {
            "code": "ADDON_FLOOR_MISSING",
            "title": "已存扩展缺少版本下限，导入未确认",
            "cause": "历史安装或导入中断都可能留下完整的包。请查看日志中的包名和 build/optional-addons.json 的 floor_review。",
            "steps": [
                "只读核对包清单、启用回执与 version.json 的 addon_floors。保留原包和配置，勿重装、补写或清事务。",
                "若有 new_batch_candidates，可单独选择这些新包，重新预览并确认摘要。不要为此重刷分区。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    # Tier 3: free-text guesses from worker log output.

    if "device model is unverified" in low:
        return {
            "code": "MODEL_UNVERIFIED",
            "title": "没能确认设备型号，已停止操作，设备没有被改动",
            "cause": (
                "启动刷机程序前没能通过 USB 线从原厂后台读到型号。以下情况都读不到，属于正常现象：设备没开机、已在刷机模式、"
                "正在运行 OpenWrt、方案 3 的安卓（默认关闭 USB 网卡），以及在苹果电脑或安卓手机（Termux）上操作。"
                "通过 Wi-Fi 或局域网读到的型号可能来自另一台设备，不能作为依据。"
                "MU3353 / MU5353（焕新版）只要进入刷机模式就会变砖，所以型号不确定时不会继续。"
            ),
            "steps": [
                "看机身标签上的型号。如果是 MU3353 或 MU5353，请立即拔掉，不要继续。",
                "确认是 MU3356 后，点击「确认是 MU3356」，再重新点刚才的操作，开始前会请你对照标签确认。命令行版在原命令后加 --confirm-mu3356，每次运行都要加。",
                "原厂安卓想让程序自己读到型号：等设备完全开机，并用 USB 线连接。原厂后台地址改过的，命令行版加 --webui-host <地址> 指定（用 http，不要用 https）。",
            ],
            "fix_action": "confirm_mu3356",
            "fix_label": "确认是 MU3356",
        }

    if "more than one device it could catch" in low:
        return {
            "code": "SEVERAL_USB_DEVICES",
            "title": "电脑上插着不止一台中兴 / OpenWrt 设备，已停止操作，设备没有被改动",
            "cause": (
                "刷机程序会抓住 USB 上任意一台符合的设备，读到的型号或你看的标签可能属于另一台。"
                "如果抓到的是 MU3353 / MU5353（焕新版），它会直接变砖，所以这时不会继续。"
            ),
            "steps": [
                "拔掉其他中兴设备（随身 WiFi、上网卡、手机）和其他 OpenWrt 设备，只留下要刷的这一台。",
                "等顶部状态刷新后，重新点刚才的操作。命令行版重新运行原来的命令，加 --confirm-mu3356 也不能跳过这项检查。",
            ],
            "fix_action": "refresh_radar",
            "fix_label": "重新检测 USB 设备",
        }

    if (
        "the last android slot write was interrupted" in low
        or "the last openwrt slot write was interrupted" in low
        or "refusing: the android slot" in low
    ):
        cut, other = ("OpenWrt", "安卓") if "the last openwrt slot write" in low else ("安卓", "OpenWrt")
        return {
            "code": "ANDROID_STAGE_INTERRUPTED" if cut == "安卓" else "OPENWRT_SLOT_INTERRUPTED",
            "title": f"{cut}槽没有写完，已停止操作，设备没有被改动",
            "cause": f"上次写入{cut}槽时中断，{cut}槽可能只写了一部分，启动它可能再也开不了机。",
            "steps": [
                f"{other}还能用的话先继续用{other}，不要切换到{cut}。",
                "打开「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」做只读核查，按核查结果里的建议处理。",
            ],
            "fix_action": "open_fault_interrupted_lock",
            "fix_label": "打开中断核查与安全解锁",
        }

    # "find port failed" quotes whichever WebUI answered, maybe a home router: unless it names a refresh unit, the USB
    # port is what failed.
    usb_port_failed = "find port failed" in low and not any(f"model_name='{m}'" in low for m in ("mu3353", "mu5353"))
    if (
        ("unsupported model_name=" in low and not usb_port_failed)
        or "non-mu3356 endpoint" in low
        or "refusing to start spd_dump" in low
    ):
        return {
            "code": "UNSUPPORTED_DEVICE_MODEL",
            "title": "这台设备的型号不受支持，已停止操作",
            "cause": "原厂后台返回的型号不是 MU3356。MU3353（F50 Pro 焕新版）和 MU5353（U30 Pro 焕新版）换成了展锐 V610 芯片，不是安卓系统，进入刷机模式会直接变砖，本工具不支持，也不会支持。其他型号没有验证过，同样不能刷。",
            "steps": [
                "设备没有被改动。请不要绕过型号检查，也不要拔插电源、短接或用其他刷机工具尝试进入刷机模式。",
                "如果机身标签写的就是 MU3356，请拔掉其他中兴设备后再试一次。",
                "点击「反馈问题」（命令行版用最后打印的报告链接），把型号和固件版本告诉开发者。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if re.search(r"refusing symlink(?!.*(?:worker|tool pack|signing|public key|openclash|archive))", low):
        return {
            "code": "FOLDER_IS_A_LINK",
            "title": "工作目录在链接或云同步文件夹里",
            "cause": (
                "刷机记录和备份只能放在普通的本地文件夹里。OneDrive 等云同步文件夹（有些电脑的「桌面」和「文档」也在里面）、"
                "符号链接和目录联接都不能用。云同步还会把含有设备身份信息的备份传到网上。"
            ),
            "steps": [
                "在本地磁盘上新建一个普通文件夹，例如 D:\\F50Pro。",
                "图形版：把整个程序文件夹移过去再打开，或在「② 方案与密码设置」里改选这个工作目录。命令行版：用 --work-dir 指定它。",
                "已经做好的备份可以整个文件夹一起移过去，再重新生成干跑预览，不用重新备份。",
            ],
        }

    if "active_write_intent" in low or "未闭环写入锁" in text or "refusing to clear write locks" in low:
        return {
            "code": "INTERRUPTED_WRITE_LOCK",
            "title": "存在未闭环写入锁：上一次刷写/回退/急救会话没有正常结束",
            "cause": (
                "上一次写入会话在中途被打断（断电、拔线或程序被关闭），工作目录里留下了 active_write_intent.json。"
                "在核查清楚设备是否被部分写入之前，工具会拒绝新的写入。"
            ),
            "steps": [
                "打开「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」，先点「① 只读核查中断锁与写入状态」。",
                "核查结果为「可安全解锁」时直接点「② 按核查结果安全解锁」；",
                "若提示「检测到部分写入」，请按核查结果里写的步骤和先后顺序做。解锁不会修好没写完的系统，补写完整之前它不能启动。",
            ],
            "fix_action": "open_fault_interrupted_lock",
            "fix_label": "打开中断核查与安全解锁",
        }

    if "rescue refused" in low or ("rescue target" in low and "no longer bootable" in low):
        return {
            "code": "RESCUE_TARGET_UNBOOTABLE",
            "title": "启动槽位急救已拦截：所选槽位不可启动",
            "cause": (
                "只读检测发现目标槽位是空槽或启动镜像不完整（例如 super 动态分区该槽 system/vendor 为 0 字节）。"
                "切入这样的槽位会无限重启（疯狂跳 USB 连接），因此工具拒绝写入，设备未被修改。"
            ),
            "steps": [
                "回到「④ 故障修复与急救中心 → 1. 疯狂跳 USB 连接」，重新点「① 只读检测当前槽位」。",
                "只从列表中选择标记为「有效」的槽位，再点「② 执行槽位修复（仅写 32 字节）」。",
            ],
            "fix_action": "open_fault_usb_bootloop",
            "fix_label": "打开启动槽位急救",
        }

    if any(
        k in low
        for k in (
            "live misc changed unexpectedly",
            "rescue preview sha-256 mismatch",
            "not the previewed device",
            "rescue preview has no unit identity",
        )
    ):
        return {
            "code": "RESCUE_PREVIEW_STALE",
            "title": "启动槽位急救已拦截：设备状态与只读检测结果不一致",
            "cause": "从只读检测到执行修复之间，设备的 misc 启动控制块或检测结果发生了非预期变化，或者连接的不是同一台设备，工具拒绝按过期结果写入（0 字节写入）。",
            "steps": [
                "回到「④ 故障修复与急救中心 → 1. 疯狂跳 USB 连接」，重新点「① 只读检测当前槽位」获取最新结果。",
                "确认列表后立即执行修复，期间不要切换设备或拔线。",
            ],
            "fix_action": "open_fault_usb_bootloop",
            "fix_label": "重新只读检测当前槽位",
        }

    if "rescue readback safety check failed" in low:
        return {
            "code": "RESCUE_SAFE_STOP",
            "title": "启动槽位急救读回校验未通过（未发送重启）",
            "cause": "向 misc+2048 写入 32 字节后读回内容与预期不一致，工具已原地停止且没有重启设备，写前 misc 已保存在 rescue-run/pre_rescue_misc.bin。",
            "steps": keep_power,
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "live misc+2048 bcab changed" in low:
        return {
            "code": "STALE_PLAN_BCAB_CHANGED",
            "title": "安全拦截：备份后设备启动控制块（misc+2048）已变化，旧计划已过期",
            "cause": (
                "备份完成后设备又重启过，misc+2048 启动控制块（当前槽位/优先级/剩余尝试次数/启动成功标记）"
                "与备份时不一致，且不属于可自动放行的良性变化。工具在写入任何分区之前就已拒绝，设备 0 写入、完全安全。"
            ),
            "steps": [
                "请回到「③ 备份、预览与一键刷机 → 步骤 A」，切换一个新的工作目录，重新只读备份原厂分区。",
                "备份完成后重新生成「步骤 B」干跑预览，确认无误后再点「步骤 C」正式刷入。",
                "不要复用旧目录里的 flash_plan.json；期间尽量不要再让设备重启。",
            ],
            "fix_action": "new_workdir",
            "fix_label": "切换新目录并重新备份",
        }

    if "super dynamic partition" in low and ("empty" in low or "0 b" in low or "super_bootable_slots" in low):
        return {
            "code": "SUPER_SLOT_EMPTY",
            "title": "安全拦截：super 动态分区的目标安卓槽位为空（0 字节），已拒绝刷入",
            "cause": (
                "本机 super（liblp 动态分区）只有一个槽位带有 system/vendor 数据（常见于从未做过 OTA 的出厂机，"
                "只有 _a 槽有数据、_b 槽为 0 字节）。如果把安卓切到空槽启动，开机必然挂载失败并无限重启（疯狂跳 USB），"
                "因此工具在离线构建阶段就主动拒绝，设备未写入任何字节。"
            ),
            "steps": [
                "无需拔线或救砖：本次拦截发生在离线构建阶段，设备闪存未被修改。",
                "查看日志中的 super_bootable_slots（可用槽位），确认当前原厂安卓实际运行在哪个槽。",
                "若刚换过槽或备份不是最新状态，请先让设备回到原厂安卓正常开机，重新执行「原厂全量备份」后再干跑预览。",
                "仍被拦截时请导出脱敏诊断报告反馈，切勿手动修改 misc 或强行刷入空槽。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "written_reset_unconfirmed" in low or "brom reset was not confirmed sent" in low:
        return {
            "code": "WRITTEN_RESET_UNCONFIRMED",
            "title": "重启指令未确认送达",
            "cause": "请核对完整的读回结果及启动状态，设备可能仍停在刷机模式。",
            "steps": keep_power,
            "fix_action": "refresh_radar",
            "fix_label": "刷新设备状态",
        }

    if "fell back to openwrt" in low:
        return {
            "code": "ANDROID_TRIAL_FELL_BACK_TO_OPENWRT",
            "title": "安卓试启动失败，U-Boot 已自动安全回退到 OpenWrt",
            "cause": (
                "方案 3 以「硬件试启动」方式进入新写入的安卓（安卓 successful=0、tries=3，OpenWrt successful=1 兜底）。"
                "安卓在开机早期连续启动失败，U-Boot 用完试启动次数后已自动切回 OpenWrt，避免了无限重启（疯狂跳 USB）。"
            ),
            "steps": [
                "设备当前已在 OpenWrt 正常运行，无需拔线断电或救砖；可直接用 SSH / LuCI 管理。",
                "导出脱敏诊断报告，检查安卓侧 Root / init_boot 写入记录与 USB 模式设置。",
                "排查后可重新执行方案 3 的安卓阶段（会重新核验 misc 并再次以试启动方式进入安卓）；"
                "如需恢复原厂安卓，请到「④ 故障修复与急救中心 → 5. 受控切回原厂安卓」执行受控回退。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "no matching device found" in low:
        return {
            "code": "DRIVER_MISSING_ALL_FLAG",
            "title": "展锐刷机驱动未预装（No matching device found）",
            "cause": "驱动安装器缺少 --all 参数，且设备当前未处于 1782:4D00 下载模式，因此驱动没有写入系统。",
            "steps": [
                "点击下方「一键安装/修复展锐驱动」，程序会自动校验安装包并以 --force --all 预装 1782:4D00 与 1782:4D03 驱动并核验入库。",
                "若弹出 Windows 驱动安装确认框，点「安装 / 是」。",
            ],
            "fix_action": "install_drivers",
            "fix_label": "一键安装/修复展锐驱动 (--force --all)",
        }

    if "webuiautherror" in low or "webui login failed" in low:
        return {
            "code": "WEBUI_BAD_PASSWORD",
            "title": "原厂管理后台密码错误",
            "cause": "填写的 WebUI 密码被原厂管理后台拒绝登录，脚本无法自动发重启指令进入下载模式。",
            "steps": [
                "核对 F50 Pro 机身背面贴纸上的默认管理员密码，或你自己在浏览器里改过的现用密码。",
                "如改过后台 IP，请确认「原厂后台地址」填写正确（或留空/auto 自动识别）。",
                "先点击密码框旁的「立即验证密码」按钮确认通过，再重新开始。",
            ],
            "fix_action": "focus_webui_password",
            "fix_label": "去核对并验证原厂密码",
        }

    if usb_port_failed and any(token in low for token in (
        "no reboot command was sent: stock webui model_name=mu3356", "未提供原厂后台密码", "未确认自动重启",
    )):
        return {
            "code": "BROM_HANDSHAKE_FAILED",
            "title": "未确认设备重启，未等到下载端口",
            "cause": "检测到后台或输入设备型号后，仍需单独触发重启才能开始备份。",
            "steps": [
                "确认机身标签为 MU3356，电脑上只连接这一台设备。通过网络读到的型号不能代替标签。",
                "检查这台设备的原厂后台地址和登录密码。Mac 上可连设备的 Wi-Fi 访问后台。",
                "仅在备份程序提示手动重启时，从设备后台重启一次。保持 USB 连接，不要恢复出厂设置。",
            ],
            "fix_action": "focus_webui_password",
            "fix_label": "检查后台地址和密码",
        }

    if (
        "stock webui unreachable" in low
        or "invalid webui host" in low
        or (":8080" in low and ("unreachable" in low or "timed out" in low or "refused" in low))
    ):
        return {
            "code": "WEBUI_UNREACHABLE",
            "title": "无法连接 F50 Pro 原厂管理后台",
            "cause": "电脑未识别到 F50 Pro 的 RNDIS USB 网卡，或修改过原厂后台 IP 未匹配，或数据线仅支持充电，或本机 VPN/代理软件拦截了局域网地址。",
            "steps": [
                "如果改过 F50 Pro 原厂 IP（不再是 192.168.0.1），请切到「② 方案与密码设置」点击「自动探测 IP」或直接填入实际地址（如 192.168.10.1:8080）。",
                "换一根确认能给手机传数据的 USB-A/双 C 数据线，直插台式机主板后置 USB 口。",
                "点击下方「一键修复 USB 网卡」刷新设备管理器，并临时关闭 Clash TUN / 全局 VPN 后重试。",
            ],
            "fix_action": "repair_usb_network",
            "fix_label": "一键扫描并修复 USB 网卡",
        }

    if re.search(r"(?:\b0x8b\b.*\bwrong mode\b|\bwrong mode\b.*\b0x8b\b|(?:fdl|bsl|spd_dump)[^\n]*\b0x8b\b|\bwrong mode\b)", low):
        return {
            "code": "FDL2_STUCK_0X8B",
            "title": "设备可能停留在 FDL2 状态（0x8b wrong mode）",
            "cause": "上一次刷机/备份中途失败或退出时设备常驻在 FDL2 状态，F50 Pro 持续通电无法从头重新握手 SPRD4/BROM。",
            "steps": keep_power,
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    usb_bounce_hits = sum(
        low.count(tok) for tok in ("connection failed", "libusb_error_no_device", "libusb_open_device failed")
    )
    brom_context = any(k in low for k in ("spd_dump", "sprd4", "boot_diag", "find port failed", "libusb"))
    if usb_bounce_hits >= 2 and brom_context:
        return {
            "code": "USB_BOUNCE_BROM_RECOVERY",
            "title": "USB 反复断连（疯狂跳 USB）：BROM 自动抢握与恢复引导",
            "cause": (
                "设备在反复重启或 USB 反复重新枚举，Windows libusb 多次 Connection failed，错过了约 1.5 秒的 "
                "SPRD4:AutoD 下载口窗口。工具会在端口未出现且设备重新联网时自动再次触发在线重启并重新抢握 BROM。"
            ),
            "steps": [
                "保持 USB 线插在电脑主板后置口，不要在重试过程中拔线；工具会自动重新抢握下载口。",
                "如设备处于开机无限重启循环：到「④ 故障修复与急救中心 → 1. 疯狂跳 USB 连接」先只读检测槽位，"
                "执行修复前必须核验本机完整备份、分区表与设备身份。仅改写 misc+2048 的 32 字节启动控制块并读回核验。",
                "仍然抓不到时先点下方「一键安装/修复展锐驱动」确认 1782:4D00 / 1782:4D03 为 WinUSB，"
                "保持供电，先核实启动状态。",
            ],
            "fix_action": "install_drivers",
            "fix_label": "一键安装/修复展锐驱动",
        }

    if any(k in low for k in ("waiting for boot_diag", "find port failed", "libusb_error_access", "libusb_error_not_found", "timed out waiting for sprd4")):
        return {
            "code": "BROM_HANDSHAKE_FAILED",
            "title": "未能抓到展锐刷机端口 (1782:4D00 / boot_diag 超时)",
            "cause": "常见原因：① 展锐 WinUSB 驱动未装或被旧串口驱动 (SPRD U2S Diag) 抢占；② 数据线/USB 口不稳定；③ 设备没有触发重启。",
            "steps": [
                "先点下方「一键安装/修复展锐驱动」确保 1782:4D00 与 1782:4D03 已预装 WinUSB。",
                "保持供电和 USB 连接。在「② 方案与密码设置」核对原厂后台地址与密码验证结果，先确认启动状态。",
                "如曾装过老版展锐串口驱动，设备重启进下载口时需在设备管理器卸载 SPRD U2S Diag 或用 Zadig 替换为 WinUSB。",
            ],
            "fix_action": "install_drivers",
            "fix_label": "一键安装/修复展锐驱动",
        }

    if "not the backup source device" in low or "target unit identity mismatch" in low or ("unit_identity" in low and "mismatch" in low):
        return {
            "code": "DEVICE_IDENTITY_MISMATCH",
            "title": "安全锁拦截：备份目录与当前设备不匹配",
            "cause": "检测到当前插着的 F50 Pro 与所选工作目录里的原厂备份不是同一台机器！安全锁已主动拦截，避免刷成砖。",
            "steps": [
                "请为这台新机器切换一个新的工作目录（例如 my-f50pro-2），重新备份本机原厂分区后再刷。",
            ],
            "fix_action": "new_workdir",
            "fix_label": "一键新建独立设备工作目录",
        }

    if "missing adb rsa public key" in low:
        return {
            "code": "MISSING_ADB_KEY",
            "title": "缺少本机 ADB 公钥 (adbkey.pub)",
            "cause": "安卓 Root 方案需要把本机 ADB 公钥预置进设备，当前用户目录下尚未生成。",
            "steps": ["点击下方按钮自动调用 adb.exe 生成 RSA 密钥对即可解决。"],
            "fix_action": "generate_adb_key",
            "fix_label": "一键生成 ADB 密钥",
        }

    if "flash_failure_report.json" in low or "rollback_failure_report.json" in low or ("readback" in low and "mismatch" in low):
        return {
            "code": "FLASH_SAFE_STOP",
            "title": "刷写或读回校验中途暂停",
            "cause": "写入或读回校验没有完成，需核实分区与启动状态。",
            "steps": keep_power,
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    # A plan, a backup or an SSH session fails with the same words, so those only count next to a download.
    downloading = any(k in low for k in ("github", "download", "fetch-assets", "archive", "下载", "镜像"))
    if any(k in low for k in ("sha-256 校验不匹配", "urlerror", "http error", "getaddrinfo failed", "无法直连官方 github")) or (
        downloading and any(k in low for k in ("sha-256 mismatch", "ssl", "connection reset", "winerror 10054"))
    ):
        return {
            "code": "GITHUB_NETWORK_ERROR",
            "title": "GitHub 资源下载失败或网络超时",
            "cause": "当前网络访问 GitHub Releases 不稳定或镜像返回异常；出于安全红线，官方摘要不可达时已拒绝执行未校验代码。",
            "steps": [
                "点击下方「一键切换国内加速镜像」加速拉取固件大包（摘要仍强制按官方清单 SHA-256 校验）。",
                "或手动从浏览器下载压缩包放入 bundle-cache 目录后切到「仅离线本地模式」。",
            ],
            "fix_action": "switch_mirror",
            "fix_label": "一键切换国内加速镜像",
        }

    if "probe_android_without_adb" in low:
        return {
            "code": "PROBE_ANDROID_WITHOUT_ADB",
            "title": "设备现在运行的是安卓，没有连上刷好的系统",
            "cause": "体检检查的是刷机完成后的系统。OpenWrt 和安卓 ADB 都没有回应，所以各项都不通过，不代表设备坏了。",
            "steps": [
                "还没点过「③ 开始正式刷入」：出现这个结果是正常的。「① 只读备份原厂分区」和「② 生成并核对干跑预览」都不会写入设备，请先完成刷机再体检。",
                "刷机中途停过或报过错：不要长按按键切换系统，也不要换工作目录。到「④ 故障修复与急救中心 → 4. 刷到一半断电或断线」先点「① 只读核查中断锁与写入状态」。",
                "以前已经看到过「刷机全部完成」：方案 3 可以长按机身按键 5 秒切到 OpenWrt，等它启动后再体检；要体检安卓，先拔掉电脑上的其他安卓设备再试。方案 2 的安卓是原厂的，默认没开 ADB，请在 OpenWrt 里体检。",
            ],
            "fix_action": "export_diag",
            "fix_label": "导出脱敏诊断报告",
        }

    if "probe_no_device" in low:
        return {
            "code": "PROBE_NO_DEVICE",
            "title": "电脑没有连上 F50 Pro",
            "cause": "电脑的 USB 上没有发现设备，也连不上 OpenWrt，所以各项都不通过。",
            "steps": [
                "换一根确认能传数据的线，直插电脑主板后置 USB 口，不要用扩展坞。",
                "等设备完全开机，顶部状态显示已连接后再体检。",
            ],
            "fix_action": "refresh_radar",
            "fix_label": "刷新设备状态",
        }

    return {
        "code": "GENERIC_FAILURE",
        "title": "执行遇到异常",
        "cause": "程序没能自动判断原因，日志末尾的红色文字是具体报错。",
        "steps": [
            "先点击「一键拉取并完成全部体检」确认驱动、设备连接和空间均为绿灯。",
            "仍然失败请点击「反馈问题」：程序会自动填好内容并隐藏隐私，由你检查后提交。没有 GitHub 账号可以改用「导出脱敏诊断报告」。",
        ],
        "fix_action": "export_diag",
        "fix_label": "导出脱敏诊断报告",
    }


def secret_spellings(secrets: list[str] | None) -> list[str]:
    """Each secret as typed and as shell, JSON and repr output spell it, longest first."""
    out: set[str] = set()
    for sec in secrets or []:
        if sec and len(sec) >= 2:
            out |= {sec, sec.replace("'", "'\"'\"'"), json.dumps(sec)[1:-1], json.dumps(sec, ensure_ascii=False)[1:-1], repr(sec)[1:-1]}
    return sorted(out, key=len, reverse=True)


_PRIVATE_JSON_KEYS = frozenset(
    "password webui_password wifi_password root_password wifi_ssid sta_ssid ssid passwd pwd psk wifi_key "
    "密码 口令 passphrase secret token api_key authorization cookie imei meid iccid imsi sn serial pnp_id "
    "pnpdeviceid instanceid key key1 key2 key3 key4 "
    "private_key private_hex privkey priv_key signing_key ssh_key "
    "privatekey privatehex signingkey sshkey".split()
)

_CLI_SECRET_FLAGS = frozenset({"--webui-password", "--wifi-password", "--root-password", "--wifi-ssid"})
_CLI_SERIAL_FLAGS = frozenset({"-s", "--adb-serial"})


def _private_json_key(label: str) -> bool:
    key = label.strip().casefold().replace("-", "_")
    if re.fullmatch(r"(?:wireless\.[^\s.=]+\.|option[ \t]+)(?:key[1-4]?|ssid)", key):
        return True
    return key in _PRIVATE_JSON_KEYS or key.endswith((
        "password", "passwd", "pwd", "passphrase", "psk", "token", "secret", "密码", "口令",
        "wifikey", "apikey", "private_key", "privatekey", "private_hex", "privatehex",
        "privkey", "priv_key", "signing_key", "signingkey", "ssh_key", "sshkey",
    ))


# PEM armor redaction runs on whole text BEFORE any line splitting or JSON parsing.
_PEM_BEGIN_SRC = r"-----BEGIN[ \t]+(?:[A-Z0-9-]+[ \t]+)*PRIVATE[ \t]+KEY(?:[ \t]+BLOCK)?-----"
_PEM_END_SRC = r"-----END[ \t]+(?:[A-Z0-9-]+[ \t]+)*PRIVATE[ \t]+KEY(?:[ \t]+BLOCK)?-----"
_PEM_HEADER_LINE_SRC = r"(?:Proc-Type|DEK-Info|Comment|Version|Hash|Charset)[ \t]*:[^\r\n\"'\\]*"
_PEM_B64_CHUNK_SRC = r"(?:(?=[A-Za-z0-9+/=]*[A-Z0-9+/=])[A-Za-z0-9+/]+={0,2}|[a-z]{12,})"
_PEM_PARTIAL_END_SRC = r"-----END(?:[ \t]+(?:[A-Z0-9-]+[ \t]*)*)?-*"
_PEM_LINE_CONTENT_SRC = rf"(?:{_PEM_HEADER_LINE_SRC}|{_PEM_PARTIAL_END_SRC}|{_PEM_B64_CHUNK_SRC})"
_PEM_ESC_NL_SRC = r"(?:\\+r)?\\+n"
_PEM_OPT_LOG_PREFIX_SRC = r"(?:[ \t]*(?:\[[^\]\r\n]{1,40}\][ \t]*)+)?"

_PEM_COMPLETE_RE = re.compile(
    rf"{_PEM_BEGIN_SRC}(?:(?!{_PEM_BEGIN_SRC})[^\"])*?{_PEM_END_SRC}",
    re.IGNORECASE | re.DOTALL,
)
_PEM_TRUNCATED_ESCAPED_RE = re.compile(
    rf"{_PEM_BEGIN_SRC}(?:[ \t]+{_PEM_B64_CHUNK_SRC})?"
    rf"(?:(?:{_PEM_ESC_NL_SRC}[ \t]*)+{_PEM_LINE_CONTENT_SRC}[ \t]*(?={_PEM_ESC_NL_SRC}|\\+\"|\"|'|\r|\n|$))+",
    re.IGNORECASE,
)
_PEM_TRUNCATED_MULTILINE_RE = re.compile(
    rf"{_PEM_BEGIN_SRC}(?:[ \t]+{_PEM_B64_CHUNK_SRC})?"
    rf"(?:(?:\r?\n[ \t]*){{1,3}}{_PEM_OPT_LOG_PREFIX_SRC}[ \t]*{_PEM_LINE_CONTENT_SRC}[ \t]*(?=\r?\n|$))*",
    re.IGNORECASE,
)


def _redact_pem_keys(text: str) -> str:
    """Replace multi-line, \\n-escaped, and truncated PEM armored keys with <PRIVATE_KEY_REDACTED>."""
    if not text:
        return text
    upper = text.upper()
    if "-----BEGIN" not in upper or "PRIVATE" not in upper or "KEY" not in upper:
        return text
    out = _PEM_COMPLETE_RE.sub("<PRIVATE_KEY_REDACTED>", text)
    if "-----BEGIN" in out.upper():
        out = _PEM_TRUNCATED_ESCAPED_RE.sub("<PRIVATE_KEY_REDACTED>", out)
        out = _PEM_TRUNCATED_MULTILINE_RE.sub("<PRIVATE_KEY_REDACTED>", out)
    return out


_ADB_LINE_PREFIX_SRC = (
    r"[ \t]*"
    r"(?:"
    r"\[[^\]\r\n]{1,64}\][ \t]*"
    r"|\d{4}[-/]\d{2}[-/]\d{2}(?:[T ][ \t]*\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?(?:[ \t]*[-|:][ \t]+|[ \t]+)"
    r"|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:[ \t]*[-|:][ \t]+|[ \t]+)"
    r"|(?i:TRACE|DEBUG|INFO|OK|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRITICAL|ADB|WORKER)(?:[ \t]*[-|:][ \t]+|[ \t]+)"
    r"){0,6}"
)
_ADB_LIST_LINE_RE = re.compile(
    rf"(?m)^({_ADB_LINE_PREFIX_SRC})"
    r"(?!(?:no device|device offline|device unauthorized)[ \t]*\r?$)[A-Za-z0-9._:-]+"
    r"(?=[ \t]+(?:no permissions\b|(?:device|offline|unauthorized|authorizing|recovery|bootloader|sideload|rescue)"
    r"(?:[ \t]+(?:usb|product|model|device|transport_id):|[ \t]*\r?$)))"
)
_ANDROIDBOOT_SERIAL_RE = re.compile(
    r"\b((?:androidboot|ro\.boot|ro)\.serialno[^\S\r\n]*[:=][^\S\r\n]*)"
    r"(?:'(?!<)[^'\r\n]+'|\"(?!<)[^\"\r\n]+\"|(?!<)[^\s,;\"'&)\]}]+)",
    re.IGNORECASE,
)
_SERIAL_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9.])((?:adb[_-]?)?serial(?:[_-]?(?:no|number))?[^\S\r\n]*=[^\S\r\n]*)"
    r"(?:'(?!<)[^'\r\n]+'|\"(?!<)[^\"\r\n]+\"|(?!<)(?!none\b|null\b|true\b|false\b)[^\s,;\"'&)\]}]+)",
    re.IGNORECASE,
)
_ADB_QUOTED_DEVICE_RE = re.compile(
    r"\b(device[^\S\r\n]+)(?:'(?!<)[^'\r\n]+'|\"(?!<)[^\"\r\n]+\")",
    re.IGNORECASE,
)
_ADB_UNQUOTED_DEVICE_RE = re.compile(
    r"\b((?:adb\s*:\s*)?device[^\S\r\n]+)(?!<)"
    r"(?!not[ \t]+found\b|offline\b|unauthorized\b|disconnected\b|is\b|was\b|model\b)"
    r"[A-Za-z0-9._:-]+(?=[^\S\r\n]+(?:not[ \t]+found|offline|unauthorized)\b)",
    re.IGNORECASE,
)
_ADB_S_FLAG_RE = re.compile(r"(?<!\S)(-s[^\S\r\n]+)(?![<-])\S+")
_ADB_S_LIST_RE = re.compile(r"(['\"]-s['\"],\s*)(['\"])(?!<)[^'\"\r\n]+\2")
_ADB_SERIAL_FLAG_RE = re.compile(
    r"(--adb-serial[^\S\r\n]+)(?:'(?!<)[^'\r\n]+'|\"(?!<)[^\"\r\n]+\"|(?!<)\S+)",
    re.IGNORECASE,
)
# Match up to the last '@' inside the same URL authority (never crossing /, whitespace, ?, #, quotes, <, >, or \).
_URL_CREDS_RE = re.compile(
    r"((?:https?|socks[45]h?|socks|ftp|ssh)://)(?!<USER>:<REDACTED>@)[^/\s?#\"'<>\\]+@",
    re.IGNORECASE,
)


def _scrub_adb_serials(text: str) -> str:
    """Scrub ADB device list rows (bracketed or unbracketed prefixes), kernel/cmdline serials, and adb errors."""
    text = _ADB_LIST_LINE_RE.sub(r"\1<SERIAL>", text)
    text = _ANDROIDBOOT_SERIAL_RE.sub(r"\1<SERIAL>", text)
    text = _SERIAL_ASSIGN_RE.sub(r"\1<SERIAL>", text)
    text = _ADB_QUOTED_DEVICE_RE.sub(r"\1'<SERIAL>'", text)
    text = _ADB_UNQUOTED_DEVICE_RE.sub(r"\1<SERIAL>", text)
    text = _ADB_S_FLAG_RE.sub(r"\1<SERIAL>", text)
    text = _ADB_S_LIST_RE.sub(r"\1\2<SERIAL>\2", text)
    return _ADB_SERIAL_FLAG_RE.sub(r"\1<SERIAL>", text)


# Unquoted passwords may contain spaces and punctuation. In a JSON report
# the end of the string, not the end of the line, bounds a free-form error.
_CREDENTIAL_RE = re.compile(
    # The quote closes a field label in this validation message. Any trailing value must still be masked.
    r"(?!(?<=“)(?:密码|口令|SSID)[:：]”也?不能为空[。！!]?(?=[\r\n]|$))"
    r"((?<![A-Za-z0-9])(?:(?:wifi|webui|root|admin)[_-]?)?"
    r"(?:password|passwd|pwd|passphrase|psk|wifi[_-]?key|ssid|secret|token|api[_-]?key|"
    r"private[_-]?key|private[_-]?hex|priv[_-]?key|privkey|signing[_-]?key|ssh[_-]?key|密码|口令)[\"'”]?"
    r"[^\S\r\n]*[:：=][^\S\r\n]*|--(?:webui|wifi|root)-password[^\S\r\n]+"
    # Free-form Chinese feedback, excluding questions like "密码是否正确".
    r"|(?:密码|口令)(?:[^\S\r\n]*(?:是(?!否)|为)[^\S\r\n]*|[^\S\r\n]+)(?=\S)"
    # OpenWrt's UCI output and /etc/config/wireless use "key" for the Wi-Fi password.
    r"|\bwireless\.[^\s.=]+\.(?:key[1-4]?|ssid)[^\S\r\n]*=[^\S\r\n]*"
    r"|\boption[^\S\r\n]+(?:key[1-4]?|ssid)[^\S\r\n]+)"
    # Logs may contain smart quotes, escaped delimiters or a truncated
    # closing quote. Do not guess where such a credential ends.
    r"[^\r\n]+",
    flags=re.I,
)


def _scrub_credential_line(text: str) -> str:
    # JSON values were scrubbed individually. A worker message can mix an
    # already-clean JSON report with other lines that still need masking.
    if '"' in text:
        if text.lstrip().startswith(("{", "[")):
            try:
                json.loads(text)
            except (ValueError, RecursionError):
                pass
            else:
                return text
        if "\n" in text or "\r" in text:
            return re.sub(r"[^\r\n]+", lambda m: _scrub_credential_line(m[0]), text)
    if "\\u" in text:
        # A literal escape may survive even after decoding the enclosing JSON.
        # Probe a copy so escaped controls are never inserted into a real log.
        def mask_escaped(match: re.Match[str]) -> str:
            probe = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), match[0])
            return "<REDACTED>" if _CREDENTIAL_RE.search(probe) else match[0]

        text = re.sub(r"[^\r\n]+", mask_escaped, text)
    return _CREDENTIAL_RE.sub(r"\1<REDACTED>", text)


def _redact_json_fields(text: str, depth: int = 0) -> str:
    """Fallback masker for malformed/truncated JSON fragments and escaped fields inside error strings."""
    if '"' not in text:
        return text
    if depth >= 4:
        return "<REDACTED>"
    decoder = json.JSONDecoder()
    parts = []
    pos = 0
    for match in re.finditer(r'("(?:\\.|[^"\\\r\n])*")(\s*:\s*)?', text):
        if match.start() < pos:
            continue
        try:
            label = json.loads(match[1])
        except ValueError:
            continue
        if not match[2]:
            # Escapes can hide the label itself, including in JSON carried
            # inside a worker error. Re-encode only strings that changed.
            clean = _redact_pem_keys(label)
            if '"' in clean:
                clean = _redact_json_fields(clean, depth + 1)
            clean = _scrub_adb_serials(_scrub_credential_line(clean))
            if clean != label:
                parts.extend((text[pos:match.start()], json.dumps(clean, ensure_ascii=False)))
                pos = match.end()
            continue
        if not _private_json_key(label):
            continue
        try:
            val, end = decoder.raw_decode(text, match.end())
            if end < len(text) and text[end] not in " \t\r\n,}]":
                raise ValueError("truncated JSON value")
        except (ValueError, RecursionError):
            # A truncated log line cannot establish where the value ended.
            end = text.find("\n", match.end())
            if end < 0:
                end = len(text)
            replacement = '"<REDACTED>"'
        else:
            replacement = '"<PRIVATE_KEY_REDACTED>"' if val == "<PRIVATE_KEY_REDACTED>" else '"<REDACTED>"'
        parts.extend((text[pos:match.end()], replacement))
        pos = end
    return "".join(parts) + text[pos:]


def _scrub_plain_core(
    text: str,
    *,
    secret_forms: list[str],
    extra_redact_paths: list[str | Path] | None = None,
    pre_plain_hook: Callable[[str], str] | None = None,
    post_plain_hook: Callable[[str], str] | None = None,
) -> str:
    """Core plain-text redaction stage shared by both diagnostic and public report sanitizers."""
    out = _redact_pem_keys(text)
    out = _redact_json_fields(out)
    for sec in secret_forms:
        out = out.replace(sec, "<REDACTED>")
    out = _URL_CREDS_RE.sub(r"\1<USER>:<REDACTED>@", out)
    if pre_plain_hook is not None:
        out = pre_plain_hook(out)
    for p in extra_redact_paths or []:
        ps = str(p or "").strip()
        if ps and len(ps) >= 3:
            out = out.replace(ps, "<LOCAL_PATH_REDACTED>")
            out = out.replace(ps.replace("\\", "\\\\"), "<LOCAL_PATH_REDACTED>")
            out = out.replace(ps.replace("\\", "/"), "<LOCAL_PATH_REDACTED>")

    out = _scrub_credential_line(out)
    # CLI flags & key=value / JSON credential and SSID forms
    out = re.sub(
        r"(--(?:webui-password|wifi-password|root-password|wifi-ssid)[^\S\r\n]+)(?:\"[^\"]*\"|'[^']*'|[^\s\"]+)",
        r"\1<REDACTED>",
        out,
        flags=re.I,
    )
    out = re.sub(
        # Not \b: in wifi_password there is none in front of "password".
        # An already masked JSON string may continue with an escaped newline.
        r"(?<![A-Za-z0-9])((?:password|passwd|pwd|passphrase|psk|wifi_key|secret|token|api_key|"
        r"private_key|private_hex|privkey|priv_key|signing_key|ssh_key|sta_ssid|ssid|imei|meid|iccid|imsi)'?"
        r"[^\S\r\n]*[:：=][^\S\r\n]*(?![”\s]))"
        r"(?!<REDACTED>\\[rn])(?:\"[^\"]*\"|'[^']*'|[^\s,;&'\"]+)",
        r"\1<REDACTED>",
        out,
        flags=re.I,
    )
    out = re.sub(r"\b(Authorization\s*:\s*(?:Bearer|Basic)\s+)\S+", r"\1<REDACTED>", out, flags=re.I)
    out = re.sub(r"\b(Cookie\s*:\s*)[^\r\n]+", r"\1<REDACTED>", out, flags=re.I)
    out = _URL_CREDS_RE.sub(r"\1<USER>:<REDACTED>@", out)
    out = re.sub(r"\b(?:ssr?|trojan|vmess|vless|hysteria2?|tuic)://[^\s\"'<>]+", "<REDACTED>", out, flags=re.I)

    out = _scrub_adb_serials(out)
    # USB instance IDs (raw `\` AND JSON-escaped `\\` AND `/`)
    out = re.sub(
        r"(USB(?:\\{1,2}|/)VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&(?:MI|REV)_[0-9A-F]{2,4})*(?:\\{1,2}|/))[^\s\"',}\]]+",
        r"\1<USB_SERIAL_REDACTED>",
        out,
        flags=re.I,
    )
    out = re.sub(r"(?i)enx[0-9a-f]{12}", "enx***", out)
    # MAC addresses
    out = re.sub(r"(?<![A-Za-z0-9_])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![A-Za-z0-9_])", "<MAC_REDACTED>", out)

    def _private_path(match: re.Match[str]) -> str:
        leaf = re.split(r"[\\/]+", match.group(0))[-1]
        partition = re.match(r"(?:[a-z][a-z0-9_]{1,30}_[ab]|misc|super|splloader|fulldumpdb)(?=\s|$)", leaf)
        return "<LOCAL_PATH_REDACTED>" + ("/" + partition.group() if partition else "")

    # A quote within a name (O'Neil) is part of the path, including in an OSError's repr.
    out = re.sub(
        r"""(?:\\\\[^\\/"'\r\n]+\\|[a-zA-Z]:[\\/]+Users[\\/]+|/(?:home|Users)/)(?:[^"'\r\n,;<>|:]|'(?=[\w.\\/-]))+""",
        _private_path,
        out,
        flags=re.I,
    )
    # User paths & arbitrary non-Windows private drive paths (both `\` and `\\` and `/`)
    out = re.sub(r"([A-Za-z]:(?:\\{1,2}|/)+Users(?:\\{1,2}|/)+)[^/\\\s\"']+", r"\1<USER>", out, flags=re.I)
    out = re.sub(r"(/(?:Users|home)/)[^/\s\"']+", r"\1<USER>", out)
    out = re.sub(
        r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\{1,2}|/)(?!Windows(?:\b|\\|/))(?:[^\s\"'<>|,;}\]]|'(?=[\w.\\/-]))+",
        "<LOCAL_PATH_REDACTED>",
        out,
        flags=re.I,
    )
    # Any 15-digit numeric IMEI (not restricted to 86-prefix) & 19-20 digit ICCID / 15-digit IMSI
    out = re.sub(r"(?<![0-9a-fA-F])(?:89\d{17,18}[Ff]?|460\d{12})(?![0-9a-fA-F])", "<SIM_ID_REDACTED>", out)
    out = re.sub(r"(?<![\d-])\d{2}[- ]\d{6}[- ]\d{6}[- ]\d(?![\d-])", "<IMEI_OR_ID_REDACTED>", out)
    out = re.sub(r"(?<![0-9a-fA-F.])\d{15}(?![0-9a-fA-F]|\.\d)", "<IMEI_OR_ID_REDACTED>", out)
    # Cloud / GitHub tokens
    out = re.sub(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}\b", "<TOKEN_REDACTED>", out)
    out = re.sub(r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,})\b", "<TOKEN_REDACTED>", out)
    if post_plain_hook is not None:
        out = post_plain_hook(out)
    return out


def _redact_text_pipeline(
    raw: str,
    *,
    secrets: list[str] | None = None,
    extra_redact_paths: list[str | Path] | None = None,
    pre_plain_hook: Callable[[str], str] | None = None,
    post_plain_hook: Callable[[str], str] | None = None,
    extra_json_prefix_block: Callable[[str], bool] | None = None,
) -> str:
    """Single shared redaction pipeline for both local diagnostic logs and public issue reports.

    Fixed stage order:
      1. PEM armored keys BEFORE any line splitting or JSON parsing.
      2. Recursive JSON key / numeric IMEI / nested JSON / log-prefixed JSON line cleaning.
      3. Plain-text credential, URL password, serial/ADB, path, SIM/IMEI, and token scrubbing.
    """
    secret_forms = secret_spellings(secrets)
    decoder = json.JSONDecoder()

    def scrub_plain(value: str) -> str:
        return _scrub_plain_core(
            value,
            secret_forms=secret_forms,
            extra_redact_paths=extra_redact_paths,
            pre_plain_hook=pre_plain_hook,
            post_plain_hook=post_plain_hook,
        )

    def prefix_blocks_json(prefix: str) -> bool:
        if not prefix:
            return False
        probe = prefix + " X"
        if _CREDENTIAL_RE.search(probe):
            return True
        return bool(extra_json_prefix_block is not None and extra_json_prefix_block(probe))

    def clean_json_obj(value: Any, depth: int) -> Any:
        if depth >= 16:
            return "<REDACTED>"
        if isinstance(value, dict):
            out_dict: dict[str, Any] = {}
            for k, v in value.items():
                sk = scrub_plain(str(k))
                if _private_json_key(str(k)):
                    out_dict[sk] = "<PRIVATE_KEY_REDACTED>" if v == "<PRIVATE_KEY_REDACTED>" else "<REDACTED>"
                else:
                    out_dict[sk] = clean_json_obj(v, depth + 1)
            return out_dict
        if isinstance(value, list):
            out_list: list[Any] = []
            mask_next: str | None = None
            for item in value:
                if mask_next is not None and isinstance(item, str):
                    out_list.append(mask_next)
                    mask_next = None
                    continue
                mask_next = None
                out_list.append(clean_json_obj(item, depth + 1))
                if isinstance(item, str):
                    low_flag = item.strip().casefold()
                    if low_flag in _CLI_SERIAL_FLAGS:
                        mask_next = "<SERIAL>"
                    elif low_flag in _CLI_SECRET_FLAGS:
                        mask_next = "<REDACTED>"
            return out_list
        if type(value) in (int, float):
            raw_num = str(value)
            masked = scrub_plain(raw_num)
            return value if masked == raw_num else masked
        if isinstance(value, str):
            return clean_text(value, depth + 1)
        return value

    def clean_single_line(line: str, depth: int) -> str:
        if "{" not in line and "[" not in line:
            return scrub_plain(line)
        parts: list[str] = []
        pos = 0
        search_pos = 0
        n = len(line)
        found_json = False
        while search_pos < n:
            next_brace = line.find("{", search_pos)
            next_bracket = line.find("[", search_pos)
            if next_brace < 0 and next_bracket < 0:
                break
            if next_brace < 0:
                idx = next_bracket
            elif next_bracket < 0:
                idx = next_brace
            else:
                idx = min(next_brace, next_bracket)
            if idx > 0 and not line[idx - 1].isspace():
                search_pos = idx + 1
                continue
            prefix = line[pos:idx]
            if prefix_blocks_json(prefix):
                search_pos = idx + 1
                continue
            try:
                obj, end = decoder.raw_decode(line, idx)
            except (ValueError, RecursionError):
                search_pos = idx + 1
                continue
            if not isinstance(obj, (dict, list)) or (end < n and not line[end].isspace() and line[end] not in ",;."):
                search_pos = idx + 1
                continue
            found_json = True
            if prefix:
                parts.append(scrub_plain(prefix))
            parts.append(json.dumps(clean_json_obj(obj, depth + 1), ensure_ascii=False))
            pos = end
            search_pos = end
        if not found_json:
            return scrub_plain(line)
        if pos < n:
            parts.append(scrub_plain(line[pos:]))
        return "".join(parts)

    def clean_text(text: str, depth: int = 0) -> str:
        if depth >= 16:
            return "<REDACTED>"
        # Stage 1: PEM keys before any line split or JSON parse.
        text = _redact_pem_keys(text)
        # Stage 2a: whole-string valid JSON (including multi-line pretty JSON).
        if text.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except RecursionError:
                return "<REDACTED>"
            except ValueError:
                pass
            else:
                return json.dumps(clean_json_obj(parsed, depth + 1), ensure_ascii=False)
        # Stage 2b: split remaining lines (preserving exact line endings) and clean each line.
        if "\n" in text or "\r" in text:
            chunks = re.split(r"(\r?\n|\r)", text)
            return "".join(
                chunk if idx % 2 == 1 else clean_text(chunk, depth + 1)
                for idx, chunk in enumerate(chunks)
            )
        # Stage 2c + Stage 3: single line (with optional embedded/log-prefixed JSON).
        return clean_single_line(text, depth)

    return clean_text(str(raw or ""), 0)


def sanitize_diagnostic_text(
    raw: str,
    *,
    secrets: list[str] | None = None,
    extra_redact_paths: list[str | Path] | None = None,
) -> str:
    """Scrub PEM keys, passwords, tokens, SSIDs, JSON secrets/IMEIs, serials, MACs, and local paths."""
    return _redact_text_pipeline(raw or "", secrets=secrets, extra_redact_paths=extra_redact_paths)


_TYPED_EVENT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DRIVER_VERIFIED", re.compile(r"WinUSB 驱动.*(已就绪|已入库|预装并复核|复核通过)", re.I)),
    ("BACKUP_COMPLETED", re.compile(r"(原厂全量备份成功|原厂分区备份已校验)", re.I)),
    ("DRY_RUN_APPROVED", re.compile(r"离线干跑预览通过", re.I)),
    ("FLASH_COMPLETED", re.compile(r"一键刷机、自动配网与端到端验收全部通过", re.I)),
    ("ROLLBACK_RESET_SENT", re.compile(r"发送重启指令", re.I)),
    ("PROBE_PASSED", re.compile(r"只读巡检 PASS", re.I)),
    ("NETWORK_ISOLATED", re.compile(r"网卡.*隔离.*(正常|复核|通过)", re.I)),
    ("NETWORK_RESTORED", re.compile(r"安全恢复.*网卡.*快照", re.I)),
    ("PREPARE_COMPLETED", re.compile(r"全部环境体检通过", re.I)),
)


def extract_typed_diagnostic_events(
    log_lines: list[str] | str,
    *,
    secrets: list[str] | None = None,
    extra_redact_paths: list[str | Path] | None = None,
    max_events: int = 40,
) -> list[dict[str, str]]:
    """Map worker logs strictly to fixed enum event codes (ZERO arbitrary free-form stdout text ever exported)."""
    del secrets, extra_redact_paths
    lines = log_lines.splitlines() if isinstance(log_lines, str) else list(log_lines)
    events: list[dict[str, str]] = []
    for raw_ln in lines:
        ln = raw_ln.strip()
        m = re.match(r"^\[(\d{2}:\d{2}:\d{2})\]\s+\[(OK|WARN|ERR|INFO)\]\s*(.*)$", ln)
        if not m:
            continue
        ts, level, body = m.group(1), m.group(2), m.group(3)
        event_code = ""
        for code, pat in _TYPED_EVENT_RULES:
            if pat.search(body):
                event_code = code
                break
        if not event_code:
            if level == "ERR":
                event_code = f"ERROR_{diagnose_failure(body)['code']}"
            elif level == "WARN":
                event_code = "WARNING_EVENT"
            else:
                continue
        events.append({"time": ts, "level": level, "event_code": event_code})
    return events[-max_events:]


def build_sanitized_diagnostic_report(
    *,
    kit_version: str,
    workspace_dir: Path,
    log_tail: str,
    secrets: list[str] | None = None,
    last_diag: dict[str, Any] | None = None,
    failure: dict[str, Any] | None = None,
) -> str:
    """Collect allowlisted host diagnostics, enum event codes and the last failure (already scrubbed by issue_report)."""
    driver_info = inspect_unisoc_drivers()
    usb_info = detect_usb_device_state(probe_network=True)
    disk_info = check_disk_space(workspace_dir)
    safe_web = _sanitize_webui_identity(usb_info.get("webui_info"))
    raw_model = (safe_web or {}).get("model_name") or ""
    exported_model = raw_model if EXPORT_MODEL_RE.match(raw_model) else ("<OTHER_MODEL>" if raw_model else None)
    raw_ver = (safe_web or {}).get("cr_version") or ""
    exported_ver = raw_ver if EXPORT_FIRMWARE_RE.match(raw_ver) else ("<OTHER_VERSION>" if raw_ver else None)
    redact_paths: list[str | Path] = [workspace_dir, workspace_dir.parent, Path.home()]
    events = extract_typed_diagnostic_events(log_tail, secrets=secrets, extra_redact_paths=redact_paths)

    payload: dict[str, Any] = {
        "schema_version": 4,
        "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "is_admin": is_windows_admin(),
        "kit_version": kit_version if re.match(r"^(?:v\d+\.\d+\.\d+|bundled|local)$", str(kit_version or "")) else "<UNKNOWN>",
        "disk": {
            "ok": bool(disk_info.get("ok")),
            "free_gb": disk_info.get("free_gb"),
            "required_gb": disk_info.get("required_gb"),
        },
        "unisoc_drivers": {
            "installed": bool(driver_info.get("installed")),
            "has_4d00_winusb": bool(driver_info.get("has_4d00_winusb")),
            "has_4d03_winusb": bool(driver_info.get("has_4d03_winusb")),
            "winusb_inf_count": len(driver_info.get("winusb_infs") or []),
            "serial_conflict_count": len(driver_info.get("conflicting_serial_infs") or []),
        },
        "usb_radar": {
            "query_ok": bool(usb_info.get("query_ok", True)),
            "state": usb_info.get("state"),
            "present_modes": usb_info.get("present_modes", []),
            "device_count": usb_info.get("device_count", 0),
            "error_codes": usb_info.get("error_codes", []),
            "issue_codes": [i.get("code") for i in (usb_info.get("issues") or [])],
            "webui_model": exported_model,
            "webui_version": exported_ver,
        },
        "last_diagnosis_code": str(last_diag.get("code") or "") if isinstance(last_diag, dict) else None,
        "last_failure": failure,
        "typed_events": events,
    }
    # A secret can itself be "true", "null" or part of a field name. Keep JSON syntax out of text redaction.
    def scrub(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: "<REDACTED>" if _private_json_key(k) else scrub(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            return sanitize_diagnostic_text(value, secrets=secrets, extra_redact_paths=redact_paths)
        return value

    return (
        "=== F50 Pro 一键刷机工具脱敏诊断报告（白名单字段 + 固定事件码 + 清理后的报错） ===\n"
        + json.dumps(scrub(payload), indent=2, ensure_ascii=False)
        + "\n"
    )
