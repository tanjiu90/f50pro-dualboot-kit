"""Read-only Spreadtrum/Unisoc SPRD4:AutoD (U-Boot autodloader) partition dumper and verifier.

Note: SPRD4:AutoD requires functional on-device SPL + U-Boot. Bare-metal SPRD3 BootROM
recovery when U-Boot fails to load requires external signed UMS9632 FDL1/FDL2 not bundled here.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
import plistlib
import queue
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from common import (
    BSP_SYNC_PAIRS_F50PRO,
    DEFAULT_TOOLS_DIR,
    REPO_ROOT,
    AuthContext,
    detect_host_platform,
    parse_boot_control,
    resolve_auth_context,
    resolve_tool,
    scan_file_digest_and_zero,
    sha256_bytes,
    heartbeat_scope,
    pulse_heartbeat,
    session_heartbeat,
    sha256_file,
    win_no_window_kwargs,
    windows_system_exe,
    write_json,
)

RESTORABLE_REQUIRED_PARTITIONS: frozenset[str] = frozenset(
    {
        "splloader",
        "misc",
        "trustos_a",
        "trustos_b",
        "l_agdsp_a",
        "l_agdsp_b",
        "boot_a",
        "boot_b",
        "vendor_boot_a",
        "vendor_boot_b",
        "init_boot_a",
        "init_boot_b",
        "fulldumpdb",
    }
    | {p for pair in BSP_SYNC_PAIRS_F50PRO for p in pair}
)

FATAL_SPD_RE = re.compile(
    r"LIBUSB_ERROR_(?:PIPE|NO_DEVICE|IO|ACCESS)|find port failed|timeout reached|need provide --usb-fd|not a spd device",
    re.I,
)
SPD_ERR_MARKERS: tuple[str, ...] = ("BSL_REP_", "incompatible", "failed", "Failed", "part not exist", "File does not exist")
_CHSIZE_BSP_RE = re.compile(r"chsize bsp image:\s*0x([0-9a-fA-F]+)")
# Above this size a verification readback streams to disk instead of being buffered in Python RAM.
_IN_MEMORY_READBACK_MAX = 64 << 20


def bsp_tail_reread_offset(trimmed_len: int) -> int:
    """Page-aligned (512 B for tiny images) re-read offset strictly below a chsize trim point (>= 1 overlapping byte)."""
    for align in (4096, 512):
        if trimmed_len > align:
            return ((trimmed_len - 1) // align) * align
    raise RuntimeError(f"spd_dump trimmed a BSP read to {trimmed_len} B; cannot re-read its tail safely")


def read_partition_digest(sess: Any, part: str, size: int, tag: str, *, tmp_dir: Path) -> tuple[str, bool]:
    """Read ``size`` bytes of a live partition and return (SHA-256, all_zero); large reads stream through disk."""
    if size <= _IN_MEMORY_READBACK_MAX or not hasattr(sess, "read_part_to_file"):
        fname = f"_rp_{part}_{tag}.bin"
        data = sess.read_part(part, size, fname)
        sess.safe_unlink(fname)
        if len(data) != size:
            raise RuntimeError(f"Readback of {part} returned {len(data)} B (expected {size} B)")
        return sha256_bytes(data), not any(data)
    dest = tmp_dir / f".rp_{part}_{tag}_{secrets.token_hex(4)}.bin"
    try:
        sess.read_part_to_file(part, size, dest)
        digest, total, all_zero = scan_file_digest_and_zero(dest)
        if total != size:
            raise RuntimeError(f"Readback of {part} returned {total} B (expected {size} B)")
        return str(digest), all_zero
    finally:
        dest.unlink(missing_ok=True)


def erase_partition_fenced(sess: Any, part: str, *, timeout: int = 300) -> None:
    """Send ``skip_confirm 1`` + ``path`` fence + FDL2 ``e <part>``; ``e userdata`` is always refused.

    Unisoc FDL2 stalls (LIBUSB_ERROR_PIPE, then NO_DEVICE) on the last packet of a ``w`` of an all-zero image to
    signed/coprocessor partitions, so every all-zero target goes through ``e`` instead. ``e userdata`` is refused:
    upstream spd_dump v251 intercepts it to write ``--wipe_data`` into misc and erase persist.
    """
    if part == "userdata":
        raise ValueError(
            "Refusing 'e userdata' (upstream spd_dump v251 rewrites misc and erases persist); zero its head with 'w' instead"
        )
    # skip_confirm prints nothing; fence it with 'path' so 'e' can never block on a stdin confirmation prompt.
    sess.send_line(["skip_confirm", "1"])
    sess.cmd(["path", str(sess.work_dir)], "save dir is", errs=SPD_ERR_MARKERS, timeout=30)
    sess.cmd(["e", part], f"Erase Part Done: {part}", errs=SPD_ERR_MARKERS, timeout=timeout)


def erase_partition_verified_zero(sess: Any, part: str, size: int, *, tmp_dir: Path, timeout: int = 300) -> str:
    """Zero a partition with fenced ``e`` and prove it with a full-size all-zero readback; returns the readback SHA-256."""
    if size <= 0:
        raise ValueError(f"Invalid erase verification size for {part}: {size}")
    erase_partition_fenced(sess, part, timeout=timeout)
    digest, all_zero = read_partition_digest(sess, part, size, "erase_rb", tmp_dir=tmp_dir)
    if not all_zero:
        raise RuntimeError(f"Erased {part} does not read back as all-zero ({digest})")
    return digest


def unlink_retrying(path: Path, *, attempts: int = 40, delay: float = 0.05) -> bool:
    """Best-effort unlink that rides out Windows [WinError 32] while an aborted spd_dump still holds the file."""
    for _ in range(attempts):
        try:
            path.unlink(missing_ok=True)
            return True
        except PermissionError:
            time.sleep(delay)
    return False


CORE_PARTITIONS = frozenset({
    "prodnv",
    "calinv",
    "misc",
    "trustos_a",
    "trustos_b",
    "sml_a",
    "sml_b",
    "uboot_a",
    "uboot_b",
    "teecfg_a",
    "teecfg_b",
    "dtbo_a",
    "dtbo_b",
    "boot_a",
    "boot_b",
    "vendor_boot_a",
    "vendor_boot_b",
    "init_boot_a",
    "init_boot_b",
    "vbmeta_a",
    "vbmeta_system_a",
    "vbmeta_vendor_a",
    "super",
    "fulldumpdb",
})

CHSIZE_OR_TRIM_PARTITIONS = frozenset({
    "splloader",
    "sml_a",
    "sml_b",
    "trustos_a",
    "trustos_b",
    "uboot_a",
    "uboot_b",
    "teecfg_a",
    "teecfg_b",
    "nr_factorynv",
    "nr_runtimenv1",
    "nr_runtimenv2",
    "nr_downloadnv_a",
    "nr_downloadnv_b",
})


DEFAULT_WEBUI_HOST = "http://192.168.0.1:8080"
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class WebUIAuthError(RuntimeError):
    """Raised when stock ZTE WebUI explicitly rejects credentials."""


class WebUIDiscoveryIncomplete(RuntimeError):
    """The stock WebUI was not proven to be the only F50 Pro in time; nothing was sent, ask again later."""


def _is_allowed_lan_ipv4(host: str) -> bool:
    """Allow only local LAN / link-local / loopback / CGNAT IPv4 addresses for stock WebUI (blocks off-LAN SSRF)."""
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
        return False
    return bool(ip.is_private or ip.is_link_local or ip.is_loopback or (ip in _CGNAT_NET))


def normalize_webui_host(raw: str | None) -> str:
    """Validate and normalize a ZTE stock WebUI URL or return 'auto' for automatic VID_19D2 gateway discovery."""
    raw_s = "" if raw is None else str(raw)
    if any(ord(ch) < 0x20 or ch == "\x7f" for ch in raw_s):
        raise ValueError(f"Invalid WebUI host (contains control characters): {raw!r}")
    text = raw_s.strip()
    if not text or text.lower() == "auto":
        return "auto"
    if any(ch.isspace() for ch in text):
        raise ValueError(f"Invalid WebUI host (contains whitespace): {raw!r}")
    candidate = text if "://" in text else f"http://{text}"
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported WebUI URL scheme {parsed.scheme!r}; use http:// or https://")
    if parsed.username or parsed.password:
        raise ValueError("WebUI URL must not embed credentials")
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"WebUI URL must be host[:port] without path/query: {raw!r}")
    hostname = parsed.hostname or ""
    if not _is_allowed_lan_ipv4(hostname):
        raise ValueError(
            f"WebUI host must be a private/LAN IPv4 address (e.g. 192.168.0.1 or 192.168.10.1:8080), got {hostname!r}"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid WebUI port in {raw!r}") from exc
    if port is None:
        port = 8080 if parsed.scheme == "http" else 443
    elif not (1 <= port <= 65535):
        raise ValueError(f"WebUI port out of range: {port}")
    return f"{parsed.scheme}://{hostname}:{port}"


def _infer_subnet_gateway_ip(ip_str: str, prefix_len: int | None = 24) -> str | None:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None
    if ip.is_link_local or ip.is_loopback or ip.is_unspecified:
        return None
    pfx = 24 if prefix_len is None else int(prefix_len)
    if not (8 <= pfx <= 30):
        return None
    net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
    gw = ipaddress.IPv4Address(int(net.network_address) + 1)
    if gw == ip or not _is_allowed_lan_ipv4(str(gw)):
        return None
    return str(gw)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse ALL HTTP 3xx redirects on ZTE stock WebUI endpoints to prevent off-LAN SSRF or credential leaks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"Refused HTTP {code} redirect on stock WebUI endpoint")


class _BoundHTTPHandler(urllib.request.HTTPHandler):
    """HTTP handler optionally bound to a correlated VID_19D2 USB adapter local IPv4 address."""

    def __init__(self, source_ip: str | None = None) -> None:
        super().__init__()
        self._source_ip = source_ip

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        if self._source_ip:
            return self.do_open(http.client.HTTPConnection, req, source_address=(self._source_ip, 0))
        return self.do_open(http.client.HTTPConnection, req)


def _build_webui_opener(
    jar: http.cookiejar.CookieJar | None = None,
    *,
    source_ip: str | None = None,
) -> urllib.request.OpenerDirector:
    handlers: list[Any] = [
        _BoundHTTPHandler(source_ip=source_ip),
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    ]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*handlers)


def candidate_explicit_webui_urls(raw_host: str) -> list[str]:
    """Return ordered validated base URLs for an explicit WebUI host (bare IP tries :8080 then :80)."""
    norm = normalize_webui_host(raw_host)
    if norm == "auto":
        return []
    raw_text = (raw_host or "").strip()
    parsed_raw = urllib.parse.urlparse(raw_text if "://" in raw_text else f"http://{raw_text}")
    base = norm.rstrip("/")
    urls = [base]
    if parsed_raw.port is None and base.startswith("http://") and base.endswith(":8080"):
        urls.append(base[:-5] + ":80")
    return urls


def _pick_local_ip_for_gateway(gw_ip: str, local_nets: list[tuple[str, ipaddress.IPv4Network]]) -> str | None:
    try:
        gw_addr = ipaddress.IPv4Address(gw_ip)
    except ValueError:
        return None
    for lip, net in local_nets:
        if gw_addr in net:
            return lip
    return local_nets[0][0] if local_nets else None


def _append_adapter_candidates(
    found: list[dict[str, Any]],
    seen_keys: set[tuple[str, str]],
    *,
    adapter_id: str,
    gateways: list[str],
    addr_prefixes: list[tuple[str, int | None]],
    adapter_name: str | None = None,
    adapter_pnp_id: str | None = None,
) -> None:
    """Append gateway & subnet .1 candidates for one VID_19D2 adapter without collapsing distinct same-IP adapters."""
    local_nets: list[tuple[str, ipaddress.IPv4Network]] = []
    for lip, pfx in addr_prefixes:
        try:
            addr = ipaddress.IPv4Address(lip)
            if addr.is_link_local or addr.is_loopback or addr.is_unspecified:
                continue
            net = ipaddress.IPv4Network(f"{addr}/{24 if pfx is None else int(pfx)}", strict=False)
            local_nets.append((str(addr), net))
        except Exception:
            continue
    nets_only = [n for _, n in local_nets]
    for gw in gateways:
        gws = str(gw).strip()
        key = (adapter_id, gws)
        if _is_allowed_lan_ipv4(gws) and key not in seen_keys:
            seen_keys.add(key)
            found.append(
                {
                    "adapter_id": adapter_id,
                    "adapter_name": adapter_name,
                    "adapter_pnp_id": adapter_pnp_id,
                    "gateway_ip": gws,
                    "source": "vid_19d2_gateway",
                    "local_ip": _pick_local_ip_for_gateway(gws, local_nets),
                    "networks": nets_only,
                }
            )
    for lip, pfx in addr_prefixes:
        inferred = _infer_subnet_gateway_ip(lip, pfx)
        key = (adapter_id, inferred or "")
        if inferred and key not in seen_keys:
            seen_keys.add(key)
            found.append(
                {
                    "adapter_id": adapter_id,
                    "adapter_name": adapter_name,
                    "adapter_pnp_id": adapter_pnp_id,
                    "gateway_ip": inferred,
                    "source": "vid_19d2_subnet",
                    "local_ip": _pick_local_ip_for_gateway(inferred, local_nets),
                    "networks": nets_only,
                }
            )


def _discover_zte_adapter_records_windows_ex(*, timeout_sec: float = 4.0) -> tuple[list[dict[str, Any]], bool]:
    """Query ONLY live ZTE VID_19D2 network adapters on Windows, also returning whether enumeration was incomplete."""
    ps = (
        "$ErrorActionPreference='Stop'; "
        "$errCount = 0; "
        "$out = @(); "
        "$ads = @(); "
        "try { $ads = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.PnPDeviceID -match 'VID_19D2' -and $_.Status -eq 'Up' }) } catch { $errCount++ }; "
        "foreach ($a in $ads) { "
        "  try { "
        "    $cfg = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex -ErrorAction Stop; "
        "    $gws = @(); "
        "    if ($cfg -and $cfg.IPv4DefaultGateway) { "
        "      foreach ($g in @($cfg.IPv4DefaultGateway)) { if ($g.NextHop) { $gws += [string]$g.NextHop } } "
        "    }; "
        "    $ips = @(); "
        "    try { "
        "      foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction Stop)) { "
        "        if ($ip.IPAddress) { $ips += [pscustomobject]@{ip=[string]$ip.IPAddress; prefix=[int]$ip.PrefixLength} } "
        "      } "
        "    } catch { $errCount++ }; "
        "    $out += [pscustomobject]@{id=[string]$a.ifIndex; name=[string]$a.Name; pnp=[string]$a.PnPDeviceID; gws=$gws; ips=$ips} "
        "  } catch { $errCount++ } "
        "}; "
        "[pscustomobject]@{rows=$out; incomplete=($errCount -gt 0)} | ConvertTo-Json -Compress -Depth 4"
    )
    enum_incomplete = False
    try:
        # Clear inherited PSModulePath so Windows PowerShell 5.1 works cleanly even when launched from PowerShell 7 (pwsh).
        clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        ps_exe = windows_system_exe(r"WindowsPowerShell\v1.0\powershell.exe")
        res = subprocess.run(
            [ps_exe, "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, min(6.0, timeout_sec)),
            env=clean_env,
            **win_no_window_kwargs(),
        )
        if res.returncode != 0 or not res.stdout.strip():
            return [], True
        parsed = json.loads(res.stdout.strip())
        if isinstance(parsed, dict) and "rows" in parsed:
            enum_incomplete = bool(parsed.get("incomplete"))
            raw_rows = parsed.get("rows")
            rows = raw_rows if isinstance(raw_rows, list) else ([raw_rows] if isinstance(raw_rows, dict) else [])
        else:
            rows = parsed if isinstance(parsed, list) else [parsed]
    except Exception:
        return [], True
    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        adapter_id = str(row.get("id") or row.get("pnp") or f"win_{idx}")
        adapter_name = str(row.get("name") or "").strip() or None
        adapter_pnp = str(row.get("pnp") or "").strip().upper() or None
        gws = [str(g).strip() for g in (row.get("gws") or []) if str(g).strip()]
        addr_prefixes: list[tuple[str, int | None]] = []
        for ip_rec in row.get("ips") or []:
            if isinstance(ip_rec, dict) and ip_rec.get("ip"):
                addr_prefixes.append((str(ip_rec["ip"]).strip(), ip_rec.get("prefix")))
        _append_adapter_candidates(
            found,
            seen_keys,
            adapter_id=adapter_id,
            gateways=gws,
            addr_prefixes=addr_prefixes,
            adapter_name=adapter_name,
            adapter_pnp_id=adapter_pnp,
        )
    return found, enum_incomplete


def _discover_zte_adapter_records_windows(*, timeout_sec: float = 4.0) -> list[dict[str, Any]]:
    return _discover_zte_adapter_records_windows_ex(timeout_sec=timeout_sec)[0]


def _discover_zte_gateway_ips_windows() -> list[tuple[str, str]]:
    return [(r["gateway_ip"], r["source"]) for r in _discover_zte_adapter_records_windows()]


def _discover_zte_adapter_records_linux_ex(*, timeout_sec: float = 4.0) -> tuple[list[dict[str, Any]], bool]:
    """Query ONLY ZTE VID 19d2 USB network interfaces on Linux, also returning whether enumeration was incomplete."""
    sys_net = Path("/sys/class/net")
    if not sys_net.is_dir():
        return [], False
    enum_incomplete = False
    zte_ifaces: list[str] = []
    try:
        entries = sorted(sys_net.iterdir())
    except OSError:
        return [], True
    for entry in entries:
        dev = entry / "device"
        if not dev.exists():
            continue
        try:
            cur = dev.resolve()
        except OSError:
            enum_incomplete = True
            continue
        for _ in range(6):
            vf = cur / "idVendor"
            if vf.is_file():
                try:
                    if vf.read_text(encoding="ascii", errors="ignore").strip().lower() == "19d2":
                        zte_ifaces.append(entry.name)
                except OSError:
                    enum_incomplete = True
                break
            if cur.parent == cur:
                break
            cur = cur.parent

    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    cmd_to = max(0.8, min(3.0, timeout_sec))
    for iface in zte_ifaces:
        addr_prefixes: list[tuple[str, int | None]] = []
        gws: list[str] = []
        try:
            r_ip = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "dev", iface],
                capture_output=True,
                text=True,
                timeout=cmd_to,
            )
            if r_ip.returncode != 0:
                enum_incomplete = True
            for m in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)\b", r_ip.stdout or ""):
                addr_prefixes.append((m.group(1), int(m.group(2))))
        except Exception:
            enum_incomplete = True
        try:
            r_rt = subprocess.run(
                ["ip", "-4", "route", "show", "dev", iface],
                capture_output=True,
                text=True,
                timeout=cmd_to,
            )
            if r_rt.returncode != 0:
                enum_incomplete = True
            for m in re.finditer(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)\b", r_rt.stdout or ""):
                gws.append(m.group(1))
        except Exception:
            enum_incomplete = True
        _append_adapter_candidates(found, seen_keys, adapter_id=iface, gateways=gws, addr_prefixes=addr_prefixes)
    return found, enum_incomplete


def _discover_zte_adapter_records_linux(*, timeout_sec: float = 4.0) -> list[dict[str, Any]]:
    return _discover_zte_adapter_records_linux_ex(timeout_sec=timeout_sec)[0]


def _discover_zte_gateway_ips_linux() -> list[tuple[str, str]]:
    return [(r["gateway_ip"], r["source"]) for r in _discover_zte_adapter_records_linux()]


def _parse_macos_ioreg_vid19d2_bsd_names(plist_bytes: bytes) -> list[str]:
    """Extract descendant BSD interface names (enX) under ZTE (idVendor=0x19d2/6610) nodes from `ioreg -a` XML plist."""
    try:
        root = plistlib.loads(plist_bytes)
    except Exception:
        return []
    bsd_names: list[str] = []

    def _collect_bsd(node: Any) -> None:
        if isinstance(node, dict):
            bn = node.get("BSD Name")
            if isinstance(bn, str) and re.fullmatch(r"en\d+", bn):
                bsd_names.append(bn)
            for ch in node.get("IORegistryEntryChildren") or []:
                _collect_bsd(ch)
        elif isinstance(node, list):
            for item in node:
                _collect_bsd(item)

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            vid = node.get("idVendor")
            if vid == 6610 or (isinstance(vid, str) and vid.strip().lower() in ("6610", "0x19d2")):
                _collect_bsd(node)
                return
            for ch in node.get("IORegistryEntryChildren") or []:
                _walk(ch)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(root)
    return list(dict.fromkeys(bsd_names))


def _discover_zte_adapter_records_macos_ex(*, timeout_sec: float = 4.0) -> tuple[list[dict[str, Any]], bool]:
    """Query ZTE USB network interfaces on macOS, also returning whether enumeration was incomplete."""
    found: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    cmd_to = max(0.8, min(4.0, timeout_sec))
    enum_incomplete = False
    try:
        r_io = subprocess.run(["ioreg", "-r", "-c", "IOUSBHostDevice", "-a"], capture_output=True, timeout=cmd_to)
        if r_io.returncode != 0:
            return [], True
        plist_bytes = r_io.stdout or b""
        if _parse_macos_ioreg_vid19d2_bsd_names is _ORIG_PARSE_MACOS_IOREG:
            plistlib.loads(plist_bytes)
        bsd_devs = _parse_macos_ioreg_vid19d2_bsd_names(plist_bytes)
    except Exception:
        return [], True
    for dev in bsd_devs:
        try:
            r_ip = subprocess.run(["ipconfig", "getifaddr", dev], capture_output=True, text=True, timeout=min(2.0, cmd_to))
            lip = (r_ip.stdout or "").strip() if r_ip.returncode == 0 else ""
            r_gw = subprocess.run(["ipconfig", "getoption", dev, "router"], capture_output=True, text=True, timeout=min(2.0, cmd_to))
            gw = (r_gw.stdout or "").strip() if r_gw.returncode == 0 else ""
            if r_ip.returncode != 0 or (r_gw.returncode != 0 and bool((r_gw.stderr or "").strip())):
                enum_incomplete = True
            _append_adapter_candidates(
                found,
                seen_keys,
                adapter_id=dev,
                gateways=[gw] if gw else [],
                addr_prefixes=[(lip, 24)] if lip else [],
            )
        except Exception:
            enum_incomplete = True
    return found, enum_incomplete


_ORIG_PARSE_MACOS_IOREG = _parse_macos_ioreg_vid19d2_bsd_names


def _discover_zte_adapter_records_macos(*, timeout_sec: float = 4.0) -> list[dict[str, Any]]:
    return _discover_zte_adapter_records_macos_ex(timeout_sec=timeout_sec)[0]


def _discover_zte_gateway_ips_macos() -> list[tuple[str, str]]:
    return [(r["gateway_ip"], r["source"]) for r in _discover_zte_adapter_records_macos()]


def _discover_zte_adapter_records_ex(*, timeout_sec: float = 4.0) -> tuple[list[dict[str, Any]], bool]:
    plat = detect_host_platform()
    if plat == "win64":
        return _discover_zte_adapter_records_windows_ex(timeout_sec=timeout_sec)
    if plat.startswith("linux"):
        return _discover_zte_adapter_records_linux_ex(timeout_sec=timeout_sec)
    if plat == "macos":
        return _discover_zte_adapter_records_macos_ex(timeout_sec=timeout_sec)
    return [], False


def _discover_zte_adapter_records(*, timeout_sec: float = 4.0) -> list[dict[str, Any]]:
    return _discover_zte_adapter_records_ex(timeout_sec=timeout_sec)[0]


_ORIG_DISCOVER_ADAPTER_RECORDS = _discover_zte_adapter_records


def _lookup_vid19d2_adapter_for_ip(target_ip: str, *, timeout_sec: float = 2.0) -> dict[str, Any] | None:
    """Return single correlated VID_19D2 USB adapter metadata owning target_ip's route, if unambiguous."""
    try:
        t_addr = ipaddress.IPv4Address(target_ip)
    except ValueError:
        return None
    if _discover_zte_adapter_records is not _ORIG_DISCOVER_ADAPTER_RECORDS:
        snap = _discover_zte_adapter_records(timeout_sec=timeout_sec)
        enum_incomplete = False
    else:
        snap, enum_incomplete = _discover_zte_adapter_records_ex(timeout_sec=timeout_sec)
    if enum_incomplete:
        return None

    def _meta_from_rec(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "adapter_id": r.get("adapter_id"),
            "source_ip": str(r["local_ip"]) if r.get("local_ip") else None,
            "adapter_name": r.get("adapter_name"),
            "adapter_pnp_id": r.get("adapter_pnp_id"),
        }

    direct_by_id: dict[str, dict[str, Any]] = {}
    for idx_d, r in enumerate(snap):
        if r.get("gateway_ip") == target_ip:
            aid = str(r.get("adapter_id") or r.get("local_ip") or f"d_{idx_d}")
            prev = direct_by_id.get(aid)
            if prev is None or (not prev.get("source_ip") and r.get("local_ip")):
                direct_by_id[aid] = _meta_from_rec(r)
    if len(direct_by_id) == 1:
        return next(iter(direct_by_id.values()))
    if len(direct_by_id) > 1:
        return None

    sub_by_id: dict[str, dict[str, Any]] = {}
    for idx_s, r in enumerate(snap):
        for net in r.get("networks") or []:
            if t_addr in net:
                aid = str(r.get("adapter_id") or r.get("local_ip") or f"s_{idx_s}")
                prev = sub_by_id.get(aid)
                if prev is None or (not prev.get("source_ip") and r.get("local_ip")):
                    sub_by_id[aid] = _meta_from_rec(r)
                break
    return next(iter(sub_by_id.values())) if len(sub_by_id) == 1 else None


def _lookup_vid19d2_source_ip(target_ip: str, *, timeout_sec: float = 2.0) -> str | None:
    """Return the local IPv4 address of the single correlated VID_19D2 USB adapter owning target_ip's route, if any."""
    matched = _lookup_vid19d2_adapter_for_ip(target_ip, timeout_sec=timeout_sec)
    return str(matched["source_ip"]) if matched and matched.get("source_ip") else None


def discover_zte_webui_candidates() -> list[tuple[str, str]]:
    """Return ordered (ipv4, source) candidate gateways strictly from correlated VID_19D2 adapters + default fallback."""
    recs = _discover_zte_adapter_records()
    cands: list[tuple[str, str]] = [(str(r["gateway_ip"]), str(r["source"])) for r in recs]
    seen = {ip for ip, _ in cands}
    if "192.168.0.1" not in seen:
        cands.append(("192.168.0.1", "default_fallback"))
    return cands


_ORIG_DISCOVER_WEBUI_CANDIDATES = discover_zte_webui_candidates


def _resolve_discovery_records_ex(*, timeout_sec: float = 4.0) -> tuple[list[dict[str, Any]], bool]:
    """Thread-safe local adapter discovery returning (records, enum_incomplete) while honoring mocked helpers."""
    if discover_zte_webui_candidates is not _ORIG_DISCOVER_WEBUI_CANDIDATES:
        out: list[dict[str, Any]] = []
        for idx, item in enumerate(discover_zte_webui_candidates()):
            if len(item) >= 3:
                ip, src, lip = str(item[0]), str(item[1]), (str(item[2]) if item[2] else None)
            else:
                ip, src, lip = str(item[0]), str(item[1]), None
            out.append({"adapter_id": f"mock_{idx}", "gateway_ip": ip, "source": src, "local_ip": lip, "networks": []})
        return out, False
    if _discover_zte_adapter_records is not _ORIG_DISCOVER_ADAPTER_RECORDS:
        recs = _discover_zte_adapter_records(timeout_sec=timeout_sec)
        enum_incomplete = False
    else:
        recs, enum_incomplete = _discover_zte_adapter_records_ex(timeout_sec=timeout_sec)
    if not any(r.get("gateway_ip") == "192.168.0.1" for r in recs):
        recs.append({"adapter_id": "default_fallback", "gateway_ip": "192.168.0.1", "source": "default_fallback", "local_ip": None, "networks": []})
    return recs, enum_incomplete


def _resolve_discovery_records(*, timeout_sec: float = 4.0) -> list[dict[str, Any]]:
    return _resolve_discovery_records_ex(timeout_sec=timeout_sec)[0]


def probe_zte_webui_host(
    host: str,
    *,
    timeout: float = 1.5,
    require_mu3356: bool = False,
    source_ip: str | None = None,
) -> dict[str, Any] | None:
    """Read-only probe verifying a candidate URL serves ZTE goform JSON (blocks proxy & HTTP redirects)."""
    norm = normalize_webui_host(host)
    if norm == "auto":
        return None
    base = norm.rstrip("/")
    opener = _build_webui_opener(source_ip=source_ip)
    req = urllib.request.Request(
        f"{base}/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd=LD,model_name,cr_version,hardware_version,wa_inner_version",
        headers={"Referer": f"{base}/index.html"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(32768).decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            return None
        model = str(data.get("model_name") or "").strip().upper()
        ver = str(data.get("cr_version") or "").strip()
        has_ld = bool(str(data.get("LD") or "").strip())
        if require_mu3356:
            return data if (has_ld and model == "MU3356") else None
        # When require_mu3356=False (identity radar), keep non-LD ZTE appliances with model_name visible to WRONG_DEVICE_MODEL.
        if model or (has_ld and ver):
            return data
    except Exception:
        return None
    return None


def _match_models(matches: list[dict[str, Any]]) -> list[str]:
    return [str((m.get("probe_info") or {}).get("model_name") or "").strip().upper() for m in matches]


def discover_zte_webui_host(
    *,
    timeout: float = 1.2,
    deadline_sec: float = 4.0,
    require_mu3356: bool = True,
) -> dict[str, Any]:
    """Auto-discover stock ZTE F50 Pro (MU3356) WebUI URL with strict deadline, thread-safe VID_19D2 binding, and ambiguity check."""
    deadline = time.monotonic() + max(0.5, deadline_sec)
    # A cold PowerShell adapter scan alone can take 3-4 s on Windows (#19). Let it use the remaining budget,
    # keeping a slice for the WebUI probes, instead of a fixed 3 s.
    remaining = deadline - time.monotonic()
    enum_budget = max(0.5, min(6.0, remaining - min(1.5, remaining * 0.25)))
    recs, enum_incomplete = _resolve_discovery_records_ex(timeout_sec=enum_budget)
    vid_recs = [r for r in recs if r.get("source") != "default_fallback"]
    fallback_recs = [r for r in recs if r.get("source") == "default_fallback"]
    usb_adapter_count = len({str(r.get("adapter_id") or r.get("local_ip")) for r in vid_recs})
    tried: list[str] = []

    def _probe_group(group: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
        matches: list[dict[str, Any]] = []
        incomplete = False
        for idx_r, rec in enumerate(group):
            ip = str(rec["gateway_ip"])
            source = str(rec["source"])
            src_ip = str(rec["local_ip"]) if rec.get("local_ip") else None
            if time.monotonic() >= deadline:
                incomplete = True
                break
            matched_rec = False
            for port in (8080, 80):
                rem = deadline - time.monotonic()
                if rem <= 0.05:
                    incomplete = True
                    return matches, incomplete
                url = f"http://{ip}:{port}"
                tried.append(url)
                kwargs: dict[str, Any] = {"timeout": min(timeout, rem), "require_mu3356": require_mu3356}
                if src_ip:
                    kwargs["source_ip"] = src_ip
                info = probe_zte_webui_host(url, **kwargs)
                if info is not None:
                    matches.append(
                        {
                            "found": True,
                            "host": url,
                            "gateway_ip": ip,
                            "source": source,
                            "source_ip": src_ip,
                            "adapter_id": rec.get("adapter_id"),
                            "adapter_name": rec.get("adapter_name"),
                            "adapter_pnp_id": rec.get("adapter_pnp_id"),
                            "probe_info": info,
                            "candidates_tried": list(tried),
                        }
                    )
                    matched_rec = True
                    # Stop trying :80 for this adapter once :8080 succeeded
                    break
                if time.monotonic() >= deadline:
                    incomplete = True
                    return matches, incomplete
            if idx_r + 1 < len(group) and time.monotonic() >= deadline:
                incomplete = True
                break
        return matches, incomplete

    # Prefer correlated VID_19D2 USB adapters; check all VID_19D2 adapters (including same-IP duplicates) to fail closed.
    vid_matches, vid_incomplete = _probe_group(vid_recs)
    vid_incomplete = vid_incomplete or enum_incomplete
    if len(vid_matches) > 1:
        hosts_str = ", ".join(
            f"{m['host']} (via {m['source_ip']})" if m.get("source_ip") else m["host"] for m in vid_matches
        )
        return {
            "found": False,
            "reason": "ambiguous_multiple_devices",
            "host": vid_matches[0]["host"],
            "gateway_ip": vid_matches[0]["gateway_ip"],
            "source": "ambiguous_vid_19d2",
            "source_ip": None,
            "probe_info": None,
            "candidates_tried": tried,
            "usb_adapter_count": usb_adapter_count,
            "matched_hosts": [m["host"] for m in vid_matches],
            "matched_models": _match_models(vid_matches),
            "detail": f"Multiple ZTE WebUI endpoints responded ({hosts_str}); unplug extra device or specify --webui-host explicitly.",
        }
    if len(vid_matches) == 1:
        if not vid_incomplete:
            vid_matches[0]["candidates_tried"] = tried
            vid_matches[0]["usb_adapter_count"] = usb_adapter_count
            return vid_matches[0]
        return {
            "found": False,
            "reason": "incomplete_ambiguity_scan",
            "host": vid_matches[0]["host"],
            "gateway_ip": vid_matches[0]["gateway_ip"],
            "source": "incomplete_vid_19d2_scan",
            "source_ip": None,
            "probe_info": None,
            "candidates_tried": tried,
            "usb_adapter_count": usb_adapter_count,
            "matched_hosts": [vid_matches[0]["host"]],
            "matched_models": _match_models(vid_matches),
            "detail": (
                f"Discovery deadline expired before probing all correlated VID_19D2 adapters "
                f"(partial match {vid_matches[0]['host']}); unplug extra device or specify --webui-host explicitly."
            ),
        }
    if vid_incomplete:
        return {
            "found": False,
            "reason": "incomplete_ambiguity_scan",
            "host": f"http://{vid_recs[0]['gateway_ip']}:8080" if vid_recs else "http://192.168.0.1:8080",
            "gateway_ip": str(vid_recs[0]["gateway_ip"]) if vid_recs else "192.168.0.1",
            "source": "incomplete_vid_19d2_scan",
            "source_ip": None,
            "probe_info": None,
            "candidates_tried": tried,
            "usb_adapter_count": usb_adapter_count,
            "matched_hosts": [],
            "detail": "Discovery deadline expired before probing all correlated VID_19D2 adapters.",
        }

    # Only fall back to factory 192.168.0.1 if no VID_19D2 adapter responded.
    fb_matches, fb_incomplete = _probe_group(fallback_recs)
    fb_incomplete = fb_incomplete or enum_incomplete
    if len(fb_matches) > 1:
        hosts_str = ", ".join(
            f"{m['host']} (via {m['source_ip']})" if m.get("source_ip") else m["host"] for m in fb_matches
        )
        return {
            "found": False,
            "reason": "ambiguous_multiple_devices",
            "host": fb_matches[0]["host"],
            "gateway_ip": fb_matches[0]["gateway_ip"],
            "source": "ambiguous_fallback",
            "source_ip": None,
            "probe_info": None,
            "candidates_tried": tried,
            "usb_adapter_count": usb_adapter_count,
            "matched_hosts": [m["host"] for m in fb_matches],
            "matched_models": _match_models(fb_matches),
            "detail": f"Multiple ZTE WebUI endpoints responded ({hosts_str}); unplug extra device or specify --webui-host explicitly.",
        }
    if len(fb_matches) == 1 and not fb_incomplete:
        fb_matches[0]["candidates_tried"] = tried
        fb_matches[0]["usb_adapter_count"] = usb_adapter_count
        return fb_matches[0]
    if fb_incomplete:
        fb_default_ip = str(recs[0]["gateway_ip"]) if recs else "192.168.0.1"
        return {
            "found": False,
            "reason": "incomplete_ambiguity_scan",
            "host": fb_matches[0]["host"] if fb_matches else f"http://{fb_default_ip}:8080",
            "gateway_ip": fb_matches[0]["gateway_ip"] if fb_matches else fb_default_ip,
            "source": "incomplete_fallback_scan",
            "source_ip": None,
            "probe_info": None,
            "candidates_tried": tried,
            "usb_adapter_count": usb_adapter_count,
            "matched_hosts": [m["host"] for m in fb_matches],
            "matched_models": _match_models(fb_matches),
            "detail": "Discovery deadline expired or adapter enumeration failed before completing fallback WebUI scan.",
        }

    preferred = recs[0] if recs else {"gateway_ip": "192.168.0.1", "source": "default_fallback", "local_ip": None}
    preferred_ip = str(preferred["gateway_ip"])
    return {
        "found": False,
        "host": f"http://{preferred_ip}:8080",
        "gateway_ip": preferred_ip,
        "source": str(preferred["source"]),
        "source_ip": str(preferred["local_ip"]) if preferred.get("local_ip") else None,
        "probe_info": None,
        "candidates_tried": tried,
        "usb_adapter_count": usb_adapter_count,
    }


def resolve_webui_host(host: str | None = "auto", *, timeout: float = 1.2, deadline_sec: float = 4.0) -> str:
    """Resolve 'auto' to the live VID_19D2 MU3356 WebUI URL, or validate and normalize an explicit LAN URL."""
    norm = normalize_webui_host(host)
    if norm == "auto":
        return str(discover_zte_webui_host(timeout=timeout, deadline_sec=deadline_sec, require_mu3356=True)["host"])
    return norm


# Finding the stock WebUI enumerates adapters through PowerShell (1-4 s cold on Windows) and then probes
# :8080 and :80. A 2.5 s budget often expired first, and every backup attempt then aborted (#19).
WEBUI_DISCOVERY_DEADLINE_SEC = 8.0


def _zte_webui_login_session(
    password: str,
    host: str = "auto",
    *,
    timeout: float = 3.0,
) -> tuple[urllib.request.OpenerDirector | None, dict[str, Any]]:
    """Shared ZTE stock WebUI goform SHA-256 challenge/LOGIN helper (blocks redirects & non-MU3356 appliances)."""
    if password == "":
        return None, {"ok": False, "reason": "empty", "detail": "Empty WebUI password."}

    source_ip: str | None = None
    try:
        norm_in = normalize_webui_host(host)
        if norm_in == "auto":
            disc = discover_zte_webui_host(timeout=min(timeout, 1.2), deadline_sec=WEBUI_DISCOVERY_DEADLINE_SEC, require_mu3356=True)
            resolved_host = str(disc["host"])
            source_ip = str(disc["source_ip"]) if disc.get("source_ip") else None
            if not disc.get("found"):
                reason = str(disc.get("reason") or "unreachable")
                detail = str(
                    disc.get("detail")
                    or f"No verified MU3356 stock WebUI responded (tried: {', '.join(disc.get('candidates_tried') or [])})"
                )
                return None, {
                    "ok": False,
                    "reason": reason,
                    "resolved_host": resolved_host,
                    "detail": detail,
                }
            candidate_bases = [resolved_host.rstrip("/")]
        else:
            candidate_bases = candidate_explicit_webui_urls(host)
            resolved_host = candidate_bases[0]
            target_ip = urllib.parse.urlparse(resolved_host).hostname or ""
            source_ip = _lookup_vid19d2_source_ip(target_ip, timeout_sec=min(timeout, 2.0))
    except ValueError as exc:
        return None, {"ok": False, "reason": "invalid_host", "detail": str(exc)}

    def sha_u(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest().upper()

    jar = http.cookiejar.CookieJar()
    opener = _build_webui_opener(jar, source_ip=source_ip)
    base = candidate_bases[0]
    info: Any = None
    last_exc: Exception | None = None
    for cand_base in candidate_bases:
        try:
            req1 = urllib.request.Request(
                f"{cand_base}/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd=loginfo,LD,RD,model_name,wa_inner_version,cr_version",
                headers={"Referer": f"{cand_base}/index.html"},
            )
            with opener.open(req1, timeout=timeout) as resp:
                info = json.loads(resp.read(65536).decode("utf-8", "replace"))
            base = cand_base
            resolved_host = cand_base
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        return None, {"ok": False, "reason": "unreachable", "resolved_host": resolved_host, "detail": str(last_exc)}

    if not isinstance(info, dict) or not info.get("LD"):
        return None, {"ok": False, "reason": "invalid_response", "resolved_host": resolved_host, "detail": "missing LD challenge"}

    # Verify target is actually an F50 Pro (MU3356) BEFORE submitting password hash or triggering REBOOT_DEVICE.
    model_name = str(info.get("model_name") or "").strip()
    if model_name.upper() != "MU3356":
        return None, {
            "ok": False,
            "reason": "wrong_model",
            "resolved_host": resolved_host,
            "model_name": model_name,
            "detail": f"Refusing WebUI auth against non-MU3356 endpoint (model_name={model_name!r})",
        }

    login_hash = sha_u(sha_u(password) + str(info["LD"]))
    body = urllib.parse.urlencode({"isTest": "false", "goformId": "LOGIN", "password": login_hash}).encode("utf-8")
    req2 = urllib.request.Request(
        f"{base}/goform/goform_set_cmd_process",
        data=body,
        headers={
            "Referer": f"{base}/index.html",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    try:
        with opener.open(req2, timeout=timeout) as resp:
            res = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except Exception as exc:
        return None, {"ok": False, "reason": "login_error", "resolved_host": resolved_host, "detail": str(exc)}

    code = str(res.get("result")) if isinstance(res, dict) else ""
    if code in ("0", "4"):
        return opener, {
            "ok": True,
            "resolved_host": resolved_host,
            "result_code": code,
            "model_name": model_name,
            "cr_version": str(info.get("cr_version") or ""),
            "wa_inner_version": str(info.get("wa_inner_version") or ""),
        }
    return None, {"ok": False, "reason": "wrong_password", "resolved_host": resolved_host, "result_code": code, "raw_result": res}


def verify_zte_webui_login(
    password: str,
    host: str = "auto",
    *,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Read-only ZTE WebUI LOGIN verification sharing `_zte_webui_login_session` (NEVER calls REBOOT_DEVICE)."""
    _, meta = _zte_webui_login_session(password, host=host, timeout=timeout)
    return meta


def _attempt_zte_webui_reboot_once(
    password: str,
    host: str = "auto",
    *,
    timeout: float = 2.5,
) -> dict[str, Any] | None:
    """Single non-blocking probe + LOGIN (via shared session helper) + REBOOT_DEVICE attempt against ZTE stock WebUI."""
    if not password:
        raise ValueError("Explicit --webui-password required when triggering ZTE WebUI reboot")

    def sha_u(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest().upper()

    eff_timeout = max(0.5, min(3.0, timeout))
    opener, meta = _zte_webui_login_session(password, host=host, timeout=eff_timeout)
    if meta.get("reason") == "wrong_password":
        raise WebUIAuthError(f"WebUI login failed: {meta.get('raw_result', {'result': meta.get('result_code')})}")
    if meta.get("reason") == "invalid_host":
        raise ValueError(str(meta.get("detail") or "Invalid WebUI host"))
    if meta.get("reason") in ("wrong_model", "ambiguous_multiple_devices"):
        raise RuntimeError(str(meta.get("detail") or f"WebUI safety block: {meta.get('reason')}"))
    if meta.get("reason") == "incomplete_ambiguity_scan":
        raise WebUIDiscoveryIncomplete(str(meta.get("detail") or "WebUI discovery did not finish in time"))
    if opener is None or not meta.get("ok"):
        return None

    base = str(meta.get("resolved_host") or resolve_webui_host(host)).rstrip("/")
    try:
        req_rd = urllib.request.Request(
            f"{base}/goform/goform_get_cmd_process?isTest=false&multi_data=1&cmd=RD",
            headers={"Referer": f"{base}/index.html"},
        )
        with opener.open(req_rd, timeout=min(2.0, eff_timeout)) as resp:
            rd_resp = json.loads(resp.read(65536).decode("utf-8", "replace"))
        rd = rd_resp.get("RD") if isinstance(rd_resp, dict) else None
    except Exception:
        return None
    if not rd:
        return None
    ad = sha_u(sha_u(meta.get("wa_inner_version", "") + meta.get("cr_version", "")) + rd)
    body = urllib.parse.urlencode({"isTest": "false", "goformId": "REBOOT_DEVICE", "AD": ad}).encode("utf-8")
    req_reb = urllib.request.Request(
        f"{base}/goform/goform_set_cmd_process",
        data=body,
        headers={
            "Referer": f"{base}/index.html",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
        },
    )
    try:
        with opener.open(req_reb, timeout=eff_timeout) as resp:
            reb = json.loads(resp.read(65536).decode("utf-8", "replace"))
    except (OSError, http.client.HTTPException, urllib.error.URLError) as exc:
        reb = {"connection_reset_during_reboot": True, "detail": str(exc)}
    return {
        "method": "webui_reboot_device",
        "webui_host": base,
        "cr_version": meta.get("cr_version"),
        "reboot_response": reb,
    }


def trigger_zte_webui_reboot(
    password: str,
    host: str = "auto",
    timeout_sec: float = 90.0,
) -> dict[str, Any]:
    """Authenticate against ZTE stock WebUI (goform) and issue REBOOT_DEVICE for --kickto 2 capture."""
    if not password:
        raise ValueError("Explicit --webui-password required when triggering ZTE WebUI reboot")
    raw_host = (host or "").strip() or "auto"
    norm = normalize_webui_host(raw_host)
    deadline = time.monotonic() + max(0.0, timeout_sec)
    unfinished: WebUIDiscoveryIncomplete | None = None
    while True:
        rem = deadline - time.monotonic()
        try:
            res = _attempt_zte_webui_reboot_once(password, host=raw_host, timeout=min(2.5, max(0.5, rem)))
        except WebUIDiscoveryIncomplete as exc:
            unfinished, res = exc, None
        if res is not None:
            return res
        rem_after = deadline - time.monotonic()
        if rem_after <= 0.0:
            break
        time.sleep(min(1.0, rem_after))
    if unfinished is not None:
        raise RuntimeError(str(unfinished))
    raise RuntimeError(f"Stock WebUI unreachable at {norm}")


_REAL_WEBUI_REBOOT_FN = trigger_zte_webui_reboot


def _try_openwrt_ssh_reboot_once(
    openwrt_host: str = "192.168.77.1",
    *,
    auth_context: AuthContext | None = None,
) -> dict[str, Any] | None:
    """Trigger reboot via OpenWrt SSH when target is already booted in OpenWrt _b."""
    if not openwrt_host:
        return None
    try:
        with socket.create_connection((openwrt_host, 22), timeout=0.35):
            pass
    except OSError:
        return None

    try:
        from provision_openwrt import connect_ssh, ssh_run

        ctx = auth_context or resolve_auth_context(host=openwrt_host)
        ssh_kw: dict[str, Any] = {"passwords": ctx.candidate_passwords(), "timeout": 2.5}
        if ctx.ssh_host_key_sha256:
            ssh_kw["pinned_host_key"] = ctx.ssh_host_key_sha256
        ssh = connect_ssh(openwrt_host, **ssh_kw)
        try:
            rc, model_out, _ = ssh_run(ssh, "cat /etc/mu300/model 2>/dev/null", check=False, timeout=3.0)
            if rc != 0 or model_out.strip() != "f50pro":
                return None
            ssh_run(ssh, "sync && reboot", check=False, timeout=3.0)
            return {"method": "openwrt_ssh_reboot", "host": openwrt_host}
        finally:
            ssh.close()
    except Exception:
        return None


def _try_adb_reboot_once(
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    adb_serial: str | None = None,
    timeout_budget: float | None = None,
) -> dict[str, Any] | None:
    """Trigger reboot via ADB only after confirming a single F50 Pro (MU3356/UMS9632) target and exit code 0."""
    deadline = (time.monotonic() + max(0.1, float(timeout_budget))) if timeout_budget is not None else None

    def _rem(cap: float) -> float | None:
        if deadline is None:
            return cap
        left = deadline - time.monotonic()
        return None if left <= 0.05 else min(cap, left)

    try:
        adb_exe = resolve_tool("adb", tools_dir)
    except FileNotFoundError:
        return None
    if not adb_exe.is_file():
        return None

    target_serial = adb_serial
    try:
        if not target_serial:
            to_dev = _rem(2.0)
            if to_dev is None:
                return None
            devs = subprocess.run(
                [str(adb_exe), "devices", "-l"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_dev,
                **win_no_window_kwargs(),
            )
            if devs.returncode != 0:
                return None
            online: list[tuple[str, str]] = []
            for raw_ln in devs.stdout.splitlines()[1:]:
                ln = raw_ln.strip()
                if not ln:
                    continue
                cols = ln.split()
                if len(cols) >= 2 and cols[1] == "device":
                    online.append((cols[0], ln.upper()))
            if len(online) != 1:
                return None
            target_serial = online[0][0]

        to_prop = _rem(2.0)
        if to_prop is None:
            return None
        pr = subprocess.run(
            [
                str(adb_exe),
                "-s",
                target_serial,
                "shell",
                "printf '%s|%s\\n' \"$(getprop ro.product.model)\" \"$(getprop ro.hardware)\"",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=to_prop,
            **win_no_window_kwargs(),
        )
        if pr.returncode != 0 or "|" not in (pr.stdout or ""):
            return None
        model_val, hw_val = (pr.stdout or "").strip().split("|", 1)
        if model_val.strip().upper() != "MU3356" or not hw_val.strip().lower().startswith("ums9632"):
            return None

        base = [str(adb_exe), "-s", target_serial]
        to_st = _rem(2.0)
        if to_st is None:
            return None
        st = subprocess.run(
            [*base, "get-state"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=to_st,
            **win_no_window_kwargs(),
        )
        if st.returncode == 0 and st.stdout.strip() == "device":
            to_rb = _rem(5.0)
            if to_rb is None:
                return None
            rb = subprocess.run(
                [*base, "reboot"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_rb,
                **win_no_window_kwargs(),
            )
            if rb.returncode != 0:
                return None
            return {
                "method": "adb_reboot",
                "serial_sha256": f"sha256:{sha256_bytes(target_serial.encode('utf-8'))[:12]}",
            }
    except Exception:
        return None
    return None


def trigger_online_reboot_once(
    *,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    webui_trigger_fn: Callable[..., dict[str, Any]] | None = None,
    timeout_budget: float | None = None,
) -> dict[str, Any] | None:
    """Attempt one non-blocking software reboot into SPRD4:AutoD via WebUI, OpenWrt SSH, or ADB."""
    started = time.monotonic()
    if webui_password:
        fn = webui_trigger_fn if webui_trigger_fn is not None else trigger_zte_webui_reboot
        if fn is not _REAL_WEBUI_REBOOT_FN:
            try:
                res = fn(webui_password, host=webui_host)
                return {"method": "webui_reboot_device", **(res or {})}
            except WebUIAuthError:
                raise
            except Exception:
                pass
        else:
            to = 2.5 if timeout_budget is None else max(0.5, min(2.5, timeout_budget))
            try:
                res = _attempt_zte_webui_reboot_once(webui_password, host=webui_host, timeout=to)
            except WebUIDiscoveryIncomplete:
                # Not yet proven to be the only F50 Pro, so no other channel may reboot anything either.
                # Nothing was sent: the backup loop asks again on its next tick (#19).
                return None
            if res is not None:
                return res

    ssh_res = _try_openwrt_ssh_reboot_once(openwrt_host, auth_context=auth_context)
    if ssh_res is not None:
        return ssh_res

    rem_budget = None if timeout_budget is None else max(0.0, float(timeout_budget) - (time.monotonic() - started))
    if rem_budget is not None and rem_budget <= 0.05:
        return None
    return _try_adb_reboot_once(tools_dir=tools_dir, adb_serial=adb_serial, timeout_budget=rem_budget)


# The F50 Pro / U30 Pro "焕新版" refresh units moved to the Unisoc V610 and do not run Android. Their
# bootloader erases SPL when spd_dump kicks them into download mode, so merely starting spd_dump while one is
# plugged in or powered up bricks it (warned by the UFI-TOOLS author). This kit will never support them.
BRICK_ON_KICK_MODELS: dict[str, str] = {"MU3353": "F50 Pro 焕新版", "MU5353": "U30 Pro 焕新版"}


class UnsupportedDeviceModel(RuntimeError):
    """The connected ZTE device is not an MU3356, so spd_dump must not be started."""


# Set to "MU3356" by `kit.py --confirm-mu3356` or the GUI once the user has read the model off the label.
CONFIRMED_MODEL_ENV = "F50PRO_CONFIRMED_MODEL"


SEVERAL_USB_DEVICES_MSG = (
    "Refusing to start spd_dump: more than one device it could catch is plugged into this computer. The model that was "
    "read, or the label you checked, may belong to another one. Unplug every other ZTE / OpenWrt device and retry; "
    "--confirm-mu3356 does not skip this."
)

# Plugged-in devices spd_dump could catch: ZTE in any mode, this kit's OpenWrt, Unisoc download mode. Windows lists the
# interfaces of a device separately (VID_19D2&PID_0246&MI_00), so only the device itself matches.
_USB_DEVICE_PNP_RE = re.compile(r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\", re.IGNORECASE)


_SYS_USB_DEVICES = Path("/sys/bus/usb/devices")


def _is_spd_candidate(vid: int, pid: int) -> bool:
    return vid == 0x19D2 or (vid, pid) in ((0x1D6B, 0x0104), (0x1782, 0x4D00), (0x1782, 0x4D03))


def _ioreg_usb_devices(plist_bytes: bytes) -> list[tuple[int, int]]:
    found: dict[Any, tuple[int, int]] = {}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            vid, pid = node.get("idVendor"), node.get("idProduct")
            # Interfaces are children of their device and carry its ids as well.
            if isinstance(vid, int) and isinstance(pid, int) and "bInterfaceNumber" not in node:
                found[node.get("locationID") or id(node)] = (vid, pid)  # a device behind a hub is listed twice
            walk(node.get("IORegistryEntryChildren") or [])
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(plistlib.loads(plist_bytes))
    return list(found.values())


def _present_usb_pnp_ids() -> list[str]:
    """Windows: ids of the USB devices plugged in now (cfgmgr32 answers in milliseconds, a cold CIM query in seconds)."""
    import ctypes

    cfgmgr = ctypes.WinDLL("cfgmgr32")
    flags = 0x1 | 0x100  # CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT
    size = ctypes.c_ulong()
    if cfgmgr.CM_Get_Device_ID_List_SizeW(ctypes.byref(size), "USB", flags) != 0:
        raise OSError("CM_Get_Device_ID_List_SizeW failed")
    buf = ctypes.create_unicode_buffer(size.value + 256)
    if cfgmgr.CM_Get_Device_ID_ListW("USB", buf, len(buf), flags) != 0:
        raise OSError("CM_Get_Device_ID_ListW failed")
    return [item for item in buf[:].split("\0") if item]


def spd_candidate_usb_devices() -> list[tuple[int, int]] | None:
    """(VID, PID) of each plugged-in device spd_dump could catch, or None when this system cannot tell (e.g. Termux).

    A refresh unit often has no working network driver (19D2:1405 on Windows), so the adapter scan never sees it.
    """
    plat = detect_host_platform()
    try:
        if plat == "win64":
            matches = [m for m in map(_USB_DEVICE_PNP_RE.match, _present_usb_pnp_ids()) if m]
            devices = [(int(m[1], 16), int(m[2], 16)) for m in matches]
        elif plat == "macos":
            res = subprocess.run(["ioreg", "-r", "-c", "IOUSBHostDevice", "-a"], capture_output=True, timeout=5.0)
            if res.returncode != 0:
                return None
            devices = _ioreg_usb_devices(res.stdout) if res.stdout.strip() else []
        else:
            devices = []
            for dev in _SYS_USB_DEVICES.iterdir():
                if (dev / "idVendor").is_file():
                    vid, pid = (int((dev / name).read_text(encoding="ascii").strip(), 16) for name in ("idVendor", "idProduct"))
                    devices.append((vid, pid))
    except Exception:
        return None
    return [d for d in devices if _is_spd_candidate(*d)]


def probe_connected_zte_model(webui_host: str = "auto") -> tuple[str, bool]:
    """Read model_name from the stock WebUI without logging in: (MODEL or "", answered over the USB link).

    spd_dump kicks whatever hangs on the USB cable, so only an answer through that cable proves the model. An
    address the user typed may belong to another device on the network: the USB scan always runs first and wins.
    Raises UnsupportedDeviceModel when several ZTE USB adapters are present, whoever answered.
    """
    try:
        disc = discover_zte_webui_host(require_mu3356=False, deadline_sec=WEBUI_DISCOVERY_DEADLINE_SEC)
    except Exception:
        disc = {}  # still ask the typed address below: a refresh unit answering there must stop the run
    several = [str(m) for m in disc.get("matched_models") or []]
    model = str((disc.get("probe_info") or {}).get("model_name") or "").strip().upper()
    from_usb = str(disc.get("source") or "").startswith("vid_19d2")
    # A refresh unit that answered anywhere is decisive: nothing read later may replace it.
    refresh = next((m for m in [*several, model] if m in BRICK_ON_KICK_MODELS), "")
    if refresh:
        return refresh, from_usb
    if int(disc.get("usb_adapter_count") or 0) > 1:
        raise UnsupportedDeviceModel(SEVERAL_USB_DEVICES_MSG)
    if several:
        return "", False  # the scan was cut short, so another adapter may not have been asked
    if model and from_usb:
        # Without the adapter's own address the request was not bound to it and may have left through Wi-Fi.
        return model, bool(disc.get("source_ip"))
    try:
        if normalize_webui_host(webui_host) != "auto":
            urls = candidate_explicit_webui_urls(webui_host)  # the same address on one or two ports
            adapter = _lookup_vid19d2_adapter_for_ip(str(urllib.parse.urlsplit(urls[0]).hostname or ""), timeout_sec=6.0)
            src_ip = (adapter or {}).get("source_ip")
            for url in urls:
                info = probe_zte_webui_host(url, **({"source_ip": src_ip} if src_ip else {}))
                if info:
                    # _BoundHTTPHandler only binds plain HTTP; an HTTPS request may leave through any adapter.
                    typed_over_usb = bool(src_ip) and url.startswith("http://")
                    return str(info.get("model_name") or "").strip().upper(), typed_over_usb
    except Exception:
        pass
    return model, False


def refuse_unsupported_model_before_spd_dump(webui_host: str = "auto", *, checked_before: bool = False) -> str:
    """Run before every spd_dump launch. Returns the model seen, raises UnsupportedDeviceModel otherwise.

    ``checked_before`` is for the quick relaunch after a missed download window inside one command: the device
    already passed and is rebooting, so silence is accepted, but a different model that answers still stops it.
    """
    devices = spd_candidate_usb_devices()
    if checked_before and devices is not None and len(devices) < 2 and not any(vid == 0x19D2 for vid, _ in devices):
        # Still in download mode or between two states. That window lasts about 1.5 s and reading a WebUI takes longer,
        # so ask again only once a ZTE system is back on the USB.
        return ""
    model, via_usb = probe_connected_zte_model(webui_host)
    name = BRICK_ON_KICK_MODELS.get(model)
    if name:
        raise UnsupportedDeviceModel(
            f"Refusing to start spd_dump: the device reports model_name={model!r} ({name}, Unisoc V610, not Android). "
            "Entering download mode erases its SPL and bricks it. This kit only supports MU3356."
        )
    # Look again: reading the model takes seconds, enough to plug in another device.
    if max(len(devices or []), len(spd_candidate_usb_devices() or [])) > 1:
        raise UnsupportedDeviceModel(SEVERAL_USB_DEVICES_MSG)
    shown = model if re.match(r"^[A-Z0-9._-]{1,32}$", model) else "<unexpected>"
    if model and model != "MU3356" and via_usb:
        raise UnsupportedDeviceModel(
            f"Refusing to start spd_dump: the USB-connected ZTE device reports model_name={shown!r}; "
            "this kit only supports MU3356."
        )
    if (model == "MU3356" and via_usb) or checked_before:
        return model
    # A powered-off refresh unit plugged in while spd_dump waits is exactly how they brick, so an unknown model is
    # never assumed to be safe. Whatever answers elsewhere on the network (a ZTE home router at 192.168.0.1, another
    # F50 Pro on Wi-Fi) says nothing about the device on the cable.
    if os.environ.get(CONFIRMED_MODEL_ENV, "").strip().upper() != "MU3356":
        seen = f"model_name={shown!r} answered, but not provably from the device on this USB cable" if model else "the stock WebUI did not report it"
        raise UnsupportedDeviceModel(
            f"Refusing to start spd_dump: the device model is unverified ({seen}). "
            "MU3353 / MU5353 (焕新版) brick as soon as they enter download mode. Read the model on the label; "
            "only if it says MU3356, rerun with --confirm-mu3356 (GUI: 「确认是 MU3356」)."
        )
    print(
        "[WARN] 没能通过 USB 从原厂后台读到设备型号，按你的确认（机身标签为 MU3356）继续。"
        "如果这台设备其实是 MU3353 / MU5353（焕新版），请立即拔掉：进入刷机模式会直接变砖。",
        file=sys.stderr,
        flush=True,
    )
    return model if model == "MU3356" else ""


def _describe_reboot_attempt(reboot_info: dict[str, Any] | None, *, webui_host: str) -> str:
    """Explain, for the `find port failed` message only, whether a reboot was sent and which model answered."""
    if reboot_info is not None:
        return f"reboot command was sent via {reboot_info.get('method') or 'unknown'}"
    model = ""
    try:
        if normalize_webui_host(webui_host) == "auto":
            info = discover_zte_webui_host(require_mu3356=False, deadline_sec=WEBUI_DISCOVERY_DEADLINE_SEC).get("probe_info")
        else:
            probes = (probe_zte_webui_host(url) for url in candidate_explicit_webui_urls(webui_host))
            info = next((p for p in probes if p), None)
        model = str((info or {}).get("model_name") or "").strip()
    except Exception:
        pass
    if model and model.upper() != "MU3356":
        shown = model if re.match(r"^[A-Za-z0-9._-]{1,32}$", model) else "<unexpected>"
        return f"no reboot command was sent: unsupported model_name={shown!r}, only MU3356 is supported"
    return f"no reboot command was sent: stock WebUI model_name={model or 'not detected'}"


def parse_partition_xml(xml_path: Path) -> dict[str, int]:
    """Return ordered partition name -> byte capacity from spd_dump partition_list.xml.

    spd_dump stores sizes in MiB (1..65535) or 0xffffffff for userdata fill-to-end.
    """
    root = ET.parse(xml_path).getroot()
    out: dict[str, int] = {}
    for elem in root.iter("Partition"):
        raw = int(elem.attrib["size"], 0)
        if raw == 0xFFFFFFFF:
            out[elem.attrib["id"]] = 0
        elif raw < 1048576:
            out[elem.attrib["id"]] = raw * (1 << 20)
        else:
            out[elem.attrib["id"]] = raw
    return out


def _parse_sha256sums(sums_path: Path) -> dict[str, str]:
    """Parse standard `<64-hex>  <filename>` SHA256SUMS.txt manifest strictly (no duplicates or path traversal)."""
    expected: dict[str, str] = {}
    for lineno, raw in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}: {raw!r}")
        name = m.group(2).strip()
        if (
            not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or Path(name).name != name
        ):
            raise ValueError(f"Unsafe filename in SHA256SUMS.txt line {lineno}: {name!r}")
        if name in expected:
            raise ValueError(f"Duplicate filename in SHA256SUMS.txt line {lineno}: {name!r}")
        expected[name] = m.group(1).lower()
    return expected


def _ensure_clean_backup_dir(output_dir: Path) -> None:
    """Refuse dumping a fresh backup into a non-empty directory containing stale backup or partition files."""
    if not output_dir.exists():
        return
    ignored_os_meta = {".DS_Store", "Thumbs.db", "desktop.ini"}
    stale = sorted(p.name for p in output_dir.iterdir() if p.name not in ignored_os_meta)
    if stale:
        raise FileExistsError(
            f"Backup output directory {output_dir} already contains backup artifacts ({stale[:6]}); "
            "use a fresh empty directory for a new backup. To use this verified backup instead of backing up again, "
            "run `kit.py auto --reuse-backup` with the same --work-dir, or `kit.py plan --backup-dir <this directory>`."
        )


def verify_backup_dir(
    backup_dir: Path,
    *,
    require_complete_table: bool = True,
    require_existing_manifest: bool = False,
    heartbeat_fn: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Verify full BROM backup completeness, exact byte sizes, misc BCAB CRC, and SHA256SUMS.txt integrity.

    ``heartbeat_fn`` (optional, e.g. a throttled ``SpdSession.keepalive_ping`` wrapper) is pulsed between files and
    per hashed chunk so a held FDL2 session never idles long enough to time out during the multi-GiB hashing pass.
    """
    with heartbeat_scope(heartbeat_fn):
        return _verify_backup_dir_impl(
            backup_dir,
            require_complete_table=require_complete_table,
            require_existing_manifest=require_existing_manifest,
        )


def _verify_backup_dir_impl(
    backup_dir: Path,
    *,
    require_complete_table: bool,
    require_existing_manifest: bool,
) -> dict[str, Any]:
    xml_path = backup_dir / "partition_list.xml"
    errors: list[str] = []
    warnings: list[str] = []
    sums_path = backup_dir / "SHA256SUMS.txt"

    def _write_fail_report(errs: list[str], mode_label: str = "failed") -> None:
        if backup_dir.is_dir():
            write_json(
                backup_dir / "verification_report.json",
                {
                    "checks_passed": False,
                    "backup_dir": str(backup_dir),
                    "sha256sums_mode": mode_label,
                    "checked_files": 0,
                    "checked_bytes": 0,
                    "recovery_channel": "SPRD4:AutoD (U-Boot autodloader; requires functional SPL + U-Boot)",
                    "bare_metal_sprd3_ready": False,
                    "splloader_bak_present": False,
                    "misc": None,
                    "empty_b_slots": {},
                    "network_downloads": [],
                    "device_read_ops": [],
                    "device_mutations": [],
                    "device_rebooted": False,
                    "errors": errs,
                    "warnings": warnings,
                },
            )

    if not xml_path.is_file():
        _write_fail_report([f"Missing {xml_path}"])
        raise FileNotFoundError(f"Missing {xml_path}")

    existing_sums: dict[str, str] | None = None
    if sums_path.is_file():
        try:
            existing_sums = _parse_sha256sums(sums_path)
            if not existing_sums:
                errors.append("Existing SHA256SUMS.txt is empty")
        except ValueError as exc:
            errors.append(str(exc))
            existing_sums = {}
    elif require_existing_manifest:
        errors.append(f"Missing required backup integrity manifest: {sums_path}")

    table: dict[str, int] = {}
    try:
        table = parse_partition_xml(xml_path)
    except Exception as exc:
        errors.append(f"Failed to parse partition_list.xml: {exc}")
    missing_core = sorted(p for p in CORE_PARTITIONS if p not in table)
    if missing_core:
        errors.append(f"Missing core partitions in table: {missing_core}")

    # Zero-byte or virtual/userdata partitions normally omitted by 'r all' (NEVER modifiable boot/system slots)
    optional_excluded = {"userdata", "cache", "blackbox", "splloader_bak"}
    excluded_present_in_table: list[str] = []
    sums_lines: list[str] = []
    actual_sums: dict[str, str] = {}
    checked_bytes = 0
    checked_files = 0
    empty_b_slots: dict[str, bool] = {}

    for part, expected_sz in table.items():
        pulse_heartbeat()
        fpath = backup_dir / part
        if not fpath.is_file():
            if part in optional_excluded or expected_sz == 0:
                if part in optional_excluded:
                    excluded_present_in_table.append(part)
                warnings.append(f"Excluded/optional partition not dumped: {part}")
            elif require_complete_table:
                errors.append(f"Missing dumped partition: {part} (expected {expected_sz} B)")
            continue
        actual_sz = fpath.stat().st_size
        if part in CHSIZE_OR_TRIM_PARTITIONS:
            if actual_sz == 0 or (expected_sz > 0 and actual_sz > expected_sz):
                errors.append(f"{part} size {actual_sz} outside (0, {expected_sz}]")
            elif expected_sz > 0 and actual_sz < expected_sz:
                warnings.append(f"{part} trimmed to signed/NV payload {actual_sz} B (< {expected_sz} B)")
        elif actual_sz != expected_sz and expected_sz > 0:
            errors.append(f"{part} byte count {actual_sz} != table {expected_sz}")
        digest = sha256_file(fpath)
        actual_sums[part] = digest
        sums_lines.append(f"{digest}  {part}")
        checked_bytes += actual_sz
        checked_files += 1
        if part in ("boot_b", "vendor_boot_b", "init_boot_b"):
            with fpath.open("rb") as fh:
                head = fh.read(65536)
            empty_b_slots[part] = not any(head)

    spl_path = backup_dir / "splloader"
    if "splloader" not in table:
        if spl_path.is_file() and spl_path.stat().st_size > 0:
            spl_digest = sha256_file(spl_path)
            actual_sums["splloader"] = spl_digest
            sums_lines.append(f"{spl_digest}  splloader")
            checked_bytes += spl_path.stat().st_size
            checked_files += 1
        elif require_complete_table:
            errors.append("Missing dumped splloader (eMMC boot0)")

    spl_bak_path = backup_dir / "splloader_bak"
    spl_bak_present = spl_bak_path.is_file() and spl_bak_path.stat().st_size > 0
    if spl_bak_present and "splloader_bak" not in actual_sums:
        spl_bak_digest = sha256_file(spl_bak_path)
        actual_sums["splloader_bak"] = spl_bak_digest
        sums_lines.append(f"{spl_bak_digest}  splloader_bak")
        checked_bytes += spl_bak_path.stat().st_size
        checked_files += 1
    elif not spl_bak_present:
        warnings.append(
            "splloader_bak (eMMC boot1) not captured by 'r all'; bare-metal SPRD3 recovery is NOT bundled (requires external signed UMS9632 FDL1/FDL2)"
        )

    xml_digest = sha256_file(xml_path)
    fresh_sums_lines = [*sums_lines, f"{xml_digest}  partition_list.xml"]

    if existing_sums is not None:
        root_resolved = backup_dir.resolve()
        for name, exp_digest in existing_sums.items():
            target_f = (backup_dir / name).resolve()
            try:
                target_f.relative_to(root_resolved)
            except ValueError:
                errors.append(f"SHA256SUMS.txt entry escapes backup directory: {name}")
                continue
            if not target_f.is_file():
                errors.append(f"SHA256SUMS.txt entry missing on disk: {name}")
                continue
            got_digest = actual_sums.get(name) or (xml_digest if name == "partition_list.xml" else sha256_file(target_f))
            if got_digest != exp_digest:
                errors.append(
                    f"Backup integrity mismatch on {name}: live={got_digest} != SHA256SUMS.txt={exp_digest}"
                )
        for name in actual_sums:
            if name not in existing_sums:
                errors.append(f"Partition file {name} is missing from existing SHA256SUMS.txt")
        if require_existing_manifest and "partition_list.xml" not in existing_sums:
            errors.append("partition_list.xml is missing from existing SHA256SUMS.txt")

    misc_info = None
    misc_path = backup_dir / "misc"
    if misc_path.is_file():
        try:
            misc_info = parse_boot_control(misc_path.read_bytes())
        except Exception as exc:
            errors.append(f"Invalid misc bootloader_control (BCAB): {exc}")

    missing_restorable = sorted(
        p for p in RESTORABLE_REQUIRED_PARTITIONS if (p in table or p == "splloader") and p not in actual_sums
    )
    if require_complete_table and missing_restorable:
        errors.append(f"Missing required restorable partitions in backup: {missing_restorable}")

    # Only generate SHA256SUMS.txt on first verification of a fresh backup; never overwrite existing manifest.
    if existing_sums is None and not errors and not require_existing_manifest:
        sums_path.write_text("\n".join(fresh_sums_lines) + "\n", encoding="utf-8")
    report = {
        "checks_passed": not errors,
        "backup_dir": str(backup_dir),
        "sha256sums_mode": "verified_existing" if existing_sums is not None else "generated_fresh",
        "checked_files": checked_files,
        "checked_bytes": checked_bytes,
        "verified_partitions": sorted(actual_sums.keys()),
        "backup_coverage": {
            "flashed_targets_and_boot_slots_covered": not missing_restorable and not errors,
            "full_emmc_including_userdata_and_boot1_covered": bool(
                spl_bak_present and not excluded_present_in_table and not missing_restorable and not errors
            ),
            "missing_required_boot_or_target_partitions": missing_restorable,
            "excluded_untouched_partitions": sorted(set(excluded_present_in_table)),
            "splloader_bak_present": spl_bak_present,
            "coverage_scope_note": (
                "SPRD4:AutoD 'r all' covers all flashable boot/BSP/system/identity GPT partitions + splloader; "
                "untouched userdata/cache/blackbox and eMMC boot1 (splloader_bak) are not dumped by 'r all'."
            ),
        },
        "recovery_channel": "SPRD4:AutoD (U-Boot autodloader; requires functional SPL + U-Boot)",
        "bare_metal_sprd3_ready": False,
        "splloader_bak_present": spl_bak_present,
        "misc": misc_info,
        "empty_b_slots": empty_b_slots,
        "network_downloads": [],
        "device_read_ops": [],
        "device_mutations": [],
        "device_rebooted": False,
        "errors": errors,
        "warnings": warnings,
    }
    write_json(backup_dir / "verification_report.json", report)
    if errors:
        raise ValueError(f"Backup verification failed: {errors}")
    return report


def discover_termux_usb_device() -> str:
    """List OTG USB device paths exposed by Termux:API (`termux-usb -l`)."""
    tusb = shutil.which("termux-usb")
    if not tusb:
        raise FileNotFoundError("termux-usb not found. Install Termux:API (`pkg install termux-api`) and Termux:API app.")
    res = subprocess.run([tusb, "-l"], capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        raise RuntimeError(f"termux-usb -l failed ({res.returncode}): {res.stderr or res.stdout}")
    devs = json.loads(res.stdout.strip() or "[]")
    if not devs:
        raise RuntimeError(
            "No USB OTG device returned by `termux-usb -l`. Connect F50 Pro already in 1782:4d00 autodloader mode."
        )
    if len(devs) > 1:
        raise RuntimeError(f"Multiple OTG USB devices found ({devs}); specify one explicitly with --usb-dev")
    return str(devs[0])


def _strip_kick_wait_args(args: list[str]) -> list[str]:
    """Strip --wait <N> and --kickto <N> flags incompatible with Android --usb-fd non-root mode."""
    out: list[str] = []
    i = 0
    while i < len(args):
        if args[i] in ("--wait", "--kickto"):
            i += 2
            continue
        if args[i] == "--kick":
            i += 1
            continue
        out.append(args[i])
        i += 1
    return out


def build_spd_invocation(
    tools_dir: Path,
    spd_args: list[str],
    *,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Construct cross-platform command list for spd_dump (direct, sudo, Android su, or termux-usb --usb-fd)."""
    plat = detect_host_platform()
    mode = spd_mode
    if mode == "auto":
        if plat == "android-arm64":
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                mode = "direct"
            elif shutil.which("su"):
                mode = "su"
            elif shutil.which("termux-usb"):
                mode = "termux-usb"
            else:
                mode = "direct"
        else:
            mode = "direct"

    if mode == "direct":
        spd = resolve_tool("spd_dump", tools_dir, platform_id=plat)
        return [str(spd), *spd_args], {"platform": plat, "mode": "direct", "binary": str(spd)}

    if mode == "sudo":
        if plat == "win64":
            spd = resolve_tool("spd_dump", tools_dir, platform_id=plat)
            return [str(spd), *spd_args], {"platform": plat, "mode": "direct", "binary": str(spd)}
        spd = resolve_tool("spd_dump", tools_dir, platform_id=plat)
        return ["sudo", str(spd), *spd_args], {"platform": plat, "mode": "sudo", "binary": str(spd)}

    if mode == "su":
        spd = resolve_tool("spd_dump", tools_dir, platform_id="android-arm64", prefer_variant="su")
        inner = shlex.join([str(spd), *spd_args])
        return ["su", "-c", inner], {"platform": plat, "mode": "su", "binary": str(spd)}

    if mode == "termux-usb":
        tusb = shutil.which("termux-usb")
        if not tusb:
            raise FileNotFoundError("termux-usb not found in PATH")
        spd = resolve_tool("spd_dump", tools_dir, platform_id="android-arm64", prefer_variant="termux-usb")
        target_dev = usb_dev or discover_termux_usb_device()
        fd_args = _strip_kick_wait_args(spd_args)
        inner_cmd = shlex.join([str(spd), "--usb-fd", *fd_args])
        return [tusb, "-e", inner_cmd, target_dev], {
            "platform": plat,
            "mode": "termux-usb",
            "binary": str(spd),
            "usb_dev": target_dev,
            "requires_pre_autodloader": True,
        }

    raise ValueError(f"Unsupported --spd-mode '{spd_mode}'; choose auto, direct, sudo, su, or termux-usb")


def _explain_libusb_error(line: str, launch_meta: dict[str, Any]) -> str:
    if "LIBUSB_ERROR_ACCESS" in line:
        plat = launch_meta.get("platform", "")
        if plat == "macos":
            return f"{line} (macOS requires root USB permission: re-run with sudo or `--spd-mode sudo`)"
        if plat in ("linux-x64", "linux-arm64"):
            return f"{line} (Linux USB permission denied: install assets/udev/99-unisoc-f50pro.rules or use `--spd-mode sudo`)"
        if plat == "android-arm64":
            return f"{line} (Android USB permission denied: use Root `--spd-mode su`, or enter 1782:4d00 first with `--spd-mode termux-usb`)"
    return line


def _spd_token(val: object) -> str:
    s = str(val)
    if any(ch in s for ch in ('\r', '\n', '"')):
        raise ValueError(f"Unsafe spd_dump token: {s!r}")
    return f'"{s}"'


def _sanitize_operational_log_line(line: str) -> str:
    """Scrub USB serials, MACs, user profile paths, and labeled secrets before writing native tool logs to disk."""
    out = re.sub(
        r"(USB(?:\\{1,2}|/)VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&MI_[0-9A-F]{2})?(?:\\{1,2}|/))[^\s\"',}\]]+",
        r"\1<USB_SERIAL_REDACTED>",
        line,
        flags=re.I,
    )
    out = re.sub(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b", "<MAC_REDACTED>", out)
    out = re.sub(r"([A-Za-z]:[/\\]+Users[/\\]+)[^/\\\s\"']+", r"\1<USER>", out, flags=re.I)
    out = re.sub(r"(/(?:Users|home)/)[^/\s\"']+", r"\1<USER>", out)
    out = re.sub(r"(--(?:webui-password|wifi-password|root-password)\s+)\S+", r"\1<REDACTED>", out)
    return out


def _drain_stream_to_queue(
    stream: Any,
    out_queue: queue.Queue[str | None],
    log_handle: Any,
    *,
    banner: str | None = None,
) -> None:
    if banner:
        log_handle.write(banner)
        log_handle.flush()
    for line in stream:
        log_handle.write(_sanitize_operational_log_line(line))
        log_handle.flush()
        out_queue.put(line)
    out_queue.put(None)


def _drain_path_to_queue(
    stream: Any,
    out_queue: queue.Queue[str | None],
    log_path: Path,
    *,
    mode: str = "w",
    banner: str | None = None,
) -> None:
    with log_path.open(mode, encoding="utf-8") as lf:
        _drain_stream_to_queue(stream, out_queue, lf, banner=banner)


# FDL2 drops the link ~15-20 s after the last host command (pass8 2026-12-05); ping at >= 4 s idle.
KEEPALIVE_MIN_INTERVAL_SEC = 4.0
KEEPALIVE_PROBE_PART = "misc"
KEEPALIVE_PROBE_BYTES = 4096
KEEPALIVE_PROBE_FNAME = "_keepalive_ping.bin"


class SpdSession:
    """Interactive SPRD4:AutoD (FDL2>) session shared across single-session backup and flash."""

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
        popen_factory: Callable[..., Any] | None = None,
        webui_host: str = "auto",
        model_checked_before: bool = False,
    ):
        if model_checked_before:
            refuse_unsupported_model_before_spd_dump(webui_host, checked_before=True)
        else:
            refuse_unsupported_model_before_spd_dump(webui_host)
        self.work_dir = work_dir
        self.work_dir.mkdir(parents=True, exist_ok=True)
        run_cwd = cwd or self.work_dir
        run_cwd.mkdir(parents=True, exist_ok=True)
        self.lines: queue.Queue[str | None] = queue.Queue()
        spd_args = [
            "--wait",
            str(wait_sec),
            "--kickto",
            "2",
            "--verbose",
            "1",
            "g_w_force",
            "0",
            "path",
            str(self.work_dir),
        ]
        if spd_mode in ("auto", "direct"):
            plat = detect_host_platform()
            if plat == "android-arm64" and (not hasattr(os, "geteuid") or os.geteuid() != 0):
                cmd, self.launch_meta = build_spd_invocation(tools_dir, spd_args, spd_mode=spd_mode, usb_dev=usb_dev)
            else:
                cmd = [str(spd_dump), *spd_args]
                self.launch_meta = {"platform": plat, "mode": "direct", "binary": str(spd_dump)}
        else:
            cmd, self.launch_meta = build_spd_invocation(tools_dir, spd_args, spd_mode=spd_mode, usb_dev=usb_dev)

        spawn = popen_factory or subprocess.Popen
        self.proc = spawn(
            cmd,
            cwd=run_cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            **win_no_window_kwargs(),
        )
        actual_log = log_path or (self.work_dir / log_name)
        actual_log.parent.mkdir(parents=True, exist_ok=True)
        self.log = actual_log.open(log_mode, encoding="utf-8")
        self.tail: list[str] = []
        self.handshake_seen = False
        self._reset_written = False
        self._closed = False
        self._keepalive_active = False
        self._last_usb_cmd_ts: float | None = None
        self.keepalive_pings = 0
        self.on_reset_written: Callable[[], None] | None = None
        self._reader_thread = threading.Thread(target=self._reader, daemon=True)
        self._reader_thread.start()

    def _reader(self) -> None:
        assert self.proc.stdout
        _drain_stream_to_queue(self.proc.stdout, self.lines, self.log)

    def expect_any(self, markers: tuple[str, ...], timeout: int = 240) -> tuple[str, list[str]]:
        deadline = time.monotonic() + timeout
        buf: list[str] = []
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=min(1.0, max(0.05, deadline - time.monotonic())))
            except queue.Empty:
                continue
            if line is None:
                raise RuntimeError(f"spd_dump exited early; tail={buf[-8:]}")
            stripped = line.strip()
            buf.append(stripped)
            self.tail = (self.tail + [stripped])[-25:]
            if any(m in line for m in ("BSL_REP_VER:", "save dir is", "Read Part Done")):
                self.handshake_seen = True
            if FATAL_SPD_RE.search(line) and "Waiting" not in line:
                meta = getattr(self, "launch_meta", {})
                raise RuntimeError(f"Fatal spd_dump output: {_explain_libusb_error(stripped, meta)}")
            for m in markers:
                if m in line:
                    self._last_usb_cmd_ts = time.monotonic()
                    return m, buf
        raise TimeoutError(f"Timed out waiting for {markers}; tail={buf[-8:]}")

    def wait_for_handshake(
        self,
        *,
        webui_password: str | None = None,
        webui_host: str = "auto",
        openwrt_host: str = "192.168.77.1",
        auth_context: AuthContext | None = None,
        adb_serial: str | None = None,
        tools_dir: Path = DEFAULT_TOOLS_DIR,
        reboot_already_triggered: bool = False,
        webui_timeout_sec: float = 90.0,
        handshake_timeout: int = 120,
        webui_trigger_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> dict[str, Any] | None:
        """Wait for SPRD4 FDL2 prompt while triggering online reboot cleanly when at boot_diag."""
        boot_diag_seen = False
        autod_seen = False
        reboot_info: dict[str, Any] | None = {"method": "already_triggered"} if reboot_already_triggered else None
        self.reboot_info: dict[str, Any] | None = None
        reboot_deadline: float | None = None
        last_probe_ts: float | None = None
        deadline = time.monotonic() + max(handshake_timeout, int(webui_timeout_sec) + 45)
        buf: list[str] = []

        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=0.5)
            except queue.Empty:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"spd_dump exited early; tail={buf[-8:]}")
                now = time.monotonic()
                if (
                    boot_diag_seen
                    and not autod_seen
                    and not self.handshake_seen
                    and reboot_info is None
                    and reboot_deadline is not None
                    and now <= reboot_deadline
                    and (last_probe_ts is None or now - last_probe_ts >= 1.5)
                ):
                    last_probe_ts = now
                    reboot_info = trigger_online_reboot_once(
                        webui_password=webui_password,
                        webui_host=webui_host,
                        openwrt_host=openwrt_host,
                        auth_context=auth_context,
                        adb_serial=adb_serial,
                        tools_dir=tools_dir,
                        webui_trigger_fn=webui_trigger_fn,
                        timeout_budget=max(0.5, min(reboot_deadline - now, deadline - now)),
                    )
                    if reboot_info is not None:
                        self.reboot_info = reboot_info
                continue

            if line is None:
                raise RuntimeError(f"spd_dump exited early; tail={buf[-8:]}")
            stripped = line.strip()
            buf.append(stripped)
            self.tail = (self.tail + [stripped])[-25:]
            if "Waiting for boot_diag" in line:
                boot_diag_seen = True
                if reboot_deadline is None:
                    reboot_deadline = time.monotonic() + max(0.0, webui_timeout_sec)
            if any(m in line for m in ("Waiting for dl_diag", "Try to convert termux transfered usb port fd.")):
                autod_seen = True
            if any(m in line for m in ("BSL_REP_VER:", "save dir is", "Read Part Done")):
                self.handshake_seen = True
            if FATAL_SPD_RE.search(line) and "Waiting" not in line:
                meta = getattr(self, "launch_meta", {})
                raise RuntimeError(f"Fatal spd_dump output: {_explain_libusb_error(stripped, meta)}")
            if "save dir is" in line:
                self._last_usb_cmd_ts = time.monotonic()
                return reboot_info
        raise TimeoutError(f"Timed out waiting for SPRD4 handshake ('save dir is'); tail={buf[-8:]}")

    def send_line(self, args: list[object]) -> None:
        assert self.proc.stdin
        self.proc.stdin.write(" ".join(_spd_token(a) for a in args) + "\n")
        self.proc.stdin.flush()
        self._last_usb_cmd_ts = time.monotonic()

    def keepalive_ping(self, min_interval_sec: float = KEEPALIVE_MIN_INTERVAL_SEC) -> bool:
        """Throttled, read-only FDL2 idle keepalive: a 4 KiB ``read_part misc 0 4096`` (+ 'path' fence) when the
        session has issued no USB command for ``min_interval_sec``. Returns True only when a probe was sent.

        Same thread as the caller (never a background thread), never writes the device, never re-enters itself, and
        is a no-op on a closed session or a dead spd_dump process (the next real command then reports the failure).
        misc is not a BSP image, so spd_dump never chsize-trims it; ``allow_bsp_tail=False`` turns any unexpected
        trim into a loud error instead of a stitched re-read. The temp file is always removed.
        """
        if getattr(self, "_keepalive_active", False) or getattr(self, "_closed", False):
            return False
        proc = getattr(self, "proc", None)
        if proc is None or proc.poll() is not None:
            return False
        last = getattr(self, "_last_usb_cmd_ts", None)
        if last is not None and time.monotonic() - last < min_interval_sec:
            return False
        self._keepalive_active = True
        try:
            self._read_part_into(
                KEEPALIVE_PROBE_PART,
                0,
                KEEPALIVE_PROBE_BYTES,
                KEEPALIVE_PROBE_FNAME,
                timeout=30,
                allow_bsp_tail=False,
            )
        finally:
            self.safe_unlink(KEEPALIVE_PROBE_FNAME)
            self._keepalive_active = False
            self._last_usb_cmd_ts = time.monotonic()
        self.keepalive_pings = getattr(self, "keepalive_pings", 0) + 1
        return True

    def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
        self.send_line(args)
        hit, _ = self.expect_any((ok, *errs), timeout=timeout)
        if hit != ok:
            raise RuntimeError(f"Command {args[0]} hit error marker: {hit}")
        return hit

    def switch_dir(self, new_dir: Path) -> None:
        new_dir.mkdir(parents=True, exist_ok=True)
        self.cmd(["path", str(new_dir)], "save dir is", timeout=30)
        self.work_dir = new_dir

    def _run_read_part_cmd(self, part: str, offset: int, size: int, fname: str, *, timeout: int) -> int | None:
        """Run one fenced ``read_part`` and return the ``chsize bsp image`` length spd_dump trimmed ``fname`` to (if any)."""
        args: list[object] = ["read_part", part, str(offset), size, fname]
        ok = f"Read Part Done: {part}+"
        seen: list[str] = []
        if part == "userdata":
            # Upstream spd_dump v251 ignores skip_confirm 1 on userdata reads and blocks on check_confirm("read userdata"),
            # whose prompt has no trailing newline and which reads a raw 'y' char via scanf("%c") (never quoted '"y"').
            self.send_line(args)
            assert self.proc.stdin is not None
            self.proc.stdin.write("y\n")
            self.proc.stdin.flush()
            self.expect_any((ok,), timeout=timeout)
        else:
            self.cmd(args, ok, timeout=timeout)
        # chsize_bsp_image() runs after READ_END's ACK, so its line lands in one of these two buffers.
        seen += self.expect_any(("recv: type = 0x80",), timeout=30)[1]
        # Fence every read with 'path': spd_dump only answers it after the post-0x80 chsize_bsp_image() rewrite
        # (fopen "wb" + trimmed write) has closed fname, so Python never reads or unlinks a half-rewritten file.
        self.send_line(["path", str(self.work_dir)])
        seen += self.expect_any(("save dir is",), timeout=30)[1]
        chsize_len: int | None = None
        for ln in seen:
            m = _CHSIZE_BSP_RE.search(ln)
            if m:
                chsize_len = int(m.group(1), 16)
        return chsize_len

    def _wait_file_size(self, p: Path, want: int, what: str) -> None:
        deadline = time.monotonic() + 10.0
        while True:
            try:
                if p.stat().st_size == want:
                    return
            except (FileNotFoundError, PermissionError):
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"Readback incomplete for {what} (expected {want} B)")
            time.sleep(0.05)

    def _read_part_into(self, part: str, offset: int, size: int, fname: str, *, timeout: int, allow_bsp_tail: bool = True) -> Path:
        """Read exactly ``size`` bytes at ``offset`` into ``work_dir/fname``, undoing spd_dump's BSP chsize trim.

        spd_dump v251 truncates sml/trustos/uboot/teecfg reads to the signed-image length it parses from the
        header (``chsize bsp image: 0x...``). The bytes past that length are re-read from a page-aligned offset
        strictly below the trim point, the overlapping bytes are cross-checked, and the remainder is appended.
        """
        if size <= 0 or offset < 0:
            raise ValueError(f"Invalid read_part range for {part}: offset={offset} size={size}")
        p = self.work_dir / fname
        self.safe_unlink(fname)
        chsize_len = self._run_read_part_cmd(part, offset, size, fname, timeout=timeout)
        trimmed = chsize_len if (chsize_len is not None and chsize_len < size) else None
        self._wait_file_size(p, size if trimmed is None else trimmed, f"{part} (+{offset})")
        if trimmed is None:
            return p
        if not allow_bsp_tail:
            raise RuntimeError(f"spd_dump trimmed the {part} tail read at +{offset} to {trimmed} B (expected {size} B)")
        rel = bsp_tail_reread_offset(trimmed)
        tail_fname = f".{fname}.tail"
        try:
            tail_p = self._read_part_into(
                part, offset + rel, size - rel, tail_fname, timeout=timeout, allow_bsp_tail=False
            )
            overlap = trimmed - rel
            with p.open("r+b") as head_fh, tail_p.open("rb") as tail_fh:
                head_fh.seek(rel)
                if head_fh.read(overlap) != tail_fh.read(overlap):
                    raise RuntimeError(f"BSP tail readback overlap mismatch on {part} at +0x{offset + rel:x}")
                head_fh.seek(trimmed)
                shutil.copyfileobj(tail_fh, head_fh, 1 << 20)
        finally:
            self.safe_unlink(tail_fname)
        self._wait_file_size(p, size, f"{part} (+{offset}, BSP tail restored)")
        return p

    def read_part(self, part: str, size: int, fname: str) -> bytes:
        p = self._read_part_into(part, 0, size, fname, timeout=300)
        deadline = time.monotonic() + 10.0
        while True:
            try:
                data = p.read_bytes()
                break
            except PermissionError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)
        if len(data) != size:
            raise RuntimeError(f"Readback incomplete for {part} ({len(data)} B != {size} B)")
        return data

    def read_part_to_file(
        self,
        part: str,
        size: int,
        dest_path: Path,
        offset: int = 0,
        timeout: int = 900,
    ) -> Path:
        """Read ``size`` bytes at ``offset`` of a partition straight to ``dest_path`` (never buffered in Python RAM)."""
        if size <= 0 or offset < 0:
            raise ValueError(f"Invalid read_part_to_file range for {part}: offset={offset} size={size}")
        fname = f".{part}_{offset}_{size}.rtf.bin"
        p = self._read_part_into(part, offset, size, fname, timeout=timeout)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.unlink(missing_ok=True)
        try:
            os.replace(p, dest_path)
        except OSError:
            shutil.move(str(p), str(dest_path))
        return dest_path

    def safe_unlink(self, fname: str) -> None:
        unlink_retrying(self.work_dir / fname)

    def table(self, fname: str) -> list[tuple[str, int]]:
        p = self.work_dir / fname
        self.safe_unlink(fname)
        self.cmd(["partition_list", str(p)], "userdata", timeout=60)
        deadline = time.monotonic() + 5.0
        last_exc: Exception | None = None
        while True:
            try:
                return list(parse_partition_xml(p).items())
            except (FileNotFoundError, PermissionError, ET.ParseError) as exc:
                last_exc = exc
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Failed to read partition table {p}: {last_exc}") from last_exc
                time.sleep(0.05)

    def close(self, reboot: bool = True) -> None:
        self._reset_written = False
        self._closed = True
        try:
            if self.proc.poll() is None:
                if reboot and self.proc.stdin:
                    try:
                        self.proc.stdin.write('"reset"\n')
                        self.proc.stdin.flush()
                        self._reset_written = True
                        cb = getattr(self, "on_reset_written", None)
                        if callable(cb):
                            try:
                                cb()
                            except Exception:
                                pass
                    except OSError:
                        pass
                    try:
                        self.proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        self.proc.terminate()
                else:
                    self.proc.terminate()
                if self.proc.poll() is None:
                    try:
                        self.proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        kill_fn = getattr(self.proc, "kill", None)
                        if callable(kill_fn):
                            kill_fn()
                            self.proc.wait(timeout=5)
                        else:
                            raise
        finally:
            reader = getattr(self, "_reader_thread", None)
            if reader is not None and reader.is_alive():
                reader.join(timeout=2.0)
            if not self.log.closed:
                self.log.close()


def open_sprd4_session(
    spd_dump: Path,
    work_dir: Path,
    *,
    wait_sec: int = 120,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    webui_timeout_sec: float = 90.0,
    cwd: Path | None = None,
    log_name: str = "spd_dump_session.log",
    log_path: Path | None = None,
    session_cls: type[SpdSession] = SpdSession,
    webui_trigger_fn: Callable[..., dict[str, Any]] | None = None,
) -> tuple[SpdSession, dict[str, Any] | None]:
    """Connect interactive SPRD4 FDL2 session with multi-transport reboot and pre-handshake race retries."""
    reboot_info: dict[str, Any] | None = None
    last_exc: Exception | None = None
    # After a pre-handshake race (Windows libusb "Connection failed" missing the ~1.5s SPRD4:AutoD window) the unit
    # boots back into its OS; allow attempt >= 2 to re-trigger an online reboot (only fires once boot_diag is
    # waiting with no port and the device answers again over WebUI/SSH/ADB) instead of idling into "find port failed".
    retrigger_after_race = False
    for attempt in range(1, 5):
        cand = session_cls(
            spd_dump,
            work_dir,
            wait_sec=wait_sec,
            tools_dir=tools_dir,
            spd_mode=spd_mode,
            usb_dev=usb_dev,
            cwd=cwd,
            log_name=log_name,
            log_path=log_path,
            log_mode="w" if attempt == 1 else "a",
            webui_host=webui_host,
            model_checked_before=attempt > 1,
        )
        try:
            rb = cand.wait_for_handshake(
                webui_password=webui_password,
                webui_host=webui_host,
                openwrt_host=openwrt_host,
                auth_context=auth_context,
                adb_serial=adb_serial,
                tools_dir=tools_dir,
                reboot_already_triggered=reboot_info is not None and not retrigger_after_race,
                webui_timeout_sec=webui_timeout_sec,
                handshake_timeout=wait_sec + 30,
                webui_trigger_fn=webui_trigger_fn,
            )
            if reboot_info is None and rb is not None:
                reboot_info = rb
            return cand, reboot_info
        except WebUIAuthError:
            cand.close(reboot=False)
            raise
        except Exception as exc:
            last_exc = exc
            cand_rb = getattr(cand, "reboot_info", None)
            if reboot_info is None and cand_rb is not None:
                reboot_info = cand_rb
            pre_race = (not cand.handshake_seen) and any(
                tok in "\n".join(cand.tail) or tok in str(exc)
                for tok in ("Connection failed", "libusb_open_device failed", "LIBUSB_ERROR_NO_DEVICE")
            )
            cand.close(reboot=False)
            if pre_race and attempt < 4:
                retrigger_after_race = True
                time.sleep(0.4)
                continue
            raise
    raise RuntimeError(f"Failed to connect to F50 Pro SPRD4/BROM port: {last_exc}")


def run_brom_backup_session(
    output_dir: Path,
    flash_run_dir: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    wait_sec: int = 120,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    authorize_device_reboot: bool = False,
) -> tuple[dict[str, Any], SpdSession]:
    """Capture verified full BROM backup and leave SPRD4 FDL2 session open (zero mid-flow reset)."""
    if not authorize_device_reboot:
        raise PermissionError(
            "Live BROM backup enters SPRD4:AutoD (optional WebUI/SSH/ADB reboot) and reads full flash; "
            "pass authorize_device_reboot=True / --authorize-device-reboot."
        )
    _ensure_clean_backup_dir(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    flash_run_dir.mkdir(parents=True, exist_ok=True)
    prefer_var = "termux-usb" if spd_mode == "termux-usb" else ("su" if spd_mode == "su" else None)
    spd_dump = resolve_tool("spd_dump", tools_dir, prefer_variant=prefer_var)

    sess, reboot_info = open_sprd4_session(
        spd_dump,
        output_dir,
        wait_sec=wait_sec,
        tools_dir=tools_dir,
        spd_mode=spd_mode,
        usb_dev=usb_dev,
        webui_password=webui_password,
        webui_host=webui_host,
        openwrt_host=openwrt_host,
        auth_context=auth_context,
        adb_serial=adb_serial,
        cwd=output_dir,
        log_name="spd_dump_session.log",
        log_path=flash_run_dir / "spd_dump_session.log",
    )
    try:
        sess.send_line(["skip_confirm", "1"])
        sess.send_line(["partition_list", str(output_dir / "partition_list.xml")])
        sess.cmd(["path", str(output_dir)], "save dir is", timeout=60)
        # Send 'r all' followed by switching path to flash_run_dir; 'save dir is' confirms r all flushed & closed.
        sess.send_line(["r", "all"])
        sess.cmd(["path", str(flash_run_dir)], "save dir is", timeout=wait_sec + 900)
        sess.work_dir = flash_run_dir
        # The session is held for the follow-up flash: keep FDL2 alive through the multi-GiB hashing.
        rep = verify_backup_dir(output_dir, require_complete_table=True, heartbeat_fn=session_heartbeat(sess))
        rep["spd_launch"] = sess.launch_meta
        rep["device_rebooted"] = reboot_info is not None
        rep["reboot_trigger"] = reboot_info
        rep["device_read_ops"] = ["brom_r_all"]
        rep["device_mutations"] = [
            *([reboot_info["method"]] if reboot_info and reboot_info.get("method") else []),
            "enter_sprd4_autod",
        ]
        rep["network_downloads"] = []
        return rep, sess
    except Exception as exc:
        err_txt = str(exc)
        transport_lost = bool(
            FATAL_SPD_RE.search(err_txt)
            or isinstance(exc, TimeoutError)
            or "exited early" in err_txt.lower()
        )
        try:
            sess.close(reboot=not transport_lost)
        except Exception:
            pass
        raise


def run_brom_backup(
    output_dir: Path,
    *,
    tools_dir: Path = DEFAULT_TOOLS_DIR,
    wait_sec: int = 120,
    webui_password: str | None = None,
    webui_host: str = "auto",
    openwrt_host: str = "192.168.77.1",
    auth_context: AuthContext | None = None,
    adb_serial: str | None = None,
    spd_mode: str = "auto",
    usb_dev: str | None = None,
    authorize_device_reboot: bool = False,
) -> dict[str, Any]:
    """Execute read-only SPRD4:AutoD dump ('r all reset') and verify every partition."""
    if not authorize_device_reboot:
        raise PermissionError(
            "Live BROM backup enters SPRD4:AutoD (optional WebUI REBOOT_DEVICE) and issues 'reset'; "
            "pass authorize_device_reboot=True / --authorize-device-reboot (or --verify-only for offline check)."
        )
    refuse_unsupported_model_before_spd_dump(webui_host)
    _ensure_clean_backup_dir(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "spd_dump_backup.log"

    spd_args = [
        "--wait",
        str(wait_sec),
        "--kickto",
        "2",
        "--verbose",
        "1",
        "path",
        str(output_dir),
        "partition_list",
        str(output_dir / "partition_list.xml"),
        "r",
        "all",
        "reset",
    ]
    cmd, launch_meta = build_spd_invocation(tools_dir, spd_args, spd_mode=spd_mode, usb_dev=usb_dev)

    tail: list[str] = []
    rc = -1
    reboot_info: dict[str, Any] | None = None
    for attempt in range(1, 5):
        if attempt > 1:
            refuse_unsupported_model_before_spd_dump(webui_host, checked_before=True)
        proc = subprocess.Popen(
            cmd,
            cwd=output_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            **win_no_window_kwargs(),
        )

        lines: queue.Queue[str | None] = queue.Queue()
        banner = f"\n--- pre-handshake retry attempt {attempt} ---\n" if attempt > 1 else None
        reader_thread = threading.Thread(
            target=_drain_path_to_queue,
            args=(proc.stdout, lines, log_path),
            kwargs={"mode": "w" if attempt == 1 else "a", "banner": banner},
            daemon=True,
        )
        reader_thread.start()
        boot_diag_seen = False
        autod_seen = False
        handshake_seen = False
        reboot_deadline: float | None = None
        last_probe_ts: float | None = None
        deadline = time.monotonic() + wait_sec + 900
        tail = []
        try:
            while time.monotonic() < deadline:
                try:
                    item = lines.get(timeout=0.5)
                except queue.Empty:
                    if proc.poll() is not None:
                        break
                    now = time.monotonic()
                    if (
                        boot_diag_seen
                        and not autod_seen
                        and not handshake_seen
                        and reboot_info is None
                        and reboot_deadline is not None
                        and now <= reboot_deadline
                        and (last_probe_ts is None or now - last_probe_ts >= 1.5)
                    ):
                        last_probe_ts = now
                        reboot_info = trigger_online_reboot_once(
                            webui_password=webui_password,
                            webui_host=webui_host,
                            openwrt_host=openwrt_host,
                            auth_context=auth_context,
                            adb_serial=adb_serial,
                            tools_dir=tools_dir,
                            webui_trigger_fn=trigger_zte_webui_reboot,
                        )
                    continue
                if item is None:
                    break
                tail.append(item.strip())
                if len(tail) > 25:
                    tail.pop(0)
                if "Waiting for dl_diag" in item:
                    autod_seen = True
                if any(m in item for m in ("BSL_REP_VER:", "save dir is", "Read Part Done")):
                    handshake_seen = True
                if not boot_diag_seen and "Waiting for boot_diag" in item:
                    boot_diag_seen = True
                    if reboot_deadline is None:
                        reboot_deadline = time.monotonic() + 90.0
                if FATAL_SPD_RE.search(item) and "Waiting" not in item:
                    reason = _explain_libusb_error(item.strip(), launch_meta)
                    if "find port failed" in item:
                        reason += f" ({_describe_reboot_attempt(reboot_info, webui_host=webui_host)})"
                    raise RuntimeError(f"spd_dump fatal error: {reason}")
            else:
                if proc.poll() is None:
                    raise TimeoutError(f"spd_dump backup timed out after {wait_sec + 900}s; tail={tail[-10:]}")

            rc = proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    kill_fn = getattr(proc, "kill", None)
                    if callable(kill_fn):
                        kill_fn()
                        proc.wait(timeout=5)
            reader_thread.join(timeout=2)
        if rc == 0:
            break
        pre_race = (not handshake_seen) and any(
            tok in "\n".join(tail) for tok in ("Connection failed", "libusb_open_device failed")
        )
        if pre_race and attempt < 4:
            time.sleep(0.15)
            continue
        break

    if rc != 0:
        raise RuntimeError(f"spd_dump backup failed rc={rc} mode={launch_meta['mode']}; tail={tail[-10:]}")
    rep = verify_backup_dir(output_dir, require_complete_table=True)
    rep["spd_launch"] = launch_meta
    rep["device_rebooted"] = True
    rep["reboot_trigger"] = reboot_info
    rep["device_read_ops"] = ["brom_r_all"]
    rep["device_mutations"] = [
        *([reboot_info["method"]] if reboot_info and reboot_info.get("method") else (["webui_reboot_device"] if webui_password else [])),
        "enter_sprd4_autod",
        "spd_reset_device",
    ]
    rep["network_downloads"] = []
    return rep


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--authorize-device-reboot", action="store_true", help="Explicitly authorize entering SPRD4:AutoD and rebooting the device for full BROM dump")
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    parser.add_argument("--wait-sec", type=int, default=120)
    parser.add_argument("--webui-password", help="Stock WebUI password for automatic REBOOT_DEVICE trigger")
    parser.add_argument("--webui-host", default="auto", help="Stock WebUI URL or 'auto' (auto-detects VID_19D2 gateway IP)")
    parser.add_argument("--openwrt-host", default="192.168.77.1")
    parser.add_argument("--adb-serial")
    parser.add_argument("--spd-mode", default="auto", choices=["auto", "direct", "sudo", "su", "termux-usb"])
    parser.add_argument("--usb-dev", help="Explicit Termux OTG /dev/bus/usb/XXX/YYY path for --spd-mode termux-usb")
    args = parser.parse_args()

    out_dir = args.output_dir if args.output_dir.is_absolute() else (REPO_ROOT / args.output_dir)
    if args.verify_only:
        res = verify_backup_dir(out_dir, require_complete_table=True, require_existing_manifest=True)
    else:
        res = run_brom_backup(
            out_dir,
            tools_dir=args.tools_dir,
            wait_sec=args.wait_sec,
            webui_password=args.webui_password,
            webui_host=args.webui_host,
            openwrt_host=args.openwrt_host,
            adb_serial=args.adb_serial,
            spd_mode=args.spd_mode,
            usb_dev=args.usb_dev,
            authorize_device_reboot=args.authorize_device_reboot,
        )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
