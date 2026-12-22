"""Public-safe failure reports and prefilled GitHub issue links (the user always reviews and submits by hand)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import re
import urllib.parse
from pathlib import Path
from typing import Any

from gui import diagnostics as _diag
from gui.github_updater import GITHUB_REPO, _http_get_bytes

ISSUES_URL = f"https://github.com/{GITHUB_REPO}/issues"
ISSUES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/issues?state=all&sort=updated&per_page=100"

# GitHub answers 414 beyond ~8 KB. Signed-out users are redirected to a login URL that percent-encodes ours a second
# time, so the limit applies to that longer form.
MAX_LOGIN_URL_CHARS = 6000
MAX_MESSAGE_CHARS = 600
MAX_MESSAGE_LINES = 12

_FINGERPRINT_RE = re.compile(r"\bF-[0-9a-f]{8}\b")
_ERROR_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,59}$")
_CHECK_NAME_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_KIT_VERSION_RE = re.compile(r"^(?:v\d+\.\d+\.\d+|bundled|local)$")

# Too common to suggest that two reports share a cause just because they share a file.
_GENERIC_ERROR_TYPES = frozenset({"RuntimeError", "ValueError", "OSError", "SystemExit", "Exception", "FileNotFoundError", "KeyError"})

_KEPT_URL_HOSTS = frozenset({"github.com", "api.github.com", "ghfast.top", "gh-proxy.com"})
_WINDOWS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+[^\r\n\"'<>|:*?]*")
_UNC_PATH_RE = re.compile(r"(?<![\\\w:])\\\\[^\s\\\"'<>|:*?]+\\[^\r\n\"'<>|:*?]*")
_UNIX_PATH_RE = re.compile(r"(?<![\w.<>/])/(?:Users|home|Volumes|media|private|run/media|mnt/[a-z])/[^\r\n\"'<>|:*?]*")
# Text copied from the local log: its sanitizer stops at the first space, so the rest of the path is still there.
_HALF_MASKED_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+Users[\\/]+|/(?:Users|home)/)?(?:<LOCAL_PATH_REDACTED>|<USER>)+(?:[^\r\n\"'<>|:*?]*[\\/][^\r\n\"'<>|:*?]*)?"
)
_KEPT_FILE_RE = re.compile(
    r"^(?:[a-z][a-z0-9_]{1,30}_[ab]|misc|super|splloader|fulldumpdb|[A-Za-z0-9_-]{1,40}\.(?:py|json|xml|exe))(?=\s|[,;)\]}.]|$)"
)


def _mask_path(match: re.Match[str]) -> str:
    """Drop a whole path (folder names may contain spaces), keeping only a recognised partition or tool file name."""
    leaf = re.split(r"[\\/]+", match.group(0))[-1]
    kept = _KEPT_FILE_RE.match(leaf)
    return f"<PATH>/{kept.group(0)}" if kept else "<PATH>"


def _mask_url_host(match: re.Match[str]) -> str:
    host = match.group(2).lower()
    try:
        keep = ipaddress.ip_address(host).is_private
    except ValueError:
        keep = host in _KEPT_URL_HOSTS
    return match.group(0) if keep else f"{match.group(1)}<HOST>"


def _mask_ipv4(match: re.Match[str]) -> str:
    try:
        return match.group(0) if ipaddress.ip_address(match.group(0)).is_private else "<IP>"
    except ValueError:
        return match.group(0)


def sanitize_public_text(
    text: str,
    *,
    secrets: list[str] | None = None,
    redact_paths: list[str | Path] | None = None,
) -> str:
    """Scrub free-form error text for a public issue: stricter than the local log sanitizer, and idempotent."""
    out = str(text or "")
    for sec in sorted({s for s in secrets or [] if s and len(s) >= 2}, key=len, reverse=True):
        out = out.replace(sec, "<REDACTED>")
    # Before the shared sanitizer, which stops at the first space inside a path.
    for pat in (_HALF_MASKED_PATH_RE, _WINDOWS_PATH_RE, _UNC_PATH_RE, _UNIX_PATH_RE):
        out = pat.sub(_mask_path, out)
    out = _diag.sanitize_diagnostic_text(out, secrets=secrets, extra_redact_paths=redact_paths)

    for var in ("USERNAME", "USER", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN"):
        name = os.environ.get(var, "").strip()
        if len(name) >= 3:
            out = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", "<NAME>", out, flags=re.I)
    out = re.sub(r"(https?://)([^/\s:\"'<>]+)", _mask_url_host, out, flags=re.I)
    out = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "<EMAIL>", out)
    out = re.sub(r"\b(SSID)(\s*[:=]?\s*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|(?!<)[^\s,;:=]+)", r"\1\2<REDACTED>", out, flags=re.I)
    out = re.sub(
        r"((?<![A-Za-z0-9])(?:serial(?:\s?(?:number|no))?|sn)(?![A-Za-z0-9])|序列号)(['\"]?\s*[:=#：]?\s*['\"]?)(?=[A-Za-z0-9._:-]*\d)[A-Za-z0-9._:-]{5,}",
        r"\1\2<SERIAL>",
        out,
        flags=re.I,
    )
    # adb prints the serial number as `device 'X' not found`, and our own messages echo `adb -s X ...`.
    out = re.sub(r"\b(device\s+)(?:'(?!<)[^'\r\n]+'|\"(?!<)[^\"\r\n]+\")", r"\1'<SERIAL>'", out, flags=re.I)
    out = re.sub(r"(?<!\S)(-s\s+)(?![<-])\S+", r"\1<SERIAL>", out)
    out = re.sub(r"(?<![\w:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{0,4}(?![\w:])", "<IP>", out, flags=re.I)
    out = re.sub(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)", _mask_ipv4, out)
    # Serial numbers, phone/SIM numbers, digests and keys: none of them help to locate a bug.
    out = re.sub(r"(?<![A-Za-z0-9])(?:0x)?[0-9a-fA-F]{12,}(?![A-Za-z0-9])", "<ID>", out)
    out = re.sub(r"(?<![A-Za-z0-9])\d{9,}(?![A-Za-z0-9])", "<ID>", out)
    out = re.sub(r"(?<![A-Za-z0-9])(?=(?:[A-Za-z]*\d){5})[A-Za-z0-9]{12,}(?![A-Za-z0-9])", "<ID>", out)
    out = re.sub(r"(?<![A-Za-z0-9+/=_-])(?=[A-Za-z+/=_-]*\d)[A-Za-z0-9+/=_-]{40,}(?![A-Za-z0-9+/=_-])", "<ID>", out)
    return out


def failure_location(exc: BaseException) -> str:
    """Return the innermost kit frames as `file.py:line func`, using file names only (never full paths)."""
    frames: list[str] = []
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        parts = re.split(r"[\\/]+", code.co_filename)
        # A bare name is kit.py started from its own folder, or any standard library module inside the packaged exe.
        is_kit_file = parts[-2] in ("scripts", "gui") if len(parts) > 1 else parts[-1] == "kit.py"
        if is_kit_file and parts[-1].endswith(".py") and code.co_name not in ("<module>", "_dispatch_embedded_script"):
            frames.append(f"{parts[-1]}:{tb.tb_lineno} {code.co_name}")
        tb = tb.tb_next
    return " > ".join(frames[-3:])


def parse_worker_failure(output: str) -> dict[str, str] | None:
    """Return the last `worker_error` envelope printed by a worker process, or None."""
    for line in reversed((output or "").splitlines()):
        line = line.strip()
        if not (line.startswith("{") and '"worker_error"' in line):
            continue
        try:
            env = json.loads(line)
        except ValueError:
            continue
        if isinstance(env, dict) and env.get("worker_error") is True:
            return {k: str(env.get(k) or "") for k in ("error_type", "message", "where")}
    return None


def _json_objects(text: str) -> list[dict[str, Any]]:
    """Every top-level JSON object in mixed worker output, in order."""
    decoder = json.JSONDecoder()
    found: list[dict[str, Any]] = []
    pos = 0
    while True:
        idx = text.find("{", pos)
        if idx < 0:
            return found
        try:
            obj, end = decoder.raw_decode(text, idx)
        except ValueError:
            pos = idx + 1
            continue
        if isinstance(obj, dict):
            found.append(obj)
        pos = end


def failed_check_names(output: str) -> list[str]:
    """List failed check names from the last verification report (names only, never their detail text).

    The worker prints its exit envelope after the report, so the report is not necessarily the last JSON object.
    """
    for obj in reversed(_json_objects(output or "")):
        verdict = obj.get("verify") if isinstance(obj.get("verify"), dict) else obj
        checks = verdict.get("checks")
        if isinstance(checks, dict):
            return [
                k for k, v in checks.items() if _CHECK_NAME_RE.match(str(k)) and isinstance(v, dict) and v.get("status") == "FAIL"
            ][:12]
    return []


def describe_failure(
    *,
    step: str,
    error_type: str,
    message: str,
    where: str = "",
    profile: str = "",
    diagnosis_code: str = "",
    failed_checks: list[str] | None = None,
    secrets: list[str] | None = None,
    redact_paths: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Build the public-safe description of one failure; every free-form value is scrubbed here."""
    clean = sanitize_public_text(message, secrets=secrets, redact_paths=redact_paths).strip().replace("```", "'''")
    lines = [ln.rstrip() for ln in clean.splitlines() if ln.strip()]
    clean = "\n".join(lines[:MAX_MESSAGE_LINES])
    if len(clean) > MAX_MESSAGE_CHARS:
        clean = clean[:MAX_MESSAGE_CHARS].rstrip() + "…"
    # Task titles may end with the name of a patch file the user picked.
    step_name = re.sub(r"(补丁)\s.*$", r"\1", step.strip().rstrip(".…")).removeprefix("正在")
    failure: dict[str, Any] = {
        "step": sanitize_public_text(step_name, secrets=secrets, redact_paths=redact_paths),
        "profile": profile if re.match(r"^[1-3]-[a-z-]{1,30}$", profile or "") else "",
        "error_type": error_type if _ERROR_TYPE_RE.match(error_type or "") else "UnknownError",
        "where": where if re.match(r"^[\w.]+\.py:\d+ [\w<>]+(?: > [\w.]+\.py:\d+ [\w<>]+)*$", where or "") else "",
        "message": clean,
        "diagnosis_code": diagnosis_code if re.match(r"^[A-Z0-9_]{1,60}$", diagnosis_code or "") else "",
        "failed_checks": [c for c in failed_checks or [] if _CHECK_NAME_RE.match(c)],
    }
    failure["fingerprint"] = _fingerprint(failure)
    return failure


def _fingerprint(failure: dict[str, Any]) -> str:
    """Identify the same failure across machines and versions: ignore line numbers, quoted values and numbers."""
    innermost = re.sub(r":\d+ ", " ", failure["where"].split(" > ")[-1])
    template = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"|<[A-Z_]+>(?:/\S+)?|0x[0-9a-fA-F]+|\d+", "*", failure["message"].split("\n")[0])
    key = "|".join([failure["error_type"], innermost, template, ",".join(sorted(failure["failed_checks"]))])
    return "F-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


def collect_host_facts(workspace_dir: Path) -> dict[str, str]:
    """Summarise driver, USB, disk and device state using validated or enumerated values only."""
    usb = _diag.detect_usb_device_state(probe_network=True)
    web = usb.get("webui_info") if isinstance(usb.get("webui_info"), dict) else {}
    model, firmware = str(web.get("model_name") or ""), str(web.get("cr_version") or "")
    codes = [str(i.get("code")) for i in usb.get("issues") or [] if isinstance(i, dict) and i.get("code")]
    drv = _diag.inspect_unisoc_drivers()
    disk = _diag.check_disk_space(workspace_dir)
    yes_no = lambda v: "有" if v else "无"  # noqa: E731
    return {
        "设备": " / ".join(
            [
                (model if _diag.EXPORT_MODEL_RE.match(model) else "其他型号") if model else "未识别到型号",
                (firmware if _diag.EXPORT_FIRMWARE_RE.match(firmware) else "其他固件") if firmware else "未识别到固件",
            ]
        ),
        "USB": " ".join([str(usb.get("state") or "unknown"), *codes]),
        "驱动": f"4D00 {yes_no(drv.get('has_4d00_winusb'))} / 4D03 {yes_no(drv.get('has_4d03_winusb'))} / 冲突 {len(drv.get('conflicting_serial_infs') or [])}",
        "磁盘": f"剩余 {disk.get('free_gb')} GB",
    }


def build_issue_report(failure: dict[str, Any], *, kit_version: str, source: str, host_facts: dict[str, str] | None = None) -> dict[str, str]:
    """Compose the issue title and body from an already scrubbed failure description."""
    version = kit_version if _KIT_VERSION_RE.match(kit_version or "") else "未知版本"
    file_name = failure["where"].split(" > ")[-1].split(":")[0]
    step = failure["step"]
    title = f"[自动报告] {step}{' ' if step[-1:].isascii() else ''}失败：{failure['error_type']}{f' @ {file_name}' if file_name else ''} ({version}) {failure['fingerprint']}"
    facts = {
        "步骤": failure["step"],
        "方案": failure["profile"],
        "版本": f"{version} {source}",
        "系统": f"{platform.system()} {platform.release()} ({platform.version()[:40]}) {platform.machine()} / Python {platform.python_version()}",
        "报错类型": failure["error_type"],
        "出错位置": failure["where"],
        "诊断代号": failure["diagnosis_code"],
        "未通过项": ", ".join(failure["failed_checks"]),
        **(host_facts or {}),
        "问题编号": failure["fingerprint"],
    }
    body = (
        "**补充说明**（选填：当时在做什么、试过什么）：\n\n\n"
        "**报错内容**\n```text\n" + (failure["message"] or "（没有具体报错文字）") + "\n```\n"
        "**环境信息**\n```text\n" + "\n".join(f"{k}：{v}" for k, v in facts.items() if v) + "\n```\n"
    )
    return {"title": title, "body": body, "fingerprint": failure["fingerprint"]}


def build_issue_url(title: str, body: str) -> str | None:
    """Return a prefilled new-issue URL, or None when it is too long to survive GitHub's login redirect."""
    # Only title/body: GitHub answers 404 when a user without write access passes `labels` or `assignees`.
    url = f"{ISSUES_URL}/new?" + urllib.parse.urlencode({"title": title, "body": body}, quote_via=urllib.parse.quote)
    return url if len(urllib.parse.quote(url, safe="")) <= MAX_LOGIN_URL_CHARS else None


def fetch_recent_issues(*, timeout: float = 8.0) -> list[dict[str, Any]]:
    """Read the most recently updated public issues directly from GitHub, without signing in."""
    raw = _http_get_bytes(ISSUES_API_URL, timeout=timeout, accept="application/vnd.github+json", max_bytes=8 * 1024 * 1024)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Unexpected GitHub issues response")
    return [i for i in data if isinstance(i, dict) and isinstance(i.get("number"), int) and "pull_request" not in i]


def find_matching_issue(failure: dict[str, Any], issues: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find an existing issue for this failure: `same` by fingerprint, otherwise `related` by error type and file."""
    file_name = failure["where"].split(" > ")[-1].split(":")[0]
    comparable = bool(file_name) and failure["error_type"] not in _GENERIC_ERROR_TYPES
    same: list[dict[str, Any]] = []
    related: list[dict[str, Any]] = []
    for item in issues:
        text = f"{item.get('title') or ''}\n{item.get('body') or ''}"
        if failure["fingerprint"] in _FINGERPRINT_RE.findall(text):
            same.append(item)
        elif comparable and failure["error_type"] in text and file_name in text:
            related.append(item)
    for kind, found in (("same", same), ("related", related)):
        if found:
            # Prefer an open issue, then the oldest one, where the discussion already is.
            best = min(found, key=lambda i: (i.get("state") != "open", i["number"]))
            title = str(best.get("title") or "")
            return {
                "kind": kind,
                "number": best["number"],
                "title": title if len(title) <= 80 else title[:80] + "…",
                "open": best.get("state") == "open",
                "url": f"{ISSUES_URL}/{best['number']}",
            }
    return None


def format_cli_hint(report: dict[str, str]) -> str:
    """Text printed after a command-line failure: the exact public content first, then how to submit it."""
    url = build_issue_url(report["title"], report["body"])
    how = f"打开下面的链接，检查后自己点提交：\n{url}" if url else f"复制上面的内容，到这里新建 issue：\n{ISSUES_URL}/new"
    return (
        "\n===== 反馈问题（不会自动上传）=====\n"
        f"先搜索有没有相同编号的问题：{ISSUES_URL}?q={report['fingerprint']}\n\n"
        f"{report['title']}\n\n{report['body']}\n{how}\n"
    )
