"""Public issue reports: scrubbing, failure location, duplicate lookup, prefilled links, CLI and GUI wiring."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gui import issue_report as ir  # noqa: E402
from gui.diagnostics import build_sanitized_diagnostic_report, diagnose_failure, sanitize_diagnostic_text  # noqa: E402
from test_gui_flasher import _run_gui_hook  # noqa: E402

JSON_ERROR = {
    "step": "正在生成并核对离线干跑预览...",
    "error_type": "NameError",
    "message": "name 'json' is not defined",
    "where": "kit.py:264 run_offline_plan > build_images.py:1675 _assert_pack_dir_safe",
    "profile": "3-dual-full",
    "diagnosis_code": "GENERIC_FAILURE",
}
# Fake values are split so that the repo-wide PII scan does not take them for real ones.
FAKE_SN = "32" + "4000111222"
FAKE_IMEI = "35" + "9876543210987"


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        (f"adb serial {FAKE_SN} not found", FAKE_SN),
        (f"serial={FAKE_SN} mismatch", FAKE_SN),
        (f"device {FAKE_SN} offline", FAKE_SN),
        ("serial ZTE9A8B7C offline", "ZTE9A8B7C"),
        ("SN: 'P80AB12345'", "P80AB12345"),
        ("adb: device 'ABC123' not found", "ABC123"),
        ("adb -s ABC123 shell id failed rc=1", "ABC123"),
        (f"imei {FAKE_IMEI}", FAKE_IMEI),
        ("SSID MyHome-5G not visible", "MyHome"),
        ('SSID "My Home 5G" not visible', "Home"),
        ("ssid=我家的网络", "我家"),
        (r"missing D:\我的 文件\备份\boot_a", "文件"),
        (r"missing 'E:\\My Dir\\sub dir\\x.bin'", "sub dir"),
        ("C:" r"\Users\Zhang San\a b\x.bin: Permission denied", "San"),
        ("C:" "/Users/Zhang San/a b", "San"),
        ("/Users/zhang san/kit/build not found", "san"),
        ("/mnt/d/private dir/backup", "private dir"),
        (r"\\mynas\secret share\x y: missing", "share"),
        ("peer 8.8.4.4 refused", "8.8.4.4"),
        ("addr fe80::1a2b:3cff:fe4d:5e6f", "5e6f"),
        ("mac aa:bb:cc:dd:ee:ff", "dd:ee"),
        ("https://my-proxy.example.net/x failed", "my-proxy"),
        ("contact someone@example.com", "someone"),
        ("digest " + "0a" * 32, "0a0a0a0a"),
        ("--webui-password Abc12345", "Abc12345"),
        ("password=Abc12345", "Abc12345"),
    ],
)
def test_public_text_hides_private_values(raw: str, leaked: str) -> None:
    clean = ir.sanitize_public_text(raw)
    assert leaked not in clean, clean
    assert ir.sanitize_public_text(clean) == clean, "scrubbing twice must not change the text again"


@pytest.mark.parametrize(
    "path",
    [r"D:@My Dir@secret folder@boot_a", r"C:@Users@Zhang San@secret folder@boot_a", "/Users/zhang san/secret folder/boot_a"],
)
def test_text_copied_from_the_local_log_does_not_leak_the_rest_of_a_path(path: str) -> None:
    """The local log sanitizer stops at the first space; users paste such lines, and workers print them."""
    path = path.replace("@", chr(92))
    for raw in (f"missing {path}", f"open '{path}' failed", f"{path}: Permission denied"):
        clean = ir.sanitize_public_text(sanitize_diagnostic_text(raw))
        assert "secret" not in clean and "San" not in clean and "san" not in clean, (raw, clean)
        assert "boot_a" in clean, (raw, clean)
    assert ir.sanitize_public_text("<LOCAL_PATH_REDACTED> not found") == "<PATH> not found"


@pytest.mark.parametrize(
    "useful",
    [
        "name 'json' is not defined",
        "spd_dump fatal error: find port failed (no reboot command was sent: unsupported model_name='MU3353', only MU3356 is supported)",
        "firmware BD_CNMU3353V1.0.0B12 board_id=6",
        "boot_b write failed at 12:34:56, LIBUSB_ERROR_ACCESS",
        "http://192.168.0.1:8080 refused",
        "/opt/mu300/bin/mu300-next-boot failed",
        "https://github.com/tanjiu90/f50pro-dualboot-kit returned 404",
        "serial port COM6 busy",
        "干跑预览失败（exit=1）",
    ],
)
def test_public_text_keeps_what_locates_the_bug(useful: str) -> None:
    assert ir.sanitize_public_text(useful) == useful


def test_paths_keep_only_recognised_file_names() -> None:
    assert ir.sanitize_public_text(r"missing D:\a b\boot_a") == "missing <PATH>/boot_a"
    assert ir.sanitize_public_text(r"bad D:\a b\flash_plan.json") == "bad <PATH>/flash_plan.json"
    assert ir.sanitize_public_text(r"bad D:\a b\张三的照片.zip") == "bad <PATH>"


def test_form_secrets_and_machine_names_are_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERNAME", "王小明")
    monkeypatch.setenv("COMPUTERNAME", "DESKTOP-ABC")
    clean = ir.sanitize_public_text("pw 我的密码 denied for DESKTOP-ABC\\王小明", secrets=["我的密码"])
    assert clean == "pw <REDACTED> denied for <NAME>\\<NAME>"


def test_failure_location_uses_kit_file_names_only() -> None:
    src = "def outer():\n    inner()\ndef inner():\n    raise KeyError('x')\n"
    ns: dict = {}
    exec(compile(src, "C:" r"\Users\Someone\My App\_internal\scripts\build_images.py", "exec"), ns)
    with pytest.raises(KeyError) as err:
        ns["outer"]()
    assert ir.failure_location(err.value) == "build_images.py:2 outer > build_images.py:4 inner"
    with pytest.raises(ValueError) as err2:
        json.loads("{bad")
    assert ir.failure_location(err2.value) == "", "library and test frames are not kit code"
    # Inside the packaged exe, standard library files have no folder at all.
    frozen: dict = {}
    exec(compile("def read(): raise OSError('x')", "pathlib.py", "exec"), frozen)
    with pytest.raises(OSError) as err3:
        frozen["read"]()
    assert ir.failure_location(err3.value) == ""


def test_worker_failure_is_read_from_the_last_envelope() -> None:
    env = {"worker_error": True, "error_type": "NameError", "message": "boom", "where": "a.py:1 f"}
    out = "\n".join(["log", '{"worker_error": false}', "{broken \"worker_error\"", json.dumps(env), "[INFO] bye"])
    assert ir.parse_worker_failure(out) == {"error_type": "NameError", "message": "boom", "where": "a.py:1 f"}
    old = json.dumps({"worker_error": True, "error_type": "E", "message": "m"})
    assert ir.parse_worker_failure(old) == {"error_type": "E", "message": "m", "where": ""}
    assert ir.parse_worker_failure("") is None


def test_failed_check_names_never_include_details() -> None:
    out = json.dumps({"verify": {"overall_status": "FAIL", "checks": {
        "openwrt_ssh": {"status": "FAIL", "detail": "secret detail"}, "android_adb": {"status": "PASS"}, "Bad Name": {"status": "FAIL"}}}})
    assert ir.failed_check_names("log\n" + out) == ["openwrt_ssh"]
    assert ir.failed_check_names("no json") == []


def test_fingerprint_is_stable_across_versions_but_not_across_causes() -> None:
    base = ir.describe_failure(**JSON_ERROR)
    assert base["fingerprint"].startswith("F-") and len(base["fingerprint"]) == 10
    moved = ir.describe_failure(**{**JSON_ERROR, "where": "kit.py:300 x > build_images.py:1701 _assert_pack_dir_safe", "profile": "1-android-ufi"})
    assert moved["fingerprint"] == base["fingerprint"]
    for change in ({"error_type": "TypeError"}, {"where": "build_images.py:9 other"}, {"message": "list index out of range"}):
        assert ir.describe_failure(**{**JSON_ERROR, **change})["fingerprint"] != base["fingerprint"]
    p1 = ir.describe_failure(**{**JSON_ERROR, "message": r"missing D:\one\boot_a after 3 tries"})
    p2 = ir.describe_failure(**{**JSON_ERROR, "message": r"missing E:\two dir\boot_a after 5 tries"})
    assert p1["fingerprint"] == p2["fingerprint"]


def test_describe_failure_rejects_untrusted_fields_and_bounds_the_message() -> None:
    f = ir.describe_failure(
        step="正在验签并导入离线补丁 张三的补丁.f50patch...", error_type="Bad Type", where="D:/x/a.py:1 f", profile="../x",
        diagnosis_code="x y", failed_checks=["ok_name", "Bad Name"], message="```\n" + "很长" * 2000 + "\n" * 50 + "tail",
    )
    assert f["step"] == "验签并导入离线补丁"
    assert (f["error_type"], f["where"], f["profile"], f["diagnosis_code"], f["failed_checks"]) == ("UnknownError", "", "", "", ["ok_name"])
    assert "```" not in f["message"] and len(f["message"]) <= ir.MAX_MESSAGE_CHARS + 1


def test_issue_report_and_url_round_trip() -> None:
    report = ir.build_issue_report(ir.describe_failure(**JSON_ERROR), kit_version="v1.3.0", source="图形版", host_facts={"设备": "MU3356 / 未识别到固件"})
    assert report["title"].startswith("[自动报告] 生成并核对离线干跑预览失败：NameError @ build_images.py (v1.3.0) F-")
    for part in ("name 'json' is not defined", "build_images.py:1675 _assert_pack_dir_safe", "3-dual-full", "v1.3.0 图形版", report["fingerprint"]):
        assert part in report["body"]
    assert ir.sanitize_public_text(report["body"]) == report["body"], "the final scrub must not damage a clean report"
    url = ir.build_issue_url(report["title"], report["body"])
    assert url is not None
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    # GitHub answers 404 to outside users for labels/assignees/milestone.
    assert query == {"title": [report["title"]], "body": [report["body"]]}
    assert ir.build_issue_url("t", "汉" * 1000) is None


def test_matching_prefers_same_fingerprint_then_open_issue() -> None:
    f = ir.describe_failure(**JSON_ERROR)
    issues = [
        {"number": 11, "state": "open", "title": "build_images.py NameError", "body": None},
        {"number": 20, "state": "closed", "title": f"x {f['fingerprint']}", "body": ""},
        {"number": 21, "state": "open", "title": "x", "body": f"编号：{f['fingerprint']}"},
    ]
    assert ir.find_matching_issue(f, issues)["number"] == 21
    closed = ir.find_matching_issue(f, issues[:2])
    assert (closed["kind"], closed["number"], closed["open"]) == ("same", 20, False)
    related = ir.find_matching_issue(f, issues[:1])
    assert (related["kind"], related["url"]) == ("related", f"{ir.ISSUES_URL}/11")
    generic = ir.describe_failure(**{**JSON_ERROR, "error_type": "RuntimeError"})
    assert ir.find_matching_issue(generic, [{"number": 5, "state": "open", "title": "RuntimeError build_images.py", "body": ""}]) is None


def test_fetch_recent_issues_skips_pull_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    data = [{"number": 1, "title": "a"}, {"number": 2, "title": "b", "pull_request": {}}, {"title": "no number"}]
    monkeypatch.setattr(ir, "_http_get_bytes", lambda *_a, **_k: json.dumps(data).encode())
    assert [i["number"] for i in ir.fetch_recent_issues()] == [1]
    monkeypatch.setattr(ir, "_http_get_bytes", lambda *_a, **_k: b'{"message": "rate limited"}')
    with pytest.raises(ValueError):
        ir.fetch_recent_issues()


def test_exported_report_contains_failure_and_real_model(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Issue #12 exported only GENERIC_FAILURE; issue #18 exported a hidden model name."""
    usb = {"state": "stock_android", "issues": [], "webui_info": {"model_name": "MU3353", "cr_version": "BD_CNMU3353V1.0.0B12"}}
    monkeypatch.setattr("gui.diagnostics.detect_usb_device_state", lambda **_k: usb)
    monkeypatch.setattr("gui.diagnostics.inspect_unisoc_drivers", lambda: {})
    rep = build_sanitized_diagnostic_report(kit_version="v1.3.0", workspace_dir=tmp_path, log_tail="", failure=ir.describe_failure(**JSON_ERROR))
    data = json.loads(rep.split("\n", 1)[1])
    assert data["last_failure"]["where"].endswith("build_images.py:1675 _assert_pack_dir_safe")
    assert data["last_failure"]["message"] == "name 'json' is not defined"
    assert (data["usb_radar"]["webui_model"], data["usb_radar"]["webui_version"]) == ("MU3353", "BD_CNMU3353V1.0.0B12")
    assert ir.collect_host_facts(tmp_path)["设备"] == "MU3353 / BD_CNMU3353V1.0.0B12"


def test_missed_reboot_names_the_unsupported_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #18: `find port failed` hid that no reboot was sent because the model is not MU3356."""
    import brom_backup as bb

    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **k: {"probe_info": {"model_name": "MU3353"}} if k.get("require_mu3356") is False else {})
    note = bb._describe_reboot_attempt(None, webui_host="auto")
    assert "unsupported model_name='MU3353'" in note
    assert diagnose_failure(f"spd_dump fatal error: find port failed ({note})")["code"] == "UNSUPPORTED_DEVICE_MODEL"
    monkeypatch.setattr(bb, "probe_zte_webui_host", lambda _url: {"model_name": "<b>x</b>"})
    assert "'<unexpected>'" in bb._describe_reboot_attempt(None, webui_host="192.168.0.1")
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **_k: {"probe_info": None})
    assert "not detected" in bb._describe_reboot_attempt(None, webui_host="auto")
    sent = bb._describe_reboot_attempt({"method": "webui_reboot_device"}, webui_host="auto")
    assert sent == "reboot command was sent via webui_reboot_device"
    assert diagnose_failure(f"find port failed ({sent})")["code"] == "BROM_HANDSHAKE_FAILED"


def _run_cli(args: list[str], **env: str) -> subprocess.CompletedProcess[str]:
    full_env = {k: v for k, v in os.environ.items() if k != "F50PRO_GUI_WORKER"}
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, cwd=REPO_ROOT,
        env={**full_env, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1", **env},
    )


def test_cli_failure_prints_scrubbed_report_but_not_inside_gui_worker(tmp_path: Path) -> None:
    missing = tmp_path / "my private dir" / "nope"
    args = ["scripts/kit.py", "inspect", "--backup-dir", str(missing)]
    res = _run_cli(args)
    assert res.returncode == 1 and res.stdout == ""
    head, _, hint = res.stderr.partition("===== 反馈问题（不会自动上传）=====")
    assert "Traceback" in head and "FileNotFoundError" in head
    assert "[自动报告] kit.py inspect 失败：FileNotFoundError @ inspect_backup.py" in hint
    assert "inspect_backup_dir" in hint and f"{ir.ISSUES_URL}/new?title=" in hint
    assert "my private dir" not in urllib.parse.unquote(hint)
    quiet = _run_cli(args, F50PRO_GUI_WORKER="1")
    assert quiet.returncode == 1 and "FileNotFoundError" in quiet.stderr and "反馈问题" not in quiet.stderr


def test_cli_failure_report_hides_command_line_secrets(tmp_path: Path) -> None:
    code = (
        "import sys; sys.argv=['kit.py']; sys.path.insert(0,'scripts'); import kit\n"
        "kit.run_brom_backup=lambda *a,**k: (_ for _ in ()).throw(RuntimeError('login failed for '+k['webui_password']+' on '+k['adb_serial']))\n"
        "kit.assert_preflight_ready=lambda **k: None\n"
        "try: kit.main(['backup','--output-dir','x','--webui-password','hunter','--adb-serial','ABCD'])\n"
        "except RuntimeError as e: kit._print_failure_report(e)\n"
    )
    res = _run_cli(["-c", code])
    assert "login failed for <REDACTED> on <REDACTED>" in res.stderr
    assert "hunter" not in res.stderr and "ABCD" not in res.stderr


def test_gui_failure_reaches_report_dialog(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import gui.flasher_app as fa

    opened: list[str] = []
    monkeypatch.setattr(fa.webbrowser, "open", lambda url: opened.append(url) or True)
    monkeypatch.setattr(fa, "collect_host_facts", lambda _p: {"设备": "MU3356 / 未识别到固件"})
    monkeypatch.setattr(fa, "fetch_latest_release_info", lambda **_k: {"tag": "v99.0.0"})
    issues: list[dict] = []
    monkeypatch.setattr(fa, "fetch_recent_issues", lambda: issues)

    def hook(app) -> None:
        import tkinter as tk
        from tkinter import messagebox

        shown: list[str] = []
        monkeypatch.setattr(messagebox, "showinfo", lambda _t, msg, **_k: shown.append(msg))
        monkeypatch.setattr(messagebox, "askyesno", lambda _t, msg, **_k: shown.append(msg) or False)
        clipboard: list[str] = []
        monkeypatch.setattr(app.root, "clipboard_clear", clipboard.clear)
        monkeypatch.setattr(app.root, "clipboard_append", clipboard.append)
        app._refresh_env_cards_async = lambda: None

        def pump(done) -> None:
            end = time.monotonic() + 20
            while not done():
                assert time.monotonic() < end, "GUI did not settle"
                app.root.update()
                time.sleep(0.02)

        def dialogs() -> list[tk.Toplevel]:
            return [w for w in app.root.winfo_children() if isinstance(w, tk.Toplevel)]

        def texts(widget) -> list[str]:
            own = [str(widget.cget("text"))] if widget.winfo_class() in ("Label", "TButton") else []
            return own + [t for c in widget.winfo_children() for t in texts(c)]

        def button(widget, label: str):
            hits = [c for c in widget.winfo_children() if c.winfo_class() == "TButton" and c.cget("text") == label]
            return hits[0] if hits else next((b for c in widget.winfo_children() if (b := button(c, label))), None)

        app._drain_ui_queue()
        app._action_report_issue()
        assert "还没有任务失败" in shown[-1] and not opened and not dialogs()

        # A real worker process fails; its exception type and location must survive up to the dialog.
        app.webui_pw_var.set("hunter22")
        bad = tmp_path / "张三 的备份"
        cmd = [sys.executable, str(REPO_ROOT / "gui_bootstrap.py"), "--run-kit", str(REPO_ROOT), "inspect", "--backup-dir", str(bad)]

        def task(cfg):
            rc, out = app._run_subprocess_streaming(cmd, cfg=cfg, timeout_sec=60.0)
            raise RuntimeError(f"干跑预览失败（exit={rc}）：\n{out[-1500:]}")

        app._launch_bg_task("正在生成并核对离线干跑预览...", task)
        pump(lambda: app._last_failure is not None and not app.busy)
        failure = app._last_failure
        assert failure["error_type"] == "FileNotFoundError", failure
        assert failure["where"].split(" > ")[-1].startswith("inspect_backup.py") and failure["message"].endswith("'<PATH>/misc'"), failure
        assert app.diag_frame.winfo_manager() and button(app.diag_frame, "反馈问题") is not None

        app._action_report_issue()
        pump(dialogs)
        dlg = dialogs()[0]
        assert any("v99.0.0" in t for t in texts(dlg))
        assert button(dlg, "仍然新建") is None
        box = next(w for c in dlg.winfo_children() for w in [c, *c.winfo_children()] if w.winfo_class() == "Text")
        box.insert("1.0", "我的密码是 hunter22 序列号 " + FAKE_SN + "\n")
        button(dlg, "打开 GitHub 提交").invoke()
        sent = urllib.parse.unquote(opened[-1])
        assert opened[-1].startswith(f"{ir.ISSUES_URL}/new?title=") and "FileNotFoundError" in sent
        assert "hunter22" not in sent and FAKE_SN not in sent and "hunter22" not in clipboard[0]
        dlg.destroy()

        # Somebody already reported it: lead to that issue, but still allow a new one.
        issues.append({"number": 42, "state": "open", "title": "老问题", "body": failure["fingerprint"]})
        app._action_report_issue()
        pump(dialogs)
        dlg = dialogs()[0]
        assert button(dlg, "仍然新建") is not None
        button(dlg, "查看已有问题 #42").invoke()
        assert opened[-1] == f"{ir.ISSUES_URL}/42"
        dlg.destroy()

        # Offline: never touch the network or open a page, copying still works.
        count = len(opened)
        app._offline_event.set()
        monkeypatch.setattr(fa, "fetch_recent_issues", lambda: pytest.fail("offline mode must not query GitHub"))
        app._action_report_issue()
        pump(dialogs)
        dlg = dialogs()[0]
        btn = button(dlg, "打开 GitHub 提交")
        assert str(btn.cget("state")) == "disabled"
        button(dlg, "复制内容").invoke()
        assert failure["fingerprint"] in clipboard[0] and len(opened) == count
        dlg.destroy()
        app._offline_event.clear()

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_update_button_keeps_its_space_in_the_title_bar(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def hook(app) -> None:
        right = app.update_check_btn.master
        assert right.master.pack_slaves()[0] is right, "the last packed side gets clipped when the window is narrow"

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_gui_failure_without_worker_exception_keeps_summary_and_last_line(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def hook(app) -> None:
        cfg = app._snapshot_config()
        app._failed_worker_output = "step one\n[ERR] Non-flash worker subprocess timed out after 180s and was terminated."
        app._record_failure("正在备份原厂分区（切勿拔线）...", cfg, RuntimeError("原厂分区备份失败（exit=124）：\nstep one"), {"code": "GENERIC_FAILURE"})
        f = app._last_failure
        assert f["error_type"] == "RuntimeError"
        assert f["message"].splitlines() == ["原厂分区备份失败（exit=124）：", "[ERR] Non-flash worker subprocess timed out after 180s and was terminated."]
        app._failed_worker_output = ""
        app._record_failure("x", cfg, RuntimeError("磁盘剩余空间不足：仅剩 3 GB"), {"code": "GENERIC_FAILURE"})
        assert app._last_failure["message"] == "磁盘剩余空间不足：仅剩 3 GB"

    _run_gui_hook(monkeypatch, tmp_path, hook)
