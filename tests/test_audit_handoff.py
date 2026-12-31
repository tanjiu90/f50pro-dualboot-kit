"""Offline regression checks for the second full audit."""
import json
from pathlib import Path
from typing import Any

import pytest

from gui import flasher_app as fa
from gui.diagnostics import extract_last_json_object
from gui.issue_report import sanitize_public_text
from test_full_audit import _gui, _Inline
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard


@pytest.mark.parametrize("raw,private", [
    ("地址8.8.8.8无法访问", "8.8.8.8"),
    ("地址2606:4700:4700::1111不可达", "2606:4700"),
    ("网卡" + "AA-BB-CC-" + "DD-EE-FF断开", "AA-BB"),
    ("备份/" + "/".join(("home", "exampleuser", "tmp")), "exampleuser"),
    (r"目录\\machine\exampleuser\doc", "exampleuser"),
    (r"D:\cache E:\exampleuser\doc", "exampleuser"),
    (r"D:\cache https://user:exampleuser@mirror.invalid/file", "exampleuser"),
    ("password：exampleuser", "exampleuser"),
    ("热点名称 (SSID)：exampleuser 123", "exampleuser"),
    ("socks5://user:exampleuser@mirror.invalid:1080", "exampleuser"),
])
def test_public_scrubbing_in_context(raw: str, private: str) -> None:
    cleaned = sanitize_public_text(raw)
    assert private not in cleaned and "mirror.invalid" not in cleaned
    assert sanitize_public_text(cleaned) == cleaned


def test_worker_error_does_not_hide_the_result() -> None:
    result = {"status": "FAILED", "reset_sent": False}
    assert extract_last_json_object(json.dumps(result) + '\n{"worker_error":true}') == result


@pytest.mark.parametrize("missing", ["directory", "state", "intent", "replaced", "busy"])
def test_uncertain_write_stays_locked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    run = tmp_path / "flash-run"
    run.mkdir()
    state = run / "flash_state.json"
    state.write_text('{"device_mutated":false}')
    held = fa._WriteLock(run, state=state.name, report="failure.json")
    if missing == "directory":
        run.rename(tmp_path / "elsewhere")
    elif missing == "state":
        state.unlink()
    elif missing == "intent":
        held.path.unlink()
    elif missing == "replaced":
        held.path.write_text('{"attempt_id":"another"}')
    else:
        monkeypatch.setattr(fa, "_file_version", lambda _p: (_ for _ in ()).throw(PermissionError()))
    assert not held.settle_failure()
    if missing == "replaced":
        assert "another" in held.path.read_text()


@pytest.mark.parametrize("profile", ["1-android-ufi", "3-dual-full"])
def test_probe_uses_the_saved_plan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, profile: str) -> None:
    plan = tmp_path / "s" / "build" / "flash_plan.json"
    plan.parent.mkdir(parents=True)
    plan.write_text(json.dumps({"profile": profile}))
    def hook(app: Any) -> None:
        app.openclash_var.set(True)
        calls = []
        monkeypatch.setattr(fa, "build_worker_command", lambda _mode, _root, args: args)
        app._run_subprocess_streaming = lambda args, **_kw: (calls.append(args) or 0, "")
        app._launch_bg_task = lambda _title, fn: fn(app._snapshot_config())
        app._action_probe()
        assert "--plan" in calls[0] and "--profile" not in calls[0]
        assert ("--openclash" in calls[0]) == (profile != "1-android-ufi")
    _gui(monkeypatch, tmp_path, hook)


_STOCK, _RNDIS_ADB, _REFRESH, _OPENWRT = (0x19D2, 0x0246), (0x19D2, 0x1373), (0x19D2, 0x1405), (0x1D6B, 0x0104)


@pytest.mark.parametrize("usb,openwrt,android,code", [
    ([_STOCK], {}, {}, "PROBE_ANDROID_WITHOUT_ADB"),
    ([_RNDIS_ADB], {}, {}, "PROBE_ANDROID_WITHOUT_ADB"),
    ([], {}, {}, "PROBE_NO_DEVICE"),
    ([], {"error": "SSH host key verification failed"}, {}, None),  # answered over Wi-Fi
    ([], {"error": "without a trusted pinned_host_key"}, {}, None),
    ([_STOCK], {"error": "without a trusted pinned_host_key"}, {}, "PROBE_ANDROID_WITHOUT_ADB"),
    (None, {}, {}, None),  # this system cannot list USB devices
    ([_OPENWRT], {}, {}, None),
    ([_REFRESH], {}, {}, None),
    ([_STOCK, _OPENWRT], {}, {}, None),
    ([_STOCK], {"reachable": True}, {}, None),
    ([_STOCK], {"auth_failed": True}, {}, None),
    ([_STOCK], {}, {"reachable": True}, None),
])
def test_probe_says_why_nothing_answered(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], usb: Any, openwrt: dict, android: dict, code: str | None
) -> None:
    """#35: probing before the flash fails every check, and the report did not say why."""
    import kit

    verify = {"overall_status": "FAIL", "checks": {}, "openwrt": openwrt, "android": android}
    monkeypatch.setattr(kit, "assert_preflight_ready", lambda **_kw: None)
    monkeypatch.setattr(kit, "verify_environment", lambda **_kw: verify)
    monkeypatch.setattr(kit, "spd_candidate_usb_devices", lambda: usb)
    assert kit.main(["probe", "--profile", "3-dual-full"]) == 1
    hint = json.loads(capsys.readouterr().out).get("hint")
    assert (hint["code"] if hint else None) == code


@pytest.mark.parametrize("code", ["PROBE_ANDROID_WITHOUT_ADB", "PROBE_NO_DEVICE", None])
def test_gui_shows_the_probe_hint(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: str | None) -> None:
    report = {"verify": {"overall_status": "FAIL", "checks": {"openwrt_ssh": {"status": "FAIL", "detail": "timed out"}}}}
    if code:
        report["hint"] = {"code": code, "message": "x"}
    out = json.dumps(report, indent=2) + '\n{"worker_error": true, "error_type": "SystemExit", "message": "1"}\n'

    def hook(app: Any) -> None:
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        app._run_subprocess_streaming = lambda *_a, **_kw: (1, out)
        app._action_probe()
        app._drain_ui_queue()
        assert app.last_diag["code"] == (code or "GENERIC_FAILURE")
        assert app._last_failure["diagnosis_code"] == (code or "GENERIC_FAILURE")

    _gui(monkeypatch, tmp_path, hook)


def test_moved_rollback_plan_refused_before_any_device_access(tmp_path: Path, synthetic_env: dict[str, Path]) -> None:
    from flash_images import execute_rollback_a

    from test_rollback_old_plan import _flash
    from test_full_audit_writes import PROFILE_2

    original, _ = _flash(synthetic_env, tmp_path / "original", PROFILE_2)
    plan = tmp_path / "flash_plan.json"
    plan.write_bytes(original.read_bytes())
    with pytest.raises(ValueError, match="directory differs"):
        execute_rollback_a(plan)


def test_rescue_preview_does_not_restart_an_incomplete_system(tmp_path: Path) -> None:
    from common import write_json
    from test_rescue_tools import _dual_boot_device, _preview

    write_json(tmp_path / "flash-run" / "unfinished_partitions.json", {"partitions": ["trustos_b"]})
    report, session = _preview(_dual_boot_device(), tmp_path)
    assert not session.closed_reboot and not report["reset_sent"]
    assert not report["slots"]["b"]["bootable"] and report["slots"]["a"]["bootable"]


def test_backup_dialog_waits_for_explicit_restart_instruction(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from tkinter import messagebox

    def hook(app: Any) -> None:
        prompts = []
        app.webui_pw_var.set("")
        app._validate_common_form = lambda: True
        app._check_reconcile_write_intent = lambda _path: True
        app._launch_bg_task = lambda *a: pytest.fail("cancelled backup started")
        monkeypatch.setattr(messagebox, "askyesno", lambda title, msg: prompts.append(msg) or False)
        app._action_backup_only()
        assert len(prompts) == 1
        assert "不要重启" in prompts[0] and "请保持 USB 连接，现在从这台设备的后台手动重启一次" in prompts[0]
        assert "MU3356" in prompts[0] and "MU3353" in prompts[0] and "MU5353" in prompts[0]

    _gui(monkeypatch, tmp_path, hook)


def test_pending_patch_and_cancelled_network_task(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import threading

    def hook(app: Any) -> None:
        app._mark_pending_restart_badge("v1.0.1")
        assert str(app.btn_revert_patch["state"]) == "normal"
        event = threading.Event()
        app.busy, app._task_cancel = True, event
        app._action_stop_task()
        assert event.is_set()
        monkeypatch.setattr(fa.subprocess, "Popen", lambda *_a, **_kw: pytest.fail("spawned after cancel"))
        with pytest.raises(fa._WorkerNotStarted):
            app._run_subprocess_streaming([], cfg={"cancel_event": event})

    _gui(monkeypatch, tmp_path, hook)


def test_backup_wait_can_signal_eof_when_termination_is_denied(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import brom_backup as bb
    from test_second_audit import _Proc

    proc = _Proc(owner_is_root=True)
    def spawn(*_args: Any, **kw: Any) -> Any:
        assert kw.get("stdin") == bb.subprocess.PIPE
        return proc

    monkeypatch.setattr(bb, "build_spd_invocation", lambda *_args, **_kw: (["fake"], {}))
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", lambda *_args, **_kw: None)
    monkeypatch.setattr(bb.subprocess, "Popen", spawn)
    with pytest.raises(bb.subprocess.TimeoutExpired):
        bb.run_brom_backup(tmp_path / "empty", authorize_device_reboot=True)
    assert proc.stdin.closed and proc.poll() == 0


@pytest.mark.parametrize("state", [{"boots_half_written": True, "device_mutated": False}, {"slot_switched": None, "device_mutated": True}])
def test_unknown_boot_state_never_advises_power_cycle(state: dict[str, Any]) -> None:
    from gui.diagnostics import diagnose_failure

    diag = diagnose_failure("readback mismatch", failure_report=state)
    assert "未切槽" not in str(diag) and "断电" not in str(diag)
    assert diag["fix_action"] == "open_fault_interrupted_lock"


def test_expired_trial_with_one_android_slot_is_ambiguous(synthetic_env: dict[str, Path]) -> None:
    from test_second_audit import _boot_flag
    from inspect_backup import inspect_backup_dir

    backup = synthetic_env["backup_dir"]
    misc = bytearray((backup / "misc").read_bytes())
    misc[2048:2080] = _boot_flag("a", (15, 0, 0), (14, 0, 1))
    (backup / "misc").write_bytes(misc)
    with pytest.raises(ValueError, match="misc disagrees"):
        inspect_backup_dir(backup)


def test_unreadable_usb_inventory_needs_a_label(monkeypatch: pytest.MonkeyPatch) -> None:
    import brom_backup as bb

    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: None)
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda *_: ("MU3356", True))
    with pytest.raises(bb.UnsupportedDeviceModel, match="unverified"):
        real_guard()


def test_linux_must_route_the_probe_over_usb(monkeypatch: pytest.MonkeyPatch) -> None:
    import brom_backup as bb
    import subprocess

    record = {"source": "vid_19d2_gateway", "gateway_ip": "192.168.0.1", "source_ip": "192.168.0.7",
              "adapter_id": "usb0", "probe_info": {"model_name": "MU3356"}}
    monkeypatch.setattr(bb, "detect_host_platform", lambda: "linux-x64")
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **_kw: record)
    for iface in ("wlan0", "usb0"):
        monkeypatch.setattr(bb.subprocess, "run", lambda *a, **_kw: subprocess.CompletedProcess(a, 0, json.dumps([{"dev": iface}])))
        assert bb.probe_connected_zte_model() == ("MU3356", iface == "usb0")


def test_failed_backup_does_not_reset_incomplete_slot(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from unittest.mock import MagicMock
    import brom_backup as bb
    from common import write_json

    run = tmp_path / "flash-run"
    write_json(run / "unfinished_partitions.json", {"partitions": ["trustos_b"]})
    session = MagicMock()
    monkeypatch.setattr(bb, "open_sprd4_session", lambda *_a, **_kw: (session, None))
    monkeypatch.setattr(bb, "resolve_tool", lambda *_a, **_kw: Path("fake"))
    monkeypatch.setattr(bb, "verify_backup_dir", MagicMock(side_effect=ValueError("incomplete")))
    with pytest.raises(ValueError, match="incomplete"):
        bb.run_brom_backup_session(tmp_path / "backup", run, authorize_device_reboot=True)
    session.close.assert_called_once_with(reboot=False)


def test_unusable_partition_records(tmp_path: Path) -> None:
    import brom_backup as bb

    xml = tmp_path / "partitions.xml"
    for body in ('<Partition id="boot_b" size="0xffffffff"/>',
                 '<Partition id="misc" size="1"/><Partition id="MISC" size="1"/>'):
        xml.write_text(f"<Root>{body}</Root>")
        with pytest.raises(ValueError):
            bb.parse_partition_xml(xml)
    xml.write_text('<Root><Partition id="userdata" size="0xffffffff"/></Root>')
    assert bb.parse_partition_xml(xml) == {"userdata": 0}
    sums = tmp_path / "sums"
    sums.write_text("a" * 64 + "  misc\n" + "b" * 64 + "  MISC\n")
    with pytest.raises(ValueError, match="Duplicate"):
        bb._parse_sha256sums(sums)


def test_erased_partitions_do_not_identify_a_device(tmp_path: Path) -> None:
    import common

    for part in common.IDENTITY_PARTITIONS:
        (tmp_path / part).write_bytes(b"\xff" * 4096)
    identity = common.build_backup_identity_record(tmp_path)
    assert not identity.get("unit_identity_sha256")


def test_lost_rename_flush_stops_the_writer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import common
    from unittest.mock import MagicMock

    monkeypatch.setattr(common.os, "fsync", MagicMock(side_effect=[None, OSError("flush failed")]))
    with pytest.raises(OSError, match="flush failed"):
        common.write_json(tmp_path / "state.json", {"device_mutated": True})


def test_session_reader_failure_cancels_wait(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import brom_backup as bb
    from unittest.mock import MagicMock
    from test_second_audit import _Proc

    proc = _Proc()
    monkeypatch.setattr(bb.threading.Thread, "start", MagicMock(side_effect=RuntimeError("thread limit")))
    with pytest.raises(RuntimeError, match="thread limit"):
        bb.SpdSession(Path("fake"), tmp_path, popen_factory=lambda *_a, **_kw: proc)
    assert proc.poll() is not None


def test_existing_read_only_backup_can_be_rechecked(monkeypatch: pytest.MonkeyPatch, synthetic_env: dict[str, Path]) -> None:
    import brom_backup as bb
    from unittest.mock import MagicMock

    folder = synthetic_env["backup_dir"]
    bb.verify_backup_dir(folder)
    monkeypatch.setattr(bb, "write_json", MagicMock(side_effect=PermissionError("read only")))
    report = bb.verify_backup_dir(folder, require_existing_manifest=True)
    assert report["checks_passed"] and "只读" in report["warnings"][-1]


def test_invalid_ext4_image_does_not_reach_the_plan(tmp_path: Path) -> None:
    from build_images import _refuse_short_rootfs

    path = tmp_path / "rootfs.ext4"
    path.write_bytes(bytes(4096))
    with pytest.raises(ValueError, match="ext4"):
        _refuse_short_rootfs(path)


def test_empty_serial_is_rejected_before_adb(tmp_path: Path) -> None:
    from provision_android import provision_android

    with pytest.raises(ValueError, match="serial"):
        provision_android(plan_path=tmp_path / "absent", serial="  ")


def test_android_misc_short_read_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    import provision_android as pa
    from test_audit_remediation import _fake_misc_probe_output

    def reply(_adb: Path, cmd: str, **_kw: Any) -> str:
        assert "/data/local/tmp/.misc_probe." in cmd
        return _fake_misc_probe_output().replace("MISC_TAIL_LEN=1046496", "MISC_TAIL_LEN=1024")

    monkeypatch.setattr(pa, "_su", reply)
    with pytest.raises(RuntimeError, match="Truncated"):
        pa._android_read_misc_state(Path("fake"))


def test_busy_patch_uses_bundle_for_this_launch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from unittest.mock import MagicMock
    from gui import patch_manager as pm

    store = tmp_path / "store"
    store.mkdir()
    active = {"tag": "v1.2.0", "src_sha256": "a" * 64}
    monkeypatch.setattr(pm, "read_active_patch", lambda _p: active)
    monkeypatch.setattr(pm, "resolve_patch_signing_pubkey", lambda _p: "test")
    monkeypatch.setattr(pm, "clear_active_patch", lambda *_a, **_kw: pytest.fail("removed activation"))
    upd = pm._get_updater_mod()
    monkeypatch.setattr(upd, "verify_cached_kit_tree", MagicMock(side_effect=PermissionError("busy")))
    root = pm.resolve_startup_kit_root(tmp_path, store, bundled_version="v1.1.0")
    assert root["reason"] == "cache_read_error" and root["kit_root"] == tmp_path


def test_an_old_mirror_does_not_hide_an_update(monkeypatch: pytest.MonkeyPatch) -> None:
    from gui import patch_manager as pm

    def reply(url: str, **_kw: Any) -> bytes:
        tag = "v1.2.0" if url.startswith("https://ghfast.top/") else "v1.3.0"
        return json.dumps({"manifest": {"tag": tag}}).encode()

    monkeypatch.setattr(pm, "resolve_patch_signing_pubkey", lambda _p: "test")
    monkeypatch.setattr(pm, "verify_ed25519", lambda *_a: True)
    monkeypatch.setattr(pm._get_updater_mod(), "_http_get_bytes", reply)
    result = pm.check_for_patch_update("v1.2.0", mirror_prefix="https://ghfast.top/")
    assert result["update_available"] and result["latest_version"] == "v1.3.0"


def test_udev_limits_access_to_known_product_ids():
    rules = Path(__file__).resolve().parents[1] / "assets/udev/99-unisoc-f50pro.rules"
    lines = [line for line in rules.read_text(encoding="utf-8").splitlines() if line.startswith("SUBSYSTEM")]
    assert len(lines) == 5
    for line in lines:
        assert 'MODE="0660"' in line and 'GROUP="plugdev"' in line
        assert 'ATTR{idProduct}==' in line
        if 'ATTR{idVendor}=="19d2"' in line:
            assert 'ATTR{idProduct}=="0246"' in line


@pytest.mark.parametrize("mirror", [
    "http://guest:privatevalue@example.invalid",
    "https://guest:privatevalue@example.invalid",
    "https://example.invalid/?key=privatevalue",
    "https://example.invalid:privatevalue",
])
def test_invalid_mirror_is_not_logged(mirror, monkeypatch, tmp_path, capsys):
    import fetch_assets

    monkeypatch.setenv("F50PRO_GITHUB_MIRROR", mirror)
    monkeypatch.setattr(fetch_assets.urllib.request, "urlopen", lambda *a, **k: pytest.fail("unexpected download"))
    with pytest.raises(ValueError, match="F50PRO_GITHUB_MIRROR") as exc:
        fetch_assets._download_file("https://github.com/example/example", tmp_path / "pack.zip")
    assert "privatevalue" not in str(exc.value) + capsys.readouterr().err


def test_enx_interface_is_private():
    from host_network import public_route_audit
    nic = "enx" + "abcdef" * 2
    assert nic not in public_route_audit({"name": nic})["name"]
    assert nic not in sanitize_public_text(f"网卡{nic}冲突")


def test_unfinished_flash_blocks_standalone_backup(tmp_path, monkeypatch):
    import brom_backup as bb
    run = tmp_path / "build" / "flash-run"
    run.mkdir(parents=True)
    (run / "unfinished_partitions.json").write_text('{"partitions":["boot_b"]}')
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", lambda *_: pytest.fail("device probe"))
    with pytest.raises(RuntimeError, match="普通备份会自动重启"):
        bb.run_brom_backup(tmp_path / "backup", authorize_device_reboot=True)


def test_signed_archive_sharing_violation_is_not_corruption(tmp_path, monkeypatch):
    from gui import patch_manager as pm
    def busy(*a, **kw):
        raise PermissionError("in use")
    monkeypatch.setattr(pm, "resolve_patch_signing_pubkey", lambda _: b"x" * 32)
    monkeypatch.setattr(pm._get_updater_mod(), "_read_bounded_file_bytes", busy)
    with pytest.raises(PermissionError):
        pm.verify_signed_patch_archive_integrity(tmp_path / "busy.f50patch", report_io_error=True)


def test_first_active_slot_write_failure_blocks_power_cycle(synthetic_env, tmp_path):
    from test_full_audit_writes import FlashSession, _run_flash
    from test_rollback_old_plan import Device, _flash
    out = tmp_path / "s" / "build"
    plan, _ = _flash(synthetic_env, out, "1-android-ufi")
    class Broken(FlashSession):
        def cmd(self, args, *a, **kw):
            if args[0] in ("w", "w_force"):
                raise RuntimeError("interrupted command")
            return super().cmd(args, *a, **kw)
    sess = Broken(Device(synthetic_env["backup_dir"]), out)
    with pytest.raises(RuntimeError, match="interrupted command"):
        _run_flash(plan, sess)
    state = json.loads((out / "flash-run/flash_state.json").read_text(encoding="utf-8"))
    assert state["boots_half_written"] and not sess.closed_reboot


def test_rollback_failure_does_not_reset_unfinished_openwrt(synthetic_env, tmp_path, monkeypatch):
    from test_interrupted_writes import _rollback
    from test_rollback_old_plan import Session, _flash, PROFILE_3
    import flash_images as fi
    out = tmp_path / "s" / "build"
    plan, dev = _flash(synthetic_env, out, PROFILE_3)
    run = out / "flash-run"
    run.mkdir(exist_ok=True)
    (run / "unfinished_partitions.json").write_text('{"partitions":["uboot_b"]}')
    dev.parts["ztecfg"] = bytes(len(dev.parts["ztecfg"]))
    sess = Session(dev, out)
    monkeypatch.setattr(fi, "_probe_failure_diag", lambda *_: {"responsive": True, "transport_lost": False})
    with pytest.raises(RuntimeError, match="identity partition .*all-zero"):
        _rollback(plan, sess)
    assert not sess.closed_reboot and not dev.writes


def test_rescued_linux_needs_verified_unit_and_does_not_enable_android(tmp_path, synthetic_env):
    import rescue_tools as rt
    import provision_openwrt as po
    from common import build_slot_bcab_block, sha256_bytes
    from test_non_fresh_and_slots import _misc_probe_reply
    from test_rollback_old_plan import _flash, PROFILE_3
    out = tmp_path / "s" / "build"
    path, _ = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(path.read_text(encoding="utf-8"))
    run = out / "rescue-run"
    run.mkdir(exist_ok=True)
    block = build_slot_bcab_block("b", trial=False)
    def probe(cmd, timeout):
        assert "MISC_BCAB=" in cmd
        return 0, _misc_probe_reply({"bcab": block})
    def commit():
        return po._commit_openwrt_next_boot_verified(probe, expected_ow_slot="b", plan_obj=plan)
    with pytest.raises(RuntimeError, match="fallback"):
        commit()
    preview = {"schema": rt.RESCUE_PREVIEW_SCHEMA, "unit_identity": plan["device_identity"]["unit_identity_partitions"]}
    digest = rt._canonical_sha256(preview)
    (run / "rescue_preview.json").write_text(json.dumps({**preview, "preview_sha256": digest}))
    (run / "rescue_state.json").write_text(json.dumps({
        "status": "RESCUE_SLOT_VERIFIED", "mode": "openwrt_permanent_no_empty_fallback", "target_slot": "b",
        "target_os": "openwrt", "bcab_sha256": sha256_bytes(block), "preview_sha256": digest,
    }))
    assert commit() == block
    plan["device_identity"]["unit_identity_sha256"] = "0" * 64
    with pytest.raises(RuntimeError, match="fallback"):
        commit()


@pytest.mark.parametrize("start", [0, 2048, 4096])
def test_super_checks_partitions_against_physical_size(tmp_path, start):
    from inspect_backup import inspect_super_slots
    from test_non_fresh_and_slots import _make_per_slot_liblp_super
    sp = tmp_path / "super"
    sp.write_bytes(_make_per_slot_liblp_super({0: {"system_a": (65536, start), "vendor_a": (65536, 1280)}}))
    with pytest.raises(ValueError, match="extent outside"):
        inspect_super_slots(sp)
    if start:
        assert inspect_super_slots(sp, partition_bytes=4 << 20)["bootable_slots"] == ["a"]


@pytest.mark.parametrize("archived", [False, True])
def test_backup_cannot_switch_away_from_incomplete_slot(tmp_path, monkeypatch, archived):
    session = tmp_path / "s"
    run = session / "build" / "flash-run"
    run.mkdir(parents=True)
    backup = session / "backup"
    backup.mkdir()
    (backup / "misc").write_bytes(b"existing")
    if archived:
        (run / "unfinished_partitions.json").write_text('{"partitions":["boot_b"]}')
    else:
        (run / "flash_state.json").write_text('{"status":"FLASH_FAILED","device_mutated":true}')

    def hook(app):
        with monkeypatch.context() as local:
            local.setattr(app, "_validate_common_form", lambda: True)
            local.setattr(app, "_open_fault_center", lambda *_: None)
            local.setattr(app, "_launch_bg_task", lambda *_: pytest.fail("ordinary backup must not start"))
            app._action_backup_only()
        assert Path(app.session_dir_var.get()) == session

    boxes = _gui(monkeypatch, tmp_path, hook)
    assert boxes == ["上一次写入没有完成"]


@pytest.mark.parametrize("with_marker", [False, True])
def test_download_preserves_backups_in_custom_tools_dir(tmp_path, with_marker):
    from fetch_assets import _prepare_pack_directory
    target = tmp_path / "openwrt-base"
    target.mkdir()
    (target / "partition_list.xml").write_text("backup")
    if with_marker:
        (target / ".verified.sha256").write_text("stale")
    with pytest.raises(FileExistsError, match="tools-dir"):
        _prepare_pack_directory(target)
    assert (target / "partition_list.xml").read_text() == "backup"


def test_download_does_not_discard_unexpected_files_in_old_cache(tmp_path):
    from fetch_assets import _prepare_pack_directory
    target = tmp_path / "openwrt-base"
    target.mkdir()
    (target / ".verified.sha256").write_text("old")
    (target / "unexpected").write_text("preserved")
    _prepare_pack_directory(target)
    assert not any(target.iterdir())
    assert [p.read_text() for p in tmp_path.rglob("unexpected")] == ["preserved"]


def test_no_input_on_credentials_pipe_stops_before_any_device_action(monkeypatch):
    import io
    import kit
    monkeypatch.setattr(kit.sys, "stdin", io.StringIO(""))
    args = kit.build_parser().parse_args(["auto", "--profile", "3-dual-full", "--execute", "--secrets-stdin"])
    with pytest.raises(ValueError, match="cancelled"):
        kit._merge_stdin_secrets(args)


def test_package_scanner_covers_shadowsocks():
    from build_windows_gui import SANITIZE_PATTERNS
    pattern = dict(SANITIZE_PATTERNS)["proxy_subscription_uri"]
    assert pattern.search("ss" + "://" + "example.invalid")


def test_admin_runtime_does_not_adopt_untrusted_existing_directory(tmp_path, monkeypatch):
    import gui_bootstrap as gb
    root = tmp_path / "F50Pro-Flasher"
    root.mkdir()
    for mod in (gb, fa):
        monkeypatch.setattr(mod, "_verify_windows_admin_acl", lambda _: False)
        monkeypatch.setattr(mod, "_apply_windows_admin_root_sddl", lambda _: pytest.fail("unexpected ACL change"))
    monkeypatch.setattr(gb, "_known_program_data_dir", lambda: tmp_path)
    monkeypatch.setattr(fa, "is_windows_admin", lambda: True)
    monkeypatch.setattr(fa.sys, "platform", "win32")
    assert gb._ensure_verified_admin_programdata_root() is None
    assert not fa._harden_admin_dir_acl(root)
    assert not list(root.iterdir())


@pytest.mark.parametrize("journal", ["android_stage_state.json", "openwrt_boot_flag_state.json"])
def test_boot_flag_interruption_after_verified_flash_has_safe_guidance(tmp_path, journal):
    from gui.diagnostics import diagnose_failure
    lock = fa._WriteLock(tmp_path, state="flash_state.json", report="flash_failure_report.json")
    (tmp_path / "flash_state.json").write_text(json.dumps({"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True}))
    (tmp_path / journal).write_text(json.dumps({"status": "ANDROID_BOOT_FLAG_WRITING", "device_mutated": True}))
    diag = diagnose_failure("0x8b wrong mode", failure_report=lock.failure_report())
    assert diag["fix_action"] == "open_fault_interrupted_lock"
    assert not lock.settle_failure(rc=1)


def test_confirmed_patch_survives_concurrent_starts(monkeypatch, tmp_path):
    from gui import patch_manager as pm
    tag, sha = "v1.6.0", "a" * 64
    monkeypatch.setattr(pm, "read_active_patch", lambda _: {"tag": tag, "src_sha256": sha})
    assert pm.record_boot_attempt(tmp_path, tag, src_sha256=sha) == 1
    assert pm.confirm_boot_healthy(tmp_path, tag, src_sha256=sha)
    for _ in range(3):
        assert pm.record_boot_attempt(tmp_path, tag, src_sha256=sha) == 0
    assert json.loads((tmp_path / "boot_guard.json").read_text())["confirmed"]


def test_diagnostic_text_scrubs_proxy_private_paths_and_sentence_final_id():
    from gui.diagnostics import sanitize_diagnostic_text
    ident = "12345" * 3
    for text in (r"\\privatebox\local path\user", "socks5://privatebox:pass@example.invalid",
                 "C:" + "/Users/" + "local privatebox/my files", f"IMEI {ident}."):
        result = sanitize_diagnostic_text(text)
        assert "privatebox" not in result and ident not in result


def test_patch_download_rejects_short_body(monkeypatch):
    import io
    from gui import github_updater as updater
    response = io.BytesIO(b"short")
    response.headers = {"Content-Length": "100"}
    monkeypatch.setattr(updater.urllib.request, "urlopen", lambda *a, **kw: response)
    with pytest.raises(ValueError, match="长度不符"):
        updater._http_get_bytes("https://example.invalid/")


@pytest.mark.parametrize("held", [True, False])
def test_low_disk_space_stops_before_brom_reboot(tmp_path, monkeypatch, held):
    from types import SimpleNamespace
    import brom_backup as bb

    def forbidden(*args, **kwargs):
        pytest.fail("low disk space must stop before USB/launch")

    checked = []
    def disk_usage(folder):
        checked.append(folder)
        return SimpleNamespace(free=(15 << 30) - 1)

    monkeypatch.setattr(bb.shutil, "disk_usage", disk_usage)
    monkeypatch.setattr(bb, "_usb_port_snapshot", forbidden)
    monkeypatch.setattr(bb, "resolve_tool", forbidden)
    monkeypatch.setattr(bb, "open_sprd4_session", forbidden)
    output = tmp_path / "new" / "backup"
    with pytest.raises(RuntimeError, match="15 GiB"):
        if held:
            bb.run_brom_backup_session(output, tmp_path / "run", authorize_device_reboot=True)
        else:
            bb.run_brom_backup(output, authorize_device_reboot=True)
    assert checked == [tmp_path] and not output.exists()
