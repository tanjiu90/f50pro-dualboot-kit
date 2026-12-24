"""MU3353 / MU5353 (F50 Pro / U30 Pro 焕新版, Unisoc V610) brick when spd_dump kicks them: never start spd_dump."""
from __future__ import annotations

from pathlib import Path

import pytest

import brom_backup as bb
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from gui.diagnostics import diagnose_failure, parse_pnp_usb_devices


def _probe(monkeypatch: pytest.MonkeyPatch, model: str, via_usb: bool = True) -> None:
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda webui_host="auto": (model, via_usb))


@pytest.mark.parametrize("via_usb", [True, False])
@pytest.mark.parametrize("model", ["MU3353", "MU5353"])
def test_v610_refresh_models_are_refused_wherever_they_answer(monkeypatch: pytest.MonkeyPatch, model: str, via_usb: bool) -> None:
    _probe(monkeypatch, model, via_usb)
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版") as err:
        real_guard()
    assert diagnose_failure(str(err.value))["code"] == "UNSUPPORTED_DEVICE_MODEL"


def test_only_an_answer_over_the_usb_link_proves_the_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    _probe(monkeypatch, "MU5358", True)
    with pytest.raises(bb.UnsupportedDeviceModel, match="MU5358"):
        real_guard()
    # A ZTE home router at 192.168.0.1, or another F50 Pro on Wi-Fi, is not the device on the USB cable: the one on
    # the cable is still unknown, so only the label can clear it.
    for elsewhere in ("MF286R", "MU3356"):
        _probe(monkeypatch, elsewhere, False)
        with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
            real_guard()
        monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
        real_guard()
        monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV)


def _world(monkeypatch: pytest.MonkeyPatch, adapters: list[tuple[str, str]], answers: dict[str, str]) -> None:
    """``adapters``: (adapter id, gateway) of ZTE USB adapters; ``answers``: address -> model, on USB or anywhere else."""
    recs = [
        {"adapter_id": a, "gateway_ip": gw, "source": "vid_19d2_gateway", "local_ip": None, "networks": []} for a, gw in adapters
    ]
    fallback = {"adapter_id": "fb", "gateway_ip": "192.168.0.1", "source": "default_fallback", "local_ip": None, "networks": []}
    monkeypatch.setattr(bb, "_resolve_discovery_records_ex", lambda timeout_sec=4.0: (recs or [fallback], False))
    monkeypatch.setattr(bb, "_discover_zte_adapter_records", lambda timeout_sec=4.0: recs)

    def answer(url: str, **_k: object) -> dict | None:
        model = answers.get(url.split("//")[1].split(":")[0]) if ":8080" in url else None
        return {"model_name": model} if model else None

    monkeypatch.setattr(bb, "probe_zte_webui_host", answer)
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)


def test_a_typed_webui_address_cannot_vouch_for_another_device_on_the_cable(monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P0-1: MU3353 on USB plus --webui-host of an MU3356 on Wi-Fi used to pass."""
    _world(monkeypatch, [("usb", "192.168.0.1")], {"192.168.0.1": "MU3353", "192.168.10.1": "MU3356"})
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        real_guard("192.168.10.1")
    # The refresh unit is off or has no network yet: still not proven.
    _world(monkeypatch, [], {"192.168.10.1": "MU3356"})
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard("192.168.10.1")
    # The normal case behind --webui-host: the address belongs to the USB adapter itself.
    _world(monkeypatch, [("usb", "192.168.10.1")], {"192.168.10.1": "MU3356"})
    assert real_guard("192.168.10.1") == "MU3356"
    assert real_guard() == "MU3356"


def test_a_failed_usb_scan_still_asks_the_typed_address(monkeypatch: pytest.MonkeyPatch) -> None:
    _world(monkeypatch, [], {"192.168.10.1": "MU3353"})

    def broken(**_k: object) -> dict:
        raise OSError("PnP query failed")

    monkeypatch.setattr(bb, "discover_zte_webui_host", broken)
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        real_guard("192.168.10.1")


def test_a_second_zte_device_on_the_usb_is_never_assumed_harmless(monkeypatch: pytest.MonkeyPatch) -> None:
    two = [("one", "192.168.0.1"), ("two", "192.168.1.1")]
    _world(monkeypatch, two, {"192.168.0.1": "MU3356"})
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard()
    _world(monkeypatch, two, {"192.168.0.1": "MU3356", "192.168.1.1": "MU3353"})
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        real_guard()


def test_a_relaunch_after_a_missed_window_checks_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """codex review P0-3: up to four launches used to share one check."""
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    _probe(monkeypatch, "", False)
    assert real_guard(checked_before=True) == "", "the verified device is rebooting and cannot answer"
    for model, via_usb in (("MU3353", False), ("MU5358", True)):
        _probe(monkeypatch, model, via_usb)
        with pytest.raises(bb.UnsupportedDeviceModel):
            real_guard(checked_before=True)

    launches: list[bool] = []

    class _Missed:
        handshake_seen = False
        tail = ["Connection failed"]

        def __init__(self, *_a: object, model_checked_before: bool = False, **_k: object) -> None:
            launches.append(model_checked_before)

        def wait_for_handshake(self, **_k: object) -> None:
            raise RuntimeError("Connection failed")

        def close(self, reboot: bool = False) -> None:
            return None

    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    with pytest.raises(RuntimeError, match="Connection failed"):
        bb.open_sprd4_session(tmp_path / "spd_dump", tmp_path / "w", session_cls=_Missed)
    assert launches == [False, True, True, True]


def test_mu3356_passes_and_an_unreadable_model_stops_unless_confirmed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review item 01: plugging a powered-off refresh unit in while spd_dump waits bricks it."""
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    _probe(monkeypatch, "MU3356")
    assert real_guard() == "MU3356"
    assert capsys.readouterr().err == ""
    _probe(monkeypatch, "", False)
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified") as err:
        real_guard()
    assert diagnose_failure(str(err.value))["code"] == "MODEL_UNVERIFIED"
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "mu3356")
    assert real_guard() == ""
    warning = capsys.readouterr().err
    assert "MU3353" in warning and "MU5353" in warning and "变砖" in warning
    # A confirmation never overrides a refresh model that does answer.
    _probe(monkeypatch, "MU3353")
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        real_guard()
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "yes")
    _probe(monkeypatch, "", False)
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard()


@pytest.mark.parametrize("command", [["backup", "--output-dir", "x"], ["flash", "--plan", "p"], ["rollback-a", "--plan", "p"], ["auto", "--profile", "3-dual-full"]])
def test_cli_confirmation_flag_reaches_the_guard(monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    import kit

    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    args = kit.build_parser().parse_args([*command, "--confirm-mu3356"])
    kit._apply_model_confirmation(args)
    assert bb.os.environ[bb.CONFIRMED_MODEL_ENV] == "MU3356"
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV)
    kit._apply_model_confirmation(kit.build_parser().parse_args(command))
    assert bb.CONFIRMED_MODEL_ENV not in bb.os.environ


def test_gui_passes_confirmation_only_when_certain(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from test_gui_flasher import _run_gui_hook

    def hook(app) -> None:
        from tkinter import messagebox

        cfg = app._snapshot_config()
        app.last_usb_state = {"present_modes": []}
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg)
        # Our OpenWrt alone on the USB is an MU3356; mixed with another ZTE device it is not proof.
        app.last_usb_state = {"present_modes": ["openwrt"]}
        assert app._worker_env_from_cfg(cfg)["F50PRO_CONFIRMED_MODEL"] == "MU3356"
        app.last_usb_state = {"present_modes": ["openwrt", "stock_android"]}
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg)
        monkeypatch.setattr(messagebox, "showinfo", lambda *_a, **_k: None)
        monkeypatch.setattr(messagebox, "askyesno", lambda *_a, **_k: False)
        app._show_diag_banner(diagnose_failure("Refusing to start spd_dump: the device model is unverified"))
        app._run_diag_fix()
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg)
        # A refresh unit (19D2:1405) next to our OpenWrt must not be vouched for by it.
        radar = parse_pnp_usb_devices([
            {"PNPDeviceID": r"USB\VID_1D6B&PID_0104\1", "Name": "OpenWrt"},
            {"PNPDeviceID": r"USB\VID_19D2&PID_1405\2", "Name": "ZTE"},
        ])
        app.last_usb_state = radar
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg)

        asked: list[str] = []
        monkeypatch.setattr(messagebox, "askyesno", lambda _t, msg, **_k: asked.append(msg) or True)
        app._show_diag_banner(diagnose_failure("Refusing to start spd_dump: the device model is unverified"))
        app._run_diag_fix()
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg), "nothing runs yet"

        # codex review P0-3: one confirmation covers one operation, not whatever is plugged in for 30 minutes.
        seen: list[str | None] = []

        class _Inline:
            def __init__(self, target, daemon=False) -> None:
                self._target = target

            def start(self) -> None:
                self._target()

        import gui.flasher_app as fa

        monkeypatch.setattr(fa.threading, "Thread", _Inline)

        app._refresh_env_cards_async = lambda *_a, **_k: None  # would inspect the drivers of the PC running the tests

        def run(**kw) -> None:
            app._launch_bg_task("t", lambda c: seen.append(app._worker_env_from_cfg(c).get("F50PRO_CONFIRMED_MODEL")), **kw)
            app._drain_ui_queue()
            app._set_busy(False, "")

        run()
        assert seen == [None] and app._mu3356_confirm_pending, "an offline task neither gets nor uses it up"
        run(uses_spd_dump=True)
        assert seen[-1] == "MU3356" and len(asked) == 1
        assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(cfg)
        run(uses_spd_dump=True)
        assert seen[-1] == "MU3356" and len(asked) == 2, "asked again for the device plugged in now"
        monkeypatch.setattr(messagebox, "askyesno", lambda *_a, **_k: False)
        run(uses_spd_dump=True)
        assert len(seen) == 3, "answering no does not start the operation"

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_slow_adapter_scan_gets_the_remaining_discovery_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review item 06 / #19: a 3.5 s cold PowerShell scan no longer hits a fixed 3 s cap."""
    seen: list[float] = []
    monkeypatch.setattr(bb, "_resolve_discovery_records_ex", lambda timeout_sec: seen.append(timeout_sec) or ([], False))
    monkeypatch.setattr(bb, "probe_zte_webui_host", lambda *_a, **_k: None)
    bb.discover_zte_webui_host(timeout=1.2, deadline_sec=bb.WEBUI_DISCOVERY_DEADLINE_SEC)
    assert seen[-1] >= 6.0
    bb.discover_zte_webui_host(timeout=1.2, deadline_sec=4.0)
    assert 2.9 <= seen[-1] <= 3.0, "short deadlines keep room for the WebUI probes"


def test_probe_reads_the_model_without_logging_in(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}
    usb = {"found": True, "source": "vid_19d2_gateway", "probe_info": {"model_name": "mu3353"}}
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **k: seen.update(k) or usb)
    assert bb.probe_connected_zte_model() == ("MU3353", True)
    assert seen["require_mu3356"] is False
    fallback = {"found": True, "source": "default_fallback", "probe_info": {"model_name": "MU3353"}}
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **k: fallback)
    assert bb.probe_connected_zte_model() == ("MU3353", False)

    def broken(**_k):
        raise OSError("adapter enumeration failed")

    monkeypatch.setattr(bb, "discover_zte_webui_host", broken)
    assert bb.probe_connected_zte_model() == ("", False)
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **k: {"found": False, "source": "default_fallback", "probe_info": None})
    monkeypatch.setattr(bb, "_discover_zte_adapter_records", lambda timeout_sec=4.0: [])
    monkeypatch.setattr(bb, "probe_zte_webui_host", lambda url, **_k: {"model_name": "MU3353"} if url.endswith(":80") else None)
    assert bb.probe_connected_zte_model("192.168.10.1") == ("MU3353", False)


def _no_spawn(*_a, **_k):
    raise AssertionError("spd_dump must never start next to an MU3353")


def test_backup_and_every_spd_session_refuse_before_spawning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Backup, flash, rollback and rescue all start spd_dump through run_brom_backup or SpdSession."""
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", real_guard)
    _probe(monkeypatch, "MU3353")
    monkeypatch.setattr(bb.subprocess, "Popen", _no_spawn)
    with pytest.raises(bb.UnsupportedDeviceModel):
        bb.run_brom_backup(tmp_path / "bak", tools_dir=tmp_path / "tools", authorize_device_reboot=True)
    assert not (tmp_path / "bak").exists()
    with pytest.raises(bb.UnsupportedDeviceModel):
        bb.SpdSession(tmp_path / "spd_dump", tmp_path / "work", popen_factory=_no_spawn)
    assert not (tmp_path / "work").exists()

    import flash_images

    with pytest.raises(bb.UnsupportedDeviceModel):
        flash_images._SpdSession(tmp_path / "spd_dump", tmp_path / "work2")
    assert not (tmp_path / "work2").exists()


def test_every_spd_session_reads_the_model_at_the_webui_host_the_user_gave(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """#23 follow-up: flash, rollback and rescue ignored --webui-host, so a moved WebUI always read as unverified."""
    import flash_images

    seen: list[str] = []

    def guard(webui_host: str = "auto") -> str:
        seen.append(webui_host)
        raise bb.UnsupportedDeviceModel("stop before spawning")

    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", guard)
    monkeypatch.setattr(bb.subprocess, "Popen", _no_spawn)
    for cls in (bb.SpdSession, flash_images._SpdSession):
        with pytest.raises(bb.UnsupportedDeviceModel):
            bb.open_sprd4_session(tmp_path / "spd_dump", tmp_path / "w", webui_host="192.168.10.1:8080", session_cls=cls)
    assert seen == ["192.168.10.1:8080", "192.168.10.1:8080"]
    with pytest.raises(bb.UnsupportedDeviceModel):
        bb.SpdSession(tmp_path / "spd_dump", tmp_path / "w", popen_factory=_no_spawn)
    assert seen[-1] == "auto"


@pytest.mark.parametrize(
    ("message", "title", "report_wanted"),
    [
        ("Refusing to start spd_dump: the device model is unverified (the stock WebUI did not report it).", "没能确认设备型号", False),
        ("Refusing to start spd_dump: the device reports model_name='MU3353' (F50 Pro 焕新版, Unisoc V610, not Android).", "型号不受支持", True),
    ],
)
def test_cli_explains_a_model_stop_in_chinese(
    capsys: pytest.CaptureFixture[str], message: str, title: str, report_wanted: bool
) -> None:
    """#23: the command line showed only English and filed a bug report for an unreadable model.

    A model that answers but is not MU3356 still gets the report its diagnosis asks for.
    """
    import kit

    try:
        raise RuntimeError(message) from bb.UnsupportedDeviceModel(message)
    except RuntimeError as exc:
        kit._report_cli_failure(exc)
    err = capsys.readouterr().err
    assert title in err and message in err and "Traceback" not in err
    assert ("/issues/new" in err) is report_wanted
    if not report_wanted:
        assert "--confirm-mu3356" in err and "标签" in err and "--webui-host" in err


def test_cli_keeps_the_traceback_of_a_usb_failure_that_mentions_a_model(capsys: pytest.CaptureFixture[str]) -> None:
    """codex review P2: classified by exception type, not by words in the message."""
    import kit

    try:
        raise RuntimeError("find port failed (no reboot command was sent: unsupported model_name='MF286R', only MU3356 is supported)")
    except RuntimeError as exc:
        kit._report_cli_failure(exc)
    err = capsys.readouterr().err
    assert "Traceback" in err and "find port failed" in err and "型号不受支持" not in err


def test_cli_still_offers_a_report_for_real_failures(capsys: pytest.CaptureFixture[str]) -> None:
    import kit

    try:
        raise ValueError("Flash plan missing backup_dir")
    except ValueError as exc:
        kit._report_cli_failure(exc)
    err = capsys.readouterr().err
    assert "Traceback" in err and "ValueError" in err and "反馈问题" in err
