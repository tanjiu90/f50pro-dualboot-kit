"""MU3353 / MU5353 (F50 Pro / U30 Pro 焕新版, Unisoc V610) brick when spd_dump kicks them: never start spd_dump."""
from __future__ import annotations

import io
import json
import os
import plistlib
import sys
import time
from pathlib import Path

import pytest

import brom_backup as bb
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from brom_backup import spd_candidate_usb_devices as _real_usb_devices
from gui.diagnostics import diagnose_failure, parse_pnp_usb_devices


@pytest.fixture(autouse=True)
def _one_usb_device(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never look at what is plugged into the PC running the tests."""
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: [(0x19D2, 0x0246)])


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


def _world(
    monkeypatch: pytest.MonkeyPatch, adapters: list[tuple[str, str]], answers: dict[str, str], *, has_ip: bool = True
) -> None:
    """``adapters``: (adapter id, gateway) of ZTE USB adapters; ``answers``: address[:port] -> model, on USB or anywhere else."""
    recs = [
        {
            "adapter_id": a,
            "gateway_ip": gw,
            "source": "vid_19d2_gateway",
            "local_ip": gw.rsplit(".", 1)[0] + ".100" if has_ip else None,
            "networks": [],
        }
        for a, gw in adapters
    ]
    fallback = {"adapter_id": "fb", "gateway_ip": "192.168.0.1", "source": "default_fallback", "local_ip": None, "networks": []}
    monkeypatch.setattr(bb, "_resolve_discovery_records_ex", lambda timeout_sec=4.0: (recs or [fallback], False))
    monkeypatch.setattr(bb, "_discover_zte_adapter_records", lambda timeout_sec=4.0: recs)

    def answer(url: str, **_k: object) -> dict | None:
        address = url.split("//")[1]
        model = answers.get(address) or (answers.get(address.split(":")[0]) if address.endswith(":8080") else None)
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
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")  # the label of one device says nothing about the other
    for relaunch in (False, True):
        with pytest.raises(bb.UnsupportedDeviceModel, match="more than one device") as err:
            real_guard(checked_before=relaunch)
    assert diagnose_failure(str(err.value))["code"] == "SEVERAL_USB_DEVICES"
    # The WebUI of one was moved to a port only --webui-host knows (codex review 2, P0-01).
    _world(monkeypatch, two, {"192.168.0.1:9000": "MU3356"})
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    with pytest.raises(bb.UnsupportedDeviceModel, match="more than one device"):
        real_guard("192.168.0.1:9000")
    _world(monkeypatch, two, {"192.168.0.1": "MU3356", "192.168.1.1": "MU3353"})
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        real_guard()


def test_a_second_device_without_a_network_adapter_is_noticed_too(monkeypatch: pytest.MonkeyPatch) -> None:
    """A refresh unit (19D2:1405) has no network driver on Windows, so only the USB device list shows it."""
    _world(monkeypatch, [("usb", "192.168.0.1")], {"192.168.0.1": "MU3356"})
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: [(0x19D2, 0x0246), (0x19D2, 0x1405)])
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    for relaunch in (False, True):
        with pytest.raises(bb.UnsupportedDeviceModel, match="more than one device"):
            real_guard(checked_before=relaunch)
    for unknown in (None, []):
        monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda d=unknown: d)
        assert real_guard() == "MU3356", "a system that cannot list USB devices is not locked out"
    # Plugged in while the model of the first one was being read.
    lists = iter([[(0x19D2, 0x0246)], [(0x19D2, 0x0246), (0x19D2, 0x1405)]])
    monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: next(lists))
    with pytest.raises(bb.UnsupportedDeviceModel, match="more than one device"):
        real_guard()


def test_a_relaunch_inside_the_download_window_does_not_wait_for_a_webui(monkeypatch: pytest.MonkeyPatch) -> None:
    """agy review P1-1: the window lasts about 1.5 s, and scanning for a WebUI took 4 s or more."""
    scans: list[str] = []
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda host="auto": scans.append(host) or ("MU3353", True))
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    for in_window in ([(0x1782, 0x4D00)], []):
        monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda d=in_window: d)
        assert real_guard(checked_before=True) == "" and scans == []
        with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
            real_guard()
        scans.clear()
    # A ZTE system is back on the USB, or this system cannot tell: read the model again.
    for back in ([(0x19D2, 0x0246)], None):
        monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda d=back: d)
        with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
            real_guard(checked_before=True)


def test_usb_device_list_has_devices_not_interfaces(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    listed = _real_usb_devices
    stock = (0x19D2, 0x0246)
    ids = [
        r"USB\VID_19D2&PID_0246\MF1234",
        r"USB\VID_19D2&PID_0246&MI_00\6&1&0&0000",
        r"USB\VID_19D2&PID_0246&MI_02\6&1&0&0002",
        r"USB\VID_1782&PID_4021\an-unrelated-unisoc-phone",
        r"USB\ROOT_HUB30\4&1",
        r"USB\VID_046D&PID_C52B\mouse",
    ]
    monkeypatch.setattr(bb, "detect_host_platform", lambda: "win64")
    monkeypatch.setattr(bb, "_present_usb_pnp_ids", lambda: ids)
    assert listed() == [stock]
    for vid, pid in ((0x19D2, 0x1405), (0x1D6B, 0x0104), (0x1782, 0x4D00)):
        monkeypatch.setattr(bb, "_present_usb_pnp_ids", lambda: [*ids, rf"USB\VID_{vid:04X}&PID_{pid:04X}\x"])  # noqa: B023
        assert listed() == [stock, (vid, pid)]

    def broken() -> list[str]:
        raise OSError("no cfgmgr32")

    monkeypatch.setattr(bb, "_present_usb_pnp_ids", broken)
    assert listed() is None

    monkeypatch.setattr(bb, "detect_host_platform", lambda: "linux-x86_64")
    for name, vid, pid in (("usb1", "1d6b", "0002"), ("1-1", "19d2", "0246"), ("1-2", "1d6b", "0104")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "idVendor").write_text(vid + "\n", encoding="ascii")
        (tmp_path / name / "idProduct").write_text(pid + "\n", encoding="ascii")
    (tmp_path / "1-1_1.0").mkdir()  # an interface has no idVendor
    monkeypatch.setattr(bb, "_SYS_USB_DEVICES", tmp_path)
    assert sorted(listed()) == [stock, (0x1D6B, 0x0104)], "root hubs are 1D6B as well"
    monkeypatch.setattr(bb, "_SYS_USB_DEVICES", tmp_path / "missing")
    assert listed() is None

    zte = {"idVendor": 0x19D2, "idProduct": 0x0246, "locationID": 7}
    hub = {"idVendor": 0x05E3, "idProduct": 1, "locationID": 1, "IORegistryEntryChildren": [zte]}
    assert bb._ioreg_usb_devices(plistlib.dumps([hub, zte])) == [(0x05E3, 1), stock]
    assert bb._ioreg_usb_devices(plistlib.dumps([hub, {**zte, "locationID": 8}])) == [(0x05E3, 1), stock, stock]
    # agy review P1-1: one MU3356 counted once per interface locked every Mac out.
    interfaces = [{"idVendor": 0x19D2, "idProduct": 0x0246, "bInterfaceNumber": n} for n in range(4)]
    composite = {**zte, "IORegistryEntryChildren": [{"IORegistryEntryName": "driver", "IORegistryEntryChildren": interfaces}]}
    assert bb._ioreg_usb_devices(plistlib.dumps([composite, {**hub, "IORegistryEntryChildren": [composite]}])) == [stock, (0x05E3, 1)]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows device list")
def test_usb_device_list_is_read_from_the_real_system() -> None:
    ids = bb._present_usb_pnp_ids()
    assert all(i.upper().startswith("USB\\") for i in ids)
    assert isinstance(_real_usb_devices(), list)


def test_an_answer_not_bound_to_the_usb_adapter_proves_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P0-1: without the adapter's address, or over HTTPS, the request may leave through Wi-Fi."""
    usb = [("usb", "192.168.0.1")]
    _world(monkeypatch, usb, {"192.168.0.1": "MU3356"}, has_ip=False)
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard()
    _world(monkeypatch, usb, {"192.168.0.1:9000": "MU3356"}, has_ip=False)
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard("192.168.0.1:9000")
    _world(monkeypatch, usb, {"192.168.0.1:443": "MU3356", "192.168.0.1:9000": "MU3356"})
    with pytest.raises(bb.UnsupportedDeviceModel, match="model is unverified"):
        real_guard("https://192.168.0.1")
    assert real_guard("192.168.0.1:9000") == "MU3356"


@pytest.mark.parametrize("typed", ["MU3356", "MF286R", ""])
@pytest.mark.parametrize("relaunch", [False, True])
def test_a_refresh_unit_seen_once_is_never_forgotten(monkeypatch: pytest.MonkeyPatch, typed: str, relaunch: bool) -> None:
    """codex review 2, P0-03: the answer of the typed address used to replace the model already read."""
    _world(monkeypatch, [], {"192.168.0.1": "MU3353", "192.168.10.1": typed})
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    for host in ("192.168.10.1", "not a host"):
        with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
            real_guard(host, checked_before=relaunch)


def test_the_real_session_checks_every_launch_and_never_starts_next_to_a_refresh_unit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """codex review P2-5: through the production SpdSession, only the process and the network are fake."""
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", real_guard)
    _world(monkeypatch, [("usb", "192.168.0.1")], {"192.168.0.1": "MU3356"})
    launched: list[list[str]] = []

    class _Missed:
        """spd_dump that loses the port right away, as on a missed download window."""

        def __init__(self, cmd: list[str], **_k: object) -> None:
            launched.append(cmd)
            self.stdout = io.StringIO("Waiting for boot_diag\nConnection failed\n")
            self.stdin = io.StringIO()
            self.returncode = 1
            if len(launched) == 2:  # the user swaps the device while the tool retries
                _world(monkeypatch, [("usb", "192.168.0.1")], {"192.168.0.1": "MU3353"})

        def poll(self) -> int:
            return 1

        def wait(self, timeout: float | None = None) -> int:
            return 1

        def kill(self) -> None:
            return None

        terminate = kill

    monkeypatch.setattr(bb.subprocess, "Popen", _Missed)
    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版"):
        bb.open_sprd4_session(tmp_path / "spd_dump", tmp_path / "w")
    assert len(launched) == 2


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


def test_a_backup_grabs_the_port_again_without_scanning_the_network(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review P1-1, through run_brom_backup: the relaunch must fit into the open download window."""
    monkeypatch.setattr(bb, "refuse_unsupported_model_before_spd_dump", real_guard)
    scans: list[str] = []
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda host="auto": scans.append(host) or ("MU3356", True))
    monkeypatch.setattr(bb, "build_spd_invocation", lambda _t, args, **_k: (["spd_dump", *args], {"mode": "direct"}))
    monkeypatch.setattr(bb, "trigger_online_reboot_once", lambda **_k: None, raising=False)
    launched: list[int] = []

    class _Missed:
        returncode = 1

        def __init__(self, *_a: object, **_k: object) -> None:
            launched.append(1)
            monkeypatch.setattr(bb, "spd_candidate_usb_devices", lambda: [(0x1782, 0x4D00)])
            self.stdout = io.StringIO("Waiting for dl_diag\nConnection failed\n")
            self.stdin = io.StringIO()

        def poll(self) -> int:
            return 1

        def wait(self, timeout: float | None = None) -> int:
            return 1

        def kill(self) -> None:
            return None

        terminate = kill

    monkeypatch.setattr(bb.subprocess, "Popen", _Missed)
    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    with pytest.raises(Exception, match="(?i)connection failed|spd_dump"):
        bb.run_brom_backup(tmp_path / "bak", tools_dir=tmp_path / "tools", authorize_device_reboot=True)
    assert len(launched) == 4 and len(scans) == 1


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


@pytest.mark.parametrize("command", [["backup", "--output-dir", "x"], ["flash", "--plan", "p"], ["rollback-a", "--plan", "p"], ["auto", "--profile", "3-dual-full"], ["rescue-slot", "--work-dir", "w"]])
def test_cli_confirmation_flag_reaches_the_guard(monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    import kit

    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV, raising=False)
    args = kit.build_parser().parse_args([*command, "--confirm-mu3356"])
    kit._apply_model_confirmation(args)
    assert bb.os.environ[bb.CONFIRMED_MODEL_ENV] == "MU3356"
    monkeypatch.delenv(bb.CONFIRMED_MODEL_ENV)
    kit._apply_model_confirmation(kit.build_parser().parse_args(command))
    assert bb.CONFIRMED_MODEL_ENV not in bb.os.environ
    # A confirmation left in the shell was about whatever was plugged in then; only the GUI may hand one over.
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    monkeypatch.delenv("F50PRO_GUI_WORKER", raising=False)
    kit._apply_model_confirmation(kit.build_parser().parse_args(command))
    assert bb.CONFIRMED_MODEL_ENV not in bb.os.environ
    monkeypatch.setenv(bb.CONFIRMED_MODEL_ENV, "MU3356")
    monkeypatch.setenv("F50PRO_GUI_WORKER", "1")
    kit._apply_model_confirmation(kit.build_parser().parse_args(command))
    assert bb.os.environ[bb.CONFIRMED_MODEL_ENV] == "MU3356"


class _Inline:
    """threading.Thread that runs its target at once."""

    def __init__(self, target, daemon=False) -> None:
        self._target = target

    def start(self) -> None:
        self._target()


def _run_gui_task(app, fn, **kw) -> None:
    app._launch_bg_task("t", fn, **kw)
    app._drain_ui_queue()
    app._set_busy(False, "")


def test_gui_passes_confirmation_only_after_the_user_read_the_label(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from test_gui_flasher import _run_gui_hook

    def hook(app) -> None:
        from tkinter import messagebox

        import gui.flasher_app as fa

        app._refresh_env_cards_async = lambda *_a, **_k: None  # would inspect the drivers of the PC running the tests
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        asked: list[str] = []
        answers = {"yes": True}
        monkeypatch.setattr(messagebox, "askyesno", lambda _t, msg, **_k: asked.append(msg) or answers["yes"])
        monkeypatch.setattr(messagebox, "showinfo", lambda *_a, **_k: None)
        seen: list[str | None] = []

        def run(**kw) -> None:
            _run_gui_task(app, lambda c: seen.append(app._worker_env_from_cfg(c).get("F50PRO_CONFIRMED_MODEL")), **kw)

        # Stock Android reports its model, so nothing is asked and the worker checks it.
        app.last_usb_state = {"present_modes": ["stock_android"]}
        run(uses_spd_dump=True)
        assert seen == [None] and asked == []
        # agy review P1-4: 1D6B:0104 is any Linux gadget, so our OpenWrt is asked about as well, before it can fail.
        app.last_usb_state = {"present_modes": ["openwrt"]}
        run(uses_spd_dump=True)
        assert seen[-1] == "MU3356" and len(asked) == 1 and "MU3353" in asked[-1]
        run()
        assert seen[-1] is None and len(asked) == 1, "an offline task gets no confirmation"
        asked.clear()

        # The model could not be read: from now on every operation asks about the device plugged in at that moment.
        app.last_usb_state = {"present_modes": []}
        app._show_diag_banner(diagnose_failure("Refusing to start spd_dump: the device model is unverified"))
        app._run_diag_fix()
        assert asked == [], "asked when the operation starts, not before a device may be swapped"
        run()
        assert seen[-1] is None and asked == []
        for n in (1, 2):
            run(uses_spd_dump=True)
            assert seen[-1] == "MU3356" and len(asked) == n and "MU3353" in asked[-1]
            assert "F50PRO_CONFIRMED_MODEL" not in app._worker_env_from_cfg(app._snapshot_config())
        answers["yes"] = False
        done = len(seen)
        run(uses_spd_dump=True)
        assert len(seen) == done, "answering no does not start the operation"

    _run_gui_hook(monkeypatch, tmp_path, hook)


@pytest.mark.parametrize("earlier_lock", [False, True])
def test_gui_keeps_the_write_lock_unless_nothing_was_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, earlier_lock: bool
) -> None:
    """codex review P1-7: stopping to ask for the model used to lock the user out of the retry it had just asked for."""
    from test_gui_flasher import _run_gui_hook

    plan = tmp_path / "s" / "build" / "flash_plan.json"
    run_dir = plan.parent / "rollback-run"
    run_dir.mkdir(parents=True)
    lock = run_dir / "active_write_intent.json"
    old = json.dumps({"attempt_id": "earlier", "state": "in_progress", "started_epoch": time.time() - 900})

    def hook(app) -> None:
        from tkinter import messagebox

        import gui.flasher_app as fa

        app._refresh_env_cards_async = lambda *_a, **_k: None
        monkeypatch.setattr(fa.threading, "Thread", _Inline)
        monkeypatch.setattr(messagebox, "askyesno", lambda *_a, **_k: True)
        state: dict = {}

        def worker(*_a, **_k) -> tuple[int, str]:
            assert json.loads(lock.read_text(encoding="utf-8"))["state"] == "in_progress"
            if state:
                (run_dir / "rollback_state.json").write_text(json.dumps(state), encoding="utf-8")
            return 1, "Refusing to start spd_dump: the device model is unverified"

        app._run_subprocess_streaming = worker

        def rollback() -> None:
            if earlier_lock:
                lock.write_text(old, encoding="utf-8")
            else:
                lock.unlink(missing_ok=True)
            app._execute_controlled_rollback(plan, expected_plan_sha="a" * 64, expected_rollback_sha="b" * 64)
            app._drain_ui_queue()
            app._set_busy(False, "")
            assert app.last_diag["code"] == "MODEL_UNVERIFIED"

        def nothing_written() -> bool:
            if earlier_lock:
                return lock.read_text(encoding="utf-8") == old  # the earlier unfinished write is still unresolved
            return not lock.exists()

        def kept() -> bool:
            return json.loads(lock.read_text(encoding="utf-8"))["state"] == "failed_reconcile_required"

        rollback()  # no record at all: the worker stopped before it could have written anything
        assert nothing_written()
        state.update(status="ROLLBACK_WRITING", device_mutated=True)
        rollback()
        assert kept()
        state.update(status="ROLLBACK_STARTED", device_mutated=False)
        rollback()
        assert nothing_written()

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_an_unfinished_write_keeps_the_lock_whatever_its_file_time(tmp_path: Path) -> None:
    """agy review P1-3: FAT32 rounds file times down to 2 s, which made a record written just now look like an old one."""
    from gui.flasher_app import _earlier_unfinished_attempt, _settle_failed_write_intent

    run = tmp_path / "flash-run"
    run.mkdir()
    lock, state, stage = run / "active_write_intent.json", run / "flash_state.json", run / "android_stage_state.json"
    started = time.time()

    def released(status: str, mutated: bool, age: float) -> bool:
        lock.write_text("{}", encoding="utf-8")
        state.write_text(json.dumps({"status": status, "device_mutated": mutated}), encoding="utf-8")
        os.utime(state, (started - age, started - age))
        done = _settle_failed_write_intent(lock, state, {"started_epoch": started}, previous=None)
        assert done is not lock.exists()
        return done

    assert not released("FLASH_WRITING", True, 1.9) and not released("FLASH_WRITING", True, 3600)
    assert not released("FLASH_AND_READBACK_VERIFIED", True, 1.9), "written by this attempt, which failed later"
    assert released("FLASH_AND_READBACK_VERIFIED", True, 3600)
    assert released("FLASH_FAILED", False, 0)
    for status in ("ANDROID_STAGE_WRITING", "ANDROID_BOOT_FLAG_WRITING"):
        stage.write_text(json.dumps({"status": status, "device_mutated": True}), encoding="utf-8")
        assert not released("FLASH_AND_READBACK_VERIFIED", True, 3600)
    stage.write_text(json.dumps({"status": "ANDROID_STAGE_VERIFIED", "device_mutated": True}), encoding="utf-8")
    assert released("FLASH_FAILED", False, 0)

    # A repair that never reached the device: the earlier lock and its record go back together (a v1.4.0 record here,
    # which does not prove that nothing was written).
    def left_behind(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        os.utime(path, (started - 900, started - 900))

    lock_text, old_record = '{"state": "in_progress"}', '{"status": "ROLLBACK_STARTED", "device_mutated": false}'
    for had_record in (True, False):
        left_behind(lock, lock_text)
        state.unlink()
        if had_record:
            left_behind(state, old_record)
        previous = _earlier_unfinished_attempt(lock, state)
        state.write_text('{"status": "ROLLBACK_STARTED", "device_mutated": false, "write_recorded_first": true}', encoding="utf-8")
        assert not _settle_failed_write_intent(lock, state, {"started_epoch": started}, previous=previous)
        assert lock.read_text(encoding="utf-8") == lock_text and abs(lock.stat().st_mtime - (started - 900)) < 3
        assert state.exists() is had_record and (not had_record or state.read_text(encoding="utf-8") == old_record)
    lock.unlink()
    assert _earlier_unfinished_attempt(lock, state) is None
    state.write_text('{"status": "FLASH_WR', encoding="utf-8")
    assert not _settle_failed_write_intent(lock, state, {"started_epoch": started}, previous=None)


def test_gui_does_not_flash_over_a_write_the_command_line_left_unfinished(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """agy review P2-1: the command line leaves a record but no lock."""
    from test_gui_flasher import _run_gui_hook

    record = tmp_path / "s" / "build" / "flash-run" / "flash_state.json"
    record.parent.mkdir(parents=True)

    def hook(app) -> None:
        from tkinter import messagebox

        asked: list[str] = []
        monkeypatch.setattr(messagebox, "askyesno", lambda _t, msg, **_k: asked.append(msg) or False)
        record.write_text('{"status": "FLASH_FAILED", "device_mutated": false}', encoding="utf-8")
        assert app._check_reconcile_write_intent(tmp_path / "s") and asked == []
        record.write_text('{"status": "FLASH_WRITING", "device_mutated": true}', encoding="utf-8")
        assert not app._check_reconcile_write_intent(tmp_path / "s")
        assert "flash-run/flash_state.json" in asked[-1]
        # A task is running: these must not first clear what is on screen or change the session directory.
        warned: list[str] = []
        monkeypatch.setattr(messagebox, "showwarning", lambda title, *_a, **_k: warned.append(title))
        app._trusted_runtime_available = True
        app._reconcile_preview = app._rescue_preview = {"kept": True}
        app.busy = True
        for action in (app._action_backup_only, app._action_rescue_probe, app._action_reconcile_check):
            action()
        app.busy = False
        assert warned == ["任务进行中"] * 3 and app._reconcile_preview == app._rescue_preview == {"kept": True}

    _run_gui_hook(monkeypatch, tmp_path, hook)


def test_radar_names_a_refresh_unit_instead_of_seeing_nothing() -> None:
    """agy review P2-4: 19D2:1405 was shown as "no device", so its owner kept replugging it."""
    unit = [{"PNPDeviceID": r"USB\VID_19D2&PID_1405\2", "Name": "ZTE"}]
    known = parse_pnp_usb_devices(unit, webui_info={"model_name": "MU3353", "webui_host": "http://192.168.0.1"})
    assert [i["code"] for i in known["issues"]] == ["WRONG_DEVICE_MODEL"]
    unknown = parse_pnp_usb_devices(unit)
    assert [i["code"] for i in unknown["issues"]] == ["OTHER_ZTE_DEVICE"] and "标签" in unknown["label"]
    assert [i["code"] for i in parse_pnp_usb_devices([])["issues"]] == ["DEVICE_DISCONNECTED"]


def test_radar_does_not_blame_the_device_for_a_router_that_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P2-2: a ZTE home router at 192.168.0.1 disabled every button for a real MU3356."""
    stock = [{"PNPDeviceID": r"USB\VID_19D2&PID_0246\1", "Name": "F50 Pro"}]

    def codes(model: str, correlated: bool) -> list[str]:
        info = {"model_name": model, "webui_host": "http://192.168.0.1:8080", "webui_usb_correlated": correlated}
        return [i["code"] for i in parse_pnp_usb_devices(stock, webui_info=info)["issues"]]

    assert codes("MF286R", False) == ["WEBUI_NOT_REACHABLE_YET"]
    assert codes("MF286R", True) == codes("MU3353", True) == codes("MU5353", False) == ["WRONG_DEVICE_MODEL"]
    assert codes("MU3356", True) == codes("MU3356", False) == []


def test_a_missing_usb_port_is_not_reported_as_an_unsupported_model() -> None:
    """codex review P2-3: the message quotes whichever WebUI answered."""
    text = "find port failed (no reboot command was sent: unsupported model_name='{}', only MU3356 is supported)"
    assert diagnose_failure(text.format("MF286R"))["code"] == "BROM_HANDSHAKE_FAILED"
    assert diagnose_failure(text.format("MU3353"))["code"] == "UNSUPPORTED_DEVICE_MODEL"
    for swapped in ("Connected hardware is NOT the previewed device", "Rescue preview has no unit identity; re-run"):
        assert diagnose_failure(swapped)["code"] == "RESCUE_PREVIEW_STALE"
    assert diagnose_failure("connected hardware is NOT the backup source device")["code"] == "DEVICE_IDENTITY_MISMATCH"
    refusal = "Refusing to start spd_dump: the USB-connected ZTE device reports model_name='MU5358'; "
    assert diagnose_failure(refusal + "find port failed")["code"] == "UNSUPPORTED_DEVICE_MODEL"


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
        (bb.SEVERAL_USB_DEVICES_MSG, "不止一台", False),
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
    if "unverified" in message:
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
