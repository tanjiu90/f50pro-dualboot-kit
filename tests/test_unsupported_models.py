"""MU3353 / MU5353 (F50 Pro / U30 Pro 焕新版, Unisoc V610) brick when spd_dump kicks them: never start spd_dump."""
from __future__ import annotations

from pathlib import Path

import pytest

import brom_backup as bb
from brom_backup import refuse_unsupported_model_before_spd_dump as real_guard  # bound before conftest stubs it
from gui.diagnostics import diagnose_failure


def _probe(monkeypatch: pytest.MonkeyPatch, model: str, via_usb: bool = True) -> None:
    monkeypatch.setattr(bb, "probe_connected_zte_model", lambda webui_host="auto": (model, via_usb))


@pytest.mark.parametrize("via_usb", [True, False])
@pytest.mark.parametrize("model", ["MU3353", "MU5353"])
def test_v610_refresh_models_are_refused_wherever_they_answer(monkeypatch: pytest.MonkeyPatch, model: str, via_usb: bool) -> None:
    _probe(monkeypatch, model, via_usb)
    with pytest.raises(bb.UnsupportedDeviceModel, match="焕新版") as err:
        real_guard()
    assert diagnose_failure(str(err.value))["code"] == "UNSUPPORTED_DEVICE_MODEL"


def test_other_zte_models_are_refused_only_on_the_usb_link(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, "MU5358", True)
    with pytest.raises(bb.UnsupportedDeviceModel, match="MU5358"):
        real_guard()
    # A ZTE home router answering at 192.168.0.1 is not the device on the USB cable.
    _probe(monkeypatch, "MF286R", False)
    assert real_guard() == "MF286R"


def test_mu3356_passes_silently_and_an_unknown_model_warns(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _probe(monkeypatch, "MU3356")
    assert real_guard() == "MU3356"
    assert capsys.readouterr().err == ""
    _probe(monkeypatch, "", False)
    assert real_guard() == ""
    warning = capsys.readouterr().err
    assert "MU3353" in warning and "MU5353" in warning and "变砖" in warning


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
    monkeypatch.setattr(bb, "probe_zte_webui_host", lambda url, **_k: {"model_name": "MU3353"} if url.endswith(":80") else None)
    assert bb.probe_connected_zte_model("192.168.10.1") == ("MU3353", True)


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
