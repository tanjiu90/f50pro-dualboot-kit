"""Regression tests for #19 (backup aborted when WebUI discovery ran out of time) and #14 (trial BCAB preimage)."""
from __future__ import annotations

import struct
import zlib

import pytest

import brom_backup as bb
from common import build_slot_bcab_block
from provision_openwrt import _expected_valid_bcabs

INCOMPLETE = {
    "found": False,
    "reason": "incomplete_ambiguity_scan",
    "host": "http://192.168.0.1:8080",
    "detail": "Discovery deadline expired before probing all correlated VID_19D2 adapters.",
}


def test_webui_discovery_gets_enough_time_for_a_cold_powershell(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}
    monkeypatch.setattr(bb, "discover_zte_webui_host", lambda **k: seen.update(k) or dict(INCOMPLETE))
    opener, meta = bb._zte_webui_login_session("pw", host="auto", timeout=2.5)
    assert opener is None and meta["reason"] == "incomplete_ambiguity_scan"
    assert seen["deadline_sec"] == bb.WEBUI_DISCOVERY_DEADLINE_SEC >= 8.0
    assert seen["require_mu3356"] is True


def _never(*_a, **_k):
    raise AssertionError("an unverified device must not be rebooted through another channel")


def test_unfinished_discovery_is_retried_instead_of_aborting_the_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    """Issue #19: the first reboot attempt raised, so the whole backup failed after 6 seconds."""
    monkeypatch.setattr(bb, "_zte_webui_login_session", lambda *a, **k: (None, dict(INCOMPLETE)))
    monkeypatch.setattr(bb, "_try_openwrt_ssh_reboot_once", _never)
    monkeypatch.setattr(bb, "_try_adb_reboot_once", _never)
    with pytest.raises(bb.WebUIDiscoveryIncomplete):
        bb._attempt_zte_webui_reboot_once("pw", host="auto")
    # The backup loop keeps going and asks again on its next tick.
    assert bb.trigger_online_reboot_once(webui_password="pw") is None


def test_webui_reboot_keeps_retrying_an_unfinished_scan_until_it_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([bb.WebUIDiscoveryIncomplete("scan"), bb.WebUIDiscoveryIncomplete("scan"), {"method": "webui_reboot_device"}])

    def attempt(*_a, **_k):
        item = next(answers)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(bb, "_attempt_zte_webui_reboot_once", attempt)
    monkeypatch.setattr(bb.time, "sleep", lambda _s: None)
    assert bb.trigger_zte_webui_reboot("pw", timeout_sec=60) == {"method": "webui_reboot_device"}
    monkeypatch.setattr(bb, "_attempt_zte_webui_reboot_once", lambda *a, **k: (_ for _ in ()).throw(bb.WebUIDiscoveryIncomplete("still busy")))
    with pytest.raises(RuntimeError, match="still busy"):
        bb.trigger_zte_webui_reboot("pw", timeout_sec=0)


@pytest.mark.parametrize("reason", ["wrong_model", "ambiguous_multiple_devices"])
def test_real_safety_blocks_still_stop_immediately(monkeypatch: pytest.MonkeyPatch, reason: str) -> None:
    monkeypatch.setattr(bb, "_zte_webui_login_session", lambda *a, **k: (None, {"ok": False, "reason": reason, "detail": reason}))
    with pytest.raises(RuntimeError, match=reason):
        bb._attempt_zte_webui_reboot_once("pw", host="auto")


def _bcab(base: bytes, slot_a: int, slot_b: int, suffix: str) -> bytes:
    blk = bytearray(base)
    blk[:4] = f"_{suffix}".encode("ascii") + b"\x00\x00"
    blk[12], blk[14] = slot_a, slot_b
    struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])) & 0xFFFFFFFF)
    return bytes(blk)


def test_resumed_provisioning_accepts_openwrt_slot_still_on_trial() -> None:
    """Issue #14: _b on trial (successful=0, tries=6) with _a at successful=1 tries=1 was rejected."""
    base = build_slot_bcab_block("a", trial=False)
    assert base[12] & 0x80, "fixture: Android _a must be marked successful"
    allowed = _expected_valid_bcabs("b", "a", base_bcabs=[base])
    reported = _bcab(base, 0x9E, 0x6F, "b")
    assert reported in allowed
    # successful=0 with no tries left can never boot: still refused.
    assert _bcab(base, 0x9E, 0x0F, "b") not in allowed
    # The states accepted before stay accepted.
    assert _bcab(base, 0x9E, 0xFF, "b") in allowed
