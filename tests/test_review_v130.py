"""Regression tests for the v1.3.0 review (2026-12-23): items 02, 03, 04, 05, 07 and 09."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import provision_openwrt as po
from provision_openwrt import _apply_usb_net_mode_transition, resolve_host_usb_net_plan

USB_GET_TPL = '{{"ok":1,"net_current":"{cur}","net_mode":"rndis","net_scope":"once","net_next":"{nxt}","net_policy_error":{err}}}'


def _once_switch(tmp_path: Path, *, live_after_set: str, saved_next: str, policy_error: int = 0, post_mode: str = "rndis"):
    """Run a once-only ncm -> rndis switch against a firmware that applies modes at the next boot."""
    plan = resolve_host_usb_net_plan(host_platform="win64", current_mode="ncm", requested_mode="rndis", persist_mode=False)
    ssh_pre, ssh_post = MagicMock(name="pre"), MagicMock(name="post")
    calls: list[tuple[str, str]] = []

    def fake(client, cmd, *, check=True, timeout=60.0):
        who = "post" if client is ssh_post else "pre"
        calls.append((who, cmd))
        if "device-usb set-net" in cmd:
            return 0, "", ""
        if "usb_get=" in cmd:
            cur = post_mode if who == "post" else live_after_set
            return 0, f"board_id=6\nusb_get={USB_GET_TPL.format(cur=cur, nxt=saved_next, err=policy_error)}\nhost_hash=h1\n", ""
        if "device-usb get" in cmd:
            return 0, USB_GET_TPL.format(cur=live_after_set, nxt=saved_next, err=policy_error) + "\n", ""
        return 0, "", ""

    with (
        patch("provision_openwrt.ssh_run", side_effect=fake),
        patch("provision_openwrt.wait_for_openwrt_ssh", return_value=ssh_post),
        patch("provision_openwrt.time.sleep"),
    ):
        _ssh, intent = _apply_usb_net_mode_transition(
            ssh_pre,
            plan=plan,
            pre_identity={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1"},
            openwrt_host="192.168.77.1",
            pw_candidates=("",),
            isolate_host=False,
            target_iface=None,
            usb_topology=None,
            out_dir=tmp_path,
        )
    return intent, calls


def test_once_only_usb_mode_is_applied_by_a_reboot(tmp_path: Path) -> None:
    """Review item 03: set-net only saves the mode for the next boot, so the once-only switch needs a reboot."""
    intent, calls = _once_switch(tmp_path, live_after_set="ncm", saved_next="rndis")
    assert intent["scope"] == "once" and intent["applied_on_reboot"] is True
    assert intent["reconnected"] is True and intent["post_usb_mode"] == "rndis"
    assert any(w == "pre" and "reboot" in c and "setsid" in c for w, c in calls)
    assert not any("uci set u30pro.usb.mode" in c for _w, c in calls), "a once-only mode is never persisted"


def test_once_only_usb_mode_never_reboots_when_it_was_not_saved(tmp_path: Path) -> None:
    for kwargs in ({"saved_next": "ncm"}, {"saved_next": "rndis", "policy_error": 1}):
        with pytest.raises(RuntimeError, match="was not saved for the next boot"):
            _once_switch(tmp_path, live_after_set="ncm", **kwargs)


def test_once_only_usb_mode_that_switched_at_once_needs_no_reboot(tmp_path: Path) -> None:
    intent, calls = _once_switch(tmp_path, live_after_set="rndis", saved_next="rndis")
    assert "applied_on_reboot" not in intent and intent["post_usb_mode"] == "rndis"
    assert not any("reboot" in c for _w, c in calls)


@pytest.mark.parametrize("bad", ["short", "x" * 64, "密码密码密码密码"])
def test_wifi_password_is_rejected_before_any_device_operation(tmp_path: Path, bad: str) -> None:
    """Review item 04: a bad Wi-Fi key used to surface only after flashing, at the OpenWrt SSH step."""
    import kit

    def forbidden(*_a, **_k):
        raise AssertionError("must not reach the device")

    args = kit.build_parser().parse_args(
        ["auto", "--profile", "3-dual-full", "--work-dir", str(tmp_path / "w"), "--wifi-password", bad, "--execute"]
    )
    with (
        patch.object(kit, "run_brom_backup", side_effect=forbidden),
        patch.object(kit, "run_brom_backup_session", side_effect=forbidden),
        patch.object(kit, "execute_flash", side_effect=forbidden),
        patch.object(kit, "assert_preflight_ready", side_effect=forbidden),
        pytest.raises(ValueError, match="8..63 printable ASCII"),
    ):
        kit.run_auto(args)
    with (
        patch.object(po, "wait_for_openwrt_ssh", side_effect=forbidden),
        pytest.raises(ValueError, match="8..63 printable ASCII"),
    ):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt", wifi_password=bad, allow_planless_dev=True, skip_openwrt_updater=True)
    po.validate_openwrt_wifi_password(None)
    po.validate_openwrt_wifi_password("")
    po.validate_openwrt_wifi_password("goodpass1")


def _p3_plan(synthetic_env: dict[str, Path], tmp_path: Path) -> tuple[Path, dict]:
    from build_images import build_profile

    (synthetic_env["tools_dir"] / "openwrt-base" / "mu300-keys").write_bytes(b"KEYS")
    out = tmp_path / "p3_resume"
    plan = build_profile(
        backup_dir=synthetic_env["backup_dir"],
        profile_id="3-dual-full",
        out_dir=out,
        tools_dir=synthetic_env["tools_dir"],
        adb_pubkey_path=synthetic_env["adb_pubkey"],
    )
    return out / "flash_plan.json", plan


def _fake_android(stage: dict, *, slot: str = "_a", uid: str = "0", tamper: str | None = None):
    def adb(_exe, args, **_k):
        if args == ["get-state"]:
            return "device\n"
        if args[:3] == ["shell", "getprop", "ro.boot.slot_suffix"]:
            return slot + "\n"
        return ""

    def su(_exe, script, **_k):
        if script == "id -u":
            return uid + "\n"
        for part, spec in stage.items():
            if isinstance(spec, dict) and f"/dev/block/by-name/{part} " in script:
                digest = "0" * 64 if part == tamper else spec["sha256"]
                return f"{digest}  -\n"
        return ""

    return adb, su


def test_resume_detector_requires_rooted_target_slot_and_matching_images(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """Review item 05: only a device that verifiably finished the OpenWrt-side stage may skip it."""
    import provision_android as pa

    _plan_path, plan = _p3_plan(synthetic_env, tmp_path)
    stage = plan["android_a_stage"]
    slot = plan["android_slot"]
    cases = {
        "ok": ({}, True),
        "wrong slot": ({"slot": "_b" if slot == "a" else "_a"}, False),
        "no root": ({"uid": "2000"}, False),
        "trustos differs": ({"tamper": f"trustos_{slot}"}, False),
        "init_boot differs": ({"tamper": f"init_boot_{slot}"}, False),
    }
    for name, (kw, expect) in cases.items():
        adb, su = _fake_android(stage, slot=kw.get("slot", f"_{slot}"), uid=kw.get("uid", "0"), tamper=kw.get("tamper"))
        with patch.object(pa, "_adb", side_effect=adb), patch.object(pa, "_su", side_effect=su):
            res = pa._detect_completed_slot_stage(Path("adb"), plan, serial=None, android_slot=slot)
        assert (res is not None) is expect, name
    with patch.object(pa, "_adb", side_effect=OSError("adb missing")):
        assert pa._detect_completed_slot_stage(Path("adb"), plan, serial=None, android_slot=slot) is None


def test_interrupted_profile3_resumes_over_adb_instead_of_waiting_for_openwrt(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    import provision_android as pa

    plan_path, plan = _p3_plan(synthetic_env, tmp_path)
    evidence = {"slot": f"_{plan['android_slot']}", "verified_partitions": {}}

    class _ReachedAdbStage(Exception):
        pass

    def openwrt_stage(*_a, **_k):
        raise AssertionError("the OpenWrt-side stage must be skipped")

    def adb_stage(*_a, **_k):
        raise _ReachedAdbStage()

    with (
        patch.object(pa, "resolve_tool", return_value=tmp_path / "adb"),
        patch.object(pa, "_detect_completed_slot_stage", return_value=evidence),
        patch.object(pa, "apply_slot_a_from_openwrt", side_effect=openwrt_stage),
        patch.object(pa, "wait_for_adb_slot_a", side_effect=adb_stage),
        pytest.raises(_ReachedAdbStage),
    ):
        pa.provision_android(plan_path=plan_path, tools_dir=synthetic_env["tools_dir"], return_to_openwrt=False)

    class _ReachedOpenwrtStage(Exception):
        pass

    with (
        patch.object(pa, "resolve_tool", return_value=tmp_path / "adb"),
        patch.object(pa, "_detect_completed_slot_stage", return_value=None),
        patch.object(pa, "apply_slot_a_from_openwrt", side_effect=_ReachedOpenwrtStage()),
        pytest.raises(_ReachedOpenwrtStage),
    ):
        pa.provision_android(plan_path=plan_path, tools_dir=synthetic_env["tools_dir"], return_to_openwrt=False)


def test_feedback_keeps_failed_checks_when_an_exit_envelope_follows() -> None:
    """Review item 07: the worker's SystemExit envelope came last, so the failed checks were lost."""
    import json

    from gui.issue_report import failed_check_names

    report = json.dumps({"verify": {"overall_status": "FAIL", "checks": {
        "openwrt_luci": {"status": "FAIL", "detail": "secret"}, "openwrt_ssh": {"status": "PASS"}}}}, indent=2)
    envelope = json.dumps({"worker_error": True, "error_type": "SystemExit", "message": "Worker exited with status 1", "where": ""})
    assert failed_check_names(report) == ["openwrt_luci"]
    assert failed_check_names(f"log\n{report}\n[ERR] SystemExit\n{envelope}\n") == ["openwrt_luci"]
    older = json.dumps({"checks": {"android_adb": {"status": "FAIL"}}})
    assert failed_check_names(f"{older}\n{report}\n{envelope}") == ["openwrt_luci"], "the latest report wins"
    assert failed_check_names(envelope) == []


def test_success_popup_describes_switching_for_the_flashed_profile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Review item 09: every profile was promised two-way 5 s switching, which only Profile 3 has."""
    from test_gui_flasher import _run_gui_hook

    def hook(app) -> None:
        from tkinter import messagebox

        shown: list[str] = []
        monkeypatch.setattr(messagebox, "showinfo", lambda _t, msg, **_k: shown.append(msg))
        for profile in ("1-android-ufi", "2-dual-stock-openwrt", "3-dual-full"):
            app._show_success_credentials_popup(tmp_path, profile)
        p1, p2, p3 = shown
        assert "切换系统" not in p1
        assert "切到原厂安卓" in p2 and "双向" not in p2
        assert "双向切换" in p3

    _run_gui_hook(monkeypatch, tmp_path, hook)


def _bcab(slot: str, a: int, b: int, *, reserved: int = 0) -> bytes:
    import struct
    import zlib

    blk = bytearray(32)
    blk[0:4] = f"_{slot}".encode("ascii") + b"\x00\x00"
    blk[4:8] = b"BCAB"
    blk[8], blk[9], blk[11] = 1, 2, reserved
    blk[12], blk[14] = a, b
    struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])) & 0xFFFFFFFF)
    return bytes(blk)


@pytest.mark.parametrize(("android_slot", "openwrt_slot"), [("a", "b"), ("b", "a")])
@pytest.mark.parametrize("reserved", [0, 1])
def test_canonical_trial_block_passes_every_later_preimage_check(
    tmp_path: Path, android_slot: str, openwrt_slot: str, reserved: int
) -> None:
    """Review item 02 / PR #20: mu300-next-boot leaves the canonical trial block, whatever the stock header said."""
    from common import build_slot_bcab_block, build_trial_bcab

    stock_android = 0xFF
    stock = _bcab(android_slot, *((stock_android, 0x0F) if android_slot == "a" else (0x0F, stock_android)), reserved=reserved)
    bdir = tmp_path / "backup"
    bdir.mkdir()
    (bdir / "misc").write_bytes(b"\x00" * 2048 + stock + b"\x00" * 2016)
    trial = tmp_path / "misc_trial.bin"
    trial.write_bytes(build_trial_bcab(stock, openwrt_slot, tries=3))
    plan = {"backup_dir": str(bdir), "operations": [{"partition": "misc", "op": "wof", "file": str(trial)}]}
    live = build_slot_bcab_block(openwrt_slot, trial=True, tries=6)
    with patch.object(po, "_read_remote_misc_state", return_value={"bcab": live, "size": 4096}):
        # The OpenWrt final commit and the later Android trial stage both re-check the same live block.
        for label in ("OpenWrt SSH final", "OpenWrt->Android trial stage"):
            res = po._verify_misc_bcab_preimage(None, expected_ow_slot=openwrt_slot, plan_obj=plan, context_label=label)
            assert res["pre_bcab"] == live
    tampered = bytearray(live)
    tampered[-1] ^= 0xFF
    with (
        patch.object(po, "_read_remote_misc_state", return_value={"bcab": bytes(tampered), "size": 4096}),
        pytest.raises(RuntimeError),
    ):
        po._verify_misc_bcab_preimage(None, expected_ow_slot=openwrt_slot, plan_obj=plan)
