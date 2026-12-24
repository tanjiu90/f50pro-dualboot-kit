"""Regression tests for Stage 2B claudex full-audit hardening across scripts, assets, and GUI."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def test_resolve_tool_excludes_cwd_on_win32_and_frozen_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import common

    empty_tools = tmp_path / "tools"
    empty_tools.mkdir()
    decoy = tmp_path / "spd_dump.exe"
    decoy.write_bytes(b"DECOY")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(common, "_host_is_windows", lambda: True)
    monkeypatch.delenv("PATH", raising=False)

    with pytest.raises(FileNotFoundError, match="Tool 'spd_dump' not found"):
        common.resolve_tool("spd_dump", empty_tools, platform_id="win64")

    monkeypatch.setenv("PATH", str(tmp_path / "other_bin"))
    monkeypatch.setattr(common.sys, "frozen", True, raising=False)
    with patch("common.shutil.which", return_value=str(decoy)) as m_which:
        with pytest.raises(FileNotFoundError):
            common.resolve_tool("spd_dump", empty_tools, platform_id="win64")
        m_which.assert_not_called()


def test_rollback_uid_required_misc_toctou_and_initial_state(
    tmp_path: Path, synthetic_env: dict[str, Path]
) -> None:
    import flash_images as fi
    from common import build_slot_bcab_block, write_json

    bdir = synthetic_env["backup_dir"]
    out_dir = tmp_path / "work"
    out_dir.mkdir()
    (out_dir / "stage3").mkdir()
    stock_misc = (bdir / "misc").read_bytes()
    rb_bcab = fi.derive_expected_rollback_bcab(stock_misc[2048:2080], "a")
    (out_dir / "stage3" / "misc_rollback_a.bin").write_bytes(rb_bcab)

    plan_path = out_dir / "flash_plan.json"
    sums_sha = fi.sha256_file(bdir / "SHA256SUMS.txt")
    plan_obj = {
        "backup_dir": str(bdir),
        "out_dir": str(out_dir),
        "backup_sha256sums_sha256": sums_sha,
        "android_slot": "a",
        "openwrt_slot": "b",
        # Deliberately omit device_identity to verify execute=True rejects missing plan_uid
    }
    write_json(plan_path, plan_obj)

    with (
        patch("inspect_backup.inspect_backup_dir", return_value={"android_slot": "a", "openwrt_slot": "b", "device_identity": {"unit_identity_sha256": "aa" * 32}}),
        pytest.raises(ValueError, match="without verified plan and backup device identities"),
    ):
        fi.execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], execute=True)

    # Now supply matching UID, verify stale rollback_state.json gets overwritten with ROLLBACK_STARTED if session open fails
    plan_obj["device_identity"] = {"unit_identity_sha256": "aa" * 32}
    write_json(plan_path, plan_obj)
    run_dir = out_dir / "rollback-run"
    run_dir.mkdir(parents=True)
    write_json(run_dir / "rollback_state.json", {"status": "ROLLBACK_A_VERIFIED", "stale": True})

    with (
        patch("inspect_backup.inspect_backup_dir", return_value={"android_slot": "a", "openwrt_slot": "b", "device_identity": {"unit_identity_sha256": "aa" * 32}}),
        patch("flash_images.resolve_tool", return_value=tmp_path / "spd_dump"),
        patch("flash_images.open_sprd4_session", side_effect=RuntimeError("session failed early")),
        pytest.raises(RuntimeError, match="session failed early"),
    ):
        fi.execute_rollback_a(plan_path, tools_dir=synthetic_env["tools_dir"], execute=True)

    st = json.loads((run_dir / "rollback_state.json").read_text(encoding="utf-8"))
    assert st["status"] == "ROLLBACK_STARTED" and "stale" not in st


def test_build_images_rescue_nonstandalone_braces_and_token_validation(tmp_path: Path) -> None:
    import build_images as bi
    from common import encode_lz4_legacy_stored, encode_newc_cpio

    # 1. Unsafe usb_mode or rollback_token rejected before shell template rendering
    with pytest.raises(ValueError, match="Unsafe or invalid usb_mode"):
        bi.build_magisk_init_boot_pure_python(
            stock_init_boot=b"dummy",
            magisk_apk_path=tmp_path / "m.apk",
            adb_key_line="ssh-rsa AAA",
            known_good_b_bcab=None,
            usb_mode="rndis;reboot",
            enable_return_b_timer=False,
            env_dir=tmp_path / "env",
        )
    with pytest.raises(ValueError, match="Unsafe or invalid rollback_token"):
        bi.build_magisk_init_boot_pure_python(
            stock_init_boot=b"dummy",
            magisk_apk_path=tmp_path / "m.apk",
            adb_key_line="ssh-rsa AAA",
            known_good_b_bcab=None,
            usb_mode="rndis",
            enable_return_b_timer=True,
            env_dir=tmp_path / "env",
            rollback_token="abc;reboot",
        )

    # 2. Non-standalone `rescue() { cmd1` and `cmd_last; }` preserve braces cleanly during splice
    weird_init = (
        "#!/bin/sh\n"
        "rescue() { echo pre_step\n"
        "    [ -z \"$misc\" ] || restore_android || log 'Android next-boot restoration failed'\n"
        "    echo done_step; }\n"
    )
    in_lz4 = encode_lz4_legacy_stored(encode_newc_cpio([{"name": "init", "mode": 0o100755, "data": weird_init.encode("utf-8")}]))
    out_lz4 = bi.retarget_openwrt_initramfs_for_slots(in_lz4, android_slot="a", openwrt_slot="b")
    out_txt = [e["data"] for e in bi.parse_newc_cpio(bi.decompress_lz4_legacy(out_lz4)) if e["name"] == "init"][0].decode("utf-8")
    assert "rescue() { echo pre_step" in out_txt
    assert "echo done_step; }" in out_txt
    assert "MU300-PERSIST-BEGIN (initramfs-rescue" in out_txt


def test_host_network_windows_unplugged_hidden_adapter(tmp_path: Path) -> None:
    import host_network as hn
    from common import write_json

    snap = tmp_path / "snap.json"
    write_json(
        snap,
        {
            "applied_static_ip": "192.168.77.12",
            "entries": [{"platform": "win64", "name": "F50 NCM", "pnp_id": r"USB\VID_1D6B&PID_0104\1", "dhcp": True}],
        },
    )

    with (
        patch.object(hn, "_check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(hn, "_snapshot_windows_adapter", return_value={"platform": "win64", "name": "F50 NCM", "found": False}),
    ):
        res_abs = hn.restore_network_snapshot(snap, force=False)
    assert res_abs["results"][0]["status"] == "already_absent_unplugged"

    ps_calls: list[str] = []
    with (
        patch.object(hn, "_check_windows_f50_usb_disconnected", return_value={"query_ok": True, "connected_count": 0}),
        patch.object(
            hn,
            "_snapshot_windows_adapter",
            return_value={
                "platform": "win64",
                "name": "F50 NCM",
                "found": True,
                "pnp_id": r"USB\VID_1D6B&PID_0104\1",
                "status": "Disconnected",
                "ips": [],
                "static_ips": ["192.168.77.12"],
            },
        ),
        patch.object(hn, "_ps", side_effect=lambda c, **k: ps_calls.append(c) or '{"found":true,"errors":[]}'),
    ):
        res_hidden = hn.restore_network_snapshot(snap, force=False)
    assert res_hidden["results"][0]["status"] == "restored_dhcp"
    assert "-IncludeHidden" in ps_calls[0]


def test_provision_openwrt_no_sysd_restart_and_once_no_reboot(tmp_path: Path) -> None:
    import provision_openwrt as po

    prov_src = (REPO_ROOT / "scripts" / "provision_openwrt.py").read_text(encoding="utf-8")
    assert "mu300-sysd restart" not in prov_src

    prov_and_src = (REPO_ROOT / "scripts" / "provision_android.py").read_text(encoding="utf-8")
    assert "stage3_dir.mkdir(parents=True, exist_ok=True)" in prov_and_src

    plan_once = po.resolve_host_usb_net_plan(
        host_platform="win64", current_mode="ncm", requested_mode="rndis", persist_mode=False
    )
    assert plan_once["permanent"] is False

    ran_cmds: list[str] = []

    def _fake_ssh(client, cmd, *, check=True, timeout=60.0):
        ran_cmds.append(cmd)
        if "board_id=" in cmd:
            return 0, "board_id=6\nusb_mode=rndis\nhost_hash=h1\n", ""
        return 0, "", ""

    with patch("provision_openwrt.ssh_run", side_effect=_fake_ssh), patch("provision_openwrt.time.sleep"):
        _, intent = po._apply_usb_net_mode_transition(
            MagicMock(),
            plan=plan_once,
            pre_identity={"board_id": "6", "usb_mode": "ncm", "host_hash": "h1"},
            openwrt_host="192.168.77.1",
            pw_candidates=("",),
            isolate_host=False,
            target_iface=None,
            usb_topology=None,
            out_dir=tmp_path,
        )
    assert intent["post_usb_mode"] == "rndis"
    assert not any("reboot" in c for c in ran_cmds)


def test_assets_and_openwrt_updater_hardening() -> None:
    import build_patch as bp
    import importlib.util

    # 1. template.yaml & openclash-uci-apply.sh
    tpl = (REPO_ROOT / "assets/openwrt-patch/openclash-clean/template.yaml").read_text(encoding="utf-8")
    assert "allow-lan: false" in tpl and "bind-address: '127.0.0.1'" in tpl and "external-controller: 127.0.0.1:9090" in tpl
    apply_sh = (REPO_ROOT / "assets/openwrt-patch/openclash-clean/openclash-uci-apply.sh").read_text(encoding="utf-8")
    assert "dashboard_password" in apply_sh

    # 2. repeater.rpcd no \b in POSIX ERE
    rep_uc = (REPO_ROOT / "assets/openwrt-patch/wifi-repeater/f50pro-repeater.rpcd").read_text(encoding="utf-8")
    assert r"\bdev" not in rep_uc and "(^|\\s)dev\\s+(\\S+)" in rep_uc

    # 3. f50pro-updater.js DOM-global-free textContent helper
    upd_js = (REPO_ROOT / "assets/openwrt-patch/updater/f50pro-updater.js").read_text(encoding="utf-8")
    assert "function textEl(" in upd_js and "el.textContent = String(" in upd_js and "textEl('div', { 'class': 'f50u-log' }, rem.changelog)" in upd_js

    # 4. f50pro-patch-updater.py shell rpcd + deferred f50pro-updater reload
    spec = importlib.util.spec_from_file_location("_upd_mod_v1211", REPO_ROOT / "assets/openwrt-patch/updater/f50pro-patch-updater.py")
    assert spec and spec.loader
    upd_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upd_mod)

    # Verify parse of build_patch traversal guard reference
    assert "Modular addon {aid} path traversal forbidden" in (REPO_ROOT / "scripts" / "build_patch.py").read_text(encoding="utf-8")
    assert "sleep 1 && /etc/init.d/f50pro-updater restart" in (REPO_ROOT / "assets/openwrt-patch/updater/f50pro-patch-updater.py").read_text(encoding="utf-8")


def test_diagnostics_offline_and_patch_manager_v1211(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import gui.diagnostics as diag
    import gui.github_updater as gu
    import gui.patch_manager as pm

    # 1. ensure_adb_pubkey preserves existing private adbkey and derives pubkey
    fake_home = tmp_path / "home"
    (fake_home / ".android").mkdir(parents=True)
    priv = fake_home / ".android" / "adbkey"
    priv.write_text("PRIVATE-KEY-KEEP-ME", encoding="utf-8")
    adb_exe = tmp_path / "tools" / "host-tools-win64" / "platform-tools" / "adb.exe"
    adb_exe.parent.mkdir(parents=True)
    adb_exe.write_bytes(b"ADB")

    monkeypatch.setattr(diag.Path, "home", classmethod(lambda cls: fake_home))
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd, **kw):
        seen_cmds.append(cmd)
        return MagicMock(returncode=0, stdout="ssh-rsa DERIVED_PUBKEY test@host\n", stderr="")

    with patch("gui.diagnostics.subprocess.run", side_effect=_fake_run):
        res_adb = diag.ensure_adb_pubkey(tmp_path / "tools")
    assert res_adb["ok"] is True and res_adb.get("derived_from_existing_key") is True
    assert priv.read_text(encoding="utf-8") == "PRIVATE-KEY-KEEP-ME"
    assert (fake_home / ".android" / "adbkey.pub").read_text(encoding="utf-8").strip() == "ssh-rsa DERIVED_PUBKEY test@host"
    assert seen_cmds[0][1] == "pubkey"

    # 2. __OFFLINE__ fails closed across github_updater and patch_manager
    with pytest.raises(RuntimeError, match="离线模式"):
        gu.build_candidate_urls("https://github.com/a/b", "__OFFLINE__")
    with pytest.raises(RuntimeError, match="离线模式"):
        gu.fetch_latest_release_info(mirror_prefix="__OFFLINE__")
    with pytest.raises(RuntimeError, match="离线模式"):
        gu.download_and_verify_kit_release({"tag": "v1.2.11", "source": "github_api_direct", "assets": {}}, kit_store_dir=tmp_path, mirror_prefix="__OFFLINE__")
    with pytest.raises(RuntimeError, match="离线模式"):
        pm.check_for_patch_update("v1.2.11", mirror_prefix="__OFFLINE__")
    with pytest.raises(RuntimeError, match="离线模式"):
        pm.apply_online_patch_update({"update_available": True, "update_kind": "hot_patch"}, kit_store_dir=tmp_path, mirror_prefix="__OFFLINE__")

    # 3. _recover_interrupted_activation runs inside _cross_process_store_lock during resolve_kit_for_runtime
    events: list[str] = []
    store = tmp_path / "store"
    store.mkdir()

    import contextlib

    @contextlib.contextmanager
    def _spy_lock(d):
        events.append("lock_enter")
        try:
            yield
        finally:
            events.append("lock_exit")

    def _spy_recover(d, *, pubkey_hex=None):
        events.append("recover")
        return True

    _priv_hex, pub_hex = pm.generate_ed25519_keypair()
    with (
        patch.object(gu, "_cross_process_store_lock", side_effect=_spy_lock),
        patch.object(pm, "_recover_interrupted_activation", side_effect=_spy_recover),
    ):
        pm.resolve_startup_kit_root(
            tmp_path / "bundled",
            store,
            bundled_version="v1.2.11",
            pubkey_hex=pub_hex,
            read_only=False,
        )
    assert events[:3] == ["lock_enter", "recover", "lock_exit"]


def test_gui_atomic_multi_lock_clear(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Tkinter GUI in-process test requires Windows desktop session")
    from tkinter import messagebox as tk_mb

    import gui.flasher_app as fa

    # Verify consolidated multi-lock askyesno does NOT delete lock #1 on 'No'
    sess = tmp_path / "sess"
    for sub in ("flash-run", "rollback-run"):
        d = sess / "build" / sub
        d.mkdir(parents=True)
        (d / "active_write_intent.json").write_text(json.dumps({"operation": sub, "state": "interrupted"}), encoding="utf-8")

    monkeypatch.delenv("F50PRO_ACTIVE_PATCH_ROOT", raising=False)
    monkeypatch.delenv("F50PRO_KIT_STORE_DISABLED", raising=False)
    monkeypatch.setattr(fa, "default_workspace_dir", lambda: tmp_path / "ws")
    monkeypatch.setattr(fa, "default_trusted_kit_store_dir", lambda: tmp_path / "store")
    monkeypatch.setattr(fa, "default_trusted_tools_dir", lambda: tmp_path / "tools")

    ran: dict[str, bool] = {}

    def hook(app) -> None:
        prompts: list[str] = []
        monkeypatch.setattr(tk_mb, "askyesno", lambda title, msg, **kw: prompts.append(msg) or False)
        assert app._check_reconcile_write_intent(sess) is False
        assert len(prompts) == 1
        assert (sess / "build" / "flash-run" / "active_write_intent.json").is_file()
        assert (sess / "build" / "rollback-run" / "active_write_intent.json").is_file()

        # codex review P1-3: a plain confirmation never deletes the locks; it opens the read-only check instead.
        locks = [sess / "build" / sub / "active_write_intent.json" for sub in ("flash-run", "rollback-run")]
        monkeypatch.setattr(tk_mb, "askyesno", lambda title, msg, **kw: True)
        app.fault_scenario_var.set("usb_net")
        assert app._check_reconcile_write_intent(sess) is False
        assert app.fault_scenario_var.get() == "interrupted_lock" and all(p.is_file() for p in locks)
        # Repairs may go ahead after a confirmation, but leave the locks for that check as well.
        assert app._check_reconcile_write_intent(sess, repair=True) is True
        assert all(p.is_file() for p in locks)
        ran["ok"] = True

    assert fa.launch_gui(smoke_test=True, _test_hook=hook) == 0
    assert ran.get("ok") is True
