"""Regression tests for the audit after v1.4.1: setting OpenWrt up and the scripts that run on the device."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import types
from collections import namedtuple
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import kit  # noqa: E402
import provision_openwrt as po  # noqa: E402
from common import ASSETS_DIR, build_slot_bcab_block, build_trial_bcab  # noqa: E402

OVERLAY = ASSETS_DIR / "openwrt-patch"
REPEATER = (OVERLAY / "wifi-repeater" / "f50pro-repeater.rpcd").read_text(encoding="utf-8")


# ---------------------------------------------------------------- serial recovery


class _EchoingSerial:
    """A console that, like the real one, repeats every command line before its output."""

    commands: list[str] = []

    def __init__(self, *_a: Any, **_k: Any) -> None:
        self._rx = b""

    @property
    def in_waiting(self) -> int:
        return len(self._rx)

    def reset_input_buffer(self) -> None:
        self._rx = b""

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass

    def read(self, n: int = 1) -> bytes:
        out, self._rx = self._rx[:n], self._rx[n:]
        return out

    def write(self, data: bytes) -> int:
        line = data.decode()
        m = re.match(r"echo (__F50SER_\w+__)_B; (.*); echo \1_E:\$\?\r\n", line, re.DOTALL)
        if not m:
            self._rx = b"root@F50Pro:~# "
            return len(data)
        tag, cmd = m.groups()
        self.commands.append(cmd)
        rc: str = "0"
        if "/etc/mu300/model" in cmd:
            out = "f50pro\r\n"
        elif "linux_slot=" in cmd:
            out = "linux_slot=b\r\nandroid_slot=a\r\n"
        elif "MISC_BCAB=" in cmd:
            bcab = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=6).hex()
            out = (
                "MISC_SIZE=1048576\r\nMISC_HEAD_LEN=2048\r\nMISC_BCAB_LEN=32\r\nMISC_TAIL_LEN=1046496\r\n"
                f"MISC_HEAD={'0' * 64}\r\nMISC_BCAB={bcab}\r\nMISC_TAIL={'f' * 64}\r\n"
            )
        elif "uci -q get u30pro.usb.mode" in cmd:
            out = "rndis\r\n"
        else:
            out = ""
        self._rx = f"root@F50Pro:~# {line}{tag}_B\r\n{out}{tag}_E:{rc}\r\n".encode()
        if "device-usb set-net" in cmd:
            self._rx = f"root@F50Pro:~# {line}".encode()  # USB drops out before the answer arrives
        return len(data)


def test_the_echoed_command_is_not_taken_for_the_answer() -> None:
    clock = iter(range(0, 10**6))
    with (
        patch.dict(sys.modules, {"serial": types.SimpleNamespace(Serial=_EchoingSerial)}),
        patch.object(po, "verify_target_identity_with_runner"),
        patch.object(po.time, "sleep"),
        patch.object(po.time, "monotonic", side_effect=lambda: next(clock) / 100),
    ):
        # set-net timed out, so the mode is read back: the answer must be exactly "rndis".
        res = po._recover_broken_ncm_via_serial("COM7", expected_plan={"openwrt_slot": "b", "android_slot": "a"})
    assert res["recovered"] is True


# ---------------------------------------------------------------- names, passwords, versions


@pytest.mark.parametrize("ssid", ["", "a" * 33, "中文名称太长了一共十二个", "a\nb", "a\x00b", "a\x7f"])
def test_a_wifi_name_the_hotspot_cannot_use_is_refused_before_any_write(ssid: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Wi-Fi name"):
        po.provision_openwrt(profile_id="2-dual-stock-openwrt", wifi_ssid=ssid, out_dir=tmp_path, allow_planless_dev=True)
    with patch.object(kit, "fetch_and_extract", side_effect=AssertionError("must stop first")):
        with pytest.raises(ValueError, match="Wi-Fi name"):
            kit.main(["auto", "--profile", "2-dual-stock-openwrt", "--work-dir", str(tmp_path / "w"), "--wifi-ssid", ssid, "--execute"])


@pytest.mark.parametrize("ssid", ["F50Pro-OpenWrt", "我家的 Wi-Fi", "a" * 32, "-dash 'quote' $x"])
def test_ordinary_wifi_names_are_accepted(ssid: str) -> None:
    po.validate_openwrt_wifi_ssid(ssid)


def test_a_retry_keeps_the_wifi_password_of_the_interrupted_run(tmp_path: Path) -> None:
    creds = tmp_path / "openwrt-credentials.json"
    pending = tmp_path / "openwrt-credentials.pending.json"
    creds.write_text(json.dumps({"password": "old-root-pw", "wifi_password": "old-wifi-pw"}), encoding="utf-8")
    pending.write_text(
        json.dumps({"password": "pending-root-pw", "wifi_ssid": "Mine", "wifi_password": "pending-wifi-pw"}), encoding="utf-8"
    )
    ssh = MagicMock()
    ssh._f50pro_auth_password = "pending-root-pw"
    cmds: list[str] = []
    bcab = build_trial_bcab(build_slot_bcab_block("a", trial=False), "b", tries=6).hex()
    probe = (
        "MISC_SIZE=1048576\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN=1046496\n"
        f"MISC_HEAD={'0' * 64}\nMISC_BCAB={bcab}\nMISC_TAIL={'f' * 64}\n"
    )

    def run(_ssh: Any, cmd: str, **_k: Any) -> tuple[int, str, str]:
        cmds.append(cmd)
        return 0, probe if "MISC_BCAB=" in cmd else "", ""

    ok = {"status": "ok"}
    with (
        patch.dict("os.environ", {"F50PRO_PATCH_PUBKEY_HEX": "11" * 32}),
        patch.multiple(
            po,
            detect_host_platform=lambda: "linux-x64",
            wait_for_openwrt_ssh=lambda *_a, **_k: ssh,
            _probe_remote_identity_and_usb_mode=lambda *_a, **_k: {"board_id": "6", "usb_mode": "ncm", "host_hash": "abc", "linux_slot": "b"},
            open_remote_fs=lambda *_a, **_k: MagicMock(),
            _ensure_rootfs_grown=lambda *_a, **_k: ok,
            _ensure_board6_card_patch=lambda *_a, **_k: "sha",
            _ensure_capacity_ui=lambda *_a, **_k: ok,
            _ensure_5s_buttons=lambda *_a, **_k: ok,
            _ensure_openwrt_updater=lambda *_a, **_k: {"installed": True, "pubkey_installed": True},
            ssh_run=run,
            _set_root_password_ssh=MagicMock(side_effect=RuntimeError("link lost")),
        ),
        pytest.raises(RuntimeError, match="link lost"),
    ):
        po.provision_openwrt(
            profile_id="2-dual-stock-openwrt", root_password="third-root-pw", out_dir=tmp_path,
            isolate_host=False, reboot_after=False, allow_planless_dev=True,
        )
    assert any("wireless.$WIFI_SEC.key='pending-wifi-pw'" in c for c in cmds)
    kept = json.loads(creds.read_text(encoding="utf-8"))
    assert (kept["password"], kept["wifi_ssid"], kept["wifi_password"]) == ("pending-root-pw", "F50Pro-OpenWrt", "pending-wifi-pw")


def test_the_overlay_counts_as_the_release_that_carries_it() -> None:
    tag = json.loads((ASSETS_DIR / "release-manifest.json").read_text(encoding="utf-8"))["release_tag"]
    for installed, newer in (("v1.2.0", None), (tag, None), ("v99.0.0", "v99.0.0")):
        with patch.object(po, "ssh_run", return_value=(0, json.dumps({"core_version": installed}), "")):
            assert po._check_remote_newer_core_version(MagicMock()) == newer


# ---------------------------------------------------------------- scripts on the device


def _ucode_function(src: str, name: str) -> str:
    start = src.index(f"function {name}(")
    return src[start : src.index("\n}\n", start) + 3]


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_repeater_input_checks() -> None:
    """These helpers use only syntax ucode shares with JavaScript, so node can run them."""
    code = (
        "const length = s => Buffer.byteLength(s); const ord = (s, i) => Buffer.from(s)[i] ?? null;\n"
        + "".join(_ucode_function(REPEATER, n) for n in ("has_ctrl", "bad_key", "valid_channel"))
        + "console.log(JSON.stringify({ctrl: ['ok 中文', 'a\\nb', 'a\\tb', 'a\\0b', 'a\\x7f'].map(has_ctrl),"
        "key: ['good pass~1', '密码密码', 'bad\\x01key'].map(bad_key),"
        "g: [0, 1, 13, 14, 36, 999].map(c => valid_channel('2g', c)),"
        "a: [6, 36, 37, 64, 68, 100, 144, 149, 165, 166, 999].map(c => valid_channel('5g', c))}))"
    )
    res = subprocess.run(["node", "-e", code], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == {
        "ctrl": [False, True, True, True, True],
        "key": [False, True, True],
        "g": [False, True, True, False, False, False],
        "a": [False, True, False, True, False, True, True, True, True, False, False],
    }


def test_repeater_scripts_guard_what_they_pass_on() -> None:
    sh = (OVERLAY / "wifi-repeater" / "f50pro-wifi-repeater.sh").read_text(encoding="utf-8")
    # An upstream Wi-Fi called "-e" must not become an option of ucode.
    assert "' -- \"$target\" 2>/dev/null" in sh
    fw = _ucode_function(REPEATER, "ensure_wwan_network_and_fw")
    assert fw.index("c.commit('firewall')") < fw.index("/etc/init.d/firewall reload")
    for name in ("do_connect", "do_disconnect", "do_ap_config"):
        body = _ucode_function(REPEATER, name)
        assert body.index("ensure_ap_section(c, ap_name)") < body.index("c.set('wireless', ap_name")
        assert "c.set('wireless', 'radio0', 'disabled', '0')" in body


def test_no_ucode_pattern_holds_an_escape_ucode_cannot_compile() -> None:
    """`\\x00` ends the C string a pattern is compiled from; inside brackets `\\s` is a plain `s`."""
    for path in (OVERLAY / "wifi-repeater" / "f50pro-repeater.rpcd", OVERLAY / "updater" / "f50pro-updater.rpcd"):
        for pattern in re.findall(r"(?:match|replace)\([^/\n]*, /(.+?)/[gis]*[,)]", path.read_text(encoding="utf-8")):
            assert "\\x00" not in pattern and not re.search(r"\[[^\]]*\\[sSdDwW]", pattern), f"{path.name}: {pattern}"


@pytest.fixture
def updater(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    spec = importlib.util.spec_from_file_location("_ow_updater_audit", OVERLAY / "updater" / "f50pro-patch-updater.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("F50PRO_UPDATER_ROOT", str(tmp_path))
    return mod


def test_the_updater_refuses_a_full_disk_before_writing(updater: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    disk = namedtuple("disk", "f_bavail f_frsize")
    monkeypatch.setattr(updater.os, "statvfs", lambda _p: disk(512, 4096), raising=False)  # 2 MiB left
    updater._require_free_space(tmp_path, 1 << 20)
    with pytest.raises(RuntimeError, match="空间不足"):
        updater._require_free_space(tmp_path, (1 << 20) + 1)


def test_a_rollback_frees_space_before_it_writes(updater: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []
    monkeypatch.setattr(updater, "_safe_atomic_write_nofollow", lambda rel, *_a, **_k: order.append(f"write {rel}"))
    monkeypatch.setattr(updater, "_safe_unlink_nofollow", lambda rel: order.append(f"delete {rel}"))
    monkeypatch.setattr(updater, "save_version_state", lambda _s: None)
    monkeypatch.setattr(updater, "_refresh_cached_remote_state_file", lambda _s: True)
    updater._restore_backup_tar("b", parsed=({"pack": "core"}, [("old", b"x", 0o644)], ["new"]), cur_ver_state={"core_version": "v1.4.1"})
    assert order == ["delete new", "write old"]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("payload", ["{}", "not json", '{"short":"none"}'])
def test_the_button_script_answers_bad_input_with_json(payload: str, tmp_path: Path) -> None:
    (tmp_path / "etc/mu300").mkdir(parents=True)
    (tmp_path / "etc/mu300/model").write_text("f50pro\n", encoding="utf-8", newline="\n")
    fake = tmp_path / "jsonfilter"
    fake.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n", encoding="utf-8", newline="\n")
    fake.chmod(0o755)
    res = subprocess.run(
        ["sh", (OVERLAY / "buttons" / "buttons").resolve().as_posix(), "set"],
        input=payload, capture_output=True, text=True, timeout=20, cwd=tmp_path,
        env={**os.environ, "MU300_SYSROOT": ".", "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    )
    assert json.loads(res.stdout) == {"ok": 0, "error": "invalid_button_action"}


def test_a_failed_switch_gives_the_lights_back() -> None:
    txt = (OVERLAY / "buttons" / "f50pro-key-action").read_text(encoding="utf-8")
    failed = txt[txt.index('if ! "$BIN/mu300-next-boot" android') :]
    assert failed.index("/etc/init.d/f50pro-leds start") < failed.index("exit 1")


# ---------------------------------------------------------------- downloads and packaging


class _Resp:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *_a: Any) -> None:
        pass

    def read(self, n: int) -> bytes:
        out, self._body = self._body[:n], self._body[n:]
        return out


def test_an_oversized_mirror_answer_is_cut_off_and_the_direct_link_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    import fetch_assets as fa

    good = b"g" * 1000
    asked: list[str] = []

    def opener(req: Any, timeout: float) -> _Resp:
        asked.append(req.full_url)
        return _Resp(b"x" * (3 << 20) if req.full_url.startswith("https://mirror.example/") else good)

    monkeypatch.setenv("F50PRO_GITHUB_MIRROR", "https://mirror.example")
    other_run = tmp_path / "pack.zip.part"
    other_run.write_bytes(b"another run is still writing this")
    with patch.object(fa.urllib.request, "urlopen", side_effect=opener):
        used = fa._download_file(
            "https://github.com/a/b/pack.zip", tmp_path / "pack.zip", expected_sha256=hashlib.sha256(good).hexdigest(), expected_bytes=1000
        )
    assert len(asked) == 2 and used == asked[1] and (tmp_path / "pack.zip").read_bytes() == good
    assert other_run.read_bytes() == b"another run is still writing this"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pack.zip", "pack.zip.part"]


def test_a_socks_proxy_is_named_as_the_reason(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import fetch_assets as fa

    with (
        patch.object(fa.urllib.request, "urlopen", side_effect=OSError("reset")),
        patch.object(fa.urllib.request, "getproxies", return_value={"https": "socks5://127.0.0.1:1080"}),
        pytest.raises(OSError),
    ):
        fa._download_file("https://github.com/a/b/pack.zip", tmp_path / "pack.zip")
    assert "SOCKS" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])
def test_every_private_key_format_is_kept_out_of_a_package(kind: str) -> None:
    from build_windows_gui import _scan_bytes_sanitization

    assert _scan_bytes_sanitization("assets/x.txt", f"-----BEGIN {kind}PRIVATE KEY-----".encode())


@pytest.mark.parametrize("name", ["ztepersist", "nr_fixnv1", "splloader", "userdata", "openwrt-credentials.pending.json", "openwrt-host-key.json", "release.sec"])
def test_device_backups_and_secrets_are_kept_out_of_a_package(name: str) -> None:
    from build_windows_gui import _scan_bytes_sanitization

    assert _scan_bytes_sanitization(f"assets/{name}", b"x")


def test_addons_are_not_signed_when_their_checks_are_missing(tmp_path: Path) -> None:
    from build_patch import _build_modular_addon_archives

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "addon_catalog.py").write_text("ALL_ADDON_IDS_ORDERED = ['x']\nADDON_META = {}\n", encoding="utf-8")
    (tmp_path / "layers" / "04-addons").mkdir(parents=True)
    with pytest.raises(FileNotFoundError, match="refusing to sign"):
        _build_modular_addon_archives(tmp_path, tag="v1", priv_hex="", pub_hex="", pub_bytes=b"", out_dir=tmp_path, repo="", changelog="")


def test_command_line_guides_name_what_the_kit_asks_for() -> None:
    guide = (REPO_ROOT / "docs" / "beginner-guide.md").read_text(encoding="utf-8")
    key = re.search(r"F50PRO_PATCH_PUBKEY_HEX=([0-9a-f]{64})", (REPO_ROOT / "README.md").read_text(encoding="utf-8"))
    assert key and f'$env:F50PRO_PATCH_PUBKEY_HEX = "{key.group(1)}"' in guide and "--skip-openwrt-updater" in guide
    for doc in ("README.md", "AGENT-FLASH.md", "docs/beginner-guide.md", "docs/multi-platform-host.md"):
        for block in re.findall(r"```\w*\n(.*?)```", (REPO_ROOT / doc).read_text(encoding="utf-8"), re.DOTALL):
            assert "--spd-mode sudo" not in block, doc


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_5ghz_networks_are_listed_while_relaying_2ghz() -> None:
    """iwinfo returned only the band in use, and iw was asked only when iwinfo found nothing."""
    names = ("unesc_ssid", "parse_iw_dev", "safe_ifname", "enc_from_iwinfo", "freq_to_ch", "scan_iw", "do_scan")
    code = "".join(_ucode_function(REPEATER, n) for n in names)
    code = re.sub(r"for \(let (\w+) in (?!best\))", r"for (let \1 of ", code)  # ucode walks the values of an array
    code = """
const split = (s, d) => s.split(d), match = (s, re) => s.match(re), replace = (s, re, x) => s.replace(re, x), trim = s => s.trim();
const length = x => x == null ? null : x.length, push = (a, x) => a.push(x), index = (a, x) => a.indexOf(x), uc = s => s.toUpperCase();
const int = x => Math.trunc(Number(x)), type = x => Array.isArray(x) ? "array" : typeof x, sort = (a, f) => a.sort(f);
const hex = s => parseInt(s, 16), chr = n => String.fromCharCode(n);
let iwinfo, iw;
const ubus = {connect: () => ({call: () => iwinfo, disconnect: () => null})};
const read_cmd = () => "\\tInterface phy0-ap0\\n\\t\\ttype AP\\n\\tInterface phy0-sta0\\n\\t\\ttype managed\\n";
const read_cmd_status = cmd => { if (cmd != "iw dev 'phy0-sta0' scan 2>/dev/null") throw Error(cmd); return iw; };
""" + code + """
const bss = (ssid, freq, signal) => `BSS 02:00:00:00:00:01(on phy0-sta0)\\n\\tfreq: ${freq}.0\\n\\tcapability: ESS Privacy (0x0411)\\n` +
    `\\tsignal: ${signal}.00 dBm\\n\\tSSID: ${ssid}\\n\\tRSN:\\t * Version: 1\\n\\t\\t * Authentication suites: PSK\\n`;
const run = (a, b) => { iwinfo = a; iw = b; const r = do_scan(); return [r.ok, r.results.map(x => [x.ssid, x.band, x.channel, x.encryption].join())]; };
const home = {results: [{ssid: "home", channel: 1, signal: -43, encryption: {enabled: true, wpa: [1], authentication: ["psk"]}}]};
const air = {rc: 0, out: bss("home", 2412, -40) + bss("phone", 5785, -49)}, busy = {rc: 240, out: ""};
console.log(JSON.stringify([run(home, air), run(null, air), run(home, busy), run(null, busy)]));
"""
    res = subprocess.run(["node", "-e", code], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout) == [
        [1, ["home,2g,1,psk-mixed", "phone,5g,157,psk2"]],
        [1, ["home,2g,1,psk2", "phone,5g,157,psk2"]],
        [1, ["home,2g,1,psk-mixed"]],
        [0, []],
    ]


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_other_saved_uplinks_are_preserved() -> None:
    code = _ucode_function(REPEATER, "find_uci_sections") + """
const saved = {device: "radio0", mode: "sta", ".name": "other", disabled: "1"};
const own = {device: "radio0", mode: "sta", ".name": "wwan_sta"};
const c = {foreach: (p, t, fn) => [own, saved].forEach(fn)};
const a = find_uci_sections(c);
saved.disabled = "0";
const b = find_uci_sections(c);
if (a.sta !== own || a.conflict || b.sta !== own || !b.conflict) throw Error("STA ownership");
"""
    subprocess.run(["node", "-e", code], check=True, timeout=20)
    assert "c.delete('wireless', st)" not in _ucode_function(REPEATER, "do_connect")
    for method in ("do_connect", "do_disconnect", "do_ap_config", "do_retry"):
        body = _ucode_function(REPEATER, method)
        assert body.index("if (!c.commit('wireless'))") < body.index("async_trigger_reload()")


def test_manual_rollback_checks_recovery_space_first(updater: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    backup = tmp_path / "backup-legacy-delta.tar.gz"
    backup.touch()
    monkeypatch.setattr(updater, "_backup_dir", lambda: tmp_path)
    monkeypatch.setattr(updater, "load_version_state", lambda: {})
    monkeypatch.setattr(updater, "_inspect_backup_tar", lambda *_a, **_kw: ({"pack": "core"}, [("old", b"123", 0o644)], []))
    monkeypatch.setattr(updater, "_collect_live_pack_snapshot", lambda _paths: ([("old", b"12", 0o644)], []))
    check = MagicMock(side_effect=RuntimeError("no room"))
    monkeypatch.setattr(updater, "_require_free_space", check)
    monkeypatch.setattr(updater, "_restore_backup_tar", lambda *_a, **_kw: pytest.fail("started rollback"))
    with pytest.raises(RuntimeError, match="no room"):
        updater.rollback_backup(backup.name)
    check.assert_called_once_with(tmp_path, 5)


def test_serial_recovery_retires_previous_report_before_first_write(tmp_path):
    report = tmp_path / "openwrt_provision_report.json"
    report.write_bytes(b"previous")
    clock = iter(range(10**6))

    def interrupted(*args, **kwargs):
        assert not report.exists()
        raise RuntimeError("simulated disconnect")

    with (
        patch.dict(sys.modules, {"serial": types.SimpleNamespace(Serial=_EchoingSerial)}),
        patch.object(po, "verify_target_identity_with_runner"),
        patch.object(po, "_commit_openwrt_next_boot_verified", interrupted),
        patch.object(po.time, "sleep"),
        patch.object(po.time, "monotonic", side_effect=lambda: next(clock) / 100),
        pytest.raises(RuntimeError, match="simulated disconnect"),
    ):
        po._recover_broken_ncm_via_serial("COM7", expected_plan={"openwrt_slot": "b", "android_slot": "a"},
                                        retire_reports_in=(tmp_path,))
    assert [p.read_bytes() for p in tmp_path.glob("openwrt_provision_report.replaced-*.json")] == [b"previous"]
