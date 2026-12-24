"""What the records on disk say after a write to a simulated device was cut off."""
from __future__ import annotations

import json
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import flash_images as fi
import provision_android as pa
from common import (
    ZTECFG_RECORD_HEAD,
    ZTECFG_RECORD_SIG,
    build_backup_identity_record,
    compute_unit_identity_digest,
    parse_boot_control,
    plan_identity_matches_backup,
    sha256_bytes,
)
from rescue_tools import reconcile_workspace_state
from test_rollback_old_plan import PROFILE_3, Device, Session, _flash


class PowerCut(BaseException):
    """The process is gone: no except block runs."""


def _state(out: Path, run: str, name: str) -> dict:
    return json.loads((out / run / name).read_text(encoding="utf-8"))


def _rollback(plan_path: Path, sess: object | None) -> dict:
    prev = fi.execute_rollback_a(plan_path)
    return fi.execute_rollback_a(
        plan_path,
        execute=True,
        expected_plan_sha256=prev["plan_sha256"],
        expected_rollback_sha256=prev["rollback_sha256"],
        active_session=sess,
    )


def test_rollback_cut_off_while_writing_is_never_recorded_as_untouched(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """codex review P1-5: the record kept saying `device_mutated: false` until the write had returned."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_3)

    class Cut(Session):
        def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 0) -> str:
            if args[0] == "wof":
                raise PowerCut
            return super().cmd(args, ok, errs, timeout)

    with pytest.raises(PowerCut):
        _rollback(plan_path, Cut(dev, out))
    state = _state(out, "rollback-run", "rollback_state.json")
    assert state["status"] == "ROLLBACK_WRITING" and state["device_mutated"] is True
    assert reconcile_workspace_state(tmp_path / "s")["status"] == "partial_write_detected"

    # The next attempt never reaches the device, so the earlier write is still unresolved.
    def no_device(*_a: object, **_k: object) -> None:
        raise RuntimeError("find port failed")

    monkeypatch.setattr(fi, "resolve_tool", lambda *_a, **_k: tmp_path / "spd_dump")
    monkeypatch.setattr(fi, "open_sprd4_session", no_device)
    with pytest.raises(RuntimeError, match="find port failed"):
        _rollback(plan_path, None)
    assert _state(out, "rollback-run", "rollback_state.json")["device_mutated"] is True

    assert _rollback(plan_path, Session(dev, out))["status"] == "ROLLBACK_A_VERIFIED"
    assert reconcile_workspace_state(tmp_path / "s")["status"] == "clean", "a finished rollback settles it"


def test_an_old_plan_with_empty_value_slots_still_fits_its_own_device(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """agy review P1-5: empty slots hash the same with and without the mask, so the old plan went unnoticed."""
    ztecfg = synthetic_env["backup_dir"] / "ztecfg"
    raw = bytearray(ztecfg.read_bytes())
    slot = len(raw) - 0x80
    raw[slot:] = bytes(0x80)
    for off, val in ((0, ZTECFG_RECORD_HEAD), (0x20, b"zte.sim.switch\x00"), (0x40, ZTECFG_RECORD_SIG)):
        raw[slot + off : slot + off + len(val)] = val
    ztecfg.write_bytes(raw)
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan["device_identity"]["unit_identity_partitions"]["ztecfg"].pop("volatile_mask")  # as v1.2.9 wrote it
    plan_path.write_text(json.dumps(plan), encoding="utf-8")

    dev.write("ztecfg", b"1", slot + 0x60)  # Android fills the slot in later
    dev.writes.clear()
    assert _rollback(plan_path, Session(dev, out))["status"] == "ROLLBACK_A_VERIFIED"
    dev.write("ztecfg", b"\xa5", 0)
    with pytest.raises(RuntimeError, match="NOT the backup source device"):
        _rollback(plan_path, Session(dev, out))


def test_plan_identity_needs_every_partition_and_no_foreign_mask(synthetic_env: dict[str, Path]) -> None:
    backup = synthetic_env["backup_dir"]
    identity = build_backup_identity_record(backup)
    assert plan_identity_matches_backup(identity, backup)
    parts = identity["unit_identity_partitions"]
    assert set(parts) == {"ztecfg", "persist"}
    only_persist = compute_unit_identity_digest({"persist": parts["persist"]})
    masked_persist = {**parts, "persist": {**parts["persist"], "volatile_mask": [[0, 16]]}}
    for bad in (
        {**identity, "unit_identity_partitions": only_persist["partitions"], "unit_identity_sha256": only_persist["unit_identity_sha256"]},
        {**identity, "unit_identity_partitions": masked_persist},
        {**identity, "unit_identity_partitions": {**parts, "ztecfg": "x"}},
        {**identity, "unit_identity_partitions": ["ztecfg"]},
        {},
    ):
        assert plan_identity_matches_backup(bad, backup) is False


def test_flash_that_never_reached_the_device_says_so(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """codex review P1-7: without `device_mutated: false` the GUI kept its write lock after a mere model question."""
    out = tmp_path / "s" / "build"
    plan_path, _dev = _flash(synthetic_env, out, PROFILE_3)

    def refused(*_a: object, **_k: object) -> None:
        raise RuntimeError("Refusing to start spd_dump: the device model is unverified")

    monkeypatch.setattr(fi, "resolve_tool", lambda *_a, **_k: tmp_path / "spd_dump")
    monkeypatch.setattr(fi, "open_sprd4_session", refused)
    with pytest.raises(RuntimeError, match="model is unverified"):
        fi.execute_flash(plan_path, execute=True, expected_plan_sha256=sha256_bytes(plan_path.read_bytes()))
    state = _state(out, "flash-run", "flash_state.json")
    assert state["failed_stage"] == "connect_sprd4" and state["device_mutated"] is False


def test_flash_records_the_write_before_sending_it(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI releases its lock when nothing on disk speaks of a write, so the record has to come first."""
    out = tmp_path / "s" / "build"
    plan_path, _dev = _flash(synthetic_env, out, PROFILE_3)
    dev = Device(synthetic_env["backup_dir"])  # still stock
    seen: list[dict] = []

    class Cut(Session):
        def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 0) -> str:
            if args[0] in ("w", "w_force", "wof", "e"):
                seen.append(_state(out, "flash-run", "flash_state.json"))
                raise PowerCut
            return super().cmd(args, ok, errs, timeout)

    with pytest.raises(PowerCut):
        fi.execute_flash(
            plan_path, execute=True, expected_plan_sha256=sha256_bytes(plan_path.read_bytes()), active_session=Cut(dev, out)
        )
    assert seen and seen[0]["status"] == "FLASH_WRITING" and seen[0]["device_mutated"] is True

    def refused(*_a: object, **_k: object) -> None:
        raise RuntimeError("find port failed")

    # The next attempt does not even reach the device: that must not turn "half written" into "untouched".
    with monkeypatch.context() as m:
        m.setattr(fi, "resolve_tool", lambda *_a, **_k: tmp_path / "spd_dump")
        m.setattr(fi, "open_sprd4_session", refused)
        with pytest.raises(RuntimeError, match="find port failed"):
            fi.execute_flash(plan_path, execute=True, expected_plan_sha256=sha256_bytes(plan_path.read_bytes()))
    assert _state(out, "flash-run", "flash_state.json")["device_mutated"] is True
    rep = reconcile_workspace_state(tmp_path / "s")
    assert rep["status"] == "partial_write_detected" and rep["runs"][0]["pending_partitions"]
    reconcile_workspace_state(
        tmp_path / "s", clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True
    )
    assert reconcile_workspace_state(tmp_path / "s")["status"] == "clean"


class _OpenWrt:
    """The running OpenWrt that writes the Android slot, answering the shell commands of the production code."""

    def __init__(self, dev: Device) -> None:
        self.dev = dev
        self.tmp: dict[str, bytes] = {}
        self.cut_at = ""
        self.commands: list[str] = []

    def run(self, _ssh: object, cmd: str, *, check: bool = True, timeout: float = 60.0) -> tuple[int, str, str]:
        out = ""
        self.commands.append(cmd)
        if "MISC_BCAB=" in cmd:
            if self.cut_at == "probe":
                raise PowerCut
            misc = self.dev.parts["misc"]
            head, tail = sha256_bytes(misc[:2048]), sha256_bytes(misc[2080:])
            out = (
                f"MISC_SIZE={len(misc)}\nMISC_HEAD_LEN=2048\nMISC_BCAB_LEN=32\nMISC_TAIL_LEN={len(misc) - 2080}\n"
                f"MISC_HEAD={head}\nMISC_BCAB={misc[2048:2080].hex()}\nMISC_TAIL={tail}\n"
            )
        elif "seek=2048" in cmd:
            if self.cut_at == "misc+2048":
                raise PowerCut
            misc = self.dev.parts["misc"]
            bcab = bytes(int(o, 8) for o in re.findall(r"\\([0-7]{3})", cmd))
            self.dev.parts["misc"] = misc[:2048] + bcab + misc[2080:]
        elif cmd.startswith("blockdev --getsize64"):
            out = str(self.dev.table[cmd.split()[2].rsplit("/", 1)[1]])
        elif cmd.startswith("head -c") and "sha256sum" in cmd:
            size, dev = cmd.split()[2:4]
            out = sha256_bytes(self.dev.parts[dev.rsplit("/", 1)[1]][: int(size)])
        elif cmd.startswith("sha256sum /tmp/"):
            out = sha256_bytes(self.tmp[cmd.split()[1]])
        elif cmd.startswith("dd if="):
            src, dst = (w.split("=", 1)[1] for w in cmd.split()[1:3])
            part, data = dst.rsplit("/", 1)[1], self.tmp[src]
            if part == self.cut_at:
                self.dev.write(part, data[: len(data) // 2])
                raise PowerCut
            self.dev.write(part, data)
        return 0, out, ""

    def put(self, _fs: object, data: bytes, path: str, **_k: object) -> None:
        self.tmp[path] = data


def test_a_half_written_android_slot_blocks_switching_to_it_until_it_is_finished(
    synthetic_env: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """codex review P1-3/P2-1, through the production code that writes the Android slot from OpenWrt."""
    out = tmp_path / "s" / "build"
    plan_path, dev = _flash(synthetic_env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    for part in ("trustos_a", "init_boot_a"):  # the OpenWrt slot is done, the Android slot still stock
        dev.parts[part] = (synthetic_env["backup_dir"] / part).read_bytes().ljust(dev.table[part], b"\x00")
    ow, openwrt_misc = _OpenWrt(dev), dev.parts["misc"]
    monkeypatch.setattr(pa, "wait_for_openwrt_ssh", lambda *_a, **_k: MagicMock(_f50pro_host_key="cd" * 32))
    monkeypatch.setattr(pa, "ssh_run", ow.run)
    monkeypatch.setattr(pa, "sftp_put_bytes", ow.put)
    monkeypatch.setattr(pa, "open_remote_fs", lambda _ssh: MagicMock())
    monkeypatch.setattr(pa, "_verify_openwrt_target_identity", lambda *_a, **_k: {"verified": True})

    def stage() -> dict:
        return pa.apply_slot_a_from_openwrt(plan, root_password="Pw!", ssh_host_key_sha256="cd" * 32, isolate_host=False)

    ow.cut_at = "init_boot_a"
    with pytest.raises(PowerCut):
        stage()
    rep = reconcile_workspace_state(tmp_path / "s")
    assert rep["status"] == "partial_write_detected" and rep["runs"][0]["completed_partitions"] == ["trustos_a"]
    dev.writes.clear()
    with pytest.raises(ValueError, match="Refusing to switch to Android"):
        fi.execute_rollback_a(plan_path)

    # Finished some other way: the next run finds both partitions in place and must settle the record.
    dev.write("init_boot_a", Path(plan["android_a_stage"]["init_boot_a"]["file"]).read_bytes())
    dev.writes.clear()
    # agy review P1-2: both slots are complete, but the 32 bytes that pick the next system are written last.
    ow.cut_at = "misc+2048"
    with pytest.raises(PowerCut):
        stage()
    rep = reconcile_workspace_state(tmp_path / "s")
    assert rep["status"] == "partial_write_detected" and rep["runs"][0]["pending_partitions"] == ["misc+2048"]
    assert rep["recommended_fault_scenario"] == "usb_bootloop" and "启动标记" in rep["summary_zh"]
    assert fi.execute_rollback_a(plan_path)["dry_run"] is True, "the Android slot is complete, switching to it is a way out"
    # agy review 3: a retry that stops before it writes those bytes again settles nothing.
    ow.cut_at = "probe"
    with pytest.raises(PowerCut):
        stage()
    assert reconcile_workspace_state(tmp_path / "s")["runs"][0]["pending_partitions"] == ["misc+2048"]
    ow.cut_at = ""
    assert stage()["init_boot_a"]["status"] == "already_written" and dev.writes == []
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_a" and ow.commands[-1] == "reboot"
    assert reconcile_workspace_state(tmp_path / "s")["status"] == "clean"
    dev.parts["misc"] = openwrt_misc
    _rollback(plan_path, Session(dev, out))
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_a"
