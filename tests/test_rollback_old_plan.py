"""rollback-a with a plan made before v1.2.10, on a simulated device."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from brom_backup import parse_partition_xml, verify_backup_dir
from build_images import build_profile
from common import (
    ZTECFG_RECORD_HEAD,
    ZTECFG_RECORD_SIG,
    compute_unit_identity_digest,
    parse_boot_control,
    sha256_bytes,
)
from flash_images import execute_rollback_a

PROFILE_3 = "3-dual-full"


class Device:
    """Partition contents that survive across sessions."""

    def __init__(self, backup: Path) -> None:
        self.table = parse_partition_xml(backup / "partition_list.xml")
        self.parts = {p: (backup / p).read_bytes().ljust(size, b"\x00") for p, size in self.table.items()}
        self.writes: list[str] = []

    def write(self, part: str, data: bytes, offset: int = 0) -> None:
        self.writes.append(part)
        old = self.parts[part]
        self.parts[part] = old[:offset] + data + old[offset + len(data) :]


class Session:
    def __init__(self, dev: Device, work_dir: Path) -> None:
        self.dev, self.work_dir = dev, work_dir
        self._reset_written = False
        self.on_reset_written: Any = None
        self.closed_reboot: bool | None = None

    def switch_dir(self, d: Path) -> None:
        self.work_dir = d

    def table(self, _name: str) -> list[tuple[str, int]]:
        return list(self.dev.table.items())

    def read_part(self, part: str, size: int, _name: str) -> bytes:
        return self.dev.parts[part][:size]

    def safe_unlink(self, _name: str) -> None:
        return None

    def send_line(self, _args: list[object]) -> None:
        return None

    def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 0) -> str:
        if args[0] == "wof":
            self.dev.write(str(args[1]), Path(str(args[3])).read_bytes(), int(str(args[2])))
        else:
            assert args[0] == "path", args
        return ok

    def close(self, reboot: bool = True) -> None:
        self.closed_reboot = self._reset_written = reboot
        if reboot and callable(self.on_reset_written):
            self.on_reset_written()


def _flash(env: dict[str, Path], out: Path, profile: str) -> tuple[Path, Device]:
    """Build a plan and leave the simulated device as a finished installation of that profile would."""
    backup = env["backup_dir"]
    # A real factory device has code in the inactive slot too; make some of it non-empty to cover both write paths.
    (backup / "uboot_b").write_bytes(b"OLDB" * (1 << 18))
    (backup / "fulldumpdb").write_bytes(b"DUMP" * (1 << 18))
    for stale in ("SHA256SUMS.txt", "verification_report.json"):
        (backup / stale).unlink(missing_ok=True)
    verify_backup_dir(backup, require_complete_table=True)
    build_profile(
        backup_dir=backup, profile_id=profile, out_dir=out, tools_dir=env["tools_dir"], adb_pubkey_path=env["adb_pubkey"]
    )
    plan_path = out / "flash_plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    dev = Device(backup)
    for op in plan["operations"]:
        dev.write(op["partition"], Path(op["file"]).read_bytes(), int(op.get("offset") or 0))
    for part, spec in (plan.get("android_a_stage") or {}).items():
        if part in ("trustos_a", "init_boot_a"):
            dev.write(part, Path(spec["file"]).read_bytes())
    dev.writes.clear()
    return plan_path, dev


def _flash_with_an_old_plan(env: dict[str, Path], out: Path) -> tuple[Path, Device, int, str]:
    """A plan as v1.2.9 wrote it: ztecfg hashed whole, although Android rewrites one value slot in it.

    Returns (plan, device, offset of that value, unit identity as today's code computes it).
    """
    ztecfg = env["backup_dir"] / "ztecfg"
    raw = bytearray(ztecfg.read_bytes())
    slot = len(raw) - 0x80
    raw[slot:] = bytes(0x80)
    for off, val in ((0, ZTECFG_RECORD_HEAD), (0x20, b"zte.sim.switch\x00"), (0x40, ZTECFG_RECORD_SIG), (0x60, b"1")):
        raw[slot + off : slot + off + len(val)] = val
    ztecfg.write_bytes(raw)
    plan_path, dev = _flash(env, out, PROFILE_3)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    identity = plan["device_identity"]
    masked = identity["unit_identity_sha256"]
    records = identity["unit_identity_partitions"]
    records["ztecfg"] = {"size_bytes": len(raw), "sha256": sha256_bytes(bytes(raw))}
    identity["unit_identity_sha256"] = compute_unit_identity_digest(records)["unit_identity_sha256"]
    assert identity["unit_identity_sha256"] != masked
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    return plan_path, dev, slot + 0x60, masked


def _patched(data: bytes, at: int, val: bytes) -> bytes:
    return data[:at] + val + data[at + len(val) :]


def _break_plan_identity(plan_path: Path) -> None:
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["device_identity"]["unit_identity_partitions"]["ztecfg"]["sha256"] = "0" * 64
    plan_path.write_text(json.dumps(plan), encoding="utf-8")


def test_rollback_a_accepts_the_same_old_plan_but_not_another_device(synthetic_env: dict[str, Path], tmp_path: Path) -> None:
    """v1.4.0 refused every plan made before v1.2.10 with `device identity mismatches verified backup`."""
    plan_path, dev, value_at, masked = _flash_with_an_old_plan(synthetic_env, tmp_path / "out")
    assert parse_boot_control(dev.parts["misc"])["suffix"] == "_b"
    # The real backup this was found with also has a manifest in `sha256sum --binary` form (`<hash> *<name>`).
    sums = synthetic_env["backup_dir"] / "SHA256SUMS.txt"
    sums.write_text(sums.read_text(encoding="utf-8").replace("  ", " *"), encoding="utf-8", newline="\n")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["backup_sha256sums_sha256"] = sha256_bytes(sums.read_bytes())
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    prev = execute_rollback_a(plan_path)

    def rollback() -> dict[str, Any]:
        return execute_rollback_a(
            plan_path,
            execute=True,
            expected_plan_sha256=prev["plan_sha256"],
            expected_rollback_sha256=prev["rollback_sha256"],
            active_session=Session(dev, plan_path.parent),
        )

    original = dev.parts["ztecfg"]
    dev.parts["ztecfg"] = _patched(original, 0, bytes([original[0] ^ 0xFF]))
    with pytest.raises(RuntimeError, match="NOT the backup source device"):
        rollback()
    assert dev.writes == []

    dev.parts["ztecfg"] = _patched(original, value_at, b"2")
    res = rollback()
    assert res["status"] == "ROLLBACK_A_VERIFIED" and res["device_identity_verified"]["unit_identity_sha256"] == masked
    assert dev.writes == ["misc"] and parse_boot_control(dev.parts["misc"])["suffix"] == "_a"

    _break_plan_identity(plan_path)
    with pytest.raises(ValueError, match="device identity mismatches verified backup"):
        execute_rollback_a(plan_path)
