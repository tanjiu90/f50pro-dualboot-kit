"""Offline fault-injection tests for backup-less boot-slot rescue (rescue_tools) and the kit.py rescue / reconcile CLI."""
from __future__ import annotations

import json
import os
import struct
import time
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import kit
import rescue_tools as rt
from brom_backup import CORE_PARTITIONS
from common import (
    F50PRO_VENDOR_BOOT_EXTRA_ARGS,
    ZTECFG_RECORD_HEAD,
    ZTECFG_RECORD_SIG,
    build_android_trial_bcab_with_openwrt_fallback,
    build_slot_bcab_block,
    parse_boot_control,
    write_json,
)
from test_non_fresh_and_slots import _make_liblp_super

MIB = 1 << 20


# ----------------------------------------------------------------------------------------------------------------------
# Synthetic partition heads and a fake SPRD4 session
# ----------------------------------------------------------------------------------------------------------------------
def _boot_head(kernel: int, ramdisk: int, version: int = 4) -> bytes:
    b = bytearray(4096)
    b[0:8] = b"ANDROID!"
    struct.pack_into("<II", b, 8, kernel, ramdisk)
    struct.pack_into("<I", b, 40, version)
    return bytes(b)


def _vb_head(cmdline: str, version: int = 4) -> bytes:
    b = bytearray(4096)
    b[0:8] = b"VNDRBOOT"
    struct.pack_into("<I", b, 8, version)
    raw = cmdline.encode("ascii")
    b[28 : 28 + len(raw)] = raw
    return bytes(b)


def _ext4_head() -> bytes:
    b = bytearray(4096)
    b[1080:1082] = b"\x53\xef"
    return bytes(b)


def _misc(bcab: bytes) -> bytes:
    b = bytearray(4096)
    b[64:80] = b"MISC-BOOTMSG-HDR"
    b[2048:2080] = bcab
    return bytes(b)


def _with_byte(bcab: bytes, idx: int, val: int) -> bytes:
    blk = bytearray(bcab)
    blk[idx] = val
    struct.pack_into("<I", blk, 28, zlib.crc32(bytes(blk[:28])) & 0xFFFFFFFF)
    return bytes(blk)


def _table() -> dict[str, int]:
    t = {p: 4 * MIB for p in sorted(set(CORE_PARTITIONS) | set(rt.RESCUE_REQUIRED_PARTITIONS))}
    t["super"] = 64 * MIB
    t["misc"] = MIB
    t["userdata"] = 0
    t.update(ztecfg=8192, persist=8192)  # the unit identity every rescue is bound to
    return t


ANDROID = {
    "boot": _boot_head(0x800000, 0x100000),
    "vendor_boot": _vb_head("console=ttyS1,115200n8 androidboot.hardware=ums9632_1h10_mbb"),
    "init_boot": _boot_head(0, 0x180000),
}
OPENWRT = {
    "boot": _boot_head(0x900000, 0x200000),
    "vendor_boot": _vb_head("console=ttyS1,115200n8 " + F50PRO_VENDOR_BOOT_EXTRA_ARGS),
    "init_boot": _boot_head(0, 4096),
}
SUPER_A_ONLY = {"system_a": 8 * MIB, "vendor_a": 4 * MIB, "system_b": 0, "vendor_b": 0}
SUPER_B_ONLY = {"system_a": 0, "vendor_a": 0, "system_b": 8 * MIB, "vendor_b": 4 * MIB}

FACTORY_B_LOOP_BCAB = build_slot_bcab_block("b", trial=True, tries=3)  # stuck trying the empty Android _b
DUAL_BOOT_BCAB = build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)


class FakeDevice:
    def __init__(self, images: dict[str, bytes], table: dict[str, int] | None = None) -> None:
        self.images = dict(images)
        self.table = dict(table or _table())
        self.writes: list[tuple[str, int, bytes]] = []
        self.reads: list[tuple[str, int]] = []


def _make_device(*, a: dict[str, bytes], b: dict[str, bytes], super_parts: dict[str, int], ext4: bool, bcab: bytes) -> FakeDevice:
    images = {
        "misc": _misc(bcab),
        "super": _make_liblp_super(super_parts),
        "fulldumpdb": _ext4_head() if ext4 else bytes(4096),
        "ztecfg": b"UNIT-CFG" * 100,
        "persist": b"UNIT-PERSIST" * 100,
    }
    for slot, role in (("a", a), ("b", b)):
        for base, data in role.items():
            images[f"{base}_{slot}"] = data
    return FakeDevice(images)


def _factory_device(bcab: bytes = FACTORY_B_LOOP_BCAB) -> FakeDevice:
    return _make_device(a=ANDROID, b=ANDROID, super_parts=SUPER_A_ONLY, ext4=False, bcab=bcab)


def _dual_boot_device() -> FakeDevice:
    return _make_device(a=ANDROID, b=OPENWRT, super_parts=SUPER_A_ONLY, ext4=True, bcab=DUAL_BOOT_BCAB)


def _openwrt_empty_android_device() -> FakeDevice:
    return _make_device(a=ANDROID, b=OPENWRT, super_parts=SUPER_B_ONLY, ext4=True, bcab=build_slot_bcab_block("a", trial=False))


class FakeSess:
    def __init__(self, dev: FakeDevice, *, corrupt_readback: bool = False, fail_reset: bool = False) -> None:
        self.dev = dev
        self.work_dir: Path | None = None
        self.corrupt_readback = corrupt_readback
        self.fail_reset = fail_reset
        self.wrote = False
        self.cmds: list[list[object]] = []
        self.closed_reboot: bool | None = None
        self._reset_written = False
        self.on_reset_written: Any = None

    def switch_dir(self, d: Path) -> None:
        self.work_dir = d

    def table(self, _fname: str) -> list[tuple[str, int]]:
        return list(self.dev.table.items())

    def read_part(self, part: str, size: int, _fname: str) -> bytes:
        self.dev.reads.append((part, size))
        if part == "misc" and self.wrote and self.corrupt_readback:
            return b"\xff" * size
        return self.dev.images.get(part, b"")[:size].ljust(size, b"\x00")

    def safe_unlink(self, _fname: str) -> None:
        return None

    def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
        self.cmds.append(list(args))
        if args[0] == "wof":
            part, off, payload = str(args[1]), int(args[2]), Path(str(args[3])).read_bytes()
            img = bytearray(self.dev.images[part].ljust(off + len(payload), b"\x00"))
            img[off : off + len(payload)] = payload
            self.dev.images[part] = bytes(img)
            self.dev.writes.append((part, off, payload))
            self.wrote = True
        return ok

    def close(self, reboot: bool = True) -> None:
        self.closed_reboot = reboot
        self._reset_written = False
        if reboot:
            if self.fail_reset:
                raise RuntimeError("USB link dropped before reset ACK")
            self._reset_written = True
            if callable(self.on_reset_written):
                self.on_reset_written()


def _preview(dev: FakeDevice, work: Path, *, target: str = "auto", mode: str = "auto") -> tuple[dict[str, Any], FakeSess]:
    sess = FakeSess(dev)
    return rt.execute_rescue_slot(work, target=target, mode=mode, active_session=sess), sess


def _pick(preview: dict[str, Any], slot: str, mode: str) -> dict[str, Any]:
    hits = [t for t in preview["targets"] if t["slot"] == slot and t["mode"] == mode]
    assert hits, f"no previewed target for _{slot} mode={mode}: {preview['targets']}"
    return hits[0]


def _execute(
    dev: FakeDevice,
    work: Path,
    preview: dict[str, Any],
    *,
    target: str,
    slot: str | None = None,
    mode: str = "auto",
    **sess_kw: Any,
) -> tuple[dict[str, Any], FakeSess]:
    sess = FakeSess(dev, **sess_kw)
    tgt = _pick(preview, slot or target, mode)
    res = rt.execute_rescue_slot(
        work,
        target=target,
        mode=mode,
        execute=True,
        expected_preview_sha256=preview["preview_sha256"],
        expected_bcab_sha256=tgt["bcab_sha256"],
        active_session=sess,
    )
    return res, sess


# ----------------------------------------------------------------------------------------------------------------------
# classify_live_slots / pure parsers
# ----------------------------------------------------------------------------------------------------------------------
def test_classify_live_slots_factory_unit_empty_super_b_zero_writes(tmp_path: Path) -> None:
    dev = _factory_device()
    work = tmp_path / "cls"
    sess = FakeSess(dev)
    rep = rt.classify_live_slots(work, active_session=sess)

    assert rep["device_mutated"] is False and rep["reset_sent"] is True and sess.closed_reboot is True
    assert rep["f50pro_compatible"] is True and rep["partition_count"] == len(dev.table)
    a, b = rep["slots"]["a"], rep["slots"]["b"]
    assert a["os"] == "android" and a["bootable"] is True
    assert b["os"] == "android_empty_super" and b["bootable"] is False and b["detected_role"] == "android_empty_super"
    assert "super 动态分区该槽为空" in b["reason"] and "system_b=0 B / vendor_b=0 B" in b["reason"]
    assert "疯狂跳 USB" in b["reason"] and "已禁止切入" in b["reason"]
    assert rep["bootable_slots"] == ["a"] and rep["fulldumpdb_ext4_valid"] is False
    assert rep["misc"]["bcab_valid"] is True and rep["misc"]["active_suffix"] == "_b"
    assert rep["misc"]["preimage_bcab_hex"] == FACTORY_B_LOOP_BCAB.hex()

    # Lightweight: only 4 KiB heads + a 1 MiB super head (~1.03 MiB total), never full partitions, zero writes.
    assert rep["head_bytes_read"] == 8 * 4096 + MIB
    heads = [(p, size) for p, size in dev.reads if p not in rt.IDENTITY_PARTITIONS]
    assert all(size <= MIB for _p, size in heads) and sum(s for _p, s in heads) == 8 * 4096 + MIB
    assert dev.writes == [] and not any(c[0] == "wof" for c in sess.cmds)
    assert not list(work.glob("rescue_head_*.bin")) and not (work / "super_head.bin").exists()

    # Injected session with reset_after=False is left open for the caller.
    sess_open = FakeSess(dev)
    rep_open = rt.classify_live_slots(work, active_session=sess_open, reset_after=False)
    assert rep_open["reset_sent"] is False and sess_open.closed_reboot is None

    # Non-F50 Pro GPT layout is refused before any head read; session is reset back to its untouched OS.
    alien = _factory_device()
    del alien.table["prodnv"]
    sess_alien = FakeSess(alien)
    with pytest.raises(RuntimeError, match="not an F50 Pro"):
        rt.classify_live_slots(work, active_session=sess_alien)
    assert alien.reads == [] and sess_alien.closed_reboot is True


def test_classify_slot_rules_openwrt_rootfs_and_android_init_boot() -> None:
    sup = {"present": True, "lp_parsed": True, "slots": {"a": {"system_bytes": MIB, "vendor_bytes": MIB, "bootable": True}}}
    ow = dict(
        boot=rt.parse_boot_head(OPENWRT["boot"]),
        vendor_boot=rt.parse_vendor_boot_head(OPENWRT["vendor_boot"]),
        init_boot=rt.parse_boot_head(OPENWRT["init_boot"]),
        super_slots=sup,
    )
    assert rt.classify_slot("b", fulldumpdb_ext4_valid=True, **ow)["os"] == "openwrt"
    no_rootfs = rt.classify_slot("b", fulldumpdb_ext4_valid=False, **ow)
    assert no_rootfs["bootable"] is False and no_rootfs["detected_role"] == "openwrt_missing_rootfs"

    # Android-looking slot with a tiny (OpenWrt dummy) init_boot is never bootable Android.
    bad_ib = rt.classify_slot(
        "a",
        boot=rt.parse_boot_head(ANDROID["boot"]),
        vendor_boot=rt.parse_vendor_boot_head(ANDROID["vendor_boot"]),
        init_boot=rt.parse_boot_head(OPENWRT["init_boot"]),
        super_slots=sup,
        fulldumpdb_ext4_valid=False,
    )
    assert bad_ib["bootable"] is False and bad_ib["detected_role"] == "android_init_boot_invalid"

    # Unparsable super metadata fails closed.
    unparsed = rt.classify_slot(
        "a",
        boot=rt.parse_boot_head(ANDROID["boot"]),
        vendor_boot=rt.parse_vendor_boot_head(ANDROID["vendor_boot"]),
        init_boot=rt.parse_boot_head(ANDROID["init_boot"]),
        super_slots={"present": True, "lp_parsed": False, "slots": {}},
        fulldumpdb_ext4_valid=False,
    )
    assert unparsed["bootable"] is False and unparsed["detected_role"] == "android_super_unverified"

    blank = rt.classify_slot(
        "b",
        boot=rt.parse_boot_head(bytes(4096)),
        vendor_boot=rt.parse_vendor_boot_head(bytes(4096)),
        init_boot=rt.parse_boot_head(bytes(4096)),
        super_slots=sup,
        fulldumpdb_ext4_valid=True,
    )
    assert blank["os"] == "empty_or_unbootable" and "boot_b 无 ANDROID! 头" in blank["reason"]
    assert rt.parse_boot_head(_boot_head(1, 1, version=3))["valid_v4"] is False


# ----------------------------------------------------------------------------------------------------------------------
# compute_rescue_bcab
# ----------------------------------------------------------------------------------------------------------------------
def _slots(a_os: str, a_boot: bool, b_os: str, b_boot: bool) -> dict[str, Any]:
    return {
        "a": {"os": a_os, "bootable": a_boot, "reason": f"synthetic _a {a_os}"},
        "b": {"os": b_os, "bootable": b_boot, "reason": f"synthetic _b {b_os}"},
    }


def test_compute_rescue_bcab_rules() -> None:
    factory = _slots("android", True, "android_empty_super", False)
    with pytest.raises(ValueError, match="_b"):
        rt.compute_rescue_bcab("b", factory)
    with pytest.raises(ValueError, match="OpenWrt"):
        rt.compute_rescue_bcab("a", factory, mode="trial")
    bcab, meta = rt.compute_rescue_bcab("a", factory)
    assert bcab == build_slot_bcab_block("a", trial=False) and meta["mode"] == "android_permanent"
    assert meta["bcab_hex"] == bcab.hex() and len(meta["bcab_sha256"]) == 64 and meta["description_zh"]

    dual = _slots("android", True, "openwrt", True)
    ow_auto, m1 = rt.compute_rescue_bcab("b", dual)
    assert ow_auto == build_slot_bcab_block("b", trial=True, tries=6) and m1["mode"] == "openwrt_with_android_fallback"
    bc = parse_boot_control(b"\x00" * 2048 + ow_auto)
    assert bc["slots"]["b"]["tries_remaining"] == 6 and bc["slots"]["a"]["successful"] is True
    assert rt.compute_rescue_bcab("b", dual, mode="trial")[0] == ow_auto
    ow_perm, m2 = rt.compute_rescue_bcab("b", dual, mode="permanent")
    assert ow_perm == build_slot_bcab_block("b", trial=False) and m2["mode"] == "openwrt_permanent_no_empty_fallback"
    and_trial, m3 = rt.compute_rescue_bcab("a", dual, mode="trial")
    assert and_trial == build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)
    assert m3["mode"] == "android_trial_with_openwrt_fallback"
    assert rt.compute_rescue_bcab("a", dual, mode="permanent")[1]["mode"] == "android_permanent"

    # OpenWrt with an EMPTY Android opposite slot: permanent, U-Boot can never fall back to the empty slot.
    edge = _slots("android_empty_super", False, "openwrt", True)
    edge_bcab, m4 = rt.compute_rescue_bcab("b", edge)
    assert edge_bcab == build_slot_bcab_block("b", trial=False) and m4["mode"] == "openwrt_permanent_no_empty_fallback"
    a_meta = parse_boot_control(b"\x00" * 2048 + edge_bcab)["slots"]["a"]
    assert a_meta["tries_remaining"] == 0 and a_meta["successful"] is False
    with pytest.raises(ValueError, match="原厂安卓"):
        rt.compute_rescue_bcab("b", edge, mode="trial")

    with pytest.raises(ValueError):
        rt.compute_rescue_bcab("c", dual)
    with pytest.raises(ValueError):
        rt.compute_rescue_bcab("a", dual, mode="forever")


# ----------------------------------------------------------------------------------------------------------------------
# execute_rescue_slot: factory unit stuck in empty _b
# ----------------------------------------------------------------------------------------------------------------------
def test_factory_unit_empty_super_b_preview_refusals_and_32_byte_rescue(tmp_path: Path) -> None:
    dev = _factory_device()
    work = tmp_path / "build"
    before = dict(dev.images)

    prev, psess = _preview(dev, work)
    assert prev["status"] == "RESCUE_PREVIEW_READY" and prev["dry_run"] is True and prev["device_mutated"] is False
    assert psess.closed_reboot is True and prev["reset_sent"] is True and dev.writes == []
    assert [(t["slot"], t["effective_mode"]) for t in prev["targets"]] == [("a", "android_permanent")]
    assert prev["targets"][0]["recommended"] is True and "槽位 _a · 原厂安卓（有效，推荐）" in prev["targets"][0]["label_zh"]
    assert [u["slot"] for u in prev["unbootable_slots"]] == ["b"]
    assert prev["preimage_bcab_hex"] == FACTORY_B_LOOP_BCAB.hex()
    doc = json.loads((work / "rescue-run" / "rescue_preview.json").read_text(encoding="utf-8"))
    assert doc["preview_sha256"] == prev["preview_sha256"]
    assert rt._canonical_sha256({k: v for k, v in doc.items() if k != "preview_sha256"}) == prev["preview_sha256"]

    with pytest.raises(ValueError, match="_b"):
        _preview(dev, work, target="b")
    with pytest.raises(ValueError):
        _preview(dev, work, target="a", mode="trial")  # no bootable OpenWrt opposite slot to fall back to
    assert dev.writes == []

    prev, _ = _preview(dev, work)
    with pytest.raises(ValueError, match="_b"):
        rt.execute_rescue_slot(
            work,
            target="b",
            execute=True,
            expected_preview_sha256=prev["preview_sha256"],
            expected_bcab_sha256=prev["targets"][0]["bcab_sha256"],
            active_session=FakeSess(dev),
        )
    assert dev.writes == []

    res, sess = _execute(dev, work, prev, target="a")
    want = build_slot_bcab_block("a", trial=False)
    assert res["status"] == "RESCUE_SLOT_VERIFIED" and res["reset_sent"] is True and res["reset_stage"] == "sent"
    assert res["method"] == "wof_32b_verified" and res["live_misc_state"] == "exact_match"
    assert res["target_slot"] == "a" and res["mode"] == "android_permanent" and res["data_partitions_written"] == []
    assert dev.writes == [("misc", 2048, want)]
    assert [c[:3] for c in sess.cmds if c[0] == "wof"] == [["wof", "misc", 2048]]
    assert dev.reads[-1] == ("misc", 4096)  # full 4 KiB readback after the write
    assert dev.images["misc"] == before["misc"][:2048] + want + before["misc"][2080:]
    assert all(dev.images[p] == before[p] for p in before if p != "misc")
    assert sess.closed_reboot is True

    run = work / "rescue-run"
    assert (run / "pre_rescue_misc.bin").read_bytes() == before["misc"]
    assert (run / "rescue_target_bcab.bin").read_bytes() == want
    assert list((run / "pre_overwrite_snapshots").glob("misc.*.pre_overwrite.img"))
    state = json.loads((run / "rescue_state.json").read_text(encoding="utf-8"))
    assert state["status"] == "RESCUE_SLOT_VERIFIED" and state["reset_sent"] is True
    assert not (run / "rescue_failure_report.json").exists()
    assert not list(run.glob(".rescuestage-*"))


def test_execute_digest_and_argument_gates(tmp_path: Path) -> None:
    dev = _factory_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    good = prev["targets"][0]["bcab_sha256"]

    with pytest.raises(ValueError, match="explicit --target"):
        rt.execute_rescue_slot(work, target="auto", execute=True, expected_preview_sha256=prev["preview_sha256"], expected_bcab_sha256=good)
    with pytest.raises(ValueError, match="64-character"):
        rt.execute_rescue_slot(work, target="a", execute=True, expected_preview_sha256="xyz", expected_bcab_sha256=good)
    with pytest.raises(ValueError, match="preview SHA-256 mismatch"):
        rt.execute_rescue_slot(work, target="a", execute=True, expected_preview_sha256="0" * 64, expected_bcab_sha256=good, active_session=FakeSess(dev))
    with pytest.raises(ValueError, match="not a previewed rescue option"):
        rt.execute_rescue_slot(work, target="a", execute=True, expected_preview_sha256=prev["preview_sha256"], expected_bcab_sha256="1" * 64, active_session=FakeSess(dev))
    with pytest.raises(ValueError):
        rt.execute_rescue_slot(work, target="c")

    # Tampering with rescue_preview.json (keeping its stored digest) is detected by recomputation.
    p = work / "rescue-run" / "rescue_preview.json"
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["slots"]["b"]["bootable"] = True
    p.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError, match="preview SHA-256 mismatch"):
        rt.execute_rescue_slot(work, target="a", execute=True, expected_preview_sha256=prev["preview_sha256"], expected_bcab_sha256=good, active_session=FakeSess(dev))
    assert dev.writes == []


# ----------------------------------------------------------------------------------------------------------------------
# Dual-boot unit and OpenWrt with empty Android
# ----------------------------------------------------------------------------------------------------------------------
def test_dual_boot_preview_lists_all_targets_and_rescues_only_misc(tmp_path: Path) -> None:
    dev = _dual_boot_device()
    work = tmp_path / "build"
    before = dict(dev.images)

    prev, _ = _preview(dev, work)
    first = prev["targets"][0]
    assert first["slot"] == "b" and first["os"] == "openwrt" and first["recommended"] is True
    assert first["effective_mode"] == "openwrt_with_android_fallback"
    assert first["bcab_hex"] == build_slot_bcab_block("b", trial=True, tries=6).hex()
    assert "槽位 _b · OpenWrt（有效，推荐）" in first["label_zh"]
    assert {(t["slot"], t["effective_mode"]) for t in prev["targets"]} == {
        ("b", "openwrt_with_android_fallback"),
        ("b", "openwrt_permanent_no_empty_fallback"),
        ("a", "android_permanent"),
        ("a", "android_trial_with_openwrt_fallback"),
    }
    assert prev["unbootable_slots"] == [] and prev["fulldumpdb_ext4_valid"] is True
    assert sum(1 for t in prev["targets"] if t["recommended"]) == 1

    res_b, _ = _execute(dev, work, prev, target="b")
    assert res_b["status"] == "RESCUE_SLOT_VERIFIED" and res_b["target_os"] == "openwrt"

    prev2, _ = _preview(dev, work)
    res_a, _ = _execute(dev, work, prev2, target="a", mode="trial")
    assert res_a["mode"] == "android_trial_with_openwrt_fallback"

    prev3, _ = _preview(dev, work)
    # Android "auto" == permanent (deduplicated by digest in the preview); resolve the target by OS name.
    res_p, _ = _execute(dev, work, prev3, target="android", slot="a", mode="auto")
    assert res_p["target_slot"] == "a" and res_p["mode"] == "android_permanent"

    assert dev.writes == [
        ("misc", 2048, build_slot_bcab_block("b", trial=True, tries=6)),
        ("misc", 2048, build_android_trial_bcab_with_openwrt_fallback("a", "b", tries=3)),
        ("misc", 2048, build_slot_bcab_block("a", trial=False)),
    ]
    assert all(p == "misc" and off == 2048 and len(data) == 32 for p, off, data in dev.writes)
    assert all(dev.images[p] == before[p] for p in before if p != "misc")
    assert dev.images["misc"][:2048] == before["misc"][:2048] and dev.images["misc"][2080:] == before["misc"][2080:]

    # Already on the target BCAB: verified no-op, nothing written.
    prev4, _ = _preview(dev, work)
    res_same, sess_same = _execute(dev, work, prev4, target="a", mode="auto")
    assert res_same["method"] == "already_target_bcab" and res_same["device_mutated"] is False
    assert len(dev.writes) == 3 and not any(c[0] == "wof" for c in sess_same.cmds) and res_same["reset_sent"] is True


def test_openwrt_rescue_with_empty_android_slot_is_permanent(tmp_path: Path) -> None:
    dev = _openwrt_empty_android_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    assert [(t["slot"], t["effective_mode"]) for t in prev["targets"]] == [("b", "openwrt_permanent_no_empty_fallback")]
    assert prev["unbootable_slots"][0]["slot"] == "a" and prev["unbootable_slots"][0]["os"] == "android_empty_super"
    with pytest.raises(ValueError):
        _preview(dev, work, target="b", mode="trial")

    prev, _ = _preview(dev, work)
    res, _ = _execute(dev, work, prev, target="openwrt", slot="b")
    want = build_slot_bcab_block("b", trial=False)
    assert res["target_slot"] == "b" and res["mode"] == "openwrt_permanent_no_empty_fallback"
    assert dev.writes == [("misc", 2048, want)]
    a_meta = parse_boot_control(dev.images["misc"])["slots"]["a"]
    assert a_meta["tries_remaining"] == 0 and a_meta["successful"] is False  # U-Boot can never fall back to empty _a


# ----------------------------------------------------------------------------------------------------------------------
# Live misc drift, readback, reset, corrupted CRC
# ----------------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "new_b_byte",
    [15 | (2 << 4), 15 | (0 << 4), 0x00],  # tries 3->2, tries 3->0, priority dropped to 0 by U-Boot
)
def test_uboot_tries_progression_between_preview_and_execute_is_tolerated(tmp_path: Path, new_b_byte: int) -> None:
    dev = _factory_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    dev.images["misc"] = _misc(_with_byte(FACTORY_B_LOOP_BCAB, 14, new_b_byte))
    res, _ = _execute(dev, work, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED" and res["live_misc_state"] == "boot_tries_progressed"
    assert dev.writes == [("misc", 2048, build_slot_bcab_block("a", trial=False))]


def _drift_opposite_slot(dev: FakeDevice) -> None:
    dev.images["misc"] = _misc(_with_byte(FACTORY_B_LOOP_BCAB, 12, 0x8E))


def _drift_tries_increase(dev: FakeDevice) -> None:
    dev.images["misc"] = _misc(_with_byte(FACTORY_B_LOOP_BCAB, 14, 15 | (5 << 4)))


def _drift_outside_bcab(dev: FakeDevice) -> None:
    m = bytearray(dev.images["misc"])
    m[100] ^= 0x5A
    dev.images["misc"] = bytes(m)


@pytest.mark.parametrize("drift", [_drift_opposite_slot, _drift_tries_increase, _drift_outside_bcab])
def test_unexpected_misc_drift_refused_with_zero_writes(tmp_path: Path, drift: Any) -> None:
    dev = _factory_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    drift(dev)
    with pytest.raises(RuntimeError, match="changed unexpectedly"):
        _execute(dev, work, prev, target="a")
    assert dev.writes == []
    rep = json.loads((work / "rescue-run" / "rescue_failure_report.json").read_text(encoding="utf-8"))
    assert rep["status"] == "RESCUE_FAILED" and rep["device_mutated"] is False
    assert rep["failed_stage"] == "verify_misc_preimage" and rep["safe_abort_reboot"] is True and rep["reset_sent"] is True


def test_target_no_longer_bootable_on_live_unit_refused(tmp_path: Path) -> None:
    dev = _factory_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    dev.images["boot_a"] = bytes(4096)  # different / damaged unit plugged in between preview and execute
    with pytest.raises(RuntimeError, match="no longer bootable"):
        _execute(dev, work, prev, target="a")
    assert dev.writes == []


def test_readback_mismatch_aborts_without_reset_and_unconfirmed_reset_is_reported(tmp_path: Path) -> None:
    dev = _factory_device()
    work = tmp_path / "rb"
    prev, _ = _preview(dev, work)
    with pytest.raises(RuntimeError, match="Rescue readback safety check failed"):
        _execute(dev, work, prev, target="a", corrupt_readback=True)
    rep = json.loads((work / "rescue-run" / "rescue_failure_report.json").read_text(encoding="utf-8"))
    assert rep["device_mutated"] is True and rep["reset_sent"] is False and rep["safe_abort_reboot"] is False
    assert rep["failed_stage"] == "offset_readback:misc+2048" and rep["pending_partitions"] == ["misc+2048"]
    assert len(dev.writes) == 1

    # The fake session that failed readback must have been closed WITHOUT reset.
    dev2 = _factory_device()
    work2 = tmp_path / "rb2"
    prev2, _ = _preview(dev2, work2)
    bad = FakeSess(dev2, corrupt_readback=True)
    with pytest.raises(RuntimeError):
        rt.execute_rescue_slot(
            work2,
            target="a",
            execute=True,
            expected_preview_sha256=prev2["preview_sha256"],
            expected_bcab_sha256=prev2["targets"][0]["bcab_sha256"],
            active_session=bad,
        )
    assert bad.closed_reboot is False

    dev3 = _factory_device()
    work3 = tmp_path / "rst"
    prev3, _ = _preview(dev3, work3)
    res3, sess3 = _execute(dev3, work3, prev3, target="a", fail_reset=True)
    assert res3["status"] == "RESCUE_WRITTEN_RESET_UNCONFIRMED" and res3["reset_sent"] is False
    assert res3["reset_stage"] == "failed" and "close_warning" in res3 and sess3.closed_reboot is True
    assert (work3 / "rescue-run" / "rescue_failure_report.json").is_file()


def test_corrupted_misc_crc_still_rescues_to_verified_slot(tmp_path: Path) -> None:
    broken = bytearray(FACTORY_B_LOOP_BCAB)
    broken[28] ^= 0xFF  # CRC32 no longer matches
    dev = _factory_device(bcab=bytes(broken))
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    assert prev["misc"]["bcab_valid"] is False and "CRC32 mismatch" in prev["misc"]["bcab_error"]
    assert prev["preimage_bcab_hex"] == bytes(broken).hex() and prev["misc_info"] is None
    res, _ = _execute(dev, work, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED" and res["live_misc_state"] == "exact_match"
    assert parse_boot_control(dev.images["misc"])["suffix"] == "_a"

    # With an invalid BCAB no tries-progression tolerance exists: any drift is refused.
    dev2 = _factory_device(bcab=bytes(broken))
    work2 = tmp_path / "build2"
    prev2, _ = _preview(dev2, work2)
    other = bytearray(broken)
    other[14] = 0x2F
    dev2.images["misc"] = _misc(bytes(other))
    with pytest.raises(RuntimeError, match="changed unexpectedly"):
        _execute(dev2, work2, prev2, target="a")
    assert dev2.writes == []


# ----------------------------------------------------------------------------------------------------------------------
# reconcile_workspace_state
# ----------------------------------------------------------------------------------------------------------------------
def test_reconcile_clean_states(tmp_path: Path) -> None:
    empty = rt.reconcile_workspace_state(tmp_path / "nothing")
    assert empty["status"] == "clean" and empty["build_dir_found"] is False and empty["locks_found"] == []
    assert rt.reconcile_workspace_state(tmp_path / "nothing", clear_locks=True)["locks_cleared"] is False

    sd = tmp_path / "s"
    write_json(sd / "build" / "flash-run" / "flash_state.json", {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True})
    rb = sd / "build" / "rollback-run"
    write_json(rb / "rollback_failure_report.json", {"status": "ROLLBACK_FAILED", "device_mutated": True})
    old = time.time() - 600
    os.utime(rb / "rollback_failure_report.json", (old, old))
    write_json(rb / "rollback_state.json", {"status": "ROLLBACK_A_VERIFIED", "reset_sent": True})
    rep = rt.reconcile_workspace_state(sd)
    assert rep["status"] == "clean" and rep["recommended_fault_scenario"] is None
    # session_dir that already points at build/ is handled too.
    assert rt.reconcile_workspace_state(sd / "build")["status"] == "clean"


def test_reconcile_safe_to_clear_prewrite_abort_lock(tmp_path: Path) -> None:
    sd = tmp_path / "s"
    run = sd / "build" / "flash-run"
    write_json(run / "active_write_intent.json", {"operation": "auto_flash", "state": "failed_reconcile_required", "rc": 1, "started_epoch": time.time() - 5})
    fail = {"status": "FLASH_FAILED", "device_mutated": False, "failed_stage": "precheck_gpt", "reset_sent": True}
    write_json(run / "flash_state.json", fail)
    write_json(run / "flash_failure_report.json", fail)

    rep = rt.reconcile_workspace_state(sd)
    assert rep["status"] == "safe_to_clear" and rep["locks_found"] == ["flash-run/active_write_intent.json"]
    assert rep["recommended_fault_scenario"] is None and len(rep["report_sha256"]) == 64
    assert rt.reconcile_workspace_state(sd)["report_sha256"] == rep["report_sha256"]  # deterministic

    with pytest.raises(ValueError, match="expected-report-sha256"):
        rt.reconcile_workspace_state(sd, clear_locks=True)
    with pytest.raises(ValueError, match="mismatch"):
        rt.reconcile_workspace_state(sd, clear_locks=True, expected_report_sha256="0" * 64)
    assert (run / "active_write_intent.json").is_file()

    done = rt.reconcile_workspace_state(sd, clear_locks=True, expected_report_sha256=rep["report_sha256"])
    assert done["locks_cleared"] is True and done["cleared_locks"] == ["flash-run/active_write_intent.json"]
    assert not (run / "active_write_intent.json").exists() and list(run.glob("active_write_intent.cleared.*.json"))
    assert rt.reconcile_workspace_state(sd)["status"] == "clean"


def test_reconcile_safe_to_clear_completed_rescue_lock(tmp_path: Path) -> None:
    sd = tmp_path / "s"
    run = sd / "build" / "rescue-run"
    write_json(run / "active_write_intent.json", {"operation": "rescue_slot", "state": "in_progress"})
    write_json(run / "rescue_state.json", {"status": "RESCUE_SLOT_VERIFIED", "device_mutated": True, "reset_sent": True})
    rep = rt.reconcile_workspace_state(sd)
    assert rep["status"] == "safe_to_clear"
    assert rep["runs"][2]["run"] == "rescue-run" and rep["runs"][2]["assessment"] == "safe_to_clear"


def test_reconcile_partial_write_requires_acknowledgement(tmp_path: Path) -> None:
    sd = tmp_path / "s"
    run = sd / "build" / "flash-run"
    write_json(run / "active_write_intent.json", {"operation": "auto_flash", "state": "failed_reconcile_required", "rc": 1, "started_epoch": time.time() - 5})
    fail = {
        "status": "FLASH_FAILED",
        "device_mutated": True,
        "failed_stage": "offset_write:misc+2048",
        "verified_partitions": ["vendor_boot_b", "boot_b"],
        "pending_operations": [{"op": "wof", "partition": "misc", "offset": 2048, "size_bytes": 32}],
    }
    write_json(run / "flash_state.json", fail)
    write_json(run / "flash_failure_report.json", fail)

    rep = rt.reconcile_workspace_state(sd)
    assert rep["status"] == "partial_write_detected"
    assert rep["recommended_fault_scenario"] == "usb_bootloop" and rep["alternative_fault_scenarios"] == ["controlled_rollback"]
    flash_run = rep["runs"][0]
    assert flash_run["completed_partitions"] == ["boot_b", "vendor_boot_b"] and flash_run["pending_partitions"] == ["misc+2048"]
    assert flash_run["failed_stage"] == "offset_write:misc+2048" and "部分写入" in rep["summary_zh"]

    with pytest.raises(ValueError, match="partial write"):
        rt.reconcile_workspace_state(sd, clear_locks=True, expected_report_sha256=rep["report_sha256"])
    assert (run / "active_write_intent.json").is_file()

    done = rt.reconcile_workspace_state(
        sd, clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True
    )
    assert done["locks_cleared"] is True and done["acknowledged_failure_reports"] == [
        "flash-run/flash_failure_report.json",
        "flash-run/flash_state.json",
    ]
    assert not (run / "active_write_intent.json").exists() and not (run / "flash_failure_report.json").exists()
    assert rt.reconcile_workspace_state(sd)["status"] == "clean"

    # A lock with no state evidence at all (crash mid-write) is treated as a partial write.
    sd2 = tmp_path / "s2"
    write_json(sd2 / "build" / "rescue-run" / "active_write_intent.json", {"operation": "rescue_slot", "state": "in_progress"})
    assert rt.reconcile_workspace_state(sd2)["status"] == "partial_write_detected"

    # An unresolved mutated failure report without a lock still needs attention.
    sd3 = tmp_path / "s3"
    write_json(sd3 / "build" / "rollback-run" / "rollback_failure_report.json", {"status": "ROLLBACK_FAILED", "device_mutated": True})
    rep3 = rt.reconcile_workspace_state(sd3)
    assert rep3["status"] == "partial_write_detected" and rep3["locks_found"] == []


# ----------------------------------------------------------------------------------------------------------------------
# kit.py CLI
# ----------------------------------------------------------------------------------------------------------------------
def test_kit_cli_rescue_slot_and_reconcile_state(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parser = kit.build_parser()
    a = parser.parse_args(["rescue-slot", "--work-dir", "w"])
    assert a.target == "auto" and a.mode == "auto" and a.execute is False and a.no_reset_after_preview is False
    for bad in (
        ["rescue-slot", "--work-dir", "w", "--target", "c"],
        ["rescue-slot", "--work-dir", "w", "--mode", "forever"],
        ["rescue-slot"],
        ["reconcile-state"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(bad)
    r = parser.parse_args(["reconcile-state", "--session-dir", "s", "--clear-locks", "--acknowledge-partial-write", "--expected-report-sha256", "ab"])
    assert r.clear_locks and r.acknowledge_partial_write and r.expected_report_sha256 == "ab"

    work = tmp_path / "sess" / "build"
    tools = tmp_path / "tools"
    with pytest.raises(ValueError, match="explicit --target"):
        kit.main(["rescue-slot", "--work-dir", str(work), "--execute"])
    with pytest.raises(ValueError, match="expected-preview-sha256"):
        kit.main(["rescue-slot", "--work-dir", str(work), "--target", "a", "--execute"])

    work.mkdir(parents=True)
    write_json(work / "openwrt-credentials.json", {"password": "synthetic-pw", "host": "192.168.77.1"})
    with (
        patch.object(kit, "assert_preflight_ready") as pf,
        patch.object(kit, "execute_rescue_slot", return_value={"status": "RESCUE_PREVIEW_READY", "reset_sent": True}) as ex,
    ):
        assert kit.main(["rescue-slot", "--work-dir", str(work), "--tools-dir", str(tools)]) == 0
        assert pf.call_args.kwargs["operation"] == "backup"
        kw = ex.call_args.kwargs
        assert kw["execute"] is False and kw["target"] == "auto" and kw["reset_after_preview"] is True
        assert kw["auth_context"].password == "synthetic-pw" and kw["auth_context"].source == "credentials_file"

        exec_argv = [
            "rescue-slot", "--work-dir", str(work), "--tools-dir", str(tools), "--target", "a", "--mode", "permanent",
            "--expected-preview-sha256", "A" * 64, "--expected-bcab-sha256", "b" * 64, "--execute", "--no-reset-after-preview",
        ]
        ex.return_value = {"status": "RESCUE_WRITTEN_RESET_UNCONFIRMED", "reset_sent": False}
        assert kit.main(exec_argv) == 1
        assert pf.call_args.kwargs["operation"] == "flash"
        kw = ex.call_args.kwargs
        assert kw["execute"] is True and kw["expected_preview_sha256"] == "a" * 64 and kw["expected_bcab_sha256"] == "b" * 64
        assert kw["mode"] == "permanent" and kw["reset_after_preview"] is False
        ex.return_value = {"status": "RESCUE_SLOT_VERIFIED", "reset_sent": True}
        assert kit.main(exec_argv) == 0
    capsys.readouterr()

    sd = tmp_path / "rc"
    write_json(sd / "build" / "rollback-run" / "active_write_intent.json", {"operation": "rollback_a", "state": "in_progress"})
    write_json(sd / "build" / "rollback-run" / "rollback_state.json", {"status": "ROLLBACK_A_VERIFIED", "reset_sent": True})
    with pytest.raises(ValueError, match="expected-report-sha256"):
        kit.main(["reconcile-state", "--session-dir", str(sd), "--clear-locks"])
    assert kit.main(["reconcile-state", "--session-dir", str(sd)]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["status"] == "safe_to_clear"
    assert kit.main(["reconcile-state", "--session-dir", str(sd), "--clear-locks", "--expected-report-sha256", rep["report_sha256"]]) == 0
    assert json.loads(capsys.readouterr().out)["locks_cleared"] is True
    assert kit.main(["reconcile-state", "--session-dir", str(tmp_path / "clean"), "--clear-locks"]) == 0


def test_preview_of_one_unit_never_authorises_a_write_on_another(tmp_path: Path) -> None:
    """codex review P1: two units with the same slot layout used to be interchangeable between preview and execution."""
    dev_a, dev_b = _factory_device(), _factory_device()
    dev_a.images.update(ztecfg=b"UNIT-A" * 100, persist=b"PERSIST-A" * 100)
    dev_b.images.update(ztecfg=b"UNIT-B" * 100, persist=b"PERSIST-A" * 100)
    work = tmp_path / "build"
    prev, _ = _preview(dev_a, work)
    assert set(prev["unit_identity"]) == {"ztecfg", "persist"} and "UNIT-A" not in json.dumps(prev)
    with pytest.raises(RuntimeError, match="NOT the previewed device"):
        _execute(dev_b, work, prev, target="a")
    assert dev_b.writes == []
    rep = json.loads((work / "rescue-run" / "rescue_failure_report.json").read_text(encoding="utf-8"))
    assert rep["failed_stage"] == "verify_identity" and rep["device_mutated"] is False
    res, _ = _execute(dev_a, work, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED"


@pytest.mark.parametrize("with_lock", [True, False])
def test_reconcile_sees_an_interrupted_android_stage(tmp_path: Path, with_lock: bool) -> None:
    """codex review P1: flash_state.json says verified while the later Android-slot write was cut off."""
    run = tmp_path / "build" / "flash-run"
    write_json(run / "flash_state.json", {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True, "reset_sent": True})
    if with_lock:
        write_json(run / "active_write_intent.json", {"state": "failed_reconcile_required", "started_epoch": time.time() - 60})
    stage = {"status": "ANDROID_STAGE_WRITING", "completed_partitions": ["trustos_a"], "pending_partitions": ["init_boot_a"]}
    write_json(run / "android_stage_state.json", stage)
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["status"] == "partial_write_detected"
    assert rep["runs"][0]["pending_partitions"] == ["init_boot_a"] and "安卓槽" in rep["summary_zh"]

    done = rt.reconcile_workspace_state(
        tmp_path, clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True
    )
    assert "flash-run/android_stage_state.json" in done["acknowledged_failure_reports"]
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "clean"

    # Only finishing the stage settles the record. Reflashing the OpenWrt slot later does not repair the Android slot.
    write_json(run / "android_stage_state.json", {**stage, "status": "ANDROID_STAGE_VERIFIED"})
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "clean"
    write_json(run / "android_stage_state.json", stage)
    os.utime(run / "android_stage_state.json", (1, 1))
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "partial_write_detected"


@pytest.mark.parametrize("run_name, status", [("rollback-run", "ROLLBACK_STARTED"), ("rescue-run", "RESCUE_STARTED")])
def test_a_v140_record_cut_off_while_writing_is_not_taken_for_untouched(tmp_path: Path, run_name: str, status: str) -> None:
    """agy review P1-5: v1.4.0 left `device_mutated: false` on disk while the write was under way."""
    run = tmp_path / "build" / run_name
    state = run / (run_name.replace("-run", "_state.json"))
    lock = {"state": "in_progress", "started_epoch": time.time() - 60}
    write_json(run / "active_write_intent.json", lock)
    write_json(state, {"status": status, "device_mutated": False})
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "partial_write_detected"
    # The worker came back with an error of its own, or it is one that records the write first.
    write_json(run / "active_write_intent.json", {**lock, "state": "failed_reconcile_required"})
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "safe_to_clear"
    write_json(run / "active_write_intent.json", lock)
    write_json(state, {"status": status, "device_mutated": False, "write_recorded_first": True})
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "safe_to_clear"


def test_a_damaged_record_is_reported_until_it_is_acknowledged(tmp_path: Path) -> None:
    run = tmp_path / "build" / "flash-run"
    run.mkdir(parents=True)
    (run / "flash_state.json").write_text('{"status": "FLASH_WR', encoding="utf-8")
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["status"] == "partial_write_detected" and "损坏" in rep["summary_zh"]
    rt.reconcile_workspace_state(
        tmp_path, clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True
    )
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "clean"


def test_a_value_android_rewrites_between_preview_and_rescue_is_still_the_same_unit(tmp_path: Path) -> None:
    dev = _factory_device()
    cfg = bytearray(b"UNIT-CFG" * 1024)
    slot = len(cfg) - 0x80
    cfg[slot:] = bytes(0x80)
    for off, val in ((0, ZTECFG_RECORD_HEAD), (0x20, b"zte.sim.switch\x00"), (0x40, ZTECFG_RECORD_SIG), (0x60, b"1")):
        cfg[slot + off : slot + off + len(val)] = val
    dev.images["ztecfg"] = bytes(cfg)
    prev, _ = _preview(dev, tmp_path)
    cfg[slot + 0x60] = ord("2")
    dev.images["ztecfg"] = b"X" + bytes(cfg[1:])
    with pytest.raises(RuntimeError, match="NOT the previewed device"):
        _execute(dev, tmp_path, prev, target="a")
    dev.images["ztecfg"] = bytes(cfg)
    res, _ = _execute(dev, tmp_path, prev, target="a")
    assert res["status"] == "RESCUE_SLOT_VERIFIED"


def test_an_unfinished_android_slot_is_never_offered_as_the_way_out(tmp_path: Path) -> None:
    """codex review P1-3: the advice for a half-written Android slot used to be switching to that very slot."""
    build = tmp_path / "build"
    dev = _dual_boot_device()
    prev, _ = _preview(dev, build)
    write_json(build / "flash-run" / "flash_state.json", {"status": "FLASH_AND_READBACK_VERIFIED", "device_mutated": True})
    write_json(build / "flash-run" / "android_stage_state.json", {"status": "ANDROID_STAGE_WRITING", "pending_partitions": ["trustos_a"]})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["recommended_fault_scenario"] is None and rep["alternative_fault_scenarios"] == []
    assert "不要切换到安卓" in rep["recommended_action"] and "不要用「故障 5" in rep["recommended_action"]

    with pytest.raises(ValueError, match="Refusing to switch to Android"):
        _execute(dev, build, prev, target="a", mode="auto")
    # `rescue-slot --work-dir` also takes the session directory, one level above.
    prev_session, _ = _preview(dev, tmp_path)
    with pytest.raises(ValueError, match="Refusing to switch to Android"):
        _execute(dev, tmp_path, prev_session, target="a", mode="auto")
    assert dev.writes == []
    res, _ = _execute(dev, build, prev, target="b", mode="auto")
    assert res["status"] == "RESCUE_SLOT_VERIFIED", "going back to OpenWrt stays possible"

    # The OpenWrt slot itself was cut off as well: the boot slot repair is offered, still without Android.
    fail = {"status": "FLASH_FAILED", "device_mutated": True, "failed_stage": "write:boot_b"}
    write_json(build / "flash-run" / "flash_state.json", fail)
    write_json(build / "flash-run" / "flash_failure_report.json", fail)
    both = rt.reconcile_workspace_state(tmp_path)
    assert both["recommended_fault_scenario"] == "usb_bootloop" and both["alternative_fault_scenarios"] == []
    assert "安卓槽也没有写完" in both["summary_zh"] and "只选 OpenWrt 槽" in both["recommended_action"]


def test_rescue_needs_a_unit_identity_before_it_touches_the_device(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P0-5: two devices whose identity could not be read used to look like the same one."""
    dev = _factory_device()
    for part in rt.IDENTITY_PARTITIONS:
        dev.images[part] = b""
    prev, _ = _preview(dev, tmp_path)
    assert prev["unit_identity"] == {}
    monkeypatch.setattr(rt, "_open_rescue_session", lambda *_a, **_k: pytest.fail("must not reboot the device"))
    with pytest.raises(RuntimeError, match="no unit identity"):
        rt.execute_rescue_slot(
            tmp_path,
            target="a",
            execute=True,
            expected_preview_sha256=prev["preview_sha256"],
            expected_bcab_sha256=_pick(prev, "a", "auto")["bcab_sha256"],
        )
    assert dev.writes == []


def test_rescue_records_what_happened_even_when_it_is_cut_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P1-5/P1-7: the record on disk says whether a write may have been sent, at every moment."""
    dev = _factory_device()
    work = tmp_path / "build"
    prev, _ = _preview(dev, work)
    state_path = work / "rescue-run" / "rescue_state.json"
    kw = dict(
        target="a",
        execute=True,
        expected_preview_sha256=prev["preview_sha256"],
        expected_bcab_sha256=_pick(prev, "a", "auto")["bcab_sha256"],
    )

    def no_device(*_a: object, **_k: object) -> None:
        raise RuntimeError("find port failed")

    monkeypatch.setattr(rt, "_open_rescue_session", no_device)
    with pytest.raises(RuntimeError, match="find port failed"):
        rt.execute_rescue_slot(work, **kw)
    assert json.loads(state_path.read_text(encoding="utf-8"))["device_mutated"] is False

    class PowerCut(BaseException):
        """The process is gone: no except block runs."""

    class CutSess(FakeSess):
        def cmd(self, args: list[object], ok: str, errs: tuple[str, ...] = (), timeout: int = 240) -> str:
            raise PowerCut

    with pytest.raises(PowerCut):
        rt.execute_rescue_slot(work, active_session=CutSess(dev), **kw)
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["status"] == "RESCUE_WRITING" and state["device_mutated"] is True
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "partial_write_detected", "also without a GUI lock"

    # The next try does not even reach the device: the earlier write is still unresolved.
    with pytest.raises(RuntimeError, match="find port failed"):
        rt.execute_rescue_slot(work, **kw)
    assert json.loads(state_path.read_text(encoding="utf-8"))["device_mutated"] is True

    write_json(state_path, state)
    rep = rt.reconcile_workspace_state(tmp_path)
    rt.reconcile_workspace_state(
        tmp_path, clear_locks=True, expected_report_sha256=rep["report_sha256"], acknowledge_partial_write=True
    )
    assert rt.reconcile_workspace_state(tmp_path)["status"] == "clean", "acknowledging it once is enough"


def test_identity_dumps_do_not_stay_in_the_workspace(tmp_path: Path) -> None:
    """codex review P2-4: when Windows kept a dump open for a moment, the per-unit partitions stayed on disk."""

    class LeavesDumps(FakeSess):
        def read_part(self, part: str, size: int, fname: str) -> bytes:
            data = super().read_part(part, size, fname)
            assert self.work_dir is not None
            (self.work_dir / fname).write_bytes(data)
            return data

    work = tmp_path / "rescue-run"
    work.mkdir()
    sess = LeavesDumps(_factory_device())
    rt.classify_live_slots(work, active_session=sess)
    assert not list(work.glob("*.bin"))


def test_unlocking_compares_the_digest_only_after_it_holds_the_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """codex review P1-6: another process could start writing between the comparison and the unlock."""
    run = tmp_path / "build" / "flash-run"
    started = time.time() - 5
    write_json(run / "active_write_intent.json", {"state": "failed_reconcile_required", "started_epoch": started})
    write_json(run / "flash_state.json", {"status": "FLASH_FAILED", "device_mutated": False})
    rep = rt.reconcile_workspace_state(tmp_path)
    assert rep["status"] == "safe_to_clear"
    real = rt._acquire_workspace_locks

    def other_process_wrote_first(dirs: list[Path]) -> Any:
        write_json(run / "flash_state.json", {"status": "FLASH_FAILED", "device_mutated": True})
        return real(dirs)

    monkeypatch.setattr(rt, "_acquire_workspace_locks", other_process_wrote_first)
    with pytest.raises(ValueError, match="mismatch"):
        rt.reconcile_workspace_state(tmp_path, clear_locks=True, expected_report_sha256=rep["report_sha256"])
    assert (run / "active_write_intent.json").is_file()
