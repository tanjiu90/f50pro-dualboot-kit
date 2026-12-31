"""Exercise the repeater's real hostapd config generator without radio hardware."""
import shutil
import subprocess
from pathlib import Path

import pytest

from common import ASSETS_DIR

SCRIPT = ASSETS_DIR / "openwrt-patch" / "wifi-repeater" / "f50pro-wifi-repeater.sh"
pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="requires a POSIX shell")

# channel=0 and the segment index -6 are what netifd writes for channel "auto": neither may be reused.
SOURCE = """hw_mode=a
channel=0
start_disabled=1
noscan=0
ieee80211n=1
ht_capab=[HT40+][SHORT-GI-20][SHORT-GI-40]
ieee80211ac=1
vht_oper_chwidth=1
vht_oper_centr_freq_seg0_idx=-6
ieee80211ax=1
he_oper_chwidth=1
he_oper_centr_freq_seg0_idx=-6
interface=phy0-ap0
ssid=lab
"""
HARNESS = r"""
HOSTAPD_SRC=source
HOSTAPD_OUT=out
INFO="$3"
HTMODE="$4"
FAIL_WIDE="$5"
get_macs() { AP_MAC=dummy; }
chown() { :; }
log_msg() { :; }
iw() { echo "$INFO"; }
uci() { echo "$HTMODE"; }
ucode() { shift 6; echo conservative > "$1"; }
_apply_hostapd_conf() { [ -z "$FAIL_WIDE" ] || ! grep -q HT40 "$HOSTAPD_OUT"; }
if [ -n "$INFO" ]; then
    width="$(sta_ap_width "$1" $(iface_width phy0-sta0))"
else
    width="$(configured_ap_width "$1")"
fi
start_ap_on_channel "$1" "$2" ap "$width"
"""


def generated(tmp_path: Path, channel: int, *, sta: str = "", htmode: str = "", fail_wide: bool = False) -> str:
    (tmp_path / "source").write_text(SOURCE, encoding="utf-8", newline="\n")
    functions = SCRIPT.read_text(encoding="utf-8").split('\ncase "${1:-}" in')[0]
    info = f"channel {channel} ({5000 + 5 * channel} MHz), {sta}" if sta else ""
    # A file, not "sh -c": the script is longer than a Windows command line may be.
    (tmp_path / "run.sh").write_text(functions + HARNESS, encoding="utf-8", newline="\n")
    subprocess.run(
        ["sh", "run.sh", str(channel), "g" if channel < 15 else "a", info, htmode,
         "1" if fail_wide else ""],
        cwd=tmp_path, check=True, capture_output=True, text=True,
    )
    return (tmp_path / "out").read_text(encoding="utf-8")


def check(text: str, channel: int, width: int, offset: str = "", center: int = 0) -> None:
    lines = text.splitlines()
    radio = lines[: lines.index("interface=phy0-ap0")]  # hostapd.uc reads radio settings only up to here
    assert f"channel={channel}" in radio and "start_disabled=1" not in lines
    if width == 20:
        assert "ht_capab=[SHORT-GI-20]" in radio
    else:
        assert f"ht_capab=[HT40{offset}][SHORT-GI-20][SHORT-GI-40]" in radio
        assert [x for x in lines if x.startswith("noscan=")] == ["noscan=1"]
        assert lines.count("ieee80211ac=1") == 1
    assert sorted(x for x in lines if "_oper_" in x) == (
        [
            f"he_oper_centr_freq_seg0_idx={center}", "he_oper_chwidth=1",
            f"vht_oper_centr_freq_seg0_idx={center}", "vht_oper_chwidth=1",
        ] if width == 80 else []
    )


@pytest.mark.parametrize(
    "channel,sta,width,offset,center",
    [
        (36, "width: 80 MHz, center1: 5210 MHz", 80, "+", 42),
        (48, "width: 80 MHz, center1: 5210 MHz", 80, "-", 42),
        (157, "width: 80 MHz, center1: 5775 MHz", 80, "+", 155),
        (48, "width: 40 MHz, center1: 5230 MHz", 40, "-", 0),
        (48, "width: 20 MHz, center1: 5240 MHz", 20, "", 0),
        (48, "width: 80 MHz, center1: 5290 MHz", 20, "", 0),  # not the block of this channel
        (100, "width: 80 MHz, center1: 5530 MHz", 20, "", 0),  # radar channel
        (11, "width: 40 MHz, center1: 2452 MHz", 20, "", 0),
    ],
)
def test_repeater_follows_the_uplink(
    tmp_path: Path, channel: int, sta: str, width: int, offset: str, center: int
) -> None:
    check(generated(tmp_path, channel, sta=sta, htmode="HE20"), channel, width, offset, center)


@pytest.mark.parametrize("htmode,width", [("HE80", 80), ("HE160", 80), ("HT40+", 40), ("HE40", 40), ("HE20", 20), ("", 20)])
def test_failsafe_hotspot_uses_the_configured_width(tmp_path: Path, htmode: str, width: int) -> None:
    check(generated(tmp_path, 36, htmode=htmode), 36, width, "+", 42)


def test_a_wide_hotspot_that_does_not_start_falls_back_to_the_minimal_config(tmp_path: Path) -> None:
    assert generated(tmp_path, 36, htmode="HE80", fail_wide=True) == "conservative\n"
