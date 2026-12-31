"""Exercise the repeater's real hostapd config generator without radio hardware."""
import shutil
import subprocess
from pathlib import Path

import pytest

from common import ASSETS_DIR

SCRIPT = ASSETS_DIR / "openwrt-patch" / "wifi-repeater" / "f50pro-wifi-repeater.sh"
pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="requires a POSIX shell")


@pytest.mark.parametrize(
    "channel,offset,sta,change,wide",
    [
        (48, "-", "linked", "", True),
        (36, "+", "linked", "", True),
        (48, "-", "linked", "narrow", False),
        (48, "-", "linked", "roamed", False),
        (48, "-", "linked", "wrong_center", False),
        (48, "-", "linked", "missing_he", False),
        (48, "+", "linked", "", False),
        (48, "-", "disconnected", "", False),
        (36, "+", "", "", False),  # fail-safe AP
        (11, "-", "linked", "", False),
    ],
)
def test_repeater_width(tmp_path: Path, channel: int, offset: str, sta: str, change: str, wide: bool) -> None:
    source = f"""hw_mode=a
channel={channel}
start_disabled=1
ieee80211n=1
ht_capab=[HT40{offset}][SHORT-GI-20][SHORT-GI-40]
ieee80211ac=1
vht_oper_chwidth=1
vht_oper_centr_freq_seg0_idx=42
ieee80211ax=1
he_oper_chwidth=1
he_oper_centr_freq_seg0_idx=42
interface=phy0-ap0
"""
    info = f"channel {channel} ({5000 + 5 * channel} MHz), width: 80 MHz, center1: 5210 MHz"
    if change == "narrow":
        info = info.replace("80 MHz,", "40 MHz,")
    elif change == "roamed":
        source = source.replace("channel=48", "channel=40")
    elif change == "wrong_center":
        source = source.replace("he_oper_centr_freq_seg0_idx=42", "he_oper_centr_freq_seg0_idx=58")
    elif change == "missing_he":
        source = source.replace("he_oper_chwidth=1\n", "")
    (tmp_path / "source").write_text(source, encoding="utf-8")
    functions = SCRIPT.read_text(encoding="utf-8").split('\ncase "${1:-}" in')[0]
    harness = r"""
HOSTAPD_SRC=source
HOSTAPD_OUT=out
get_macs() { AP_MAC=dummy; }
chown() { :; }
iw() {
    case "$3" in
        link) [ "$2" = linked ] && echo 'Connected to uplink' ;;
        info) echo "$INFO" ;;
    esac
}
_apply_hostapd_conf() { return 0; }
INFO="$4"
start_ap_on_channel "$1" "$2" ap "$3"
"""
    subprocess.run(
        ["sh", "-c", functions + harness, "test", str(channel), "g" if channel == 11 else "a", sta, info],
        cwd=tmp_path, check=True, capture_output=True, text=True,
    )
    result = (tmp_path / "out").read_text(encoding="utf-8")
    assert "start_disabled=" not in result
    if wide:
        assert result == source.replace("start_disabled=1\n", "")
    else:
        assert "ht_capab=[SHORT-GI-20]" in result
        assert "vht_oper_" not in result and "he_oper_" not in result
