# F50 Pro Dual-Boot Kit (`MU3356` / `UMS9632`)

Turnkey, sanitized, **pure-Python (zero-WSL)** toolkit for backing up, building, flashing, provisioning, and verifying **ZTE F50 Pro** across both hardware variants (**插卡版 `board_id=6`** and **内置双 eSIM 版 `board_id=1`**) with **3 selectable configurations** and **multi-platform host deployment (`Windows`, `Linux`, `macOS`, `Android Termux OTG`)**.

Designed for **one-click per-OS selective download & deployment** and **autonomous AI Agent flashing** (`AGENT-FLASH.md`).

> **开源与授权协议 (`PolyForm-Noncommercial-1.0.0`)**：本项目原创代码与工具包仅供个人自用、学习与非商业研究，**严禁未经作者书面授权用于任何商业用途**（包括但不限于闲鱼/淘宝/拼多多等平台售卖预刷设备、收费代刷、付费倒卖整合包或去署名二次打包盈利）。第三方上游开源组件仍按各自原协议授权，详见 [LICENSE](LICENSE)、[NOTICE](NOTICE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

> **新手入门 / 零基础用户**：
> - **Windows 图形一键助手（最推荐，免装 Python / Git）**：在 [Releases 页面](https://github.com/tanjiu90/f50pro-dualboot-kit/releases/latest)下载 **`F50Pro-Flasher-win64.zip`**，完整解压后双击 **`F50Pro-Flasher.exe`**（自动拉取 GitHub 最新版 + 国内镜像加速 + 实时 USB 设备雷达 + 自动预装 `--force --all` 展锐驱动 + 报错自动排查一键修复）。
> - **详细图文/命令行指南**：[docs/beginner-guide.md](docs/beginner-guide.md)（手把手教你备份原厂分区、一键双系统及回退）。

---

## Supported Hardware Variants

| Variant | Board ID | SIM Topology | Firmware Verification | Detailed Guide |
| :--- | :---: | :--- | :--- | :--- |
| **F50 Pro 插卡版** (Physical SIM + eSIM) | `board_id=6` (`B28`) | Physical Nano-SIM (`psim_select`) + internal eSIM (`chip_select`) via `u30pro_sim_mux.layout=mu3356` | Dynamic signature scan (`trustos_a` + `vendor_boot_a` DTB) | [docs/variant-psim-b28.md](docs/variant-psim-b28.md) |
| **F50 Pro 内置双 eSIM 版** (Built-in Dual eSIM) | `board_id=1` (`B15`) | Fixed internal CM/CT eSIM channels (`is_support_psim=0`) | Dynamic signature scan (`trustos_a` + `vendor_boot_a` DTB) | [docs/variant-esim-b15.md](docs/variant-esim-b15.md) |

> Hardware identity note: Both versions are ZTE `MU3356` (`UMS9632`, Android 15). Upstream generic builds may display `U30Pro` in unconfigured defaults because the shared `mu300` platform driver supports the Unisoc 5G pocket-router family; this kit sets `F50Pro-OpenWrt` SSID and `f50pro` board detection automatically.

> **Not supported, and never will be: `MU3353` / `MU5353`.** The F50 Pro and U30 Pro "焕新版" refresh units (`MU3353`, `MU5353`) use the Unisoc V610 and do not run Android. Their bootloader erases SPL when `spd_dump` kicks them, so entering download mode (including powering one up while `spd_dump` waits) bricks it. Check the model on the label or in the stock WebUI; the kit refuses to start `spd_dump` when it detects either model.
>
> **明确不支持（也不会支持）`MU3353` / `MU5353`**：F50 Pro 焕新版和 U30 Pro 焕新版换成了展锐 V610 芯片，不是安卓系统，进入刷机模式就会变砖。买之前请确认型号是 `MU3356`。

---

## Verification & Release Readiness Status (Honest Scope: 4 Tiers Separated)

> **Important integrity notice**: [assets/release-manifest.json](assets/release-manifest.json) verifies **SHA-256 file integrity** against this repository's manifest, **not** cryptographic publisher signatures (GPG / Cosign / GitHub Attestation). For reproducible flashing, clone an **explicit Release tag or commit SHA**, as the commands below do.

| Scope | Compilation / Packaging | Host CLI / Unit & Fault Tests | Live USB Comm | End-to-End Hardware | Notes / Explicit Limits |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Pure-Python builder, GUI Flasher & safety guards** | `PASS` | `PASS` (full `pytest` fault + audit + GUI + sanitization suite) | `N/A` *(offline)* | `UNVERIFIED` *(clean Win10/11 standard-user UAC, live B28/B15 USB flash/rollback & target ucode runtime pending)*; symmetric post-OTA `_b`-Android/`_a`-OpenWrt: **user-reported on `B28` with `v1.3.0` (#1)** | Portable Windows GUI `F50Pro-Flasher-win64.zip` anchors startup to immutable bundled kit, enforces direct-GitHub digests + protocol/25.12.6 policy gates, auto-discovers custom stock WebUI IPs from `VID_19D2` gateway (plus editable GUI URL), detects post-OTA active Android slot (`_a` or `_b`) to avoid overwriting live Android and symmetrically retargets OpenWrt `initramfs` for slot `_a`, adds `0x8b wrong mode` FDL2 diagnostics, binds native tool launch to manifest zip SHA-256, requires dry-run `plan_sha256` approval, generates unique per-device Wi-Fi & root keys via `--secrets-stdin`, and exports allowlist-only structured diagnostics. |
| **Windows x64 host toolkit (`v1.1.0` + P0)** | `PASS` | `PASS` (`win32` + CI `windows-latest`) | `PASS` *(upstream WinUSB)* | **`B28` VERIFIED *(upstream)*** / `UNVERIFIED` *(this CLI)* | Upstream `B28` verified full `_a`+`_b`+`5G NR SA`+Wi-Fi 6+OpenClash+5s roundtrip; refactored `kit.py` CLI awaiting authorized pilot. |
| **`B15` (`board_id=1`, Built-in Dual eSIM)** | `PASS` *(image build parity)* | `PASS` *(DTB & offset fixture)* | `PASS` *(upstream dump)* | `PARTIAL` *(dual-boot roundtrip verified upstream)* | Upstream installed & roundtrip-switched `_b <-> _a`; **paid eSIM cellular WAN intentionally NOT tested per user decision (non-blocker)**. |
| **Linux `x86_64` host** | `PASS` | `PASS` (CI `ubuntu-latest`) | `UNVERIFIED` *(live USB)* | `UNVERIFIED` | CI verifies `bootstrap.sh`, `preflight --strict`, offline `plan`, `spd_dump -h`, and `adb version`; physical USB flash/NCM isolation awaits live run. |
| **macOS Universal (`arm64` + `x86_64`)** | `PASS` (`Mach-O` + CI `macos-latest`) | `PASS` (CI `macos-latest`) | `UNVERIFIED` *(live USB)* | `UNVERIFIED` | Raw `libusb` needs the whole command under `sudo`; `Hardware Port` / `Device` / `Network Service` correlation covered by unit tests. |
| **Linux `aarch64` (`arm64`) host** | `PASS` (`musl` binary) | **`NOT CI-TESTED`** *(unit parsers only)* | `UNVERIFIED` | `UNVERIFIED` | No native `ubuntu-arm64` runner in CI matrix; relies on distro `android-tools-adb`. |
| **Android Termux OTG (`arm64`)** | `PASS` (`spd_dump-su`, `spd_dump-termux-usb`) | `PARTIAL` *(CLI argv tests only)* | `UNVERIFIED` | `UNVERIFIED` | **Root (`--spd-mode su`)**: full `--kickto 2`. **Non-Root (`--usb-fd`)**: single-grant FD does not survive reset/re-enumeration (`EXPERIMENTAL`, not turnkey closed-loop). |
| **Optional Add-ons subsystem (`scripts/optional_addons.py`, `kit.py addons`)** | `N/A` *(local signed packs)* | `PASS` (`test_optional_addons.py`, `test_addon_mount.py`, `test_addon_probe_stdin.py`) | `PARTIAL` *(read-only pre-check only)* | `UNVERIFIED` | Optional local signed packs for Profiles `2` / `3` (**default: none selected**). Live hardware only passed read-only pre-check; updated candidate import, real FRP unpack/install, enablement & peripheral runtime remain `UNVERIFIED`. See [docs/optional-addons.md](docs/optional-addons.md). |
| **`SPRD4:AutoD` vs Bare-Metal `SPRD3` unbrick** | `N/A` | `PASS` *(guard test)* | `VERIFIED` *(upstream `AutoD`)* | **`BLOCKED` on `SPL`/`U-Boot` loss** | Requires intact **`SPL + U-Boot` (`autodloader`)**; bundles **no** signed `UMS9632` `FDL1`/`FDL2` (`0x65008000`/`0xbdfffe00`) or `.pac`; `r all` omits `splloader_bak`. |

See [docs/P0_REMEDIATION_REPORT_v1.1.1-rc.1.md](docs/P0_REMEDIATION_REPORT_v1.1.1-rc.1.md) and [docs/RELEASE_QUALITY_AUDIT_v1.0.0.md](docs/RELEASE_QUALITY_AUDIT_v1.0.0.md).

---

## Three Flash Profiles

| Profile ID | Android Slot `_a` | OpenWrt Slot `_b` (`25.12.6`) | Switching & Highlights |
| :--- | :--- | :--- | :--- |
| **`1-android-ufi`** | Rooted (`Magisk 28103`) + **UFI-TOOLS** (`:2333`, `ttyd` `:1146`) | Untouched | Single-slot root + advanced management console |
| **`2-dual-stock-openwrt`** | **100% Untouched Stock Android** | OpenWrt `25.12.6` (`Linux 6.12.94`, `2 GiB` rootfs on `fulldumpdb`, 6 core addons pre-enabled, LED fix, concurrent AP+STA Wi-Fi Repeater UI w/ 25s fail-safe AP fallback, `rndis+acm`, optional OpenClash) | Zero risk to stock Android; 5s physical key switches `OpenWrt -> Android`; supports non-fresh & random A/B slots |
| **`3-dual-full`** | Rooted (`Magisk 28103`) + **UFI-TOOLS** + [selectable USB RNDIS or `charging,adb`](docs/beginner-guide.md) | Full OpenWrt `25.12.6` (`2 GiB`, 6 core addons pre-enabled, Wi-Fi LED fix, concurrent AP+STA Wi-Fi Repeater UI w/ 25s fail-safe AP fallback, `rndis+acm`, optional OpenClash) | **Bidirectional 5s physical button switching (`OpenWrt <-> Android`)** + Windows host RNDIS gateway isolation + non-fresh & random A/B slot auto-detection |

See [docs/profiles.md](docs/profiles.md) for full details and flag customization.

---

## Supported Host OSes & Selectable Downloads (`v1.4.3`)

Pick only the host tool bundle + firmware/APK packs you actually need (via interactive menu, CLI filters, or manual download from Release `v1.4.3`):

### Quick Bootstrap per Host Platform

| Host Device | Bootstrap Command | USB / Privilege Notes | Detailed Guide |
| :--- | :--- | :--- | :--- |
| **Windows x64** | `.\scripts\bootstrap.ps1` (add `-Interactive`, `-Profile`, `-SkipOpenClash`) | Run `.\scripts\install_unisoc_drivers.bat` (Admin, uses `--force --all` for offline `1782:4D00`/`4D03` pre-install) + RNDIS6 isolator | Steps below |
| **Linux (`x86_64` / `arm64`)** | `bash scripts/bootstrap.sh` (add `--interactive`, `--profile`, `--no-openclash`) | Install `assets/udev/99-unisoc-f50pro.rules` or run the whole command under `sudo`; ARM64 needs distro `android-tools-adb` | [docs/multi-platform-host.md](docs/multi-platform-host.md) |
| **macOS (Apple Silicon / Intel)** | `bash scripts/bootstrap.sh --platform macos` | Universal Mach-O binaries; run `backup` / `flash` / `auto --execute` entirely under `sudo`; `networksetup` isolation | [docs/multi-platform-host.md](docs/multi-platform-host.md) |
| **Android OTG (Termux `arm64`)** | `bash scripts/bootstrap.sh --platform android-arm64` | **Rooted (`su`)**: full `--spd-mode su` (`--kickto 2`). **Non-Root**: `--spd-mode termux-usb` (`--usb-fd`, pre-entered `1782:4d00` only) + wireless ADB / `termux-adb` | [docs/multi-platform-host.md](docs/multi-platform-host.md) |

### Selectable Release Packs (`v1.4.3`)

List packs + direct URLs without downloading: `python3 scripts/kit.py fetch-assets --list-packs`

| Pack Key | Release Archive | Size | Needed By | SHA-256 (first 12) |
| :--- | :--- | :---: | :--- | :--- |
| `host_tools_win64` | `f50pro-host-tools-win64.zip` | 25.61 MiB | Windows x64 hosts | `ebcdb45807eb` |
| `host_tools_linux_x64` | `f50pro-host-tools-linux-x64.tar.gz` | 6.33 MiB | Linux `x86_64` hosts | `191f86bb8784` |
| `host_tools_linux_arm64` | `f50pro-host-tools-linux-arm64.tar.gz` | 0.75 MiB | Linux `aarch64` hosts | `61af85e98990` |
| `host_tools_macos` | `f50pro-host-tools-macos-universal.tar.gz` | 11.18 MiB | macOS M1–M4 & Intel hosts | `f7cfe8a5dc02` |
| `host_tools_android_arm64` | `f50pro-host-tools-android-arm64.tar.gz` | 1.30 MiB | Android Termux OTG hosts | `b3a8ae891a73` |
| `openwrt_base` | `f50pro-base-openwrt-25.12.6-pack.tar.xz` | 37.49 MiB | Profiles `2`, `3` | `722fec6227f6` |
| `android_pkgs` | `f50pro-android-pkgs-pack.zip` | 30.29 MiB | Profiles `1`, `3` | `242f09e3911f` |
| `openclash_offline` | `f50pro-openclash-offline-25.12.5-arm64.tar.gz` | 35.78 MiB | Optional (`--openclash`) | `1feb369d20df` |

> **问题反馈（`v1.3.0`）**：图形版失败后可点「反馈问题」，程序会先查新版本和已有问题，再把清理过的报错填进 GitHub issue，由你检查后自己提交；命令行版失败时会打印同样的报告和链接。程序不会自动上传内容。导出的诊断报告也会写明报错类型和出错位置。F50 Pro 有 `MU3356` 和 `MU3353` 两种型号，目前只支持 `MU3356`。同时修复：热更新后备份报 `Discovery deadline expired`（#19）、中断后续跑 OpenWrt 配置被误拦（#14）；扩展 `keys-led 1.2.22`（扫卡等待 15 秒且不把搜网中的卡判为无效 #10、双出口模式断网自动重拨 #5、切回双出口残留路由 #16）、`repeater 1.1.8`（仅蜂窝下热点补开 #15）、`cellular-core 1.0.21` / `cellular-ui 1.1.20`（短信「本地 + SIM」删除 #6）。已刷机设备在 LuCI「扩展热拔插 → 检查在线更新」即可更新扩展。

> **修复干跑预览崩溃（`v1.2.16`）**：`v1.2.11`–`v1.2.15` 在下载并校验工具包后，执行 `kit.py plan` 或图形版「生成并核对干跑预览」会报 `NameError: name 'json' is not defined`，三个方案均受影响；本版已修复并补充回归测试。仅修复电脑端刷机工具，底包与扩展功能不变，已刷好的设备无需重刷。

> **IMS Wi-Fi 通话内置本地 SIP 语音网关与升级密钥保留（`v1.2.15` / 语音扩展 `0.3.0-voice-hardened` + `sys-upgrade 1.0.9-hardened`）**：Wi-Fi 通话与短信扩展新增纯 Go 内置本地 SIP 语音网关 B2BUA（支持多接口精确隔离、Digest 认证防重放、并行振铃与 `2xx` ACK 可靠重传）、AMR-WB/AMR-NB/G.711 媒体桥接（含 `mode-set` 协商与 DTX 时序透传），以及 LuCI 语音通话/一键回拨/SIP 注册分机控制台，并配备 `/lib/upgrade/keep.d/` 升级密钥保留；`sys-upgrade 1.0.9-hardened` 同步补充 RootFS 双槽升级时自动保留 `sip.secret` 与 `call-history.json`，同时完整保留 `usign` Ed25519 签名的可选 Minimal BTF + eBPF + `honk`/`dae` 内核热升级包 `f50pro-kernel-6.12.94-u30pro-p1-btf.tar.gz`（SHA-256 前缀 `a7fe3d5fc70d`，附 `.sig` / `.sha256`）。已刷机设备**无需电脑重新线刷**：在 LuCI「硬件与扩展 → 扩展热拔插 → 检查在线更新」即可在线平滑更新；如需刷入 BTF 内核，确保 `sys-upgrade >= 1.0.8-hardened`（推荐 `1.0.9-hardened`）后在「系统管理 → 系统与内核升级」上传刷入即可（自动保留当前 `_a`/`_b` 槽位 Ramdisk 与原版内核备份，支持一键回退）。

---

## One-Click Deployment

### 1. Pinned Clone, Python `.venv`, Dependencies & Selected Packs

```powershell
# Windows: pin explicit release tag v1.4.3 (never mutable main for flashing); binary packs verified via SHA-256 against Release v1.4.3
git clone --branch v1.4.3 --depth 1 https://github.com/tanjiu90/f50pro-dualboot-kit.git
cd f50pro-dualboot-kit
.\scripts\bootstrap.ps1
# First time on Windows (Run PowerShell as Administrator): pre-install & verify 1782:4D00/4D03 WinUSB drivers
.\scripts\install_unisoc_drivers.bat
```

```bash
# Linux / macOS / Android Termux: pin tag v1.4.3, then auto-detect OS/arch or pass --interactive / --profile
git clone --branch v1.4.3 --depth 1 https://github.com/tanjiu90/f50pro-dualboot-kit.git
cd f50pro-dualboot-kit
bash scripts/bootstrap.sh --interactive
```

This creates `.venv`, installs `paramiko`, `pyserial`, and `pytest`, downloads & SHA-256-verifies your chosen Release packs against [assets/release-manifest.json](assets/release-manifest.json) *(integrity checksum only; not a cryptographic signature)*, and generates your local `~/.android/adbkey.pub` if absent.

### 2. Strict Preflight, Read-Only Probe, Explicit Backup & Offline Plan Boundaries

**OpenWrt updates**. The v1.4.3 source already contains the release public key, so profiles 2 and 3 need no extra setting. To pin the key yourself, compare it with the Release `pubkey.usign` and set it in the same shell before step 5a, step 5b or `provision-openwrt`. Empty or malformed values are rejected. `--skip-openwrt-updater` leaves in-device updates out.

```bash
export F50PRO_PATCH_PUBKEY_HEX=26d1441d95296b9d457e36dc14027b51bdffa6b0200b9c25d9a9821e466ea058
```

In PowerShell, use the assignment in [step A3](docs/beginner-guide.md). When a command needs `sudo`, use `sudo env F50PRO_PATCH_PUBKEY_HEX="$F50PRO_PATCH_PUBKEY_HEX" .venv/bin/python scripts/kit.py …` so only the specified key needs forwarding. See the [Mac backup instructions](docs/multi-platform-host.md) for password input and USB model checks.

```bash
# 1. Host tools + modules strict preflight (zero device contact; exits non-zero if missing)
.venv/bin/python scripts/kit.py preflight --strict --operation backup

# 2. Read-only non-reboot online probe (SSH/ADB/LuCI/route audit; never triggers REBOOT_DEVICE)
.venv/bin/python -c "import getpass,json; print(json.dumps(dict(root_password=getpass.getpass())))" | .venv/bin/python scripts/kit.py probe --profile 3-dual-full --secrets-stdin

# 3. Capture BROM backup (requires explicit --authorize-device-reboot because AutoD resets device)
.venv/bin/python -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .venv/bin/python scripts/kit.py backup --output-dir build/my-device/backup --authorize-device-reboot --secrets-stdin

# 4. 100% Offline Plan & Dry-Run (ZERO HTTP downloads, ZERO WebUI reboot, ZERO flash/NIC writes)
.venv/bin/python scripts/kit.py plan --profile 3-dual-full --work-dir build/my-device --openclash
# (Equivalent: running `kit.py auto --profile 3-dual-full --work-dir build/my-device` without `--execute`)

# 5a. You ran step 3: reuse that verified backup. Without --reuse-backup, auto refuses to back up into the
#     non-empty build/my-device/backup again (FileExistsError).
.venv/bin/python -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .venv/bin/python scripts/kit.py auto \
  --profile 3-dual-full \
  --work-dir build/my-device \
  --reuse-backup \
  --secrets-stdin \
  --generate-password \
  --openclash \
  --execute

# 5b. Or skip steps 3-4: one single-session run that captures the backup, derives images, flashes and
#     readback-verifies inside ONE SPRD4 session (WebUI / OpenWrt SSH / ADB auto-reboot). Use a new, empty --work-dir.
.venv/bin/python -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .venv/bin/python scripts/kit.py auto \
  --profile 3-dual-full \
  --work-dir build/my-device-oneshot \
  --secrets-stdin \
  --generate-password \
  --openclash \
  --execute
```

> Windows PowerShell: use `.\.venv\Scripts\python.exe` and end continued lines with a backtick `` ` `` instead of `\`.
>
> **`the device model is unverified`:** the kit will not start `spd_dump` unless the stock WebUI reports `MU3356` over the USB cable, because MU3353 / MU5353 brick on entering download mode. It cannot be read when the device is off, already in download mode, running OpenWrt, or running Profile 3 Android (its USB network is off by default), nor from macOS (no RNDIS driver) or Termux. A model read over Wi-Fi, the LAN or HTTPS does not count, because it may belong to another device. If the WebUI address was changed, pass `--webui-host`. Otherwise read the model on the device label. Only if it says `MU3356`, rerun with `--confirm-mu3356`; every command needs its own confirmation.
>
> **`more than one device it could catch is plugged into this computer`:** `spd_dump` may grab any ZTE, OpenWrt or download-mode device on the USB. Unplug every other one; `--confirm-mu3356` does not skip this.

> On macOS, run the whole command under `sudo` (with `--spd-mode sudo` alone the readback files belong to root and the kit cannot open them). On Linux, install `assets/udev/99-unisoc-f50pro.rules` for non-root USB access. By default `provision-openwrt` preserves working USB modes (`ncm`/`ecm`/`rndis`) while recovering Win10 CDC-NCM driver failures over the `MI_02` serial console automatically, and uses `Asia/Shanghai` / `CST-8` unless `--zonename` / `--timezone` are customized; pass `--usb-net-mode rndis` (and optional `--usb-net-persist`) only when needed. On Rooted Android Termux pass `--spd-mode su`. Use `--profile 1-android-ufi` or `--profile 2-dual-stock-openwrt` to deploy the other two configurations (`fetch-assets --profile ...` skips unneeded bundles).

---

### 3. Optional Add-ons Subsystem (Profiles 2 & 3, Default Off)

For modular OpenWrt (`2-dual-stock-openwrt` / `3-dual-full`), [scripts/optional_addons.py](scripts/optional_addons.py) provides offline verification and store-only import of locally signed add-on packs (**default selects no add-ons**, and never registers LuCI menus, enables services, edits UCI, or replaces kernels).

```bash
# 1. Offline read-only preview (zero network / zero device contact; computes addons_sha256)
.venv/bin/python scripts/kit.py addons --profile 2-dual-stock-openwrt --addon-dir <local-exports-dir> --addon <id>

# 2. Read-only archive outer-signature & SHA-256 verification (no unpack; required for real frpc bundles)
.venv/bin/python scripts/kit.py check-addon-archives --addon-dir <local-exports-dir> --addon frpc

# 3. Read-only device manager/store digest check & mount check script printer
.venv/bin/python scripts/kit.py check-addon-components --evidence <evidence.json>
.venv/bin/python scripts/kit.py print-addon-mount-check
```

- Full workflow, pinned catalog, failure phases, and recovery rules: [docs/optional-addons.md](docs/optional-addons.md).
- **Hardware verification boundary (`UNVERIFIED`)**: Only read-only pre-check has been run on physical hardware; live import of updated candidates (including `storage-pro` / `vpn-mesh`), real `frpc` unpack/install, enablement, and hardware/peripheral runtime effects remain **UNVERIFIED**.

---

## Repair a legacy F50 Pro USB boot hang

Older OpenWrt installations with `/etc/init.d/f50pro-usb` can hang during boot when the script removes an ACM serial function held open by the login console. Services later in the boot order, including OpenClash, then remain offline. The [legacy USB boot repair](assets/openwrt-patch/f50pro-legacy-usb-boot-fix.sh) moves the RNDIS default to early initialization and preserves saved USB-mode policies.

With a verified device backup, save `/etc/init.d/f50pro-usb` and `/usr/sbin/u30pro-usb-boot` for rollback. Copy the repair script to `/tmp` and run `sh /tmp/f50pro-legacy-usb-boot-fix.sh` as root over SSH. Reboot OpenWrt to apply the repair and verify the USB profile and affected services. The v1.1.1 base image uses a different startup sequence.

## AI Agent One-Line Turnkey Prompt

Hand your AI coding Agent (Antigravity, Claude Code, Codex CLI, Cursor, etc.) the repository URL and instruct it to follow [AGENT-FLASH.md](AGENT-FLASH.md):

```text
Clone https://github.com/tanjiu90/f50pro-dualboot-kit and follow AGENT-FLASH.md strictly.
Run preflight + bootstrap + full BROM backup + inspect first, then build Profile <1-android-ufi | 2-dual-stock-openwrt | 3-dual-full>, stop at the dry-run gate for my confirmation before passing --execute, provision, and output the verified E2E report.
```

---

## Architecture, Safety & Cleanliness Guarantees

1. **Zero WSL Dependency**: Both Magisk `init_boot_a` packing (`CRC32` XZ + LZ4 legacy + AVB footer relocation) and own-device `trustos` derivation run in pure Python on Windows.
2. **Per-Device Cryptographic Derivation**: Never flashes foreign bootloader binaries or generic `trustos` dumps; `trustos_noavb.img` is derived dynamically from the target device's own `sml_a` + `trustos_a` backup, and `vendor_boot_b` keeps the target device's exact stock DTB SHA-256.
3. **Immutable Factory Calibration & Target Identity Guards**: `FORBIDDEN_PARTITIONS` + per-profile operation allowlists block writes outside approved partitions/ranges, and `flash_plan.json` binds via cryptographic SHA-256 digest of immutable, non-zero per-unit factory partitions (`ztecfg`/`persist`) + GPT layout to prevent cross-unit mixups without false positives across OS reboots (never matching on generic USB VID/PID alone).
4. **Scoped Host Network Isolation & Clean Failure Recovery**: `host_network.py` matches only verified F50 Pro USB interfaces (`1D6B:0104`, never phone USB tethering or USB-C docks), skips normal Wi-Fi gateways (`192.168.0.1`), saves/restores snapshots without clobbering manual configs, and `flash_images.py` stops on write/readback/GPT failure without auto-rebooting or switching slots (`flash_state.json`).
5. **Clean Configs & Prebuilt Binary Scope**: Optional OpenClash pack contains only signed `.apk`s, `mihomo`, GeoIP databases, and a neutral `proxies: []` [template.yaml](assets/openwrt-patch/openclash-clean/template.yaml) with **zero personal subscriptions or proxy nodes**. The `openwrt-base` rootfs bundles prebuilt `aic8800` Wi-Fi firmware / modem XMLs from reference `B28` extracts and `android-pkgs` bundles upstream `UFI-TOOLS.apk` (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)); Git commits contain zero binary images, IMEIs, NV data, passwords, or device backups.

---

## Documentation Index

- [docs/issue-tracker.md](docs/issue-tracker.md) — 刷机工具问题跟踪、修复记录与离线复核入口
- [docs/optional-addons.md](docs/optional-addons.md) — 可选扩展子系统（`scripts/optional_addons.py` / `kit.py addons`）离线核对、本地签名包导入与未实机验证边界
- [docs/beginner-guide.md](docs/beginner-guide.md) — **零基础小白保姆级使用教程**（Windows 主流程 + macOS / Linux / Termux 附注 + 日常使用与救砖回退）
- [AGENT-FLASH.md](AGENT-FLASH.md) — Autonomous AI Agent SOP & safety gates
- [docs/P0_REMEDIATION_REPORT_v1.1.1-rc.1.md](docs/P0_REMEDIATION_REPORT_v1.1.1-rc.1.md) — P0-1..P0-6 safety remediation report, failure tests & `v1.1.1-rc.1` plan
- [docs/multi-platform-host.md](docs/multi-platform-host.md) — Linux, macOS, Android Termux OTG & selectable downloads guide
- [docs/variant-psim-b28.md](docs/variant-psim-b28.md) — F50 Pro 插卡版 (`board_id=6`) hardware & SIM-mux reference
- [docs/variant-esim-b15.md](docs/variant-esim-b15.md) — F50 Pro 内置双 eSIM 版 (`board_id=1`) reference
- [docs/profiles.md](docs/profiles.md) — Profile 1 / 2 / 3 deep dive & customization options
- [docs/architecture.md](docs/architecture.md) — Unisoc `MU3356` A/B layout, `DHTB`/`AVB0` internals, `BCAB` control
- [docs/recovery-and-safety.md](docs/recovery-and-safety.md) — BROM entry, WinUSB driver setup, rollback & recovery
- [docs/openclash-template-guide.md](docs/openclash-template-guide.md) — Offline OpenClash deployment & adding custom subscriptions
- [LICENSE](LICENSE) — PolyForm Noncommercial License 1.0.0 (`PolyForm-Noncommercial-1.0.0`)
- [NOTICE](NOTICE) — 原创非商业授权范围、禁商说明与第三方组件边界声明
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Upstream attributions & licenses

---

## License / 开源与授权协议

- **Original Work (`PolyForm-Noncommercial-1.0.0`)**: Copyright (c) 2026 `tanjiu90`. All original scripts, Python/Tkinter GUI helper, firmware/rootfs assembly & update orchestration, custom OpenWrt addons/patches, UI customizations, and documentation in this repository are licensed under **[PolyForm Noncommercial License 1.0.0](LICENSE)** (see also [NOTICE](NOTICE)).
  - **允许（免费）**：个人自用、技术学习、非商业实验与研究，以及保留完整版权、`LICENSE`、`NOTICE` 与原作者署名的非商业分享。
  - **严禁未授权商用**：未经作者 **`tanjiu90`** 事先**书面授权**，严格禁止任何直接或间接的商业用途，包括但不限于：在闲鱼/淘宝/拼多多或线下销售预刷本固件或工具包的设备、提供有偿代刷/解锁服务、在收费群/付费网盘/积分下载站转售分发本工具包或整合包、或去除署名集成至商业产品中盈利。
  - **商业授权联系**：如需商业合作或书面商业授权，请通过 GitHub 仓库（`https://github.com/tanjiu90/f50pro-dualboot-kit`）联系作者 **`tanjiu90`**。
- **Third-Party Components**: All third-party upstream open-source tools and components (`OpenWrt`, `Linux`, `Magisk`, `OpenClash`, `Mihomo`, `spd_dump`, `Android SDK Platform Tools`, `u30pro_openwrt`, etc.) remain governed by their own respective open-source licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
