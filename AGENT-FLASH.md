# Autonomous AI Agent Flashing SOP (`AGENT-FLASH.md`)

This document defines the strict deterministic execution protocol for any AI coding Agent given `https://github.com/tanjiu90/f50pro-dualboot-kit` to flash and provision a **brand-new ZTE F50 Pro (`MU3356`)** in a clean environment.

---

## 0. Mandatory Agent Guardrails (Non-Negotiable)

1. **NEVER touch `FORBIDDEN_PARTITIONS`**: Never read-modify-write or flash `splloader`, `prodnv`, `calinv`, `ztecfg`, `ztepersist`, `persist`, `miscdata`, `super`, `userdata`, or modem NV/calibration partitions.
2. **Mandatory Full Verified BROM Backup First**: Never proceed to `flash` or `provision` without a verified local BROM backup (`verification_report.json` with `checks_passed: true`) dumped from **this exact physical device**. Live `kit.py backup` enters `SPRD4:AutoD` and resets the device, so it explicitly requires `--authorize-device-reboot`; offline `kit.py plan` / `kit.py auto` (without `--execute`) never triggers `REBOOT_DEVICE`, downloads, or device mutations. When running full `kit.py auto --execute` without `--reuse-backup`, `backup -> inspect -> build -> flash` executes inside **one single `SPRD4:AutoD` session** (zero mid-flow reboot/USB replug), automatically rebooting via WebUI / OpenWrt SSH / ADB whenever available.
3. **Per-Unit Identity**. Build from the target's own verified backup. The plan binds its GPT, per-unit identity hashes and stock boot artifacts. A missing or mismatched identity blocks writing.
4. **Dry-Run & Failure Recovery**. Run `kit.py plan` and `kit.py flash --plan ...` without `--execute`. Present the partition summary, per-unit identity digest, detected board and profile. Obtain explicit approval before execution. The flasher stops without resetting on write, readback or GPT failure. If a boot-control write was attempted and its readback failed, inspect `flash_failure_report.json` and read the live boot-control block before rebooting.
5. **Host Network & USB Mode Preservation**: Only verified F50 Pro USB interfaces (`1D6B:0104`) are isolated by `host_network.py` (using snapshots and never modifying phone USB tethering, USB-C docks, or Wi-Fi `192.168.0.1`). `provision-openwrt` preserves working USB modes (`ncm`/`ecm`/`rndis`) unless `--usb-net-mode` explicitly changes it.
6. **Zero PII / Credentials in Commits**: Never commit anything under `build/`, `bundle-cache/`, `dist/`, `.venv/`, backup directories, `openwrt-credentials.json`, or personal subscriptions into Git.
7. **Download Mode Boundary (`SPRD4:AutoD` vs `SPRD3`)**: `kit.py backup` and `kit.py flash` use **`SPRD4:AutoD`** (U-Boot `autodloader`), which requires intact on-device `SPL + U-Boot`. Bare-metal `SPRD3` BootROM unbricking if `SPL` or active `U-Boot` fails to load is **not bundled** (no `UMS9632` signed `FDL1/FDL2` or factory `.pac`), and `r all` does not dump `splloader_bak` (`eMMC boot1`). Verify `uboot_{openwrt}` readback succeeds before switching slots.

---

## Model Gate: MU3356 Only

- **`MU3353` (F50 Pro 焕新版) and `MU5353` (U30 Pro 焕新版) are never supported.** They use the Unisoc V610, do not run Android, and brick when `spd_dump` kicks them into download mode. Never start `spd_dump` next to one, never relax the model check, and never retry with other flashing tools.
- If the kit stops with `the device model is unverified`, ask the human to read the model on the device label. The kit accepts only a model read over the USB cable from a device booted into Android; a model read over Wi-Fi or the LAN may belong to another device. The label is the only way on macOS and Termux, and when the device runs OpenWrt or Profile 3 Android, or is already in download mode. A changed WebUI address needs `--webui-host` (HTTP, not HTTPS). Pass `--confirm-mu3356` **only** after they confirm it says `MU3356`; never on your own judgement, and ask again for every command after a device may have been swapped.
- If it stops with `more than one device it could catch`, have the human unplug every other ZTE / OpenWrt device. There is no flag to skip this.
- For profiles 2 and 3 with in-device updates enabled, the v1.4.3 tag used in Step 1 already contains the release public key. Set `F50PRO_PATCH_PUBKEY_HEX` only to pin a key you verified against the Release `pubkey.usign`; empty or malformed values are rejected.
- After a standalone `kit.py backup`, continue with `kit.py auto --reuse-backup` on the same `--work-dir`; `auto` without it refuses to back up into a non-empty directory.
- Keep the original backup, plan and readback records. `auto --execute --reuse-backup --resume` stops when the records do not match; do not drop `--resume` to get past that. (v1.4.1 and older could flash again instead.) Only after confirming the flash completed, the readback passed and the boot target is safe, continue with the authorized unfinished operation in Step 6 using the original plan. Stop if the evidence is incomplete.

## Step 1: Pinned Clone, Bootstrap (Per-Platform Selectable) & Strict Preflight

Pin an explicit Release tag (or verified commit SHA) — never pull mutable `main` unpinned in automated flashing — and select **only** the packs needed by the current host OS and requested profile *(note: `release-manifest.json` validates SHA-256 integrity, not cryptographic publisher signatures)*:

- **Windows PC**:
  ```powershell
  git clone --branch v1.4.3 --depth 1 https://github.com/tanjiu90/f50pro-dualboot-kit.git
  cd f50pro-dualboot-kit
  .\scripts\bootstrap.ps1 -Profile <PROFILE_ID>  # add -SkipOpenClash if unused
  .\scripts\install_unisoc_drivers.bat           # Admin once: pre-installs & verifies 1782:4D00 / 1782:4D03 WinUSB (--force --all)
  .\.venv\Scripts\python.exe -m pytest -v
  .\.venv\Scripts\python.exe scripts\kit.py preflight --strict --operation auto --profile <PROFILE_ID>
  ```
- **Linux (`x86_64` / `arm64`) / macOS (`Universal`) / Android Termux (`arm64`)**:
  ```bash
  git clone --branch v1.4.3 --depth 1 https://github.com/tanjiu90/f50pro-dualboot-kit.git
  cd f50pro-dualboot-kit
  bash scripts/bootstrap.sh --profile <PROFILE_ID>  # add --no-openclash if unused
  .venv/bin/python -m pytest -v
  .venv/bin/python scripts/kit.py preflight --strict --operation auto --profile <PROFILE_ID>
  ```

Expected assertions before proceeding:
- All `pytest` unit/safety/sanitization tests pass (`0` failures).
- `preflight` confirms `paramiko=true`, `serial=true`, `spd_dump` resolved (`spd_dump_termux_usb` also checked on `android-arm64`), `adb` resolved, and `adb_pubkey_present=true`.
- Host-specific USB access checks:
  - **Windows**: `.\scripts\install_unisoc_drivers.bat` (or `qmk_driver_installer.exe --force --all unisoc_drivers.txt` as Administrator) pre-installs WinUSB for `1782:4D00` / `1782:4D03` even before entering BROM mode.
  - **Linux**: install `assets/udev/99-unisoc-f50pro.rules` into `/etc/udev/rules.d/` (or run Steps 2 & 5 entirely under `sudo`). On `linux-arm64`, install distro `adb` (`android-tools-adb`).
  - **macOS**: run Steps 2 & 5 entirely under `sudo` because macOS `libusb` requires root to claim `1782:4D00`; with `--spd-mode sudo` alone the readback files belong to root and the kit cannot open them.
  - **Android Termux**: use `--spd-mode su` on rooted phones (full `--kickto 2` support); `--spd-mode termux-usb` on non-root phones is **EXPERIMENTAL** and requires target already enumerated in `1782:4D00` autodloader mode + `--adb-serial 192.168.0.1:5555` (or `termux-adb`).

---

## Step 2: Capture & Verify Device Backup (Read-Only BROM Dump)

Ask the user for:
- Which profile they want: `1-android-ufi`, `2-dual-stock-openwrt`, or `3-dual-full` (default recommendation: `3-dual-full`)
- Whether to include clean offline OpenClash (`--openclash`)
- Have the user enter the stock WebUI password locally via the hidden prompt for automated reboot. If the automatic reboot does not happen, the kit prompts for a manual restart. Act only on that explicit instruction, with a single verified, bootable MU3356 connected. Never swap devices.

Run read-only BROM dump (on macOS or Linux without udev rules run the whole command under `sudo`; on rooted Android Termux add `--spd-mode su`; on non-root Termux add `--spd-mode termux-usb --usb-dev /dev/bus/usb/XXX/YYY` with target already in `1782:4d00` autodloader):

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py backup `
  --output-dir build\device-session\backup `
  --authorize-device-reboot `
  --secrets-stdin
```

Verify output JSON shows `"checks_passed": true` and `SHA256SUMS.txt` was written.

---

## Step 3: Inspect Device Variant & Build Offline Images

```powershell
.\.venv\Scripts\python.exe scripts\kit.py inspect `
  --backup-dir build\device-session\backup `
  --out build\device-session\build\hardware_facts.json

.\.venv\Scripts\python.exe scripts\kit.py build `
  --backup-dir build\device-session\backup `
  --profile <PROFILE_ID> `
  --out-dir build\device-session\build
```

Inspect `hardware_facts.json` and confirm:
- `misc.suffix` is `"_a"` (factory default) or `"_b"` (post-OTA device); `android_slot` / `openwrt_slot` are automatically detected symmetrically so the active stock Android slot is NEVER overwritten by OpenWrt.
- `trustos_active.patch_code_offset` found cleanly (typically `0x981ec` on `board_id=1` 内置双 eSIM 版 or `0x9856c` on `board_id=6` 插卡版; both valid if unique match == 1).
- `init_boot_active.sdk == "35"` (Android 15).

---

## Step 4: Safety Gate (Mandatory Dry-Run Check)

```powershell
.\.venv\Scripts\python.exe scripts\kit.py flash `
  --plan build\device-session\build\flash_plan.json
```

Present the dry-run JSON output to the user:
- Profile ID (`1-android-ufi` / `2-dual-stock-openwrt` / `3-dual-full`)
- Active Android slot (`android_slot`) & OpenWrt target slot (`openwrt_slot`)
- Partition write list & total MiB (`0` writes to `FORBIDDEN_PARTITIONS`, `0` writes to the active Android slot `_{android_slot}` if Profile 2)
- Backup directory location
- Dry-run plan digest (`plan_sha256` from the JSON output)

Wait for confirmation, then proceed to Step 5 (pass the recorded `plan_sha256` to `--expected-plan-sha256`).

---

## Step 5: Flash with Readback Verification

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py flash `
  --plan build\device-session\build\flash_plan.json `
  --expected-plan-sha256 "<PLAN_SHA256>" `
  --secrets-stdin `
  --execute
```

> Run the whole command under `sudo` (macOS/Linux without udev) or pass `--spd-mode su` / `--spd-mode termux-usb` (Android Termux) matching Step 2. If the stock WebUI LAN IP was customized, `--webui-host auto` (default) auto-discovers it from the `VID_19D2` USB adapter, or pass `--webui-host <IP:PORT>` explicitly.

Confirm output reports `"status": "FLASH_AND_READBACK_VERIFIED"`. Every written partition is automatically read back and SHA-256 verified before moving `misc+2048` (`BCAB`).

---

## Step 6: OS Provisioning

### If Profile `2-dual-stock-openwrt` or `3-dual-full` (OpenWrt on `_{openwrt_slot}`):

- The updater uses the release public key contained in the source. To pin another verified 64-hex key, pass `F50PRO_PATCH_PUBKEY_HEX` to the process running `provision-openwrt` or `auto --execute`. See the [README](README.md) for shell and `sudo` examples. Empty or malformed overrides are rejected.

```powershell
.\.venv\Scripts\python.exe scripts\kit.py provision-openwrt `
  --profile <PROFILE_ID> `
  --plan build\device-session\build\flash_plan.json `
  --wifi-ssid F50Pro-OpenWrt `
  --generate-password `
  --out-dir build\device-session\build `
  --openclash   # include only if requested
  # --skip-openwrt-updater omits in-device updates
```

Confirm:
- `board_id` reported (`1` or `6`).
- `rootfs_grow.filesystem_bytes == 2147483648` (`2 GiB`).
- `wifi_device == "phy0-ap0"` and `f50pro-leds` active.
- Check for `buttons.long_action == "system-switch"` on legacy installs. When the kit preserves a newer core or modular button service, verify the live 5-second action separately before reporting success.
- Live `known-good-{openwrt_slot}-bcab.bin` captured (`suffix == "_{openwrt_slot}"`).
- Report saved `openwrt-credentials.json` path (NEVER paste raw secrets into Git).

### If Profile `1-android-ufi` or `3-dual-full` (Android on `_{android_slot}`):

```powershell
.\.venv\Scripts\python.exe scripts\kit.py provision-android `
  --plan build\device-session\build\flash_plan.json `
  --expected-plan-sha256 "<PLAN_SHA256>" `
  --credentials-file build\device-session\build\openwrt-credentials.json
```

Confirm:
- Magisk 28103 10+1 runtime staged & SQLite policy seeded (`uid=2000` + `com.minikano.f50_sms` UID).
- `UFI-TOOLS` `:2333` & `ttyd` `:1146` verified listening **after cold reboot**.
- For `3-dual-full`: `/data/adb/switch-to-openwrt.sh --dry-run` succeeded and device returned cleanly to OpenWrt `_{openwrt_slot}` (unless `--stay-android` was explicitly requested).

---

## Step 7: Final Live E2E Audit (Strict Non-Zero Exit Code on Failure)

```powershell
.\.venv\Scripts\python.exe scripts\kit.py verify `
  --profile <PROFILE_ID> `
  --expected-active-os <openwrt|android> `
  --plan build\device-session\build\flash_plan.json `
  --credentials-file build\device-session\build\openwrt-credentials.json `
  --out build\device-session\final_verify_report.json
```

Verify in final output (`exit code == 0` and `overall_status == "PASS"`):
1. `host_routes.usb_default_route_leak == false` and the route check is `PASS` for dual boot or `NOT_APPLICABLE` for Profile 1. Use `--openclash` when the selected installation includes OpenClash.
2. Real boot evidence checked (`/proc/cmdline` or `bootargs`, never `wifi_device` spoofed as slot; inactive slot under `3-dual-full` marked `NOT_TESTED`, unused profile sides marked `NOT_APPLICABLE`)
3. Report final summary concisely with profile, `board_id`, backup path, credentials file path (if generated), and live switch instructions (`5s` long press physical key).
