# 中兴 F50 Pro (MU3356) 双系统工具包 · 零基础小白保姆级使用教程

> **适用工具版本**：`f50pro-dualboot-kit v1.4.3`
>
> **适用机型**：**中兴 F50 Pro（型号 `MU3356` / 展锐 `UMS9632` / 出厂 Android 15）**
>
> 涵盖 **插卡版（`board_id=6` / `B28`）** 与 **内置双 eSIM 版（`board_id=1` / `B15`）**。

> ### 🌟 Windows 零基础最简方式（绿色图形一键刷机助手，免装 Python / Git）
>
> 如果你不想敲命令行、也不想手动安装 Python 和 Git：
> 1. 打开 GitHub Releases 最新页面：`https://github.com/tanjiu90/f50pro-dualboot-kit/releases/latest`
> 2. 下载 **`F50Pro-Flasher-win64.zip`**（约 17 MB 绿色免安装包）。
> 3. **右键完整解压**到纯英文简短路径（如 `D:\F50Pro-Flasher`，**不要在压缩软件里直接双击**），双击运行 **`F50Pro-Flasher.exe`**（弹出管理员权限提示点「是」）。
> 4. 软件支持**官方 GitHub 摘要信任校验**（固件大包支持国内 HTTPS 镜像加速与本地离线兜底，摘要绝不信任第三方镜像）、**实时 USB 雷达与驱动库复核**、**原厂密码提前只读验证**、**强制先备份 -> 干跑审批绑定计划哈希 -> 正式刷入**及**脱敏诊断报告导出**。*(注：图形助手已通过多平台自动化测试、脱敏检查与零 Python 路径打包冒烟；不同 Windows 10/11 实机驱动弹窗与硬件环境仍建议按界面向导逐步确认。)*
>
> *(如果你偏好命令行手动操作，或使用 macOS / Linux / 安卓 Termux，请继续阅读下方完整步骤。)*

---

## 零、开始前必读：安全红线与真实能力说明

在复制任何命令之前，请先花 1 分钟确认下面几条规则，可以帮你避开 99% 的变砖风险：

1. **严禁跨型号刷机**：
   - 本教程**仅支持中兴 F50 Pro（`MU3356`）**。
   - F50 Pro 有 `MU3356` 和 `MU3353` 两种型号，**只支持 `MU3356`**。请看机身标签或原厂后台显示的型号，不要只看名字。
   - **`MU3353`（F50 Pro 焕新版）和 `MU5353`（U30 Pro 焕新版）明确不支持，也不会支持**：它们换成了展锐 V610 芯片，不是安卓系统。这一代引导程序收到刷机工具的 kick 指令会擦除 SPL，**只要进入刷机模式就会变砖**，连备份都不要尝试，也不要开着任何刷机工具给它插电。检测到这两个型号时，本工具会拒绝启动 `spd_dump`。
   - **绝对不能**用在普通 F50（`MU300`）、U30 Air、U30 Pro（`MU5358`）上，也**不能**把别人的备份文件直接刷进你的设备（每台机器必须现场备份自己原厂分区）。
2. **刷机过程中绝对不要强行拔线 / 断电**：
   - 本工具通过 `SPRD4:AutoD`（依赖设备现有引导区 `SPL + U-Boot`）读写闪存，**没有打包高通/展锐底层盲救砖所需的原厂签名 `FDL1/FDL2` 或 `.pac` 救砖包**。只要 `SPL + U-Boot` 完好就能正常读写；一旦强行断电破坏了引导区，工具自身无法盲救。
   - 工具默认启用多重保护锁（`FORBIDDEN_PARTITIONS`），绝不触碰射频/序列号/校准分区（`splloader`、`prodnv`、`calinv`、`ztecfg`、`persist`、`super`、`userdata` 等），而且**任何写入出错都会原地暂停、绝不盲目重启**。
3. **关于不同电脑系统与机型的实测边界（说实话不画饼）**：
   - **主控电脑最推荐 Windows 10 / 11（64 位）**：对插卡版 `B28` 的完整双系统 + 5G 上网 + Wi-Fi + OpenClash + 5 秒按键双向切换结论属于**上游同源实机验证**，**本仓库重构后的 CLI / GUI 全链路实机仍为 `UNVERIFIED`（待授权实机验收）**；对 `B15`（内置双 eSIM）已在上游完成无损备份、探测与双系统往返切换，但由于测试机未开通付费 eSIM 流量，**`B15` 在 OpenWrt 下的 5G eSIM 蜂窝拨号上网需你用自己的已实名卡实测验证**。
   - **macOS / Linux / 安卓 Termux OTG**：命令行流程与自动测试已就绪，但**尚未在物理机上实际插线刷过 F50 Pro**；非 Root 安卓手机走 `--usb-fd` 属于**实验性分步手操**，小白强烈建议使用 **Windows 电脑**操作。
4. **必须保留一份原始全量备份**：
   - 备份文件夹大小约 **6.5 ~ 7 GB**，请确保备份盘至少预留 **15 GiB** 可用空间。图形版与命令行版都会在启动备份前检查空间，备份成功后建议复制一份到另一个盘或网盘留底。

---

## 一、准备工作（小白照着打勾）

### 1. 准备硬件与信息
- [ ] **中兴 F50 Pro 设备 1 台**（能正常开机进原厂系统，记住**机身背面贴纸**或**管理网页 `http://192.168.0.1:8080` 的管理员登录密码**，后面脚本需要用它自动重启设备进刷机模式）。
- [ ] **一根靠谱的 USB 数据线**：必须是支持高速数据传输的线（原装线或手机原装数据线），不要用“只能充电的线”。
- [ ] **直连电脑主板 USB 口**：台式机尽量插机箱**背后主板** USB 口，笔记本直接插机身接口，尽量不要经过杂牌扩展坞或 USB 集线器。
- [ ] **一台能联网的 Windows 10 / 11 电脑**（下文以 Windows 为主流程；macOS / Linux / 安卓 Termux 见文末第七章）。

### 2. 在 Windows 上安装两个基础软件
如果你电脑上还没有 **Git** 和 **Python 3.11+**，请先安装：

1. **安装 Python 3.11 或 3.12（64 位）**：
   - 到官网 `https://www.python.org/downloads/` 下载安装包。
   - **⚠️ 关键一步**：打开安装向导第一页，**务必勾选最底部的 `Add python.exe to PATH`**，然后再点 `Install Now`！
2. **安装 Git for Windows**：
   - 到官网 `https://git-scm.com/download/win` 下载并一路默认下一步安装即可。
   - *（嫌装 Git 麻烦也可以跳过 Git，直接在 GitHub Releases 页面下载源码压缩包解压，下文也会说明。）*

---

## 二、先选好你要刷哪种模式（3 选 1）

本工具提供 3 套方案，刷机前想好选哪一套即可（小白最推荐 **方案 3**）：

| 方案名称 | 槽位 `_a`（安卓侧） | 槽位 `_b`（OpenWrt 侧） | 系统切换方式 | 适合人群 |
| :--- | :--- | :--- | :--- | :--- |
| **`1-android-ufi`** | 原厂安卓 + **Magisk Root** + **UFI-TOOLS** 高级管理后台 | 不改动 | 仅使用安卓系统 | 只想给安卓 Root、开 UFI-TOOLS 后台改串/锁频/看基站信息 |
| **`2-dual-stock-openwrt`** | **100% 原厂安卓只读不改** | 完整 **OpenWrt 25.12.6**（保持现有分区、6 核心内置模块、Wi-Fi 灯修复、支持非全新与随机槽位） | OpenWrt 长按物理键 **5 秒**回原厂安卓；从原厂安卓切回 OpenWrt 需再用电脑 BROM 写入或重刷 | 想尝鲜 OpenWrt，同时希望原厂安卓槽位**一字节都不改** |
| **`3-dual-full`** ⭐**推荐** | 安卓 + **Magisk Root** + **UFI-TOOLS** + USB 防劫持隔离 | 完整 **OpenWrt 25.12.6**（可选分区大小、6 核心内置模块、Wi-Fi 灯修复、可选 OpenClash） | **任意系统下长按机身物理按键 5 秒，纯硬件双向热切换 (`OpenWrt <-> Android`)**；自动适配随机 A/B 槽位与非全新重刷 | **绝大多数玩家首选**：既要 OpenWrt 科学分流/大空间插件，又要随时一键切回 Root 安卓 |

### 怎样选择 OpenWrt 空间

日常重刷选 **保持当前大小**。已经是 8 GiB 的设备会继续使用 8 GiB。方案 2 保留原厂安卓，不提供修改分区的选项。以下方案 3 的功能目前仅做了离线验证。

1. 先另行备份安卓应用、照片和个人文件，再对这台 MU3356 做完整工具备份。**改分区会让安卓恢复出厂，应用和数据全部清空。工具备份不含这些数据。** 请同时另存 OpenWrt 设置。
2. 在方案 3 选择 4、8、12、16 GiB 或输入 2～24 的整数。要改回原厂大小选 **恢复为 2 GiB 原厂布局**。这只恢复分区尺寸，仍按方案 3 刷机。
3. 先看分区预览。核对 OpenWrt、安卓系统、安卓剩余空间和下方可滚动的每个分区。安卓剩余不足 8 GiB 时改选较小容量。当前布局已满足时会跳过改表。
4. 需要实际调整时，另行勾选已备份提示，输入 **清空安卓数据**，再确认普通刷机。两次确认相互独立。未备份好就取消。
5. 大分区读回需要较长时间。若中断，保持连接和供电，按[中断处理](recovery-and-safety.md)在原目录继续，切勿强制重启。


---

## 三、下载项目与一键安装依赖（Windows 完整步骤）

> 以下所有命令都在 **PowerShell** 中执行。建议全程不要把项目放到桌面或带中文/空格的路径下（例如放到 `D:\f50pro-kit`）。

### 第 1 步：打开 PowerShell 并下载代码

1. 按键盘 `Win + S`，搜索 **`PowerShell`**，右键选择 **“以管理员身份运行”**（因为第 3 步装 USB 驱动需要管理员权限）。
2. 依次复制执行以下命令（新建工作目录并拉取固定发布标签 `v1.4.3`，勿直接拉取可变 `main` 分支）：

```powershell
mkdir D:\f50pro-kit -Force
cd D:\f50pro-kit
git clone --branch v1.4.3 --depth 1 https://github.com/tanjiu90/f50pro-dualboot-kit.git
cd f50pro-dualboot-kit
```

*(提示：如果之前没装 Git，也可以用浏览器打开 `https://github.com/tanjiu90/f50pro-dualboot-kit/releases/tag/v1.4.3` 下载 `f50pro-dualboot-kit-v1.4.3-src.tar.gz` 解压到 `D:\f50pro-kit\f50pro-dualboot-kit`，再 `cd` 进去。)*

### 第 2 步：运行一键引导脚本（创建 Python 环境 + 按需下载资源包）

Windows 默认禁止直接运行 `.ps1` 脚本，先执行第一条临时放行命令（只对当前窗口有效，安全无副作用），再运行引导脚本：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\bootstrap.ps1 -Interactive
```

运行后终端会出现交互菜单，**小白直接按下面这样选**（或者直接回车选默认值）：
1. **选择主机工具包**（`Select host tool bundle to download`）：直接回车选 `[1]`（自动识别为当前 `win64` 电脑，约 25.6 MB）。
2. **选择刷机方案所需固件包**（`Select deployment profile assets to download`）：
   - 选方案 3 就直接回车选 `[1]`；
   - 选方案 1 输入 `2` 回车；
   - 选方案 2 输入 `3` 回车。
3. **是否下载 OpenClash 干净离线包**（`Include optional offline OpenClash pack (~36 MiB)? [Y/n]`）：
   - 如果需要 OpenClash 分流功能，输入 `Y` 回车；不需要则输入 `n` 回车。

脚本会自动完成：
- 创建独立 `.venv` 虚拟环境并安装 `paramiko`、`pyserial`、`pytest`；
- 从 GitHub Releases 下载所选包并做 **SHA-256 完整性校验**；
- 在 `C:\Users\<你的用户名>\.android\` 下自动生成一套 ADB 公钥（`adbkey.pub`）。

> **离线兜底技巧**：如果国内直连 GitHub Release 下载慢，可以先用浏览器或下载器手动把 Releases 页面对应压缩包下好，直接放进 `D:\f50pro-kit\f50pro-dualboot-kit\bundle-cache\` 文件夹，再重新执行 `.\scripts\bootstrap.ps1 -Interactive`，它会自动走本地校验和解压，不再联网下载。

### 第 3 步：安装展锐 BROM / WinUSB 驱动（Windows 必做）

如果电脑之前没刷过展锐设备，必须先预装一次 `1782:4D00`（`Unisoc BROM`）和 `1782:4D03`（`Unisoc Boot Diag`）的 WinUSB 驱动，否则刷机工具在设备进入下载模式时找不到端口：

在同一个**管理员 PowerShell** 窗口执行：

```powershell
.\scripts\install_unisoc_drivers.bat
```

如果弹窗询问是否安装驱动，点 **安装 / 是**。注意：`qmk_driver_installer.exe` 单纯输出 `Success` 并不足以说明已生效，`.\scripts\install_unisoc_drivers.bat` 会进一步自动扫描 Windows 驱动库（`pnputil /enum-drivers` + UTF-8/UTF-16 INF 解析）并校验若当前已连接下载口则无串口驱动冲突，看到 **`[OK] Verified both 1782:4D00 and 1782:4D03 WinUSB drivers in Windows Driver Store`** 且退出码为 `0` 才算完成预装（此时不需要先插设备，实际设备进入 BROM 后如仍被旧串口驱动抢占，请按排障说明用 Zadig 替换为 WinUSB）。

> **重要避坑（如果你遇到 `No matching device found`）**：
> - `qmk_driver_installer.exe` 不加 `--all` 参数时只会扫描**此刻已进入下载模式**的设备；而正常开机的 F50 Pro USB ID 是 `19D2:0246`（不是 `1782:4D00`），所以旧版 `v1.1.1` 漏掉 `--all` 时会提示 `No matching device found`。
> - 请始终通过受认证的 **`.\scripts\install_unisoc_drivers.bat`**（先对照 `assets\release-manifest.json` 核对驱动安装包 SHA-256，再执行 `--force --all` 离线预装并复核 Windows 驱动库中 `1782:4D00` 与 `1782:4D03` 均已入库且无实机冲突）安装驱动，切勿跳过校验直接运行未核验的可执行文件。

### 第 4 步：执行电脑环境预检（不连接设备也能测）

```powershell
.\.venv\Scripts\python.exe scripts\kit.py preflight --strict --operation auto --profile 3-dual-full
```

*(如果你选的是方案 1 或方案 2，把上面 `3-dual-full` 换成 `1-android-ufi` 或 `2-dual-stock-openwrt`。)*

看到输出的 JSON 里包含 **`"ready": true`** 且没有报错，说明电脑端本地工具与预检项已通过（注意：实际 USB 通信与实机驱动绑定仍需连接 F50 Pro 后在线验证）。

---

## 四、核心操作：备份原厂系统 -> 干跑预览 -> 一键刷入

下面提供两种操作方式。**强烈推荐小白先走「方法 A：先备份、看预览、再刷机」**，虽然多输两条命令，但能先保住完整原厂备份并看到自己设备的型号检测结果。

> **插线准备**：现在用 USB 数据线把 **F50 Pro** 连接到电脑。等大概 20 秒，确保设备已开机，或者能在浏览器打开原厂后台 `http://192.168.0.1:8080`。

### 方法 A：稳妥三步走（强烈推荐零基础小白）

#### 步骤 A1：全量只读备份原厂闪存（约 2～5 分钟）
运行下面的命令后，在隐藏输入提示中填写这台设备的原厂后台登录密码。不要把密码写进命令或问题报告。

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py backup `
  --output-dir build\my-f50pro\backup `
  --authorize-device-reboot `
  --secrets-stdin
```

- **期间发生了什么**：脚本会调用原厂 WebUI 接口自动重启设备进入 `SPRD4:AutoD` 模式，并读取全部原厂分区到 `build\my-f50pro\backup\`，然后自动重启回原系统。
- **在上面的隐藏输入提示中填写原厂后台密码，工具才能通过后台自动重启设备**。自动重启没有触发时，工具会提示手动操作。看到提示后，请先核实机身标签为 MU3356、系统可正常启动且只接着这一台设备，再从设备后台重启一次。保持 USB 连接，不要拔插或恢复出厂设置。
- **成功标志**：输出 JSON 显示 **`"checks_passed": true`**。
- **⚠️ 重要动作**：备份完成后，把 `D:\f50pro-kit\f50pro-dualboot-kit\build\my-f50pro\backup` 整个文件夹**复制一份存到 D 盘其他位置或网盘**作为保底备份！

#### 步骤 A2：100% 离线干跑预览（绝对安全，不写设备、不重启）
执行离线计划生成（以下以**方案 3 + OpenClash**为例）：

```powershell
.\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 3-dual-full `
  --work-dir build\my-f50pro `
  --openclash
```

> **注意**：不加 `--execute` 参数时，脚本处于 **纯离线演练模式（`offline_plan_dry_run`）**，不会联网、不会重启、不会往设备写任何 1 个字节。

检查输出里的关键信息：
- `"status": "DRY_RUN_READY"`
- `"inspect"` 中的 `"trustos_a"` 补丁偏移与 `"vendor_boot_a"` DTB 摘要已自动识别（注：离线备份阶段 `"board_id"` 为 `null`，会在刷入 OpenWrt 连上 SSH 后实时读取为 `"6"` 或 `"1"`）
- `"device_mutated": false`
- 也可以打开 `build\my-f50pro\build\flash_plan.json` 看一眼写入清单，确认被禁止分区（`FORBIDDEN_PARTITIONS`）写入数为 0。

#### 步骤 A3：正式开始刷机与自动配网（加 `--execute`）
**v1.4.3 的源码版和图形版都已内置发布公钥，这里不用设置。** 只有想自己指定公钥时，才需要先对照正式发布包里的 `pubkey.usign` 核对，再在当前 PowerShell 窗口设置：

```powershell
$env:F50PRO_PATCH_PUBKEY_HEX = "26d1441d95296b9d457e36dc14027b51bdffa6b0200b9c25d9a9821e466ea058"
```

macOS / Linux 用户想自己指定时运行 `export F50PRO_PATCH_PUBKEY_HEX=26d1441d95296b9d457e36dc14027b51bdffa6b0200b9c25d9a9821e466ea058`。需要管理员权限时，把命令开头换成 `sudo env F50PRO_PATCH_PUBKEY_HEX="$F50PRO_PATCH_PUBKEY_HEX" .venv/bin/python scripts/kit.py`，保留原有子命令和参数。如果选择 `--skip-openwrt-updater` 放弃设备端在线更新，就可以跳过公钥设置。

变量设成了空值或写错时，工具会停止。可用 `Remove-Item Env:F50PRO_PATCH_PUBKEY_HEX -ErrorAction SilentlyContinue` 恢复成内置公钥。

确认预览没问题后，执行正式刷入命令。**注意这里强烈建议加上 `--wifi-password` 和 `--generate-password`**，自己定好 OpenWrt 的 Wi-Fi 密码并随机生成安全的管理员 root 密码：

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 3-dual-full `
  --work-dir build\my-f50pro `
  --reuse-backup `
  --secrets-stdin `
  --wifi-ssid F50Pro-OpenWrt `
  --wifi-password "<你要设置的WiFi密码_至少8位>" `
  --generate-password `
  --openclash `
  --execute
```

*(如果不需要 OpenClash，去掉 `--openclash`；如果选方案 1 `1-android-ufi`，不需要 `--wifi-ssid` / `--wifi-password` / `--openclash` / `--generate-password`；如果选方案 2 `2-dual-stock-openwrt`，写法与方案 3 相同只是 `--profile 2-dual-stock-openwrt`。)*

---

### 方法 B：单次会话零插拔极速一键（适合想一条命令跑完）

如果你已经确认好备份空间和参数，不想分步敲命令，可以先按步骤 A3 设置公钥（方案 1 不用），再直接省略 `--reuse-backup` 并直接带上 `--execute`。**注意：方法 B 会自己做备份，必须换一个全新的空工作目录；如果已经按方法 A 备份过，请继续用 A3 的命令并保留 `--reuse-backup`，否则会报 `FileExistsError`（备份目录不是空的）。**

```powershell
.\.venv\Scripts\python.exe -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass())))" | .\.venv\Scripts\python.exe scripts\kit.py auto `
  --profile 3-dual-full `
  --work-dir build\my-f50pro `
  --secrets-stdin `
  --wifi-ssid F50Pro-OpenWrt `
  --wifi-password "<你要设置的WiFi密码_至少8位>" `
  --generate-password `
  --openclash `
  --execute
```

`v1.1.1` 支持**单次 `SPRD4` 会话不断线**：设备只需进入一次刷机模式，会在同一个 USB 会话里连续完成「全量备份 -> 校验 -> 本机派生镜像 -> 分区写入与读回 SHA-256 核对 -> 切槽重启」，中间无需手动插拔 USB。

---

## 五、刷机过程会发生什么？（请耐心等待，不要拔线！）

执行 `--execute` 后大约需要 **5～10 分钟**，期间电脑和设备会出现以下**完全正常**的现象：

1. **自动进刷机模式并读写分区**：设备重启进入 `SPRD4:AutoD`，所有写入的分区（`boot_b`、`vendor_boot_b`、`trustos_b`、`fulldumpdb` 等）在写完后**都会立刻整块读回来做 SHA-256 比对**，完全一致后才切换活动槽位。
2. **USB 网卡自动隔离（你电脑不会断网！）**：
   - 刷完 OpenWrt 首次开机时，F50 Pro 会给电脑虚拟出一张 USB 网卡。`host_network.py` 会自动把这张 USB 网卡设为静态管理 IP **`192.168.77.12`**，并清空它的默认网关和 DNS，**防止抢走你电脑原本的 Wi-Fi/宽带网络**。
3. **Windows 10 自动串口恢复（如遇到属于正常）**：
   - 部分 Windows 10 电脑上 OpenWrt 默认的 `CDC-NCM` 网卡驱动可能装不上（设备管理器打黄色感叹号）。工具会在等待 5 秒后**自动通过设备的串口 `MI_02` 登录进去把 USB 模式切换为 Windows 原生免驱的 `RNDIS`**，再继续往下配网，全程全自动无需手动干预。
4. **OpenWrt 自动配网**：
   - 按实际分区容量在线扩展根文件系统（原厂 2 GiB，支持 2～24 GiB）；
   - 自动修复插卡版 `board_id=6` 选卡脚本、修复 Wi-Fi 白色指示灯、注入 **长按机身按键 5 秒切换系统** 脚本；
   - 如果加了 `--openclash`，自动离线安装 OpenClash + Mihomo 内核 + 地理库 + 空模板；
   - 自动保存随机生成的 root 密码到 `build\my-f50pro\build\openwrt-credentials.json`。
5. **安卓槽位自动配网（仅方案 1 和方案 3）**：
   - 在 OpenWrt 下安全写入并核对已集成 **Magisk Canary 28103** 的 `init_boot_a` 与去 AVB 的 `trustos_a`；
   - 重启进安卓 `_a` 完成 Magisk 与 **UFI-TOOLS**（`:2333` 与网页终端 `:1146`）部署并做一次冷重启验证；
   - 验证通过后（方案 3）自动切回 OpenWrt `_b`，输出最终端到端验收报告 `build\my-f50pro\final_verify_report.json`。

当你看到最终输出 **`"overall_status": "PASS"`** 且命令正常退出（返回码 `0`），就大功告成了！

---

## 六、刷好后怎么用？（小白日常操作指南）

### 1. 登录 OpenWrt 路由器管理后台
1. **查看你的密码**：用记事本打开：
   `D:\f50pro-kit\f50pro-dualboot-kit\build\my-f50pro\build\openwrt-credentials.json`

   里面的 `"password"` 就是你的 OpenWrt 管理员（`root`）密码和 SSH 密码。
   *(提示：如果你刷机时既没加 `--generate-password` 也没加 `--root-password`，默认可能为空密码或 `root`，建议进后台后立刻改密码！)*
2. **打开管理网页**：
   - USB 插在电脑上，或手机/电脑连上设备 Wi-Fi **`F50Pro-OpenWrt`**（使用 Windows 图形助手默认会自动生成本机唯一的 16 位随机 Wi-Fi 密码并保存在 `openwrt-credentials.json`；使用命令行刷机时务必通过 `--wifi-password` 指定至少 8 位个人密码，勿留空沿用公共初始密码！）。
   - 浏览器打开 **`http://192.168.77.1`**，用户名 `root`，密码填上面查到的密码，即可进入中文 LuCI 管理页面。

### 2. 配置 OpenClash（如果刷机时带了 `--openclash`）
为了安全与隐私，内置模板 `template.yaml` **不包含任何代理节点和订阅**（仅空模板 `proxies: []`）：
1. 打开 `http://192.168.77.1` -> 左侧菜单 **服务 -> OpenClash -> 配置订阅**。
2. 点击添加，填入你自己的 Clash Meta / Mihomo 订阅链接，保存并更新配置。
3. 切换配置文件后启动 OpenClash，即可通过 **`http://192.168.77.1:9090/ui/metacubexd`** 进入代理控制面板。

### 2.5 无卡 / 有卡 Wi-Fi 中继（手机与电脑均可后台一键切换）
刷入 OpenWrt 后已自动内置 **「Wi-Fi 中继」** 模块（含 `aicwf_sdio` 并发 AP+STA 修复与 **25 秒防失联自动回退纯热点守护**），**不插 SIM 卡也能作为便携中继软路由使用**：
1. 手机或电脑连接 `F50Pro-OpenWrt`（或 USB 插电脑），打开 `http://192.168.77.1` -> **网络 -> Wi-Fi 中继**。
2. 点击 **「扫描周围 Wi-Fi」**（支持 2.4 GHz 与 5 GHz 合并扫描），点选要中继的上级 Wi-Fi（支持 WPA2 与 WPA2/WPA3 混合），输入密码点击 **「保存并连接中继」**。
3. 支持即时切换 **上网出口优先级**（无需重启 Wi-Fi）：
   - **Wi-Fi 中继优先**：插卡时也先走上级 Wi-Fi，断网自动切回流量卡；
   - **流量卡优先**：无卡或蜂窝断开时自动切走 Wi-Fi 中继；
   - **仅 Wi-Fi 中继**：彻底停用蜂窝口，零流量消耗。
4. **防失联保护**：如果不小心输错密码或带着设备离开上级 Wi-Fi 覆盖区，约 **25 秒**后设备会自动回退并拉起 `F50Pro-OpenWrt` 纯热点，手机重连本机热点打开 `http://192.168.77.1` 即可重新扫描切换，无需插电脑救场。

### 3. 如何切卡（插卡 vs eSIM）与红灯排查
- **插卡版（`B28` / `board_id=6`）**：在 OpenWrt LuCI 首页即可看到物理卡（Nano-SIM）与内置 eSIM 的通道切换选项。
- **内置双 eSIM 版（`B15` / `board_id=1`）**：出厂一般自带移动 + 电信两张内置 eSIM，若其中一张未实名/未开通流量，信号灯可能亮**红灯**，在 LuCI 首页切换到已激活的那张 eSIM 槽位即可。

### 4. 如何切换系统（OpenWrt <-> 安卓）
- **方案 3（`3-dual-full`）双向硬件热切换**：
  - 无论当前在 OpenWrt 还是安卓下运行，**按住 F50 Pro 机身上的实体按键持续 5 秒以上**，看到指示灯闪烁蓝灯/绿灯确认后松手，设备会自动切换引导槽位并重启进入另一个系统！
  - 也可以在 OpenWrt SSH 里执行 `/opt/mu300/bin/mu300-next-boot android && reboot` 切到安卓。
- **方案 2（`2-dual-stock-openwrt`）单向回退**：
  - 在 OpenWrt 下长按按键 **5 秒** 可回原厂安卓；但因为原厂安卓未做 Root 改写，从原厂安卓无法直接按键切回 OpenWrt（需要用电脑执行 `wof` 或重刷）。

### 5. 如何打开安卓侧的 UFI-TOOLS 与网页终端
原厂安卓通过 RNDIS 为电脑提供 USB 网卡。图形版方案 1 默认勾选，方案 2 保留原厂设置，方案 3 默认不勾选，仅保留充电和 ADB。需要共享网络时，在「② 方案与密码设置」勾选「开启安卓 USB 网卡（RNDIS）」。开启后电脑可能使用 SIM 流量。更改后请重新预览。

**已刷方案 1 或 3 的设备**

1. 切回安卓并等它启动完成。用数据线连接原刷机电脑，保留原来的 ADB 授权。拔下其他安卓设备。
2. 打开「④ 故障修复与急救中心」中的「2. 安卓 USB 网卡开关」，先选「读取状态」。选「开启安卓 USB 网卡」或「关闭并保留 ADB」，确认后等 USB 重新连接。无需重刷。
3. 选择保存在安卓端，优先于刷机方案的默认值。旧版启动脚本可能先恢复原模式，开机完成约 50 秒后再应用选择。若显示未通过核验，请等系统稳定后再次读取状态。
   如果电脑已识别 RNDIS 却显示「网线未连接」，请用新版工具再选一次「开启安卓 USB 网卡」。这一步会检查实际的 RNDIS 接口并将它接入安卓局域网。看到「已接入局域网」后，再检查电脑能否通过 USB 打开安卓后台和访问外网。
4. 若安卓显示已开启而电脑仍无网卡，请检查数据线及 Windows 的 RNDIS 驱动。遇到代码 22 时，打开 Windows 设备管理器的「网络适配器」，通过插拔确认对应的 Remote NDIS 网卡，再右键选择「启用设备」。请勿改动电脑主网卡。开启网卡后电脑可能使用蜂窝流量。如仅需管理设备，另选「修复 USB 网卡 + 防断网隔离」。这两个开关不改变 OpenWrt 的 USB 协议。

命令行可运行 `python scripts/kit.py android-usb status`，或明确执行 `android-usb on --execute` / `android-usb off --execute`。使用原工具目录时加 `--tools-dir` 指定目录。命令行新建方案 3 仍默认 `charging,adb`，预览和执行均加 `--usb-mode rndis,adb` 即可启用。中断的旧版刷机计划应先用原版工具完成，随后再用此功能修改。

- **在方案 3 下**，即使关闭 USB 网卡，也可以**连接 F50 Pro 发出的安卓 Wi-Fi 热点**，然后访问下列地址。
    - **UFI-TOOLS 后台**：`http://192.168.0.1:2333`
    - **网页终端 (ttyd)**：`http://192.168.0.1:1146`（默认使用 UFI-TOOLS 应用内设置的登录口令；若应用尚未设置口令，请查看本机生成的随机初始口令文件 `build\<session>\build\android-ttyd-credentials.json`，已彻底移除 APK 硬编码后备口令）
  - 电脑端也可以在 USB 直连时通过 `adb shell` 调试（已自动内置免弹窗 RSA 公钥）。
- **在方案 1 下**，初次安装且选择开启网卡时保持 `rndis,serial_smd,diag,adb`，插 USB 即可直接访问 `http://192.168.0.1:2333` 和 `:1146`（初始网页终端随机口令同样保存在 `android-ttyd-credentials.json`）。

### 6. 电脑端防断网隔离与安全恢复快照
- 平时把 F50 Pro 通过 USB 插在电脑上管理路由器时，工具会强制维持 **`management` 防断网隔离模式**（固定 `192.168.77.12/24`、无默认网关、无 DNS、关闭 IPv6），**防止抢走电脑原本的宽带/Wi-Fi 路由导致整机断网**。
- 如果需要手动重新隔离管理口或审计默认路由是否泄露，可运行：
  ```powershell
  .\.venv\Scripts\python.exe scripts\host_network.py isolate
  .\.venv\Scripts\python.exe scripts\host_network.py audit
  ```
- **需要用 F50 Pro 的 5G 流量上网时**：建议让手机或电脑直接连接 F50 Pro 的 **Wi-Fi 热点**（避免在 Windows 上解除 USB 路由隔离导致宿主机断网）。
- **需要恢复隔离前的原网卡快照时**：请务必**先物理拔掉 F50 Pro USB 数据线**，再执行 `host_network.py restore --snapshot ...`（`host_network.py` 与图形助手均内置安全拦截：检测到 F50 Pro USB 仍在线时拒绝恢复 DHCP/网关/IPv6）。

---

## 七、其他电脑系统简要指引（macOS / Linux / 安卓 Termux）

如果你使用的不是 Windows 电脑：

1. **Linux（`x86_64` / `aarch64`）**：
   - 安装引导：`bash scripts/bootstrap.sh --interactive`
   - 安装免 root USB 规则前，确认用户有 `plugdev` 组权限或桌面会话授予的设备权限。共享电脑请先检查规则，避免安装允许所有用户读写的旧版规则。
     ```bash
     sudo cp assets/udev/99-unisoc-f50pro.rules /etc/udev/rules.d/
     sudo udevadm control --reload-rules && sudo udevadm trigger
     ```
   - `aarch64` 架构需额外装系统 `adb`：`sudo apt-get install -y android-tools-adb`
   - 后续把命令里的 `.\.venv\Scripts\python.exe` 换成 `.venv/bin/python` 即可。

2. **macOS（M 系列 Apple Silicon / Intel 通用）**：
   - 安装引导：`bash scripts/bootstrap.sh --platform macos --interactive`
   - macOS 占用 USB 刷机口必须有管理员权限，所以 `backup`、`flash`、`auto --execute` 要**整条命令用 `sudo` 运行**（会提示输入 Mac 开机密码）。不要只加 `--spd-mode sudo`：那样读回的文件归 `root` 所有，后面会报 `Errno 13: Permission denied`。
   - Mac 读不到 USB 线那头的型号，请先看机身标签，**确认写的是 `MU3356`** 才能加 `--confirm-mu3356`；`MU3353` / `MU5353`（焕新版）一进刷机模式就变砖。例：
     ```bash
     mkdir -p build/my-device/backup
     sudo -v && .venv/bin/python -c "import getpass,json; print(json.dumps(dict(webui_password=getpass.getpass('原厂后台密码: '))))" | sudo .venv/bin/python scripts/kit.py backup --output-dir build/my-device/backup --authorize-device-reboot --confirm-mu3356 --secrets-stdin
     ```
   - 先用普通账户创建上面的目录。确认可以登录 USB 所接设备的原厂后台，必要时连接它的原厂 Wi-Fi。完成 Mac 权限确认后，上面的命令会隐藏输入原厂后台密码。请保留管道和 `--secrets-stdin`。备份成功后按 [macOS 分步说明](multi-platform-host.md)继续生成计划，沿用 `--work-dir build/my-device`。

3. **安卓手机 / 平板 OTG（Termux）**：
   - 请务必从 **F-Droid** 安装 `Termux` 和 `Termux:API`（勿用 Google Play 旧版）。
   - **已 Root 手机**：加 `--spd-mode su`，支持完整 `--kickto 2` 自动抓端口流程。
   - Termux 也读不到型号，同样要看机身标签确认是 `MU3356`，再加 `--confirm-mu3356`。
   - **未 Root 手机**：`--spd-mode termux-usb` 为**实验性工具**，因系统单次 USB FD 授权在设备重启/重置后即失效，无法自动跑完一键闭环，不推荐零基础小白使用。

---

## 八、常见问题与故障急救（Troubleshooting）

### Q1：刷机途中突然报错中断了怎么办？会变砖吗？
- **先看屏幕和报错文件，不要慌张反复断电！**
- **写入或读回中断后保持供电和连接，先不要拔线、长按按键或切槽。** 启动标记写入或读回失败时，下次启动目标可能已经改变。用故障中心的只读核查查看中断状态，并保留以下记录。
  - `build\my-f50pro\build\flash-run\flash_state.json`
  - `build\my-f50pro\build\flash-run\flash_failure_report.json`
- 方案 1 会改写当前安卓启动分区，方案 3 也可能正在补写安卓。发现未完成的分区时，保留本机备份、原工作目录和原方案，按核查结果补写并读回验证。只解锁不会修复分区。无法确认状态时请先导出脱敏诊断报告求助。
- **只有在核查确认相关启动分区完整、下一启动目标安全后**，才可以开机继续未完成的配置。
  - **v1.4.1 及更早版本请勿直接重跑正式刷入**。旧版 `auto --execute --reuse-backup --resume` 在计划或验收记录不匹配时可能重新刷写。保留原备份、计划和读回记录。确认已完成刷写和读回后，只按[第 6 步](../AGENT-FLASH.md#step-6-os-provisioning)继续尚未完成的配置。无法确认时请停止。
  - v1.4.2 起已修复续跑逻辑。只有确认分区已完整写入并通过校验，才可沿用原工作目录、原计划和原方案进行续跑。程序拒绝续跑时请保留现场，不要去掉 `--resume` 重试。
  - 升级工具后先用原工作目录重新做离线预览。若显示“旧计划仅可续跑”，图形版只会请求确认续跑。方案 3 若还要写入安卓镜像，请核对预览中含新版回退脚本的 `init_boot` 摘要。命令行沿用 `--reuse-backup --resume --expected-plan-sha256 <原计划摘要>`，另加 `--expected-resume-init-boot-sha256 <预览中 flash.resume_init_boot_sha256 的值>`。已写好且校验匹配的安卓镜像会跳过。不要改动原计划、镜像或刷写记录。
  - 方案 3 已经进入安卓时，续跑会先核对原计划和 OpenWrt 配置报告。若提示无法确认上次设置，请检查这次填写的 Wi-Fi 名称、密码、时区、USB 网络模式、是否永久保存和 OpenClash 选项。沿用上次设置完成续跑。需要变更时，等设备返回 OpenWrt 后，再按原计划单独运行 `provision-openwrt`。请保留工作目录里的凭据文件，不要上传。
  - 要永久保存 USB 网络模式，请同时指定 `--usb-net-persist` 和具体的 `--usb-net-mode`，可选 `ncm`、`ecm` 或 `rndis`。如需保持当前模式，省略这两个选项即可。
  - 旧版报告缺少计划摘要时，重新配置会沿用同一台设备报告中用户未重新指定的 Wi-Fi 名称和时区。图形版在续跑时会忽略未编辑的默认 Wi-Fi 名称。
  - 若安卓验收通过后切回 OpenWrt 时中断，请保留原工作目录里的 `android_provision_state.json`。若设备仍停在同一次安卓启动，且工具能确认完成标记、原计划和已写入的 OpenWrt 启动选择一致，续跑只补做重启和返回验收。若证据缺失或状态改变，请保留现场，勿手动改写启动标记。
  - 如果设备已经进入安卓，旧版 OpenWrt 报告又缺少计划摘要，工具会先核对并继续安卓配置，确认返回原机 OpenWrt 后再完成配网和验收。此时自动流程需要返回 OpenWrt，无法使用 `--stay-android`。仅需配置安卓时，请按第 6 步运行 `provision-android`。旧版未标明设备身份的 ttyd 凭据会保存在工作目录的 `build/.previous-ttyd-*/` 下，请妥善保管，勿上传。
- **提示「拒绝开始：上次刷机写到一半中断了」**：用原来的方案重新刷完，再换别的方案。没写完的系统在补写完整之前不能启动，解锁也不会让它变得能启动。

#### 启动槽急救需要哪些文件？

- **只读检测**可以在没有备份时运行。它会判断两个槽位的状态，不写分区。
- **执行修复**需要这台设备已有的完整 BROM 备份。图形版读取当前会话目录下的 `backup`。使用 `kit.py rescue-slot` 时，可用 `--backup-dir` 指定原备份目录。工具会复核原有的 `SHA256SUMS.txt`、设备身份以及分区表，再核对获准写入的 32 字节启动控制块。缺少校验清单或身份不符时会停止。
- 如果备份的 `super` 元数据无法解析，工具仍可显示只读检查结果，但不会据此构建、刷写或回退到无法确认的安卓槽。保留原备份和中断记录，不要自行补写校验清单。
- 若启动记录中有 `verity_corrupted`，相应槽已被标记为损坏。工具会将它排除在启动和回退目标之外。预检未能确认安全的启动目标时，工具不会发送重启命令，请保持供电和连接并保留诊断记录。
- 双系统安卓试启动时，工具会确认回退计时器正在运行。若提示 `Android rollback timer is not armed`，请保留原计划和诊断报告，停止配置。不要手动删除回退标记。
- 双系统安卓试启动时，如果电脑失联，设备在首次 480 秒计时结束后检查配置进度。暂停期间连续 480 秒没有新进度会恢复回退流程。该保护需要用新模板构建镜像，已刷入的旧镜像不会自动更新。不要为了触发回退而拔线或断电。

### Q2：装驱动报 `No matching device found`，或 F50 Pro 插电脑完全识别不到 / 卡在 `Waiting for boot_diag`？
1. **运行驱动脚本提示 `No matching device found`**：
   - 这是缺少 `--all` 参数导致的（正常开机的 F50 Pro 是 `19D2:0246`，不会在安装驱动时显示 `1782:4D00`）。
   - 请在**管理员 PowerShell** 中运行 `.\scripts\install_unisoc_drivers.bat`（它会先按 `assets\release-manifest.json` 认证驱动安装器哈希，再以 `--force --all` 预装，并在装完后复核 Windows 驱动库中同时存在 `1782:4D00` 与 `1782:4D03` WinUSB INF 且无实机冲突绑定；**切勿仅凭安装器打印 `Success` 就判定生效**）。
2. **正常开机插电脑连不上管理后台（修改过原厂 IP 或设备管理器没出网卡）**：
   - **修改过原厂后台 IP（非 `192.168.0.1`）**：`v1.1.5+` 默认开启 **`VID_19D2` 网卡网关自动识别**（`--webui-host auto`），图形助手在「② 方案与密码设置」还支持点击「自动探测 IP」或直接手动填写你的实际地址（如 `192.168.10.1:8080`）；命令行可加 `--webui-host http://<你的IP>:8080`。
   - **优先换数据线和 USB 口**：很多纯充电线不支持高速数据；换一根确认能给手机传数据的 **USB-A 转 Type-C 或双 C 数据线**，直插台式机**主板后置 USB 口**（不要走扩展坞/前置面板）。
   - **检查设备管理器 RNDIS 驱动**：正常开机插上电脑应出现 `VID_19D2&PID_0246`（Remote NDIS 网卡；仅看到「便携设备 -> MTP USB 设备」说明数据线已通，请展开「网络适配器」检查 RNDIS 或进后台把 USB 模式设为自动/RNDIS）。若 RNDIS 带黄色感叹号，右键 **更新驱动程序 -> 浏览我的电脑 -> 让我从计算机上的可用驱动程序列表中选取 -> 网络适配器 -> Microsoft -> 基于远程 NDIS 的 Internet 共享设备**。
3. **驱动已装仍卡在 `Waiting for boot_diag`，或报错 `0x8b wrong mode`**：
   - **报错 `0x8b wrong mode`** 时先按 Q1 核查。只有确认没有未完成写入、启动槽完整且启动目标明确时，才可断电等待 5 秒，再直插主板后置 USB 口。
   - 隐藏输入时使用当前的原厂后台密码。
   - 如果电脑以前装过老版展锐串口驱动（`SPRD U2S Diag` 抢占了 `1782:4D00`），可用 **Zadig**（`Options -> List All Devices`）在刷机窗口将 `1782:4D00` 强行替换为 **WinUSB**；
   - 请按步骤 A1 确认原厂后台地址和密码后再备份。「等待原 USB 端口进入下载模式」表示程序还在尝试自动重启。请等到明确提示「手动重启」后再操作，并确认只接着这一台能正常启动、标签为 MU3356 的设备。全程不要换线、换端口或换设备。

### Q2.5：升级过中兴官方 OTA，原厂安卓在 `_b` 槽怎么办？
- `v1.1.5+` 会在离线解析备份 `misc+2048` BCAB 时**自动识别原厂安卓当前所在槽位（`_a` 或 `_b`）**：
  - 绝不会盲目覆盖正在运行的原厂安卓 `_b` 槽；
  - 自动执行对称 `B -> A` BSP 同步、基于 `_b` 槽派生 `trustos_a` 与镜像，并**自动重打包 OpenWrt `initramfs`**（写入 `/etc/mu300-android-slot=b` 并注入 `misc-bc-slot-b.bin` 与 `misc-bc-slot-a-trial.bin`）。
  - *诚实边界提示*：对称 `_b` 安卓 / `_a` OpenWrt 布局已完成全量离线单测与 CPIO/BCAB 字节校验，并有用户反馈在 `B28` 上用 `v1.3.0` 刷成功（#1），作者自己还没有实机验证，实刷前请务必确认原厂全量备份已完整保存。

### Q3：提示 `Target unit identity mismatch`（设备指纹不匹配）？
- 说明你拿**A 机器的 `backup`** 去刷 **B 机器** 了！这是安全锁主动救了你一命——请为当前插着的设备新建一个 `--work-dir`（例如 `build\device-2`）重新备份并生成计划。

### Q4：怎么还原回纯原厂状态？
- **情况一：卡在 OpenWrt `_b`，只想切回原厂安卓 `_a`**
  - 能连上 OpenWrt 仅说明当前系统可用。先按 Q1 核查，确认安卓启动分区完整后才可切换。安卓写入中断或状态不明时，禁止长按切槽、手动设置启动标记或执行回退。
  - 若进不去系统但能进 `SPRD4` 下载模式，请使用带设备指纹、GPT、写前槽位状态与读回 SHA-256 校验的受控回退命令切回 `_a`（务必传入步骤 1 干跑输出的 `plan_sha256` 与 `rollback_sha256`）：
    ```powershell
    .\.venv\Scripts\python.exe scripts\kit.py rollback-a --plan build\my-f50pro\build\flash_plan.json
    .\.venv\Scripts\python.exe scripts\kit.py rollback-a `
      --plan build\my-f50pro\build\flash_plan.json `
      --expected-plan-sha256 "<步骤1输出的plan_sha256>" `
      --expected-rollback-sha256 "<步骤1输出的rollback_sha256>" `
      --execute
    ```
- **情况二：彻底还原已修改过的系统与 BSP 分区回出厂状态**
  - **切回安卓只调整启动槽，完整还原还要恢复镜像。**合并 `flash_plan.json` 的 `operations` 和 `android_a_stage`，对照写入记录列出实际改动的引导区、同步的 BSP 分区和 `fulldumpdb`。方案 3 还要核对实际安卓槽的 `trustos_a`、`init_boot_a`（反槽为 `trustos_b`、`init_boot_b`）。按 [恢复与安全指南](recovery-and-safety.md) 场景 B 核验本机身份和 GPT，逐分区读回。切勿直接执行 `spd_dump w ... reset`。

### Q5：运行 `kit.py probe` 进行一键只读体检
刷机完成后，想检查设备当前双系统、按键配置、OpenClash 和宿主机网络路由是否健康，都可以运行只读巡检（不重启、不改设备）：

```powershell
.\.venv\Scripts\python.exe scripts\kit.py probe `
  --plan build\my-f50pro\build\flash_plan.json `
  --credentials-file build\my-f50pro\build\openwrt-credentials.json `
  --openclash
```

体检检查的是刷好以后的系统。还没有正式刷入（只做过备份或干跑预览）时，设备里仍是原厂安卓，各项都会不通过，这是正常的，请先完成刷机再体检。

### Q6：按提示处理了还是失败，怎么反馈问题？
- **图形版**：失败后点「反馈问题」。程序会整理好报错内容，先查有没有新版本、有没有人反馈过，再显示将要公开的全部内容。你检查、修改后点「打开 GitHub 提交」，最后在网页上自己点提交。
- **命令行版**：失败时会在最后打印一份整理好的报告和填好的链接，打开链接检查后提交即可。
- **没有 GitHub 账号**：点「复制内容」，或用「导出脱敏诊断报告」保存成 txt，发给交流群或开发者。
- 程序不会自动上传任何内容。密码、IMEI、序列号、Wi-Fi 名称和本机路径会自动隐藏，但 GitHub 上的内容所有人都能看到，提交前请自己再看一遍。

### Q7：提示「没能确认设备型号」或 `the device model is unverified`，怎么办？
- 这是保护措施，设备没有被改动。程序启动刷机前要**通过 USB 线**从原厂后台读到型号是 `MU3356` 才会继续。设备没开机、已在刷机模式、正在运行 OpenWrt，或在关闭了 USB 网卡的安卓里都会读不到；用苹果电脑或安卓手机（Termux）操作也读不到。这些都是正常现象。通过 Wi-Fi 或局域网读到的型号可能是另一台设备的，不能作为依据。
- **先看机身标签上的型号。** `MU3353`（F50 Pro 焕新版）和 `MU5353`（U30 Pro 焕新版）换成了展锐 V610 芯片，**进入刷机模式就会变砖**，请立即拔掉，不要用任何工具尝试。
- 确认标签是 `MU3356` 后：图形版点「确认是 MU3356」，再重新点刚才的操作，开始前会请你对照标签确认，之后每次操作都会问；命令行版在原命令后加 `--confirm-mu3356` 重新运行，每次运行都要加。
- 原厂安卓想让程序自己读到型号：等设备完全开机，并用 USB 线连接；改过原厂后台地址的，图形版在「② 方案与密码设置」里填新地址，命令行版加 `--webui-host <地址>`（用 http，不要用 https）。

### Q8：提示「电脑上插着不止一台中兴 / OpenWrt 设备」，怎么办？
- 刷机程序会抓住 USB 上任意一台符合的设备。如果抓到的是焕新版，它会直接变砖，所以这时不会继续，设备也没有被改动。
- 拔掉其他中兴设备（随身 WiFi、上网卡、手机）和其他 OpenWrt 设备，只留下要刷的这一台，再重新操作。加 `--confirm-mu3356` 也不能跳过这项检查。
