# 可选扩展的离线核对与导入

适用于方案 2 和 3 的模块化 OpenWrt。**默认不选任何扩展**。导入只把签名包安装到持久商店。工具不会注册 LuCI 菜单、启用功能、改 UCI、启动服务、替换内核或升级商店。已有且内容一致的包保留原启用状态。实际启用需另行核对系统和外设。普通刷写及配网仍按原流程执行。

## 来源与选包

v1.4.3 正式底包预置 14 个扩展，原模块化更新索引有 16 项。两者均不提供以下独立归档。工具保留原索引和参数，另在 `scripts/optional_addons.py` 中固定独立归档的 ID、版本、长度与 SHA-256。依据为③模块仓 `7eb515f` 的 `docs/optional-addons.json`，交接提交为 `beee3cf`。预览和归档核对中的 `catalog_sha256` 为 `2da94ee6af5a5f0dfad35c9e84a704a1c2bdfb0a46184839d5bd8b2443b040dd`。旧目录仅供历史核查。工具不从外部目录加载信任规则。

| 分组 | ID | 受信版本 |
| --- | --- | --- |
| Stage 3 本地候选 | dae-proxy | 1.0.3-hardened |
| Stage 3 本地候选 | hw-lab | 1.0.6-hardened |
| Stage 3 本地候选 | bt-extras、usb-peripherals | 1.0.7-hardened |
| Stage 3 本地候选 | storage-pro | 1.0.9-hardened |
| Stage 3 本地候选 | vpn-mesh | 1.0.10-hardened |
| Stage 2 | task-scheduler、terminal-qos | 1.0.2-hardened |
| Stage 2 | bt-pan、nfc-writer、nas-share、net-toolkit、adguardhome、frpc、cloudflared | 1.0.0-hardened |
| 前置 | bluetooth | 1.0.2-hardened |

相比上一版目录 `b58da90`，更新了以下 8 个包，其余 8 项不变。归档名均为 `f50pro-addon-<ID>-<版本>.tar.gz`。

| ID | 版本 | 字节 | 文件 | SHA-256 |
| --- | --- | ---: | ---: | --- |
| task-scheduler | 1.0.2-hardened | 23636 | 7 | `1f776636f4891cff150c2936d6a295eb5fe602072cc9ad31e8f429a36e5461ce` |
| terminal-qos | 1.0.2-hardened | 20569 | 8 | `af27e4da30a8dc1d75df77060c40ec71f65b7c5fa94d4ce703a914c373786bf5` |
| dae-proxy | 1.0.3-hardened | 12381131 | 9 | `35fd931633d33ba25348e188984e6476bcd1e0225d3976c75e0fd934778386a3` |
| vpn-mesh | 1.0.10-hardened | 1097942 | 46 | `fd8fd89dc0d1ae695796187120c2004326a9bce441e1211dd5dae619cde3d15d` |
| bt-extras | 1.0.7-hardened | 20381 | 7 | `91fa95131e77aeddaa913dbd1f33e4d9f3c0f5b3f98660f3c44f8c32ac951f3d` |
| usb-peripherals | 1.0.7-hardened | 677629 | 48 | `acf1e4ef4a24815aaee0fbf5f98938eef72d5077f2737e59c41cb20a24a09c62` |
| storage-pro | 1.0.9-hardened | 4104558 | 39 | `b81850591eb7bef86f2923b6a0eb259d9d15d1edd8c252dc8d60f9ba6b0c237f` |
| hw-lab | 1.0.6-hardened | 546810 | 44 | `4926fa9cf573e8b10bc59184b654c2335807e5334d3297ac391eebde8bddf064` |

使用③提供的本地 `exports` 目录。也可以把需要的文件平铺到一个目录。每份归档均需同名追加 `.sig` 和 `.sha256` 的两个文件。不要同时提供两种布局。普通包路径为 `<ID>-<版本>/f50pro-addon-<ID>-<版本>.tar.gz`。bt-extras 和 bt-pan 会自动补齐一次 bluetooth，只接受 `rel-25.12.6-independent-kernel-p0` 中的指定归档，拒绝另一份同版本异摘要包。frpc 使用已签名归档，无需在源码目录查找 manifest.json。

所有 Stage 3 选择还须提供 `kernel-6.12.94-btf-bt-independent/f50pro-kernel-6.12.94-u30pro-p1-btf-bt-independent.tar.gz` 及其两个伴随文件。只读验签、核对内核和模块 ABI，工具不会传输这份参考包。缺少新候选包时不会改用旧包。未提供下载服务。

### storage-pro 与 vpn-mesh 的本地候选

**仅供离线复核，尚未通过②最终复核。暂停实机启用、升级、停用或回退 storage-pro。** 已安装的旧包继续保留。勿通过触发旧版服务、清理路径或回退来测试新版。两包均要求 Python 3、已核对的 Stage 3 内核和兼容商店，无新增扩展依赖。

当前归档为 `storage-pro 1.0.9-hardened` 和 `vpn-mesh 1.0.10-hardened`，长度与摘要见上表。

早期存储包（`1.0.3-hardened` 及更早）可能在 NFS 导出或撤销结果不明时误判成功，也可能误认被替换的同内容文件。遇到未决记录，保留现场，只读核对实际导出和文件归属，勿删除记录或重试启停。

低于当前目录版本的 8 个更新包仅供历史诊断，包括 `storage-pro` 的 `1.0.8-hardened` 及更早版本、`vpn-mesh` 的 `1.0.9-hardened` 及更早版本。即使旧签名有效，也不能代替当前归档、混入新批次或用作自动回退点。续跑若发现已选包异版，整批停止，保留原配置和启用状态。每个包的版本下限分别与上表对应版本核对。

含上述 8 个更新包中任意一个的旧选择，必须重新预览并确认新的 `addons_sha256`。仅选未变包时，若方案、计划、选包顺序和依赖等输入均相同，选择摘要保持不变。整份目录的 `catalog_sha256` 不能代替选择摘要。以下命令在工具仓目录离线预览两份候选。

```powershell
python -B scripts/kit.py addons --profile 2-dual-stock-openwrt --addon-dir ..\f50pro-openwrt-modular\exports --addon storage-pro --addon vpn-mesh
```

预览中的 `ownership_check` 仅说明相应功能需要的归属证据。NFS 对应 `nfs_exports_owned`，IPsec 对应 `plugin_link_owned`。只有组件独立报告 `nfs_exports_state` 或 `plugin_link_state` 为 `owned` 时才能确认归属。发现 `conflict`、归属凭据缺失或目标遭替换时保留现场。不能据路径存在推断实际导出、隧道建立或服务可用。刷机工具不创建、删除或认领这些路径。

以下为原设备 2026-12-27 的实机记录，均为旧版，不是当前目录版本。

| 实机旧版（2026-12-27） | ID |
| --- | --- |
| 1.0.1-hardened | storage-pro、vpn-mesh、dae-proxy、hw-lab |
| 1.0.2-hardened | bt-extras、usb-peripherals |
| 1.0.0-hardened | task-scheduler、terminal-qos |

在仍存有这些旧版的设备上，选中其中任意一个都会整批停止，状态为 `INCOMPLETE`。`storage-pro` 和 `vpn-mesh` 异版时由 `version_conflicts` 列出包名，其余 6 个包列入 `package_errors`。工具不提供旧版到新版的覆盖升级。即使已启用、配置为空或存在历史回执也不会覆盖。管理器未识别时仍优先报告组件拦截，`package_evidence` 可同时显示 `VERSION_CONFLICT`，另查 `floor_review`。不以改选其他包绕过阻断。

若同一异版包还缺少版本下限，预检和逐包读回都会将它同时列入 `version_conflicts` 和 `floor_review.missing_floor`。已启用的包还会列入 `floor_review.active_without_floor`。版本冲突仍是首要包级错误，整批停止，不建议另选批次。只读核对原包、启用回执和 `addon_floors`，保留现状。

若同一次读回还发现其他包内容不符、下限不匹配或记录异常，请一并查看 `package_errors` 中的包名和原因。例如 `storage-pro` 变为异版而 `vpn-mesh` 的下限偏低时，报告会保留前者的版本冲突和后者的下限错误。工具撤销这些包在 `already_present` 或 `imported` 中的确认，按原选择顺序列回 `pending`。续跑会重新预检，不能根据旧报告推定成功。

## 主机回归与火绒告警整改

此前临时验收脚本调用真实商店的 `apply_addon_archive`。该函数在调用管理器前就会写出载荷，模拟管理器仍会让 Windows 接触真实 Linux 客户端。停止此做法，不再重放历史暂存脚本。宿主不恢复隔离文件、不调整杀毒策略、不复制或改名隐藏程序。

**实际 FRP 归档只做以下只读核对**。目录应指向已有的本地签名包。只需一次，不要把这条命令放进反复运行的测试循环。

```powershell
python -B scripts/kit.py check-addon-archives --addon-dir .\exports --addon frpc
```

结果 `ARCHIVES_VERIFIED_ONLY` 表示压缩归档与受信版本的长度、SHA-256、伴随摘要及发布者外签一致。此入口不调用 gzip、tar 或商店，不读取内层清单，不生成批准摘要，不能附加执行选项。原安装校验仍要求清单内签、全部载荷摘要和权限。实包在本轮的内签复验、解包、安装及运行均列为未验证。遇到文件缺失或安全告警即停止并交给②，勿反复尝试。

主机回归只运行 `python -B -m pytest tests`。pytest 默认限定 tests 并排除 tmp，禁止调用临时验收脚本。FRP 测试归档由夹具生成，只有纯文本和测试签名。测试使用相同的包内路径，在内存中验证。测试进程额外拒绝 Python 创建 `packstage_frpc_*` 目录、写出或链接客户端文件。该保护仅在当前 pytest 进程生效，不覆盖外部工具。跨仓回归只需要原 16 项索引和基础包，不复制 FRP 目录或独立归档。

## ③ 的非破坏性验收

仅由③在已获授权的闲置 F50 Pro 上操作。以下步骤使用已有会话，①不建立连接。先核对 MU3356、当前目标和已有槽位证据。型号或槽位不明、设备忙、存在未完成的写入或商店事务时停止。勿执行 `auto`、`provision-openwrt`、`--execute`、商店导入或启用命令。设备端管理器的列表命令可能重放日志，直接查文件即可。

1. 在主机的工具目录打印只读挂载检查脚本。此命令只输出脚本，不连接设备。

```powershell
python -B scripts/kit.py print-addon-mount-check
```

仅③将输出从 `/usr/bin/python3` 到末行 `PY` 整段复制到已授权的 OpenWrt 会话中。脚本以只读方式打开目录，不写探测文件，也不调用商店。预期退出码为 0，输出 `MOUNT_VERIFIED` 且 `same_root`、`writable` 都为真。若为 `MOUNT_REFUSED`（退出码 42）、无输出或执行出错，立即停止。仅记录状态、原因码和退出码，无需回传完整挂载表。勿重新挂载或修改权限。

选装检查与此脚本使用同一段逻辑。同一文件系统内的挂载可能使 `ismount` 返回假。检查读取当前进程的 `/proc/self/mountinfo`，要求 `/mnt/mu300-disk` 和 `/` 分别精确挂载同一 ext4 的 `/` 和 `/openwrt`。目录的挂载 ID 须与 `/proc/self/fdinfo` 相符，设备号须与实际目录相符，盘内 `openwrt` 须与当前根目录是同一目录。拒绝可疑链接、商店下的嵌套挂载、缺失或歧义记录、只读选项、只读文件系统或写入和目录访问权限不足。预检、导入前和读回还会比较本次会话的挂载身份。

通过仅表示这些只读证据符合预期，实际写入能力、内核和商店仍需分别核验。继续在设备现有 OpenWrt 会话只读查看架构、发行版本、模块、商店与接口。下面的脚本不安装程序，不写文件。仅在本机核对当前根编号，不输出设备标识、地址、凭据或完整配置。缺少 Python、脚本中断、输出不完整或出现 `pending True` 均须停止。此处保守检查所有根目录的事务，`pending False` 只表示本次未发现待处理事务。

```sh
python3 -I -B - <<'PY'
import hashlib, os, re, stat
from pathlib import Path

def present(p, kind):
    try:
        mode = os.lstat(p).st_mode
    except FileNotFoundError:
        return False
    if not kind(mode):
        raise ValueError("unexpected path type")
    return True

def entries(directory):
    if not present(directory, stat.S_ISDIR):
        raise ValueError("required directory missing")
    with os.scandir(directory) as scan:
        return [directory / entry.name for entry in scan]

def pending(state):
    if not present(state, stat.S_ISDIR):
        raise ValueError("state missing")
    if present(state / "pack-switch.json", stat.S_ISREG):
        return True
    roots = entries(state / "rootfs")
    if not roots:
        raise ValueError("no root records")
    for root in roots:
        if not present(root, stat.S_ISDIR):
            raise ValueError("root record missing")
        intents = root / "intents"
        if present(intents, stat.S_ISDIR):
            if any(p.name.endswith(".json") for p in entries(intents)):
                return True
    return False

def digest(p):
    if not present(p, stat.S_ISREG):
        raise ValueError("required file missing")
    return hashlib.sha256(p.read_bytes()).hexdigest()

try:
    u = os.uname()
    print("architecture", u.machine, "kernel", u.release)
    for s in Path("/etc/openwrt_release").read_text().splitlines():
        if s.startswith(("DISTRIB_RELEASE=", "DISTRIB_TARGET=")):
            print(s)
    modules = sorted(p for p in entries(Path("/lib/modules") / u.release) if p.name.endswith(".ko"))
    rows = "".join(f"{p.name} {digest(p)}\n" for p in modules)
    print("modules", len(modules), hashlib.sha256(rows.encode()).hexdigest())
    base = Path("/mnt/mu300-disk/addons")
    state = base / "state"
    for p in (Path("/usr/libexec/f50pro-addon-store.py"), base / "bin/f50pro-addon", state / "enabled.list"):
        print(p.name, digest(p))
    btf = Path("/sys/kernel/btf/vmlinux")
    print(btf.name, digest(btf) if present(btf, stat.S_ISREG) else "missing")
    udc = Path("/sys/class/udc")
    print("UDC", present(udc, stat.S_ISDIR) and bool(entries(udc)))
    marker = Path("/etc/f50pro-rootfs-id")
    if not present(marker, stat.S_ISREG):
        raise ValueError("root marker missing")
    rid = marker.read_bytes().decode().strip()
    if not re.fullmatch("[0-9a-f]{16,64}", rid) or not present(state / "rootfs" / rid, stat.S_ISDIR):
        raise ValueError("current root unavailable")
    print("pending", pending(state))
except (OSError, ValueError):
    raise SystemExit("只读核对未完成，请保留现场并停止。") from None
PY
```

2. 对照本提交 `scripts/optional_addons.py` 的 `KERNEL_BUILDS`、`LEGACY_MODULES`、`MANAGERS`、`STORE_LIMITS` 和下文兼容条件。Stage 3 必须同时满足 268 模块及完整内容摘要、完整 BTF、当前槽内核镜像三项要求。内核镜像取已有可信读回证据中 v4 启动镜像内的内核段摘要。缺少证据就标为待核，不能用同名版本号或模块数量代替。无需刷写、切槽或读取原始分区来完成本轮观察。
3. 对设备原先已安装的非 FRP 扩展，只读核对商店清单 ID 与版本、原有启用记录和当前 rootfs 回执是否一致。不得为了测试补装、开关服务、修改配置、挂载存储或插拔外设。缺包记为未安装。FRP 不在实测范围。
4. 再次核对启用清单摘要及事务状态有无变化。只回传版本、摘要、条件是否满足及未验证项。现有状态、签名通过、默认关闭和真实功能效果分开记录。

## 管理器和商店的只读诊断

管理器、商店和扩展包分别核对。已取得运行时证据时，直接在工具目录读取本地 JSON，路径换成实际文件。无需重连设备或重新运行安装。

```powershell
python -B scripts/kit.py check-addon-components --evidence .\runtime-candidate-full.json
```

输入为不超过 64 KiB 的普通 JSON 对象，`manager` 和 `store` 分别为以下两个文件的完整 SHA-256（64 位小写十六进制）。按工具内置的完整摘要重新比较，忽略文件自报的识别结果、包名和其他字段。输出仅显示摘要前 12 位，前缀相同不足以判定匹配。此命令不连接设备，不执行管理器或商店，不生成安装批准。

若没有已有证据，仅③可在上文挂载检查通过且无待处理事务的设备会话中运行以下只读片段。将输出的一行 JSON 作为主机核对输入即可。不要分享完整探测日志、设备标识或配置。

```sh
/usr/bin/python3 -I -B - <<'PY'
import hashlib, json, os, stat
from pathlib import Path

def digest(path, executable=False):
    p = Path(path)
    try:
        if not stat.S_ISREG(p.lstat().st_mode) or p.resolve(strict=True) != p or (executable and not os.access(p, os.X_OK)):
            return None
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except (OSError, RuntimeError):
        return None

print(json.dumps(dict(
    manager=digest("/mnt/mu300-disk/addons/bin/f50pro-addon", True),
    store=digest("/usr/libexec/f50pro-addon-store.py"),
)))
PY
```

| 结果 | 处理 |
| --- | --- |
| `ADDON_MANAGER_BLOCKED` | 管理器未通过，商店摘要匹配。优先核对数据盘管理器的原始交付来源。 |
| `ADDON_STORE_BLOCKED` | 商店未通过，管理器摘要匹配。核对当前系统镜像所带的商店脚本。 |
| `ADDON_COMPONENTS_BLOCKED` | 两项均未通过。分别核对各自的来源与完整性。 |
| `ADDON_COMPONENTS_MATCHED` | 仅两项摘要匹配，离线命令退出 0。仍需核对实际挂载、内核、公钥、事务、包及版本下限，不代表导入成功。 |

拦截时离线命令退出 1。`UNRECOGNIZED` 表示摘要不在受信范围，`UNAVAILABLE` 表示未取得有效摘要，先核对文件路径、链接、权限和证据格式。执行过程的 `CHANGED` 表示与本轮预检不同，即使换成另一个已知版本也立即停止。请保留现场，交维护人员比对可追溯的签名交付物和固定源码，勿自行替换程序、放宽信任列表或重刷。

### 同一次探测还发现包级问题

实际选装受阻时，查看原计划旁 `optional-addons.json` 的 `component_review`。工具只分析已返回的包级证据，不再次连接或尝试导入。`package_evidence` 为 `MATCHED` 表示已选包的这部分证据匹配，`ABSENT` 表示有未安装项，`UNVERIFIED` 需另查公钥、清单、回执或版本记录，`MISSING_FLOOR` 另见 `floor_review`。**任何组件拦截都优先于分批选包。** 整批保持 `INCOMPLETE`，此时没有可建议的重试批次。

**当前状态**　设备管理器已更换为受信的 `dbab51112f82…`，并通过实机预检。`3dfadf73ae92…` 仍不在受信范围。预检通过不代表导入成功，本文尚无 8 个更新包的实机导入记录。

以下为更换管理器之前的历史观察。2026-12-27，挂载复测通过，商店 `88b0f9340ee3…` 匹配。管理器 `3dfadf73ae92…` 与 5 份备份清单一致，但与模块仓 `2ed5f74` 的版本有 5 处差异，涉及模式值解析、暂存文件清理、清单及回执检查。备份能说明当时文件相同，无法证明交付来源。此前 Stage 3 六包及 bluetooth 的包级匹配仅针对当时的旧目录，当前目录的 Stage 3 六包与这些已存版本均不同。另查 Stage 2 的 8 个旧包时，还存在下文的版本下限问题。FRP 未纳入此次实机核查。

## 只读预览

以下示例在工具目录运行。第二条命令中的目录需要替换为本地签名目录。两条命令均不联网或连接设备。

```powershell
python scripts/kit.py addons
python scripts/kit.py addons --profile 2-dual-stock-openwrt --addon-dir .\exports --addon bt-extras --addon vpn-mesh
```

普通预览会在内存中完整解包核验。本轮真实 FRP 只用上面的归档核对命令，不在普通预览或 GUI 中勾选。GUI 在刷机方案下展开离线扩展，选择目录并勾选，重新生成干跑预览。收起不会清空勾选。换目录或改选后原批准失效。CLI 的 `plan` 和 `auto` 同样支持 `--addon-dir` 和重复的 `--addon`，`auto --offline-only` 仍要求本地基础资源齐全。离线模式限制资源下载，执行刷机仍需设备授权。

## 兼容条件

- 仅对已核验的 F50 Pro、aarch64、OpenWrt 25.12.6 和 6.12.94-u30pro-p1 开放。核对整套模块名称和内容摘要、BTF、商店与管理器脚本、发布公钥和扩展前置程序。248 模块旧底包单独识别，旧版无 BTF 证据时仅允许基础的非蓝牙 Stage 2 包。
- v1.4.3 及以前的 248 模块底包不接受 Stage 3 或蓝牙。Stage 2 的 bt-pan 至少需要已核验的 256 模块内核和可用适配器。1.2.11 商店解包上限 20 MiB，阻止 adguardhome、cloudflared 和 dae-proxy。已核验的 1.2.19 商店上限为 64 MiB。新刷按旧商店上限预检。已有兼容系统可使用单独导入入口。
- Stage 3 要求 268 模块、对应完整 BTF 和当前 OpenWrt 槽 v4 启动镜像中的内核摘要一致。hw-lab 还要有 UDC 控制器。任何条件不确定即停止。预览只确认本地输入，不能保证设备端兼容。

| 核对项 | 仍需独立验证的能力 |
| --- | --- |
| H1 网络 | DAE 的 bpffs、tc 和实际分流，IPsec/IKEv2、Mesh、SCTP 与既有接口归属 |
| H2 蓝牙 | 射频、串口、HID、BLE 采集和外接适配器。GATT 客户端不提供配网服务，发现输入设备不代表可处理输入 |
| H3 USB Host | 外部供电、打印、串口、调制解调器和 iPhone 信任及备用网络。键鼠或扫码枪的输入处理未提供 |
| H4 存储 | NFS、CIFS、WebDAV、FTP、LUKS、Btrfs、exFAT、NTFS 的真实挂载与安全停用 |
| K1 和 K2 | 专用镜像、键盘、鼠标、FunctionFS 挂载和端点。无完整鉴权 ADB 或受限 MTP 服务 |
| K3 和 K4 | SIPA 设备树与驱动绑定、实际硬件流卸载、虚拟和 USB 声卡、A2DP 播放。开关状态不能证明效果 |
| U1 来源 | 工具核对二进制交付物。上游不可达及无历史源码时的独立构建由③另验 |

## 已授权执行与失败恢复

1. 有备份时使用同组选项预览。保留 `build.plan_sha256` 与 `optional_addons.addons_sha256`。可选选择单独绑定到方案和原计划，旧 `flash_plan.json` 不改写。批准计划的 `auto --execute --reuse-backup` 需同时传 `--expected-plan-sha256` 和 `--expected-addons-sha256`。已完成刷写要追加 `--resume`，并按旧计划要求核对二阶段镜像。基础系统验收未通过时不导入。
2. **仅重试扩展**时用 `addons` 加原 `--plan`、`--profile` 和相同选包参数做离线预览。单独授权执行才追加 `--execute` 和上述两份摘要。此入口不刷分区、不重新配网、不要求重启。它需要原刷写记录、完整备份、固定的 SSH 主机密钥和当前登录凭据。可用原会话凭据文件或匿名管道。已有 `provision-openwrt` 若附带选包也需同样的批准，且仍会执行原配网流程。
3. 核对原设备与当前槽后，先检查全部包、版本下限和空间，再逐包导入。遇到现有异版、内容不同、启用记录冲突或未完成事务即停。不要同时操作商店。每次导入都核对店端回执、持久载荷、权限、版本下限、启动和启用状态。商店保存的是规范化清单，已有包按可验证内容识别，不能从它反推出原始归档。
4. 查看原计划旁的 `optional-addons.json`。只有 `ADDONS_IMPORTED` 表示所选内容已全部核对。中断时 `INCOMPLETE` 保留已确认项和待核对项。已导入的包不会自动删除。重试重新读取设备状态，不依赖旧报告跳过验证。回执丢失时先核对，若有冲突则保留现场，勿强制降级或清理事务。

### 商店版本下限与续跑

商店先切换包，再将版本下限写入 `/etc/f50pro-updater/version.json` 的 `addon_floors`。中断时即使文件完整，商店记录仍可能未写完。每次导入前、每包读回和续跑都重新核对整组选包。

**遇到 `ADDON_PROBE_FAILED` 时暂停导入。** 报告中的 `failure_phase` 标明停止位置。出现超时、无退出码或回执损坏时，请勿重传或清事务。

| `failure_phase` | 当前包的状态 |
| --- | --- |
| `preflight` | 预检未完成，本批尚未开始导入。 |
| `before_apply` | 暂存或写入前检查失败，当前包尚未调用商店。先前的包仍按原报告核对。 |
| `apply_unknown` | 导入请求已发起，未取得可靠回执，当前包可能已写入。不要根据通信错误推断商店一定执行或一定没有执行。 |
| `readback` | 商店已返回成功回执，但读回未完成，当前包可能已写入。 |

预检和每次读回都需要启动标识、当前根、挂载、启用清单、公钥、组件及每个选装包的状态。证据残缺时，报告将 `runtime_verified` 设为 `false`。预检还会核对系统、内核和空间。缺少前置程序时，提示只列本地受信清单中的路径。若日志有多次探测失败，GUI 按最后一次提示。最后一段不完整时，按可能已写入处理。明确的组件拦截和版本冲突仍优先显示。

只读检查挂载、目录访问权限、包文件、`version.json`、启用回执、`pack-switch.json` 与当前根的 `intents` 目录。上传后、调用商店前会再核对挂载、当前根、事务和同名包，并检查暂存归档、商店脚本、管理器、`enabled.list` 的摘要和最终文件类型。四者都必须是普通文件，同内容的符号链接也须停止。检查与写入之间仍有并发变化的可能，请勿同时操作商店。没有读取权限、存储报错或枚举中断均须停止。仅当可选路径明确不存在时，才按缺失处理。

新包导入回执须返回整数 `ok=1`、匹配的包名和版本、`action=upgraded_pack` 及布尔值 `active_resynced=false`。旧版本、备份、待完成事务和错误字段可省略，返回时须为空字符串。服务变更或回滚未完成标志若出现须为布尔假。遇到重复键、字段类型错误或状态矛盾，按 `apply_unknown` 停止，即使商店里可能已有同版包也不要重传。

此时 `optional-addons.json` 保持 `INCOMPLETE`。先前已确认的包只代表上一次完整核对的结果。本轮传输后尚未核实的包仍在 `pending`，可能已经写入。不要据此认定未装、已消失或另选新批。请保留现场，不自动重传、不清事务。

**遇到 `ADDON_PACKAGE_ERROR` 时按包名核对 `package_errors`。** 若另有 `floor_review`，一并查看缺下限的已存包和受阻依赖。两项同时出现时整批停止，无需做驱动体检。组件拦截和版本冲突仍优先显示。

| 当前状态 | 处理 |
| --- | --- |
| 包不存在且未启用 | 首次安装允许没有下限记录、下限为空、与目标完全相同，或主次修订号严格低于目标的有效版本。其余情况停止。 |
| 先前已确认的包在同一环境的可信读回中消失，且未启用 | 即使同版下限仍在，也从 `already_present` 或 `imported` 撤销该包的确认，在 `package_errors` 列出包名。按原选包顺序列回 `pending`，本次正在核对及尚未处理的包也保持待核。整批停止，不自动重传。 |
| 已存包，包括已启用的包 | 内容、依赖与版本均须匹配，且下限必须是与目标完全相同的版本字符串。仅版本号相近、启用回执存在或曾经通过检查均不足以确认完成。 |
| 已存包下限缺失、偏低、偏高或类型异常 | 本次保持 `INCOMPLETE`。保留包、用户配置和原启用状态，不自动补写记录、覆盖包或清理事务。只读核对后，待商店记录由独立流程恢复一致，再用原选择重试。 |

同一次可信读回中，即使另一包缺下限、内容不符或版本冲突，`package_errors` 仍会列出此前已确认、现在未找到的包及原因。若该包自己的下限也有错误，两项原因都保留。请一并查看 `floor_review` 和 `version_conflicts`，整批停止，不要另选批次或自动重传。

启动、运行根目录、启用状态或商店挂载发生变化，或者组件、公钥或读回证据不可信时，先核对环境。切换到另一受信商店版本也属于环境变化。此时仅凭缺席不能撤销原环境中的确认，其他包出错也不能作为消失的证据。历史确认只反映上一次核对结果。组件拦截仍优先显示，能独立核实的包级错误、缺下限和冲突仍会撤销相应包自身的确认。请保留原报告和现场，只读核对包、回执和下限。

### 已存包缺版本下限时怎么处理

出现 `ADDON_FLOOR_MISSING` 时先保留现场。历史安装、恢复旧备份、导入中断都可能留下内容完整的包。即使已启用、存在回执或文件摘要完全相符，也不能由此确认商店已写完版本记录。没有选包的旧计划不受影响。

2026-12-27 的一台设备上，以下 8 个 Stage 2 旧包均已启用，版本为 `1.0.0-hardened`。共 79 个文件对应的摘要与当时的受信清单相符，但 8 个包均无下限记录。当前目录已将 `task-scheduler` 和 `terminal-qos` 更新为 `1.0.2-hardened`，再选这两个包时还会因异版列入 `package_errors`。

| 包名 | 文件数 | 包名 | 文件数 |
| --- | ---: | --- | ---: |
| task-scheduler | 7 | terminal-qos | 8 |
| bt-pan | 7 | nfc-writer | 8 |
| nas-share | 11 | net-toolkit | 20 |
| adguardhome | 9 | cloudflared | 9 |

该设备的 `bluetooth` 前置包下限与 `1.0.2-hardened` 相符，未计入这 8 个包。FRP 未纳入此次核对。其他设备按本机实际选包和读回判断，以上名称不会触发特殊放行或永久拦截。

#### 第一步，在主机只读查看受影响的包

打开原 `flash_plan.json` 旁边的 `optional-addons.json`。也可以在该文件所在目录运行以下命令。请保留本次报告，下一次导入会重新生成。

```powershell
$report = Get-Content -LiteralPath .\optional-addons.json -Raw -Encoding UTF8 | ConvertFrom-Json
$report.status
$report.pending
$report.version_conflicts
$report.package_errors | ConvertTo-Json
$report.floor_review | ConvertTo-Json -Depth 4
```

| 报告字段 | 含义及下一步 |
| --- | --- |
| `phase` | `preflight` 表示预检时包已存在，本批尚未导入。可能来自历史安装或上一次中断。`readback` 表示本轮导入后的读回发现缺记录，可能已写入部分包，立即停止。 |
| `missing_floor`、`active_without_floor` | 前者列出已存且缺下限的包，后者为其中已启用的包。两者都要保留原状。 |
| `blocked_by_dependency` | 已装的 `bluetooth` 缺下限时，会列出已确认未装的 `bt-pan` 和 `bt-extras`。即使前置包版本或内容不符，或待装包自己的下限过高，仍保留这项归因。各包自身的错误另见 `package_errors`。 |
| `new_batch_candidates` | 仅预检列出尚未安装、未启用且没有上述依赖冲突的新包。存在组件拦截、版本冲突或其他包级错误时，以及读回阶段，均不列候选。候选仍需重新核验空间、内核及商店。 |

只有商店公钥匹配且已装包记录结构完整时，才将空串或缺字段计入 `missing_floor`。未安装、启用记录矛盾、下限类型异常或记录损坏都不能据此认定已装缺下限。只有明确未启用且包为空才按未安装核查依赖。受阻不表示允许导入，版本冲突或组件拦截时仍须整批停止。

`pending` 包含所有尚未确认完成的选择，不能照抄为重试包单。若没有 `floor_review`，按实际错误处理。下限类型异常、版本不符、内容冲突、事务未完成等仍然停止。

#### 第二步，授权人员只读核对设备记录

本次仅③在已有 OpenWrt 会话操作。先按上文检查挂载和未完成事务。发现 `pack-switch.json`、未完成的 `intents/*.json`、可疑链接或读取失败就停止。不要调用可能重放日志的商店列表命令。

1. 逐个按 `missing_floor` 中的包名查看 `/mnt/mu300-disk/addons/packs/<包名>/manifest.json` 的 `addon`、`version`，与主机报告 `packages` 对应项比对。
2. 只读核对 `/etc/f50pro-updater/version.json` 的 `addon_floors` 中是否有该包名，值是否为与目标版本完全相同的字符串。文件或键缺失、空值、异版和类型错误分别记录，切勿创建或编辑文件。
3. 在 `/mnt/mu300-disk/addons/state/enabled.list` 核对该包是否启用，用 `/etc/f50pro-rootfs-id` 在设备本地定位 `state/rootfs/<当前编号>/installed/<包名>.json`，核对启用状态与回执是否一致。只反馈包名、版本、下限是否匹配和回执是否一致，不回传完整配置或设备编号。

#### 第三步，仅为未安装的新包另选一批

仅当管理器、商店及其余运行环境检查通过且有候选时，可在 GUI 取消原勾选，仅勾选所需候选并重新预览。收起面板会保留勾选。CLI 在原 `addons` 预览中保留 `--plan`、`--profile` 和 `--addon-dir`，只为所需候选重复传入 `--addon`，不加 `--execute`。确认自动补入的依赖和新 `addons_sha256`。旧批准不能复用，工具不会自动拆批。离线预览不会查询设备，也不会证明旧包已补齐记录。

若无候选，请停止并交由维护人员复核。不要为消除提示手填下限、开关服务、重装、删包、清事务或重刷分区。

离线回归入口为 `python -m pytest -q tests/test_optional_addons.py tests/test_sanitization.py`。跨仓旧索引兼容用例为 `tests/test_patch_updater.py::test_unified_modular_openwrt_builder_and_provisioner`。实机仅通过上文所述预检。更新包的实际导入、发行 EXE、功能启用和外设效果均未验收。
