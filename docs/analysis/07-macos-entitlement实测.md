# ProcessLens macOS 采集路径实测记录

| 项目 | 内容 |
|------|------|
| 日期 | 2026-09-25 |
| 环境 | macOS 27.0 (26A428)，Xcode 27.0，Apple Development 签名证书（Team RHTT62U954） |
| 目的 | 验证需求稿 §7.1 技术路线的关键假设：ES 事件语义、entitlement 门槛、免审批降级路径 |
| 对应分析 | `02-desktop-app-engineer.md` TR-01/02/03、PM-R04；`06-senior-project-manager.md` PM-R02 |

---

## 实测结果汇总

| # | 验证项 | 方法 | 结果 | 结论 |
|---|--------|------|------|------|
| 1 | ES 客户端能否在无 Apple 批准 entitlement 的情况下本地运行 | hello world + `com.apple.developer.endpoint-security.client` entitlement，开发证书签名 | **exec 即被 SIGKILL**（exit 137，零输出）；同一二进制去掉 entitlement 后正常输出 | entitlement 约束在 exec 时强制，需 Apple 签发的 provisioning profile；加 `get-task-allow` 无效（**适用范围：SIP 开启环境**；SIP 关闭后可运行，见文末追加调查） |
| 2 | ES 事件语义（READ/WRITE/path/bytes） | — | **无法实测**：ES 客户端根本无法启动（见 #1） | TR-01/02 维持"待 entitlement 获批后实测"；Apple 官方文档口径不变 |
| 3 | 免 entitlement 的进程网络元数据 | `proc_pidfdinfo` 枚举目标进程 socket fd | **可用**：拿到 `10.0.0.16:49683 → 151.101.1.69:443`、TCP state、IPv4/6 | macOS 免审批可枚举每进程连接端点（快照式） |
| 4 | 免 entitlement 的每进程流量字节数 | `nettop -p <pid>`（nstat 数据源） | **可用**：bytes_in=21 / bytes_out=37，按连接分列 | macOS 免审批可拿到每进程/每连接流量统计 |
| 5 | 免 entitlement 的打开文件枚举 | `proc_pidfdinfo` + `PROC_PIDFDVNODEPATHINFO` | **可用**：枚举到 `/private/etc/hosts`、目标写入文件、`~/Library/Safari/Bookmarks.plist` 路径 | 只能枚举"当前打开"的 fd 快照；无 READ/WRITE 事件区分、无 CREATE/DELETE/RENAME 事件流 |
| 6 | 免 entitlement 的文件事件流 | FSEvents 路径（评估） | 目录级变化、无进程归属、无 READ 事件 | 不满足 FR-3.x 语义 |

---

## 关键结论

### 1. macOS 的 ES entitlement 是 exec 级硬门槛（验证 PM-R04/TR-03）

`endpoint-security.client` 二进制在 entitlement 获批前**连进程都启动不了**——不是 `es_new_client` 返回错误，而是内核在 exec 阶段 SIGKILL。这意味着：

- macOS 侧 G1 PoC 在 SIP 开启的机器上**必须等 entitlement 获批**，无开发签名降级路径；审批期间可改用关闭 SIP 的测试机联调（见文末 2026-09-27 追加调查）。
- G0 的排期预估不能假设"申请期间在 SIP 开启环境先做着"，但 SIP-off 测试机是官方认可的联调路径，macOS 采集层代码不必等到获批才动笔。
- "Windows beta 先行"仍是审批延误时的产品兜底；开发层面有 SIP-off 路径兜底，PM-R04 的"获批前可行性路径"已有答案。

### 2. 免 entitlement 的 macOS 降级路径只能做"快照"，验证企划书 §19 的否决正确

不用 entitlement 能拿到的最好组合是：

- 连接端点 + 每连接流量：`proc_pidfdinfo` + `nettop` 数据源（快照式，轮询）
- 打开文件路径：`proc_pidfdinfo` vnode 枚举（快照式）

**拿不到**：文件 READ/WRITE/CREATE/DELETE/RENAME 事件流、事件级进程归属的时间线。这恰好是企划书 §19 说的"前后快照工具"形态——本次实测证明免 entitlement 路线只能做到这个程度，维持"不退化"的 Go/No-Go 结论。

### 3. 免 entitlement 路径仍有用途：启动基线快照

`proc_pidfdinfo` 枚举（实测 #3/#5 可用）正是桌面工程师提出的 **GAP-02 Session 启动基线快照**的实现手段——Start 时对既有进程树做 socket/fd 快照，弥补"中途 attach 看不到既有连接"（TR-08）。这个能力无需任何审批，可作为正式方案的一部分保留。

### 4. TR-09（无 FDA 事件盲区）无法本轮验证

ES 客户端起不来，"无 FDA 时受保护目录事件是否下发"无法实测，维持待验证。但旁证：枚举路径能看到 `~/Library/Safari/`（TCC 保护目录）说明当前终端上下文有 FDA 或 Safari 路径本身可读；ES 事件投递是否依赖 FDA 仍需获批后实测。

---

## 对需求稿的回写建议

| 条目 | 建议 |
|------|------|
| §1.4 Go/No-Go | 补一句实测结论："entitlement 未获批时 ES 客户端无法启动（exec 即被终止），macOS 采集层零降级路径" |
| §10 G0 | 输出物增加："确认 NE content-filter entitlement 是否需审批"（本次未验证，Apple 文档显示为受限值）；"确认获批前是否有开发联调路径（本次实测：无）" |
| §10 G1 | macOS 侧 PoC 明确依赖 G0 完成；Windows 侧可独立先行 |
| FR-2.x / GAP-02 | 新增"Session 启动基线快照"：Start 时用 `proc_pidfdinfo`（macOS）/ `GetExtendedTcpTable`（Windows）枚举既有连接与打开文件，免 entitlement 即可实现 |
| §11 风险表 | "entitlement 未获批"行的控制措施补实测证据：不是"审批慢则晚点发"，而是"未获批期间 macOS 一行采集代码都跑不了" |

## 附：测试产物

临时代码与日志已按规则清理（`$TMPDIR/pltest/`）。关键命令：

```bash
# ES entitlement 二进制 exec 即被杀的复现
clang -o hello hello.c
codesign -s "Apple Development: ..." --entitlements es_test.entitlements -f hello
./hello   # → SIGKILL (exit 137)，零输出

# 免 entitlement 的进程 socket 枚举（可用）
proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, ...)

# 免 entitlement 的每进程流量（可用）
nettop -p <pid> -l 1 -x -J bytes_in,bytes_out
```

---

## 追加调查：NE entitlement 与 SIP-off 联调路径（2026-09-27）

基于 Apple 官方文档联网核实，补充/更正三条结论。

### A. NE content-filter entitlement 无需 Apple 审批（解决 TR-03 / PM-R02）

`com.apple.developer.networking.networkextension` 自 2016 年起为自助 capability：付费开发者账号在 Certificates, Identifiers & Profiles 给 App ID 启用 "Network Extensions" 即可，不走 managed entitlement 申请表。此前分析文档（`02-desktop-app-engineer.md` TR-03、`06-senior-project-manager.md` PM-R02、`00-综合分析报告.md`）假设的"NE 同为受限审批、Go/No-Go 双门槛"**不成立**——需要 Apple 审批的只有 ES entitlement 一项。

Developer ID 分发侧的注意点：

- entitlement 值必须用 `-systemextension` 后缀变体：`content-filter-provider-systemextension`；Xcode Signing & Capabilities UI 只写入不带后缀的值，需手动改 `.entitlements`
- Xcode 自动签名与 Organizer 的 Developer ID 导出对该后缀支持不可靠，需手动下载 Developer ID provisioning profile 并手动签名（可写脚本固化）
- `com.apple.developer.system-extension.install`（宿主 App 安装系统扩展）为自助 entitlement，无需审批
- ES entitlement 仅能用于 Developer ID 分发，Mac App Store 不支持；ES 审批常先只批 development，Developer ID 分发授权可能需单独跟进，申请时应注明分发意图
- Full Disk Access 与 System Extension 激活是 TCC 用户授权，不是 entitlement 申请项

### B. SIP 关闭后 ES client 可运行：获批前存在官方认可的联调路径

Apple System Extensions 页面明示：entitlement 审批期间可临时禁用 SIP 进行测试。`csrutil disable` 后 entitlement 强制检查不再执行，无 entitlement 的 ES client 可正常启动。即：

- 实测 #1/#2 的结论只在 SIP 开启环境成立；SIP-off 测试机上 TR-01/02 事件语义验证可提前进行
- G1 macOS PoC 不必干等审批，备一台 SIP-off 测试机/测试分区即可先行联调；正式分发仍须获批，Go/No-Go 结论不变
- Apple Silicon 关闭 SIP 需在 recoveryOS 选"降低安全性"；建议专用测试环境，不在日常开发机上操作

### C. 回写状态

上述结论已回写需求文档 v1.1（§1.4、FR-2.6、§7.1、§10 G0、§11 风险表、§12 参考链接）。前文"回写建议"表中 §10 G0 行的两个待确认项（NE 是否需审批、获批前是否有联调路径）由此节定论。

### 来源（抓取日期 2026-09-27）

- [System Extensions — Apple](https://developer.apple.com/system-extensions/)：entitlement 申请入口 + SIP-off 测试说明
- [Network Extensions Entitlement — Apple](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)：`-systemextension` 后缀值
- [TN3134: Network Extension provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)：content filter 部署形态
- [Endpoint Security Entitlement — Apple](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client)：Developer ID 分发限定

---

## 状态更新：ES entitlement 后台状态与本地验证（2026-12-16）

**后台状态证据**：用户提供的 Apple Developer 后台 App ID 页面信息（2026-12-16）：

```
Bundle ID
com.efficient-lab.processlens (explicit)
Endpoint Security
Assigned
```

**本地验证（2026-12-16，macOS 27.3 / Xcode 27.3，SIP enabled）**：

| 验证项 | 方法 | 结果 |
|--------|------|------|
| Xcode 自动生成的开发 profile 是否包含 ES entitlement | 最小 macOS App target（bundle id `com.efficient-lab.processlens`，含 `com.apple.developer.endpoint-security.client`），`xcodebuild -allowProvisioningUpdates` 构建 | Xcode 生成 `Mac Team Provisioning Profile: com.efficient-lab.processlens`（UUID `b14bb004`、`9f2b8845`、`20d0d0c1`，多次重建），其 Entitlements 只有 `application-identifier`、`team-identifier`、`keychain-access-groups`，**不含** `com.apple.developer.endpoint-security.client`；构建报错 "Provisioning profile ... doesn't include the Endpoint Security capability" |
| 用该开发 profile 手动签名后能否启动 | 将上述 App 的二进制与 profile 嵌入 `.app`，用 Apple Development 证书 + ES entitlement 手动 codesign；直接 exec | **SIGKILL，exit 137**（与 2026-09-25 无 entitlement 时一致） |
| App ID capability 查询 | App Store Connect API `GET /v1/bundleIds?filter[identifier]=com.efficient-lab.processlens&include=bundleIdCapabilities` | 返回 App ID id `9F3AHV8H99`，`bundleIdCapabilities` 仅显示 `IN_APP_PURCHASE`；尝试 `POST /v1/bundleIdCapabilities` 写 `ENDPOINT_SECURITY` 被拒（API 枚举不支持，无法经公开 API 启用/查询已分配的 managed capability） |
| 账号证书与 profile 现状 | App Store Connect API `GET /v1/certificates` / `GET /v1/profiles`；本机 `security find-identity -v -p codesigning` | 账号仅有 `DEVELOPMENT`（Apple Development）与 `DISTRIBUTION`（Apple Distribution）两张证书，**无 Developer ID Application 证书**；本机/API 无 Developer ID provisioning profile；本机 `xcode-select` 等环境正常 |

**结论**：

- App ID（Bundle ID）确定为 `com.efficient-lab.processlens`（explicit），Apple 后台状态为 `Assigned`。
- **授权尚未在本地签名链路生效**：Xcode 自动生成的开发 profile 不包含 ES entitlement，带 entitlement 签名产物在 SIP 开启环境仍被 SIGKILL。Go/No-Go 门禁（G0）不能视为已验证通过。
- 推测原因（待门户侧确认）：Apple 后台 `Assigned` 是 entitlement 获批/分配状态，还需在 App ID 配置中启用该 capability（Certificates, Identifiers & Profiles → Identifiers → 该 App ID → Edit → Additional Capabilities 中确认 Endpoint Security 已启用；或在 Xcode 15+ Signing & Capabilities 的 Capability 页启用，Xcode 会自动重建 profile）；此外正式分发需要 Developer ID Application 证书 + Developer ID provisioning profile（当前账号无该证书）。
- 前文"待 entitlement 获批后实测"的项目仍未执行：ES 事件语义（TR-01/02）、macOS 文件事件 bytes 可得性（FR-3.2）、ES 进程级 mute 效果（NFR-1.2）、无 FDA 事件盲区（TR-09）、最低 macOS 版本（NFR-5.2）。

**下一步验证**：

1. 门户 App ID 配置启用 Endpoint Security capability 并保存（必要时重新生成 profile）。
2. 创建 Developer ID Application 证书，生成包含 ES entitlement 的 Developer ID provisioning profile；用 `security cms -D -i <profile>` 确认 Entitlements 含 `com.apple.developer.endpoint-security.client = true`（也可先用开发 profile 重新验证）。
3. 用该 profile 签名 ES 探测 App，在 SIP 开启环境确认 exec 不再被 SIGKILL、`es_new_client` 返回成功、可收到事件。
4. 在此基础上执行 G1 macOS PoC 及上列待实测项。

---

## 启用 capability 后复测（2026-12-16）

用户在 Apple Developer 门户 `Identifiers → App ID com.efficient-lab.processlens → Edit → Additional Capabilities` 启用并保存 Endpoint Security 后，按上节步骤复测：

| 验证项 | 方法 | 结果 |
|--------|------|------|
| 开发 provisioning profile 是否包含 ES entitlement | `xcodebuild -allowProvisioningUpdates` 重建最小 macOS App | 新生成 `Mac Team Provisioning Profile: com.efficient-lab.processlens`（UUID `37cee772-35d6-4b95-8bfe-ed02562acd07`，CreationDate 2026-12-16 04:31:49 UTC），Entitlements 包含 `com.apple.developer.endpoint-security.client = true`、`application-identifier = RHTT62U954.com.efficient-lab.processlens`、`team-identifier = RHTT62U954`、`keychain-access-groups` |
| 签名产物 | 构建产物 `ESProbe.app`，`codesign -d --entitlements -` | 含 `com.apple.developer.endpoint-security.client = true`、`com.apple.application-identifier`、`com.apple.security.get-task-allow = true`；`codesign -vvv --strict` 通过；内嵌 profile 含 ES entitlement |
| SIP 开启环境 exec | 直接执行 `ESProbe.app/Contents/MacOS/ESProbe` | **正常启动并执行**，输出 `ES_NEW_CLIENT_RESULT=5`（`ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`，非 root 运行），**不再 SIGKILL** |
| `es_new_client` 成功路径 | 非 root 直接运行 | 未完成：返回 5（非 root）；`sudo` 需要密码，尚未以 root 运行；Full Disk Access 授权与事件投递未验证 |
| 对照组 | 同一二进制去掉 ES entitlement 重新签名后运行 | 仍可启动，同样返回 5（`ERR_NOT_PRIVILEGED` 在非 root 时先于其他检查返回）；因此 5 本身不能区分 entitlement，但"带 ES entitlement 且 SIP 开启时 exec 不再被 SIGKILL"证明 profile 中 ES entitlement 已在 exec 级生效 |
| Developer ID 分发路径 | 账号证书/API 检查 | 账号仍无 Developer ID Application 证书，无 Developer ID provisioning profile；未验证 Developer ID 签名与公证 |

**结论更新**：

- 门户启用 capability 后，ES entitlement 已在开发签名路径生效（SIP 开启下带 entitlement 的签名 App 正常启动），上节"授权未在本地生效"的判断已被本次复测修正。
- 仍待完成：以 root（+ Full Disk Access）运行确认 `es_new_client` 返回 `ES_NEW_CLIENT_RESULT_SUCCESS` 并能收到事件；创建 Developer ID Application 证书并生成含 ES entitlement 的 Developer ID provisioning profile，验证正式分发签名路径；随后执行 G1 macOS PoC 及待实测项。

---

## 门户下载的 `processlens.provisionprofile` 分析（2026-12-16）

用户添加到仓库根目录的 `processlens.provisionprofile` 解码结果：

| 字段 | 值 |
|------|-----|
| Name / UUID | `processlens` / `622eb345-1aaf-4524-91b6-a14a3e679dbe` |
| CreationDate / ExpirationDate | 2026-12-16 04:37:19 UTC / 2027-02-22 15:07:24 UTC（TTL 68 天） |
| IsXcodeManaged | false |
| DER 内 `ProfileDistributionType` | **`STORE`** |
| DeveloperCertificates | `Apple Distribution: jeff gao (RHTT62U954)`（账号现有 Distribution 证书，非 Developer ID Application） |
| Entitlements | `com.apple.application-identifier = RHTT62U954.com.efficient-lab.processlens`、`com.apple.developer.team-identifier = RHTT62U954`、`keychain-access-groups = [RHTT62U954.*]`；**无 `com.apple.developer.endpoint-security.client`** |

**本地验证**：将上述 profile 嵌入最小探测 App（bundle id `com.efficient-lab.processlens`），用 `Apple Distribution` 证书 + ES entitlement 手动 codesign（`codesign -vvv --strict` 通过），SIP 开启环境直接 exec → **SIGKILL，exit 137**。

**结论**：这是 **Mac App Store（STORE）** 分发型 profile，不是 ES 所需的 Developer ID 分发型 profile；ES entitlement 仅支持 Developer ID 分发，Mac App Store 不支持，因此该 profile 的 Entitlements 不会包含 ES，本地运行仍被内核 exec 级终止。

**要获得可用的 Developer ID profile**：

1. 先创建 **Developer ID Application** 证书（账号当前只有 Apple Development 与 Apple Distribution 两张证书；可在门户 Certificates → + → Developer ID Application 创建，或经 App Store Connect API `POST /v1/certificates` `certificateType=DEVELOPER_ID_APPLICATION` 创建）。
2. 门户 Profiles → + → Distribution → **Developer ID**（ASC API profileType 为 `MAC_APP_DIRECT`）选择 App ID `com.efficient-lab.processlens` 和 Developer ID Application 证书；生成后解码确认 Entitlements 含 `com.apple.developer.endpoint-security.client = true`。
3. 用 Developer ID Application 身份签名并验证 SIP 开启环境 exec；本地 PoC 阶段可直接用已验证生效的 Mac Team 开发 profile（UUID `37cee772`）继续，不必等待 Developer ID profile。

---

## Developer ID 分发签名验证（2026-12-16）

用户在门户创建 `Developer ID Application: jeff gao (RHTT62U954)` 证书（已安装到登录钥匙串，`security find-identity -v -p codesigning` 可见，有效期至 2028-01-15）并生成新 profile `processlens (1).provisionprofile`：

| 检查项 | 结果 |
|--------|------|
| Profile Name / UUID | `processlens` / `c89bc53f-a307-42f9-9ca6-ca780e73ce28` |
| CreationDate / ExpirationDate | 2026-12-16 04:57:07 UTC / 2044-12-11 04:57:07 UTC（TTL 6570 天） |
| IsXcodeManaged / ProvisionsAllDevices | false / true |
| DER 内 `ProfileDistributionType` | **`DIRECT`**（Developer ID 直接分发） |
| DeveloperCertificates | `Developer ID Application: jeff gao (RHTT62U954)`（签发者 Developer ID CA / G2） |
| Entitlements | `com.apple.application-identifier = RHTT62U954.com.efficient-lab.processlens`、**`com.apple.developer.endpoint-security.client = true`**、`com.apple.developer.team-identifier = RHTT62U954`、`keychain-access-groups` |
| 本地签名 | 最小探测 App 嵌入该 profile，用 Developer ID Application 证书 + ES entitlement + hardened runtime（`--options runtime --timestamp=none`）签名；`codesign -dvvv` 显示 `flags=0x10000(runtime)`、Authority 为 Developer ID Application；`codesign -vvv --strict` 通过 |
| SIP 开启环境 exec | 直接执行正常启动并输出 `ES_NEW_CLIENT_RESULT=5`（`ERR_NOT_PRIVILEGED`，非 root），**不再 SIGKILL** |
| Gatekeeper 状态 | `spctl -a -vv` 返回 `rejected`，`source=Unnotarized Developer ID`（尚未公证，符合预期；正式分发需 notarytool 公证并 staple） |

**结论**：Developer ID 分发型 profile 已正确携带 ES entitlement，Developer ID + hardened runtime 签名产物在 SIP 开启环境 exec 级验证通过。剩余待验证：root + Full Disk Access 下 `es_new_client` 返回成功与事件投递、公证流程、G1 macOS PoC 及待实测项。

---

## root + Full Disk Access 运行验证与事件语义初测（2026-12-16）

**权限矩阵（同一 Developer ID 签名探测 App，SIP enabled）**：

| 运行条件 | `es_new_client` 结果 |
|----------|----------------------|
| 非 root（有 entitlement + 有效 profile） | `5` = `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED` |
| root，未授予 Full Disk Access | `4` = `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`（TCC） |
| root + Full Disk Access（System Settings → 隐私与安全性 → 完全磁盘访问权限 添加探测 App） | **`0` = `ES_NEW_CLIENT_RESULT_SUCCESS`**，`es_subscribe` 返回 `0` |

**事件采集初测（root + FDA，订阅 EXEC / OPEN / WRITE / CREATE / UNLINK / CLOSE）**：

对 `/private/tmp/esprobe_target.txt` 执行 `echo hello > file; cat file; rm file`，采集到（进程归属 `pid` + `exec` 路径）：

```
CLOSE  /bin/zsh  path=/private/tmp/esprobe_target.txt modified=false
WRITE  /bin/zsh  path=/private/tmp/esprobe_target.txt
CLOSE  /bin/zsh  path=/private/tmp/esprobe_target.txt modified=true
OPEN   /bin/cat  path=/private/tmp/esprobe_target.txt
CLOSE  /bin/cat  path=/private/tmp/esprobe_target.txt modified=false
UNLINK /bin/rm   path=/private/tmp/esprobe_target.txt
```

- **bytes 可得性**：SDK `ESMessage.h` 中 `es_event_write_t` 仅包含 `es_file_t *target` + reserved，无字节数/长度字段；`es_event_close_t` 提供 `bool modified`。实测 WRITE 事件可拿到 path 与进程归属，拿不到本次写入字节数——与 PRD FR-3.2 的 Windows/macOS 不对称判断一致。
- **事件量级**：3 秒窗口共 `976` 条事件，按类型计数 `9(EXEC):5, 10(OPEN):292, 12(CLOSE):415, 13(CREATE):8, 32(UNLINK):3, 33(WRITE):253`；另一 5 秒窗口曾达 `41557` 条（系统活动波动大，存在 BiomeAgent 等高频进程噪声），说明必须做进程级/路径级过滤或 mute（NFR-1.2 的实测价值项）。
- **TCC 授权记录**：Full Disk Access 授权绑定 App 的指定要求（bundle id `com.efficient-lab.processlens` + Developer ID 身份）；替换探测二进制并重签后授权仍生效。正式产品需要引导用户把 `ProcessLens.app`（或其 System Extension 容器 App）加入 Full Disk Access。

**结论更新**：

- ES 权限链路已全链路打通：entitlement（开发/Developer ID profile）→ SIP 开启 exec → root → Full Disk Access → `es_new_client` 成功 → 事件投递成功。
- 待继续：进程级 mute/过滤效果与开销（NFR-1.2）、事件语义细化（CREATE/RENAME/EXEC target 解析）、公证流程、最低 macOS 版本（NFR-5.2）、G1 macOS PoC。

---

## ES 事件语义与降噪实测（2026-12-16）

### 1. 事件语义（root + FDA，SIP enabled）

对 `/private/tmp/esprobe_target_*` 执行写入、改名、chmod、复制、读取、删除，订阅 EXEC/OPEN/WRITE/CREATE/RENAME/UNLINK/CLOSE，采集到：

```
CREATE pid=55383 exec=/bin/zsh path=/private/tmp/esprobe_target_a.txt destType=0
CLOSE  pid=55383 exec=/bin/zsh path=/private/tmp/esprobe_target_a.txt modified=false
WRITE  pid=55383 exec=/bin/zsh path=/private/tmp/esprobe_target_a.txt
CLOSE  pid=55383 exec=/bin/zsh path=/private/tmp/esprobe_target_a.txt modified=true
RENAME pid=55453 exec=/bin/mv  src=/private/tmp/esprobe_target_a.txt dst=/private/tmp/esprobe_target_b.txt
OPEN   pid=55455 exec=/bin/cp  path=/private/tmp/esprobe_target_b.txt
CREATE pid=55455 exec=/bin/cp  path=/private/tmp/esprobe_target_c.txt destType=0
WRITE  pid=55455 exec=/bin/cp  path=/private/tmp/esprobe_target_c.txt
CLOSE  pid=55455 exec=/bin/cp  path=/private/tmp/esprobe_target_c.txt modified=true
CLOSE  pid=55455 exec=/bin/cp  path=/private/tmp/esprobe_target_b.txt modified=false
OPEN   pid=55456 exec=/bin/cat path=/private/tmp/esprobe_target_b.txt
CLOSE  pid=55456 exec=/bin/cat path=/private/tmp/esprobe_target_b.txt modified=false
UNLINK pid=55383 exec=/bin/rm  path=/private/tmp/esprobe_target_b.txt
UNLINK pid=55383 exec=/bin/rm  path=/private/tmp/esprobe_target_c.txt
```

要点：

- NOTIFY_CREATE 在本机事件中 `destination_type = ES_DESTINATION_TYPE_EXISTING_FILE (0)`，可直接取 `destination.existing_file.path`；新建路径分支（`NEW_PATH`）时路径由 `dir.path + "/" + filename` 拼接（代码已兼容两种分支）。
- RENAME 提供 `source.path` 与 `destination`（同样区分 `existing_file` / `new_path`），可拿到完整 src/dst 路径。
- WRITE 无大小字段；CLOSE 带 `modified` 标志，可辅助判断“确实改写过”。
- 进程身份字段（`es_process_t`）：`audit_token`（用 `(pid, pidversion)` 标识一次进程执行，exec 会递增 pidversion）、`parent_audit_token`、`responsible_audit_token`、`ppid`/`original_ppid`、`start_time`、`executable.path`、`signing_id`、`team_id`、`cdhash`；可用于还原目标 App 的进程树与子进程归属。

### 2. 事件噪声分布

无 mute 的 3 秒窗口共 1070 条事件（OPEN 277 / CLOSE 365 / CREATE 29 / UNLINK 11 / WRITE 388），来源 Top 8：

```
269 /Users/gaoyingqi/.grok/bin/grok-1.0.112
149 .../Metadata.framework/.../corespotlightd
144 /usr/libexec/duetexpertd
 64 .../BiomeStreams.framework/Support/BiomeAgent
 53 .../Metadata.framework/.../mds_stores
 52 /usr/libexec/nehelper
 47 /Applications/Cursor.app/Contents/MacOS/Cursor
 46 .../Google Chrome Helper (Aperitif)
```

另一窗口出现 `git`/`Cursor Helper`/`node`/`rg` 等短时高频噪声（3 秒 7537 条），说明空闲也有千级/秒、活跃时可达数万条窗口，必须过滤。

### 3. mute 降噪对比（受控实验）

用辅助进程 `/private/tmp/esprobe_helper` 循环创建+写入+关闭 200 个文件（每个文件约 3 条事件），统计目标路径前缀 `/private/tmp/esprobe_tf_` 的投递事件数：

| 阶段 | 操作 | 投递事件数 |
|------|------|-----------|
| A 基线 | 无 mute | `600` |
| B 路径 mute | `es_mute_path(client, "/private/tmp/esprobe_helper", ES_MUTE_PATH_TYPE_LITERAL)` 返回 `0` | **`0`**（全部抑制） |
| C 进程 mute | `es_unmute_all_paths` 返回 `0`；收到 helper 首条事件后调用 `es_mute_process(client, &audit_token)` 返回 `0` | **`2`**（首条 + 已排队事件，后续约 598 条被抑制） |

工程注意：

- 路径 mute 在 **符号链接解析后** 匹配（`/tmp` 需写成 `/private/tmp`）；`ES_MUTE_PATH_TYPE_PREFIX/LITERAL` 匹配“发起程序路径”，`TARGET_PREFIX/TARGET_LITERAL`（macOS 13+）匹配“事件目标路径”，且仅部分事件支持 target 路径 mute（OPEN/EXEC/MMAP/RENAME/UNLINK/SIGNAL 等）。
- `es_mute_process` 的 audit token 必须指向当前存活进程，进程退出后自动解除；对新启动的同名进程不持续生效，适合动态抑制，不适合长期规则；已知系统噪声更适合路径规则。
- 事件投递是全局的（`es_subscribe` 无 per-process 过滤）；`es_new_descendants_client` 仅监控调用者自己的后代进程，不适用于监控任意目标 App。产品侧需要全局订阅 + 用户态按目标进程树过滤，并配合噪声路径/进程 mute 降低唤醒开销。
- 进程规则在 macOS 13+ 也支持 mute inversion（`es_invert_muting`）实现“只放行白名单进程”，但需要为每个目标进程/子进程建立规则，且首次获取任意进程 audit token 需额外手段，需在原型阶段再评估。

**结论更新**：事件语义、进程归属字段采集与 mute 降噪均已完成本机实测；下一阶段可在 prototype 中验证目标 App 进程树关联准确率、过滤后的 CPU/内存开销，以及公证与最低 macOS 版本。

---

## 进程归属场景实测与边界（2026-12-16）

用 root + FDA 的 ES 探测程序采集三类启动场景（EXEC 事件 + 文件事件进程字段）：

| 场景 | 关键实测字段 | 结论 |
|------|--------------|------|
| 直接链 `zsh → /bin/sh -c → /usr/bin/touch file` | touch 文件事件的进程 `pid=59792 pidv=98936 exec=/usr/bin/touch`；`ppid=59720`、`parentTokenPid=59720`、`origPpid=59720`（触发脚本 zsh）；EXEC 事件 `target.parent_audit_token` 指向父进程 | 直接 fork/exec 的父子链完整；`(pid, pidversion)` 可精确标识每次 exec，事件进程与 EXEC 目标可关联 |
| 双 fork 孤儿 `(sleep 0.5; echo > file) &` | 写文件的 bash 进程 `pid=59795 pidv=98942`：`ppid=1`、`parentTokenPid=1`、**`origPpid=59794`**、`respPid=1201` | 中间 shell 退出后实时父链断到 launchd；仅 `original_ppid` 保留原始父 pid（无 pidversion）。只有监控在进程创建前运行、用 EXEC 事件缓存过 lineage 才能继续追溯；监控启动晚于 reparent 或父进程已退出时无法可靠追溯 |
| LaunchServices 启动 `open -n LaunchHelper.app` | LaunchHelper 进程 `pid=59799 pidv=98951`：`ppid=1`、`origPpid=1`、`parentTokenPid=1`、`respPid=59799`、`coalition resource=3402 jetsam=3403/1`；调用者 `open`（pid=59798）不出现在任何关联字段；LaunchHelper 文件事件由其自身提交 | **进程树/责任进程都无法把 LaunchServices 启动的 App 归因给调用者**；只能按目标 App 的 bundle id / 代码签名 / 路径识别目标本体。coalition 与触发脚本（resource 1347）不同 |
| coalition（资源/jetsam） | 同一次 shell 派生链共享 `resource=1347`；通过 xpcproxy/LaunchServices 启动的 App 得到新的 `jetsam=3403/1`（leader 角色） | jetsam coalition 按头文件说明将 leader App 与其 XPC services/extensions 分在一组，可用于关联已 reparent 的 App 辅助进程；字段要求 `message.version >= 12`，需在真实 App + XPC/System Extension 原型中复核 |

**外部委托的可见性边界（用户关切点）**：

- A 唤起 B、B 再调 C 的直接子进程链可见；但若 B 通过**已运行的系统守护进程/XPC 服务、AppleEvents、`open`/URL scheme 唤起另一个独立 App** 做文件操作，实际写文件的是那个外部进程，其进程树与 coalition 都属于它自己，ES 消息里没有 IPC 因果链，**无法归因给 B**。
- `responsible_audit_token` 在本机测试中指向环境祖先（pid 1201）或进程自身（LaunchHelper），不能作为通用 IPC 归因依据。
- 所以产品不能承诺“目标 App 发起的所有副作用都归因到目标 App”，应明确边界为：**目标 App 自身及其进程树/coalition 成员的直接系统行为**；外部服务/其他 App 代做的操作只能显示为外部进程行为，或通过额外数据源（LaunchServices/AppleEvents 日志、统一日志）补充，且需评估权限与误报。

**工程建议**：

1. 目标识别以 **bundle id / signing id / team id / 可执行路径 / coalition** 为准，进程树只作为辅助归属手段。
2. 监控需尽早启动（先于目标 App 启动），并用 EXEC 事件维护 `(pid, pidversion) → lineage` 缓存；reparent 时用 `original_ppid` 回退匹配，匹配不到则标记 `unattributed`，不做猜测性归因。
3. 明确展示边界：目标进程树/extension 直接行为归因到目标 App；外部进程行为默认不归因，按需单独展开。

---

## CPU / 内存开销初测（2026-12-16）

最小 ES 客户端（6 类 notify 事件，回调只做计数与路径统计）连续运行两个 5 秒窗口：

| 阶段 | 事件数 | 进程累计 CPU（user+sys） | max RSS |
|------|--------|--------------------------|---------|
| 无 mute 基线（5s） | 9314 | `0.014s`（约 0.28% 单核） | 4.73 MiB |
| mute 前 5 个高频来源路径后（5s） | 1947（-79%） | `0.003s` | 4.87 MiB |

说明：事件量随系统活动波动很大；空载回调开销很低，主要成本会在真实产品的解析、状态维护、落盘与 UI 侧。需要在 prototype 中加入真实过滤/归因逻辑后再测。

---

## 公证流程验证（2026-12-16）

最小 Developer ID + hardened runtime + ES entitlement 探测 App 完整走通公证：

1. `codesign --options runtime --timestamp`（安全时间戳，显示 `Timestamp=Dec 16, 2026 at 14:46:08`）
2. `ditto -c -k --keepParent ESProbe.app esprobe_notarize.zip`
3. `xcrun notarytool submit ... --wait` → `status: Accepted`（submission id `7f09a02e-6ee1-441a-8487-03ca4105134f`）
4. `xcrun stapler staple` / `validate` 成功
5. `spctl -a -vv` → `accepted, source=Notarized Developer ID`；`codesign --verify --deep --strict` 通过；非 root 启动仍返回 `ERR_NOT_PRIVILEGED`（exec 正常）

正式产品发布时按同样流程对最终 `.app`/DMG/PKG 公证并 staple 即可。

---

## 最低 macOS 版本分析

本机仅能实测 macOS 27.3；从 SDK 头文件可用性标注看：

- ES API 基础（`es_new_client`、事件订阅）自 macOS 10.15 可用
- `es_mute_process_events` 自 macOS 12.0；`ES_MUTE_PATH_TYPE_TARGET_PREFIX/LITERAL`、`es_invert_muting` 自 macOS 13.0
- `es_new_descendants_client` 等一批新能力标注为 macOS 27.0，不能用于低版本
- `es_process_t.coalition` 标注 `message version >= 12`，本地头文件未给出到 OS 版本的直接映射，读取前必须检查 `message.version >= 12`

PRD 中“建议 ≥13”在 API 层面成立（核心事件 + 路径/进程 mute 可用）；低版本兼容仍需在 macOS 13 真机/虚拟机上跑一次权限与事件 smoke test，并避免调用 27.0 新 API。

---

## G0 收尾：NE Developer ID 签名链验证（2026-12-16）

**目标**：验证 Network Extension Content Filter System Extension 的 Developer ID 分发配置、嵌套打包、签名与公证链路（原 G0 剩余项）。

### 1. App ID capability 与 App ID

- 宿主 App ID `com.efficient-lab.processlens`（ASC id `9F3AHV8H99`）通过 App Store Connect API `POST /v1/bundleIdCapabilities` 启用 `NETWORK_EXTENSIONS` 与 `SYSTEM_EXTENSION_INSTALL`（均返回 201）。ES 在 API 列表中显示为 `DRIVERKIT_ENDPOINT_SECURITY` / `DRIVERKIT_ENDPOINT_SECURITY_PUB`，此前已存在；`ENDPOINT_SECURITY` 不在 API 可写枚举，仍由门户管理。
- 为 System Extension 注册独立显式 App ID `com.efficient-lab.processlens.content-filter`（ASC id `443VC4S8CH`），启用 `NETWORK_EXTENSIONS`；capabilities 列表为 `IN_APP_PURCHASE`、`NETWORK_EXTENSIONS`。

### 2. Developer ID profiles

证书：`Developer ID Application: jeff gao (RHTT62U954)`（ASC cert id `Q3DT573JBT`，type `DEVELOPER_ID_APPLICATION_G2`）。

| profile 名称 | ASC id | UUID | 绑定 App ID | Entitlements 关键项 |
|--------------|--------|------|-------------|---------------------|
| `processlens-ne-direct` | `CU9M9VGUMQ` | `d65daeb6-f7f6-4825-bcfd-5ef4dffcdc71` | `com.efficient-lab.processlens` | `application-identifier=RHTT62U954.com.efficient-lab.processlens`；`endpoint-security.client=true`；`networking.networkextension` 含 `content-filter-provider-systemextension`（8 个值）；`system-extension.install=true` |
| `processlens-content-filter-direct` | `627CLWYUMK` | `59e8080d-b87e-4848-b0ff-acbbbd0e2acf` | `com.efficient-lab.processlens.content-filter` | `application-identifier=RHTT62U954.com.efficient-lab.processlens.content-filter`；`networking.networkextension` 含 `content-filter-provider-systemextension`（8 个值） |

两个 profile 均为 `MAC_APP_DIRECT`，DER 中 `ProfileDistributionType = DIRECT`、`ProvisionsAllDevices = true`、有效期至 2044-12-11。

注意：此前的 `processlens (1).provisionprofile`（UUID `c89bc53f-a307-42f9-9ca6-ca780e73ce28`）不含 Network Extension 与 `system-extension.install` entitlement；NE / System Extension 构建需使用上表新 profile（可在 Apple Developer 门户 / ASC 下载）。

### 3. 最小探针打包与手动签名

- 宿主 App：`ProcessLensG0Probe.app`，bundle id `com.efficient-lab.processlens`；嵌入 `processlens-ne-direct`。
- 嵌套 System Extension：`Contents/Library/SystemExtensions/ProcessLensContentFilter.systemextension`，bundle id `com.efficient-lab.processlens.content-filter`，`CFBundlePackageType=SYSX`；`Info.plist` 中 `NetworkExtension.NEProviderClasses` 将 `com.apple.networkextension.filter-data` 映射到 `ProcessLensContentFilter.FilterDataProvider`，`NEMachServiceName` 为 `RHTT62U954.com.efficient-lab.processlens.content-filter`；可执行文件链接 `NetworkExtension.framework`，provider 类为 `NEFilterDataProvider` 子类；嵌入 `processlens-content-filter-direct`。
- 宿主 entitlements：`com.apple.application-identifier`、`com.apple.developer.team-identifier`、`com.apple.developer.system-extension.install=true`、`com.apple.developer.endpoint-security.client=true`。
- 扩展 entitlements：`com.apple.application-identifier`、`com.apple.developer.team-identifier`、`com.apple.developer.networking.networkextension=["content-filter-provider-systemextension"]`、`com.apple.security.app-sandbox=true`。
- 签名顺序：先用 Developer ID Application + `--entitlements ext.entitlements --options runtime --timestamp` 签嵌套扩展，再用 `--entitlements host.entitlements --options runtime --timestamp` 签宿主 App。
- `codesign --verify --deep --strict --verbose=2` 返回 `valid on disk` / `satisfies its Designated Requirement`；宿主与扩展 Authority 链均为 `Developer ID Application: jeff gao (RHTT62U954)` → `Developer ID Certification Authority` → `Apple Root CA`，`flags=0x10000(runtime)`，`TeamIdentifier=RHTT62U954`，带安全时间戳。
- `codesign -d --entitlements :-` 导出结果与嵌入 profile 的 Entitlements 匹配；宿主可执行文件在 SIP enabled 环境正常启动并输出；公证前 `spctl` 为 `rejected (Unnotarized Developer ID)`（符合预期）。

### 4. 公证与 Gatekeeper

- `ditto -c -k --keepParent` 打包 → `xcrun notarytool submit --wait` → `status: Accepted`（submission id `7e99a038-741f-4f9a-bb76-ce977da1a1d6`）。
- `xcrun stapler staple` / `validate` 成功；`spctl -a -vv --type execute` → `accepted, source=Notarized Developer ID`；staple 后 `codesign --verify --deep --strict` 仍通过；宿主可执行文件正常运行。

### 5. 结论与边界

- **NE Developer ID 签名链已打通**：App ID capabilities → 宿主/扩展 Developer ID profile → `-systemextension` 后缀 entitlement → 嵌套 System Extension 打包 → 手动签名 → 公证与 staple，全链路通过。G0 Gate 的 ES 与 NE 两部分均闭环。
- 边界：该探针未实际请求安装/激活 System Extension，也未运行 Content Filter 或 PacketProvider，未配置 App Group；实际激活需用户批准（可能需重启）并由真实 App + System Extension 原型验证，归入 G1。
- 探针与临时文件已清理；复现步骤见上，profile 可在 Apple Developer 门户 / ASC 按名称下载。

---

## 当前 Gate 状态汇总（截至 2026-12-16）

- **G0 已闭环**：ES entitlement 后台 `Assigned` + 门户启用；开发 profile 与 Developer ID `DIRECT` profile 均含 ES；SIP 开启 exec 正常；root + Full Disk Access 下 `es_new_client` 返回 `0` 并收到事件；ES 签名与公证（`notarytool` Accepted + `stapler` + `spctl` accepted）已验证。NE Developer ID 签名链（capabilities、宿主/扩展 profile、`-systemextension` entitlement、手动签名、公证与 Gatekeeper）已于 2026-12-16 验证。
- **G1 已验证**：事件语义（TR-01/02、FR-3.2）、mute 降噪（NFR-1.2）、TR-09（root 无 FDA 返回 `ERR_NOT_PERMITTED`，FDA 为采集硬依赖）、进程归属边界、最小客户端开销、公证流程。
- **G1 剩余专项**：真实 App + System Extension 原型（含系统扩展实际激活/运行）归属准确率与过滤后 CPU/内存开销；macOS 13 兼容 smoke test；PacketProvider 包级流量吞吐成本；Windows 的 FileObject→path 映射准确率与用户态过滤性能成本（Windows 采集面 11 项已于 2026-09-27 实测通过；2026-12-16 G1 实机验证已回填：映射 precision/recall=1.0、mismatch=0，release 60s 压测 153k raw 事件/秒、CPU 约 8.71% 单核、峰值 RSS 123.8 MiB、`etw_events_lost=0`，见 `08-windows-采集路径实测.md`；交接文档见 `docs/handoff/Windows-平台交接.md`）。
- **阶段判断**：G0 完成，具备进入 G1 PoC 的条件；G2 Core 待 G1 专项验证闭环后再进入。
