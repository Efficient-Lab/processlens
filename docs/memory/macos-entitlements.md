# macOS 能力审批口径（2026-09-27 核实）

ProcessLens macOS 侧能力分三类：

## 需 Apple 审批（managed entitlement，仅一项）— 开发签名已验证生效

- `com.apple.developer.endpoint-security.client`：经 <https://developer.apple.com/contact/request/system-extension/> 申请（2026-09-25 已提交）；**2026-12-16 后台显示获批**：Apple Developer 后台 App ID `com.efficient-lab.processlens`（explicit）的 Endpoint Security 状态为 `Assigned`。
- 项目 App ID / Bundle ID：`com.efficient-lab.processlens`（explicit）。
- ES 仅支持 Developer ID 分发，Mac App Store 不可用。
- **必须先在门户 App ID 配置启用 capability**：`Identifiers → App ID → Edit → Additional Capabilities` 启用 Endpoint Security 并保存；仅后台显示 `Assigned` 时 Xcode 自动生成的开发 profile 不含 ES entitlement，带 entitlement 签名产物在 SIP 开启环境 exec 仍 SIGKILL（137）。App Store Connect API 的 `bundleIdCapabilities` 不提供 `ENDPOINT_SECURITY`（POST 返回 409）。
- **2026-12-16 启用后复测通过（开发签名路径）**：Xcode 自动重建 `Mac Team Provisioning Profile: com.efficient-lab.processlens`（UUID `37cee772...`）Entitlements 含 `com.apple.developer.endpoint-security.client = true`；签名 App 在 SIP 开启环境正常 exec（不再 SIGKILL），非 root 下 `es_new_client` 返回 5（`ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`）。
- **Developer ID 分发路径已验证（2026-12-16）**：门户创建 `Developer ID Application: jeff gao (RHTT62U954)` 证书（已装登录钥匙串，有效期至 2028-01-15）；profile `processlens` UUID `c89bc53f-a307-42f9-9ca6-ca780e73ce28`，DER `ProfileDistributionType = DIRECT`，证书为 Developer ID Application，Entitlements 含 `com.apple.developer.endpoint-security.client = true`。用该 profile + Developer ID Application + hardened runtime 签名的最小 App 在 SIP 开启环境 exec 正常（不再 SIGKILL），`es_new_client` 返回 5（非 root `ERR_NOT_PRIVILEGED`）。签名时 `spctl` 因未公证返回 `rejected (Unnotarized Developer ID)`；随后公证流程复测通过（见下方公证条目）。
- **root + FDA 已验证（2026-12-16）**：权限矩阵——非 root 返回 5（`ERR_NOT_PRIVILEGED`）；root 无 Full Disk Access 返回 4（`ERR_NOT_PERMITTED`）；root + FDA 返回 **0** 且 `es_subscribe`=0，能收到事件。实测 `echo > /private/tmp/esprobe_target.txt; cat; rm` 捕获到 OPEN/WRITE/CLOSE(modified)/UNLINK，带 pid + 进程 exec 路径归属。`es_event_write_t` 无字节数字段，`es_event_close_t` 有 `modified` bool（与 FR-3.2 判断一致）。3 秒窗口 976 条事件（OPEN 292 / CLOSE 415 / WRITE 253 / CREATE 8 / UNLINK 3 / EXEC 5），另一 5 秒窗口 41557 条，系统噪声波动大，需进程/路径过滤或 mute。
- **事件语义与 mute 实测（2026-12-16）**：详见 `docs/memory/macos-es-events.md`（CREATE/RENAME 路径字段、WRITE 无字节数、CLOSE modified、噪声 Top 来源；`es_mute_path` 600→0，`es_mute_process` 600→2）。
- **公证流程已验证（2026-12-16）**：Developer ID + hardened runtime + 时间戳签名 → zip → `notarytool submit --wait` Accepted（submission `7f09a02e-...`）→ `stapler staple/validate` → `spctl` accepted（Notarized Developer ID）。
- **剩余**：真实 App + System Extension 原型的进程树/coalition 关联准确率、系统扩展实际激活与过滤开销；macOS 13 兼容 smoke test；G1 macOS PoC。
- **NE / System Extension Developer ID 签名链已验证（2026-12-16）**：
  - App ID `com.efficient-lab.processlens`（ASC `9F3AHV8H99`）通过 ASC API 启用 `NETWORK_EXTENSIONS` 与 `SYSTEM_EXTENSION_INSTALL`；ES 在 API 中不可写，门户管理。
  - 新增 System Extension 独立 App ID `com.efficient-lab.processlens.content-filter`（ASC `443VC4S8CH`，capability `NETWORK_EXTENSIONS`）。
  - 新 Developer ID profile（`MAC_APP_DIRECT` / DIRECT，证书 `Developer ID Application: jeff gao (RHTT62U954)`，ASC cert `Q3DT573JBT`）：宿主 `processlens-ne-direct`（UUID `d65daeb6-f7f6-4825-bcfd-5ef4dffcdc71`，含 ES + networkextension 8 值含 `content-filter-provider-systemextension` + `system-extension.install`）；扩展 `processlens-content-filter-direct`（UUID `59e8080d-b87e-4848-b0ff-acbbbd0e2acf`，application-identifier `RHTT62U954.com.efficient-lab.processlens.content-filter`，networkextension 含 `content-filter-provider-systemextension`）。
  - 旧 `processlens (1).provisionprofile` 不含 NE / system-extension.install；NE 构建使用新 profile。
  - 最小宿主 App（`ProcessLensG0Probe.app`）+ 嵌套 `ProcessLensContentFilter.systemextension`（`com.apple.networkextension.filter-data` provider）使用 `-systemextension` 后缀 entitlement、Developer ID + hardened runtime + `--timestamp` 手动签名，`codesign --verify --deep --strict` 通过；公证 submission `7e99a038-741f-4f9a-bb76-ce977da1a1d6` Accepted，stapler + `spctl` accepted（Notarized Developer ID）。宿主在 SIP enabled 下正常启动。
  - 未做：System Extension 实际安装/激活、Content Filter/PacketProvider 运行、App Group 配置、macOS 13 兼容；归 G1。
- **Profile 类型坑（2026-12-16 实测）**：门户误建的 `processlens.provisionprofile`（Name `processlens`，UUID `622eb345`）DER 中 `ProfileDistributionType = STORE`、证书为 Apple Distribution、Entitlements 无 ES；嵌入并用 ES entitlement 签名后 SIP 开启 exec 仍 SIGKILL（137）。ES 仅支持 Developer ID 分发，需用 Developer ID Application 证书 + Developer ID profile（ASC API profileType `MAC_APP_DIRECT`）并确认解码后 Entitlements 含 `com.apple.developer.endpoint-security.client = true`。
- **获批前联调路径（历史记录）**：Apple 明示可临时禁用 SIP 测试；SIP-off 环境下无 entitlement 的 ES client 可运行。SIP 开启时 exec 即被 SIGKILL（2026-09-25 实测）。

## 自助开启（无需审批）

- `com.apple.developer.networking.networkextension`：2016 年起自助。Developer ID 分发必须用 `-systemextension` 后缀值（如 `content-filter-provider-systemextension`），Xcode UI 只写不带后缀的值 → 需手动改 `.entitlements` + 手动签名（自动签名/Organizer 导出不可靠）。
- `com.apple.developer.system-extension.install`：宿主 App 安装系统扩展用，自助。

## 用户授权（非 entitlement）

- Full Disk Access（TCC）、System Extension 激活（系统设置批准）、公证（Developer ID + notarytool）。

## 历史口径更正

早期分析文档（`analysis/00`/`02`/`06`）曾假设 NE content-filter 也需 Apple 审批、"Go/No-Go 双门槛"——已证伪，以本文与 `analysis/07` 追加调查、PRD v1.1 为准。

来源：`docs/analysis/07-macos-entitlement实测.md` 追加调查节（含官方链接与抓取日期）。
