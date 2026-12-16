# ProcessLens Windows 平台验证交接文档

| 项目 | 内容 |
|------|------|
| 阶段 | G0 收尾 / G1 启动前交接 |
| 日期 | 2026-12-16（实测日期 2026-09-27） |
| 目标读者 | 接手 Windows 采集实现的开发者 |
| 实测环境 | Windows 11（10.0.26200）、Windows SDK 10.0.26100.0、WPT/xperf、Rust 1.95.0、Node 24、WebView2；采集命令经 UAC 提权执行 |
| 权威实测记录 | `docs/analysis/08-windows-采集路径实测.md` |

---

## 1. 交接摘要

Windows 侧采集路径已有 11 项实测记录，结论是**通道与字段可行，无硬阻塞**：

- 文件事件走 ETW `Microsoft-Windows-Kernel-File`，可覆盖 Create / Read / Write / Delete / Rename / Close，事件携带 `Execution.ProcessID` 归属，但 Read/Write 族只有 FileObject 指针与 `IOSize`，必须实现 **FileObject→path 映射管线**。
- 网络连接元数据与流量走 ETW `Microsoft-Windows-Kernel-Network`，每事件携带 `PID + 端点四元组 + size + connid + 连接生命周期`，无需内核驱动即可覆盖 FR-4.1/4.2 的端点、PID 归属与 bytes。
- WFP 用户态订阅拿不到成功建连事件（`ALE_AUTH_*` 只在内核 callout 产生），WFP `appId`/`userId` 仅作 App 级归属辅助。
- DNS hostname 关联依赖 `Microsoft-Windows-DNS-Client` Operational 通道（默认关闭、启用需管理员）+ `Get-DnsClientCache` 兜底；免管理员基线能力包括 `Get-NetTCPConnection` 与 `Get-AuthenticodeSignature`。
- 采集服务需管理员权限（非管理员启动 ETW 会话被系统拒绝），系统级采集在特权服务内完成，GUI 通过认证 IPC 获取过滤后的数据。

进入 G1 前已完成的部分是采集可行性；当时**尚未量化**的两项是 FileObject→path 映射准确率与 4.6 万条/2 秒事件量下的用户态过滤性能成本。**2026-12-16 G1 实机验证已回填**：映射准确率 100%（precision/recall=1.0，mismatch=0）与过滤性能（release 60s 压测，153k raw 事件/秒，CPU 约 8.71% 单核，峰值 RSS 123.8 MiB），详见 `docs/analysis/08-windows-采集路径实测.md` 的 G1 补充记录。

## 2. 已验证能力清单

实测记录见 `docs/analysis/08-windows-采集路径实测.md` 第 12–24 行，共 11 项：

| # | 验证项 | 结论 |
|---|--------|------|
| 1 | ETW Kernel-File 通道 | 提权后可用；2 秒窗口 46,180 条全系统事件，`EventsLost=0`；非管理员启动被拒 |
| 2 | FileIo 路径字段 | Create/Name/Rename 族带 `\Device\HarddiskVolumeN\...` 全路径；Read/Write 族仅 FileObject/FileKey 指针 + `IOSize`/`ByteOffset` |
| 3 | FileIo 进程归属 | `Execution.ProcessID` 携带发起进程 PID |
| 4 | FileIo 操作覆盖 | Create / Read / Write / Delete(SetInfo/Cleanup) / Rename / Close 全覆盖 |
| 5 | WFP net events | 含端点四元组 + `appId` + `userId`；无 PID、无 bytes；导出样本均为 DROP/CAPABILITY 类 |
| 6 | WFP 用户态订阅面 | `FwpmNetEventSubscribe*` 拿不到成功建连事件（`ALE_AUTH_*` 仅内核 callout） |
| 7 | ETW Kernel-Network | 每事件含 PID + 端点四元组 + size + connid + Connect/Accept/Disconnect/Reconnect 生命周期 |
| 8 | 既有连接基线快照 | `Get-NetTCPConnection`（等价 `GetExtendedTcpTable`）返回 Established + OwningProcess PID，免管理员 |
| 9 | hostname 关联 | `Get-DnsClientCache` 免管理员；`Microsoft-Windows-DNS-Client/Operational` 默认关闭、启用需管理员 |
| 10 | App Identity 信号 | `Get-AuthenticodeSignature` 可区分 signed/unsigned；支持签名→路径+哈希的分层 fallback |
| 11 | Rust 工具链 | `ferrisetw`/`ferrisetw2`、`windows` crate 可用；Tauri + Rust 构建链无阻塞 |

补充：免管理员的基线能力（`Get-NetTCPConnection`、`Get-DnsClientCache`、`Get-AuthenticodeSignature`）均可用，可支持 Session Start 基线快照（FR-2.6 / GAP-02）。

## 3. 架构口径（已按实测修正）

| 能力 | 主路径 | 辅助 / 限制 |
|------|--------|-------------|
| 文件事件 | ETW `Microsoft-Windows-Kernel-File` | Create/Name/Rename 直接带内核路径；Read/Write 需 FileObject→path 映射管线；全系统流无 PID 内核过滤，用户态过滤 |
| 网络端点与 bytes | ETW `Microsoft-Windows-Kernel-Network` | 单一数据源提供 PID、端点、bytes、连接生命周期；无需内核驱动 |
| App 级身份校验 | WFP net events 的 `appId` | `appId` 是设备路径；net events 无 PID/bytes，不用于成功建连采集 |
| hostname | `Microsoft-Windows-DNS-Client` Operational + DNS 缓存 | Operational 通道默认关闭，启用需管理员；直连 IP 场景无 hostname，报告诚实展示 |
| 权限模型 | 特权 Windows service 内采集 | 非管理员无法启动 ETW 会话；GUI 与采集层通过认证 IPC 隔离；不内置内核驱动 |
| 基线快照 | `GetExtendedTcpTable` / `Get-DnsClientCache` / `Get-AuthenticodeSignature` | 免管理员可用 |
| 采集与 UI 技术栈 | Rust + Tauri + Windows SDK | `ferrisetw`/`windows` crate；WebView2 已装 |

## 4. 已知限制与坑

1. **FileObject→path 映射是 Windows 文件侧主体工程**：Read/Write 事件占比最大（实测 23,058 条/2 秒）但不带路径，必须维护 FileObject 指针到路径的映射，并处理丢事件、对象复用、rename 链下的错配；映射失败时按 PRD 风险条款降级为 file object id + 卷路径。
2. **WFP 用户态无法采集成功建连**：不要按旧方案用用户态 WFP ALE 订阅拿连接流；P0 以 ETW Kernel-Network 为主数据源，避免引入内核 callout 驱动与签名/attestation 成本。
3. **全系统事件量**：实测 2 秒约 4.6 万条文件事件，产生可观用户态过滤成本；NFR-1.2 的"内核层尽早过滤"在 Windows 不成立，必须在特权服务内做 PID/路径过滤、批处理与 ring buffer，并记录 `lost_events`。
4. **权限硬依赖**：非管理员 `logman` 启动 ETW 会话被拒绝；需安装特权服务并以管理员权限运行，UAC 提权路径已实测可用。
5. **路径规范化**：内核路径 `\Device\HarddiskVolumeN\` 需转换为盘符；UNC、8.3 短名等规则待实现时统一放进路径规范化层。
6. **签名与分发**：Windows 代码签名证书（OV/EV）与 SmartScreen 信誉积累是独立分发硬门槛；G0 尚未处理，记入外部依赖。
7. **兼容性**：当前只在 Windows 11 build 26200 + SDK 10.0.26100 实测；建议最低 Windows 10 1809+，需多版本 smoke test 后才能确认。
8. **权限章依赖隐私约束**：全系统事件在用户态过滤，非目标 App 的事件不得持久化、不进日志、不进崩溃转储（NFR-1.2）；特权服务 IPC 必须有认证（安全架构 T-01 Critical）。

## 5. G1 待完成验证（Windows 侧两项）

| 验证项 | 目标 | 建议方法 | 通过标准 / 决策点 |
|--------|------|----------|-------------------|
| FileObject→path 映射准确率 | 量化丢事件、对象复用、rename 链下的错配率 | 构造长时序压力测试：高并发读写 + 重命名 + 删除 + 压力丢事件，对比已知路径真值 | 错配率低于可接受阈值则保留 ETW 方案；不达标则按 PRD 降级展示或评估 minifilter 驱动（成本上升） |
| 用户态过滤性能成本 | 4.6 万事件/2 秒体量下按目标 App 归属过滤的 CPU / 内存预算 | 在特权服务原型中订阅 Kernel-File + Kernel-Network，按目标 PID/bundle 身份过滤并压测 10–30 分钟 | CPU/内存预算满足 NFR-1；确认 ring buffer 容量与 `lost_events` 记录 |

可并行的附加检查：Windows 10 1809+ 多版本 smoke test；DNS-Client Operational 通道开启流程与失败降级；SmartScreen/签名证书采购路径。

## 6. 复现命令与工具

以下命令来自 `docs/analysis/08-windows-采集路径实测.md` 第 79–100 行，需管理员 PowerShell：

```powershell
# 文件事件采集（需管理员）
logman create trace pl_kfile -p "Microsoft-Windows-Kernel-File" 0xFFFFFFFF 5 -o out.etl -ets
# ... 触发文件 IO ...
logman stop pl_kfile -ets
tracerpt out.etl -o out.xml -of XML   # Create/Name/Rename 带 FileName；Read/Write 只有 FileObject+IOSize

# 网络连接元数据（需管理员）
logman create trace pl_knet -p "Microsoft-Windows-Kernel-Network" 0xFFFFFFFF 5 -o net.etl -ets
# 事件携带 PID/saddr/sport/daddr/dport/size/connid + Connect/Accept/Disconnect
logman stop pl_knet -ets

# WFP 事件导出（需管理员，仅作辅助核对）
netsh wfp show netevents file=wfp.xml   # 端点+appId+userId；无 PID/bytes；无成功建连事件

# 免管理员基线能力
Get-NetTCPConnection -State Established   # 既有连接 + OwningProcess PID
Get-DnsClientCache                        # hostname 关联
Get-AuthenticodeSignature <exe>           # App Identity 签名信号
```

## 7. 交接检查清单

- [x] 通读 `docs/analysis/08-windows-采集路径实测.md` 与本文档。
- [x] 在 Windows 11 26200 环境复跑第 6 节命令，确认 ETW Kernel-File / Kernel-Network 通道可用（2026-12-16 G1 冒烟 `demo/pl-lab etw-smoke --duration-sec 5` 管理员实测 `ok=true`，raw 70,041 / kept 155 / filtered 24,419 / ignored 45,467，`parse_errors=0`、`etw_events_lost=0`、`ring_dropped=0`；脚本 `demo/scripts/run_g1_elevated.ps1`）。
- [x] 设计并实现特权服务 + 认证 IPC 骨架，确保非管理员无法直连采集通道（`pl-ipc` 受限 DACL + 对端进程身份认证 + 白名单协议；`pl-service` SCM 服务骨架；`demo/pl-lab ipc-selftest` 通过）。
- [x] 建立 FileObject→path 映射测试用例与错配率统计，完成 G1 映射准确率验证（管线单测通过；管理员实机 `demo/pl-lab map-accuracy` 20s/2 线程：真值 155,580 对 vs 捕获 155,580 对，precision=1.0、recall=1.0、mismatch_rate=0、Rename 源路径 31,116/31,116 正确、unresolved_rate=3.96%、`etw_events_lost=0`，passed=true）。
- [x] 建立过滤开销压测脚本，记录 CPU / RSS / `lost_events`，完成 G1 性能验证（`demo/pl-lab perf` 60s/2 线程 + loopback TCP，release：raw 8,541,953、kept 547,613、ring_dropped=0、`etw_events_lost=0`、CPU 4.859s ≈ 单核 8.71%、峰值 RSS 123.8 MiB）。
- [x] 安排 Windows 10 1809+ 兼容性 smoke test（文档口径见 `docs/plan/G1-Windows采集PoC计划.md`；当前机器仅 Windows 11 26300，多版本 smoke test 记为后续待办）。
- [x] 明确 Windows 签名证书采购与 SmartScreen 信誉积累计划（见 PRD §11 外部依赖：G1 开发构建用同路径/哈希白名单，G4 Beta 前采购 OV/EV 并切换为证书指纹认证主策略，EV 优先缩短 SmartScreen 信誉积累周期）。
- [x] 将 Windows 新验证结论回写 `docs/ProcessLens_需求文档.md` §10 / §11 与本文档、`08` 实测记录。

> 说明：管理员实机验证已于 2026-12-16 执行并回填（release 构建，60s 压测，数据见 `docs/analysis/08-windows-采集路径实测.md` 的 G1 补充记录）。局限：60s 未覆盖 10–30 分钟长时稳定性（归 G2）、3.96% 未解析事件待排查、Windows 10 1809+ 多版本兼容性仍待安排。

## 8. 相关文档

- `docs/analysis/08-windows-采集路径实测.md`：11 项实测明细、命令与回写建议
- `docs/ProcessLens_需求文档.md`：§7.2 Windows 技术约束、§10 G1、§11 风险
- `docs/analysis/02-desktop-app-engineer.md`：TR-04/05/06/07、GAP-02 等工程风险
- `docs/analysis/00-综合分析报告.md`：G1 专项验证项与跨角色共识
