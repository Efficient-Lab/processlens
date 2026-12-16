# ProcessLens G1 Windows 采集 PoC 计划

| 项目 | 内容 |
|------|------|
| 阶段 | G1（Windows 采集 PoC 骨架与两项专项验证） |
| 日期 | 2026-12-16 |
| 状态 | 代码骨架与离线测试完成；管理员实机 ETW/映射准确率/过滤性能验证已执行并回填（release 构建，60s 压测） |
| 上游依据 | `docs/handoff/Windows-平台交接.md`、`docs/analysis/08-windows-采集路径实测.md`、`docs/ProcessLens_需求文档.md` §7.2 / §10 / §11 |
| 实测环境 | Windows 11（10.0.26300）、Rust 1.95.0、Windows SDK 10.0.26100.0；ETW 采集需管理员（UAC 提权） |

---

## 1. 目标

在 Windows 上搭建可运行、可验证的 G1 采集 PoC 骨架，并完成交接文档列出的两项 Windows G1 专项验证：

1. **FileObject→path 映射准确率**：以已知真值的文件操作为基准，量化 Create/Read/Write/Rename/Delete 事件路径映射的精确率、召回率、未解析率与错配率。
2. **用户态过滤性能成本**：在 Kernel-File + Kernel-Network 全系统事件流下按目标 PID 过滤，记录采集进程 CPU、RSS、事件吞吐、ring 丢弃与 ETW `EventsLost`。

同时补齐交接清单中的工程骨架项：

- 特权服务（Windows service）+ 认证命名管道的骨架；
- 基线快照（既有 TCP 连接 / 进程 / DNS 缓存 / 签名身份）；
- 映射准确率与性能压测工具；
- Windows 10 1809+ 兼容性与签名证书/SmartScreen 计划的文档口径。

## 2. 非目标与边界

- 不做 GUI（Tauri 前端）、不做 SQLite 持久化、不做 Summary/Timeline 报告（属于 G2/G3）。
- 不引入内核驱动 / minifilter（Plan B 仅在映射准确率不达标时评估）。
- 不采集文件内容与网络 payload。
- 不在当前单机环境假装完成 Windows 10 1809+ 多版本验证，只记录为待办并给出兼容性注意事项。
- 签名证书采购与 SmartScreen 信誉积累属于分发外部依赖，本轮只明确计划与阶段，不实际采购。

## 3. 代码结构（Rust workspace）

| Crate | 职责 | 关键组件 |
|-------|------|----------|
| `pl-core` | 统一事件模型、过滤、ring、路径规范化 | `FileEvent` / `NetEvent` / `FileOp` / `NetKind` / `Protocol`；`PidFilter`；`EventRing`（含 `drain_up_to`）；`DeviceMap` + `normalize_path`（`\Device\HarddiskVolumeN` → 盘符、`\\?\` / `\\?\UNC\` 剥离、最长前缀优先、大小写不敏感、分隔符合并） |
| `pl-filemap` | FileObject→path 映射管线 | `FileMapPipeline`：Create/CreateNewFile 登记 `FileObject→path`；NameCreate/NameDelete 维护 `FileKey→path`；Read/Write 按 FileObject 优先、FileKey 回退解析；Close 清除 FileObject 映射防指针复用；RenamePath 更新映射并输出旧/新路径；DeletePath / SetDelete 输出 Delete；未命中 `path=None` 并保留 `fallback_object_id`；`MapStats` 统计 lookups/object_hits/key_hits/misses/object_rebindings/renames |
| `pl-etw` | ETW 实时采集器 | `CollectorSession`：`UserTrace` 同时启用 `Microsoft-Windows-Kernel-File` 与 `Microsoft-Windows-Kernel-Network`（按 GUID），回调解析→映射→按目标 PID 过滤→规范化→入 ring；支持 ETL dump、`poll_etw_statistics` 同步 `EventsLost`；`parse_file_event` / `parse_network_event` 字段映射依据实机 ETL 解码 |
| `pl-baseline` | 基线快照（免管理员） | `BaselineSnapshot::capture`（TCP 连接 / 进程 / DNS 缓存）；`GetExtendedTcpTable`；ToolHelp 进程 + `QueryFullProcessImageNameW` + WorkingSet；`Get-DnsClientCache` 等价枚举（`DnsGetCacheDataTable` 动态解析，失败降级为空）与 DNS 解析；WinVerifyTrust 签名 + 签名者/指纹 + SHA-256 fallback |
| `pl-ipc` | 认证 IPC | `protocol`：`Request`/`Response` 白名单枚举 + schema 校验 + `u32 LE 长度 + JSON` 帧（上限 4 MiB）；`auth`：基于 `GetNamedPipeClientProcessId` + 镜像路径/SHA-256/签名指纹/SameAs/Any 的客户端认证；`pipe`：受限 DACL（SYSTEM + 指定用户 SID）+ `PIPE_REJECT_REMOTE_CLIENTS` 命名管道服务端/客户端 |
| `pl-service` | 特权服务骨架 | SCM 安装/卸载/启动/停止/查询；服务入口 `service` 与控制台入口 `run`；管道循环处理 Hello/StartSession/StopSession/FetchEvents/GetStats/SnapshotBaseline；同一时刻仅一个活动采集会话 |
| `demo/pl-lab` | 实验/压测 CLI（不在 `crates/` 正式交付物内） | `baseline`、`identity`、`etw-smoke`、`map-accuracy`、`perf`、`ipc-selftest`、内部 `worker` 负载子进程 |

> 目录约定：正式交付代码在 `crates/`；测试/压测工具与脚本放在 `demo/`（`demo/pl-lab`、`demo/scripts`），`Cargo.toml` workspace 仍包含 `demo/pl-lab` 以便统一 `cargo build --release --workspace`（产物为 `target/release/pl-lab.exe`），但它不是正式模块。

## 4. 安全与权限设计

- **权限隔离**：非管理员无法启动 ETW 会话（实测 `Access is denied`）；`pl-service` 以管理员/服务身份运行采集，`demo/pl-lab ipc-selftest` 与客户端通过命名管道获取过滤后数据。
- **管道 ACL**：`D:P(A;;GA;;;SY)(A;;GA;;;<<userSid>>)` 受保护 DACL，仅 SYSTEM 与指定用户 SID 可连接；`PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程连接；`FILE_FLAG_FIRST_PIPE_INSTANCE` 防抢占。
- **对端认证**：连接建立后立即获取客户端 PID 并校验镜像身份（G1 阶段未签名，使用同路径/同哈希或显式白名单路径；正式分发切换签名证书指纹）；认证失败主动断开。
- **协议加固**：首请求必须 `Hello` 且版本匹配；请求 schema 校验（字段长度、PID 数量上限、ring 容量上限、单次拉取事件数上限）；帧长度上限防 OOM；未知消息类型反序列化失败直接拒绝。
- **隐私**：映射管线消费全部进程事件以维护系统级指针表，但只有目标 PID 的事件进入 ring / 返回 IPC / 写入统计；非目标事件不持久化、不记日志。

## 5. 验证计划与通过标准

| 验证项 | 方法 | 通过标准/记录字段 |
|--------|------|--------------------|
| 离线单测 | `cargo test --workspace` | 全部通过（事件模型、ring、路径规范化、映射管线、协议校验、认证、服务分发） |
| ETW 通道复跑 | `demo/pl-lab etw-smoke --duration-sec 5 [--etl]`（管理员） | 会话启动成功，目标进程文件事件产生，记录 `raw/kept/filtered/parse_errors/etw_events_lost` |
| IPC 自测 | `demo/pl-lab ipc-selftest` | Hello 握手通过、基线请求返回当前进程、无会话 Stop 被拒、未认证客户端被拒 |
| 非管理员负向 | 普通权限运行 `demo/pl-lab etw-smoke` | 启动 ETW 返回拒绝访问，且输出 `elevated=false`、`ok=false` |
| 映射准确率 | `demo/pl-lab map-accuracy --duration-sec 20 --threads 2`（管理员） | 对比 worker 真值与捕获事件：精确率、召回率、未解析率、错配率、Rename 源路径正确率；错配率 < 1% 且召回率 > 95% 视为通过阈值；不达标则触发 Plan B 评估 |
| 过滤性能 | `demo/pl-lab perf --duration-sec 60 --threads 2`（管理员，Kernel-File + Kernel-Network + loopback TCP） | 记录 raw/filtered/kept 每秒吞吐、CPU 秒与单核占比、RSS 起止与峰值、ring_dropped、etw_events_lost、real_time_buffers_lost、网络事件样本方向 |
| Windows 10 1809+ | 当前机器无法验证 | 记录待办与风险；在文档中明确当前仅 Windows 11 26300 实测 |

## 6. 风险与回退

| 风险 | 影响 | 应对 |
|------|------|------|
| 压测时长仅 60s（交接建议 10–30 分钟） | 长时稳定性未覆盖 | 记录本次时长与局限；G2 阶段以 10–30 分钟 Session 验收补测 |
| FileObject 指针在 Close 丢失/事件丢失下复用 | 路径错配 | 映射管线在 Close 清除对象映射、重绑定计数；准确率实验量化；不达标评估 minifilter |
| 网络事件吸收/方向假设未在全部事件 ID 实机核对 | Accept 方向字段可能颠倒 | perf 输出网络事件样本，人工核对 local/remote；后续对 Accept 做 loopback 定向验证 |
| 本机 DNS 缓存枚举返回 0 条 | hostname 关联兜底弱 | 记录 `dns_cache=[]` 现象；G2 评估 DNS-Client Operational 通道 |
| 服务以 SYSTEM 运行时 DACL 仅放行 SYSTEM | 交互用户无法连接管道 | 支持环境变量 `PROCESSLENS_USER_SID` 指定允许用户 SID |
| UAC 弹窗需用户确认 | 实机验证可能阻塞 | 用户已同意 UAC 提权；测试脚本输出写入 `%TEMP%\pl_g1_run` 并最终清理 |

## 7. 任务清单

| 任务 | 状态 |
|------|------|
| 搭建 Rust workspace 与 `pl-core`（模型、过滤、ring、路径规范化、单测） | 已完成 |
| 实现 `pl-filemap` 映射管线（含单测） | 已完成 |
| 实现 `pl-etw` 采集器（Kernel-File/Kernel-Network 回调与解析） | 已完成 |
| 实现 `pl-baseline` 基线快照（TCP/进程/DNS/签名身份） | 已完成 |
| 实现 `pl-ipc` 认证 IPC（协议/认证/命名管道） | 已完成 |
| 实现 `pl-service` 特权服务骨架（SCM + 管道循环） | 已完成 |
| 实现 `demo/pl-lab` 工具（基线/身份/ETW/映射准确率/性能/IPC 自测，已移至 `demo/pl-lab`） | 已完成 |
| 离线测试 `cargo test --workspace` 全绿 | 已完成 |
| 管理员实机验证（etw-smoke / map-accuracy / perf） | 已完成（2026-12-16，release；数据见下节） |
| 文档回写（PRD、08、交接清单、memory） | 已完成 |
| 清理 `%TEMP%` 临时产物 | 已完成 |

## 8. 实机验证结果（2026-12-16）

环境：Windows 11 10.0.26300；`target\release\pl-lab.exe`；UAC 提权；脚本 `demo\scripts\run_g1_elevated.ps1`；输出先写 `%TEMP%\pl_g1_run`，核对后已清理。

| 项 | 结果 |
|----|------|
| ETW 冒烟（5s） | `ok=true`；raw 70,041 / kept 155 / filtered 24,419 / ignored 45,467；`parse_errors=0`、`etw_events_lost=0`、`ring_dropped=0` |
| 映射准确率（20s，2 线程） | 真值 155,580 对 vs 捕获 155,580 对，`precision=1.0`、`recall=1.0`、`mismatch_rate=0.0`、Rename 源路径 31,116/31,116 正确、`unresolved_rate=3.96%`（6,423 条 `path=None`）、`etw_events_lost=0`、`passed=true` |
| 过滤性能（60s，2 线程 + loopback TCP） | 实际 55.76s；raw 8,541,953（~153k/s）、kept 547,613（~9.8k/s）、filtered 90,547、ignored 7,903,793；`ring_dropped=0`、`etw_events_lost=0`、`parse_errors=0`；CPU 4.859s ≈ 单核 8.71%；峰值 RSS 123.8 MiB；文件事件 447,613、网络事件 100,000 |

### 首轮失败/修正记录

- 首轮为 **debug** 构建：60s 采集 CPU 96%（单核）、`etw_events_lost=964,402` → 改 release + 调大默认 ETW 缓冲（128 KB/min 16/max 512）后 `etw_events_lost=0`、CPU 8.71%。
- 首轮映射准确率 `precision=66.7%`：根因是 `Create(12)` 被当作创建（实际是打开/新建通用事件）、`Rename(19)` 与 `RenamePath(27)` 重复、`SetDelete(18)` 与 `DeletePath(26)` 重复 → 改为 `Create` 仅由 `CreateNewFile(30)` 产出、`Rename` 仅由 `RenamePath(27)` 产出、`Delete` 仅由 `DeletePath(26)` 产出，并补 3 个单测。
- 首轮网络样本暴露 Accept 方向交换错误 → 统一 `local=saddr/sport`、`remote=daddr/dport`。
- `EventRing` 不再预分配容量，降低启动 RSS；映射报告明细截断至 50 条并输出总数，避免 7 MB 报告。
- 局限：60s 压测未达 10–30 分钟；3.96% 未解析事件来源待排查；Windows 10 1809+ 多版本 smoke test 仍待安排。
