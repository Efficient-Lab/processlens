# Windows 平台交接记忆

- 平台交接文档：`docs/handoff/Windows-平台交接.md`（2026-12-16 生成，2026-12-16 回填实机结果）。
- 权威实测：`docs/analysis/08-windows-采集路径实测.md`（2026-09-27，Windows 11 build 26200 / SDK 10.0.26100，11 项全部通过；2026-12-16 追加 G1 字段语义再确认、管理员实机结果与修正记录）。
- G1 计划：`docs/plan/G1-Windows采集PoC计划.md`（2026-12-16，含 §8 实机验证结果）。
- 已验证：ETW Kernel-File 通道与操作覆盖、PID 归属、WFP net events 含 appId/userId 但无 PID/bytes、用户态 WFP 拿不到 ALE_AUTH 成功建连、ETW Kernel-Network 含 PID+端点+size+connid+生命周期、基线快照免管理员可用、DNS-Client/DNS 缓存、Authenticode、Rust 工具链。
- 字段语义（2026-12-16 提权 ETL 解码与实机修正）：Kernel-File 事件 10/11 NameCreate/NameDelete（FileKey+FileName）、12 Create（**打开/新建通用事件，只登记映射，不产出 Create**）、30 CreateNewFile（产出 Create）、14 Close、15/16 Read/Write（Irp+FileObject+FileKey+IOSize）、18 SetDelete（只维护映射，不产出 Delete）、26 DeletePath（FilePath，产出 Delete）、19 Rename（旧式，只维护映射不产出事件）、27 RenamePath（FilePath，产出 Rename）；文件归属 PID 取事件头 `Execution.ProcessID`。Kernel-Network 负载含 `PID/size/daddr/saddr/dport/sport/connid`，**事件头 ProcessID=0，归属 PID 取负载 `PID`**；TCPv4 10–18、TCPv6 26–34、UDPv4 42/43/49、UDPv6 58/59；**所有事件统一 local=saddr/sport、remote=daddr/dport（Accept 不交换方向）**。
- 已知约束：FileObject→path 映射是 Windows 文件侧主体工程；全系统流无 PID 内核过滤，用户态过滤成本需计入性能预算；采集服务需管理员权限，特权服务内采集 + 认证 IPC。
- G1 PoC 代码（2026-12-16，Rust workspace）：正式 crate = `crates/pl-core`（事件模型/过滤/ring/路径规范化）、`crates/pl-filemap`（FileObject→path 映射管线与 MapStats）、`crates/pl-etw`（UserTrace + 两个 manifest provider GUID 实时采集，默认 ETW 缓冲 128KB/min16/max512，统计含 ignored_events）、`crates/pl-baseline`（GetExtendedTcpTable/ToolHelp/DNS/WinVerifyTrust）、`crates/pl-ipc`（受限 DACL 命名管道 + 对端进程路径/哈希/签名认证 + 白名单 JSON 帧协议）、`crates/pl-service`（SCM 服务骨架 + 管道会话循环）；测试/压测工具与脚本外置到 `demo/`：`demo/pl-lab`（baseline/identity/etw-smoke/map-accuracy/perf/ipc-selftest/worker）与 `demo/scripts/`，不属于正式交付物。
- 离线验证（2026-12-16）：`cargo test --workspace` 39 项通过；`demo/pl-lab ipc-selftest`、`baseline`、`identity` 本机通过；非管理员 `etw-smoke` 被拒访问（Access denied）。
- 管理员实机验证（2026-12-16，release 构建，脚本 `demo/scripts/run_g1_elevated.ps1`）：
  - etw-smoke 5s：raw 70,041 / kept 155 / filtered 24,419 / ignored 45,467；`parse_errors=0`、`etw_events_lost=0`、`ring_dropped=0`。
  - map-accuracy 20s/2 线程：真值 155,580 对 vs 捕获 155,580 对，`precision=1.0`、`recall=1.0`、`mismatch_rate=0.0`、Rename 源路径 31,116/31,116 正确、`unresolved_rate=3.96%`（6,423 条 `path=None`）、`etw_events_lost=0`、`passed=true`。
  - perf 60s/2 线程 + loopback TCP：实际 55.76s；raw 8,541,953（~153k/s）、kept 547,613（~9.8k/s）、filtered 90,547、ignored 7,903,793；`ring_dropped=0`、`etw_events_lost=0`、`parse_errors=0`；CPU 4.859s ≈ 单核 8.71%；峰值 RSS 123.8 MiB；文件事件 447,613、网络事件 100,000。
  - 教训：debug 构建 60s 采集 CPU 96%、`etw_events_lost=964,402`；性能预算必须用 release 构建 + 足够 ETW 缓冲评估。
- 本机限制：DNS 缓存枚举（`DnsGetCacheDataTable`/`Get-DnsClientCache`）返回 0 条；仅 Windows 11 26300 实测，Windows 10 1809+ 多版本 smoke test 待安排；60s 压测未覆盖 10–30 分钟长时稳定性（归 G2）；3.96% 未解析事件来源待排查。
- IPC 安全要点：管道 SDDL `D:P(A;;GA;;;SY)(A;;GA;;;<userSid>)`（SYSTEM 运行时用 `PROCESSLENS_USER_SID` 指定用户 SID）、`PIPE_REJECT_REMOTE_CLIENTS`、首请求必须 Hello、帧上限 4 MiB、请求 schema 校验、认证失败主动 `DisconnectNamedPipe`。
