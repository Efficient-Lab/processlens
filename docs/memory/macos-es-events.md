# macOS Endpoint Security 事件语义与降噪实测

> 环境：macOS 27.3、Xcode 27.3，SIP enabled，root + Full Disk Access，Developer ID 签名 + ES entitlement（详见 `macos-entitlements.md`、`docs/analysis/07-macos-entitlement实测.md`）。日期：2026-12-16。

## 事件字段

- `NOTIFY_CREATE`：实测 `destination_type = ES_DESTINATION_TYPE_EXISTING_FILE (0)`，`destination.existing_file.path` 直接给完整路径；兼容 `NEW_PATH` 分支时用 `dir.path + "/" + filename`。
- `NOTIFY_RENAME`：`source.path` + `destination`（`existing_file` 或 `dir + filename`），可还原完整 src/dst。
- `NOTIFY_WRITE`：`es_event_write_t` 只有 `es_file_t *target`，**无字节数/长度字段**。
- `NOTIFY_CLOSE`：`bool modified` 可用于判断文件是否被改写；还有 `was_mapped_writable`（message version ≥ 6）。
- `NOTIFY_OPEN` / `UNLINK`：`es_file_t *file` / `target`，有 `path`、`path_truncated`、`stat`。
- `es_process_t` 可用字段：`audit_token`（`(pid, pidversion)` 标识一次进程执行，exec 递增 pidversion）、`parent_audit_token`、`responsible_audit_token`、`ppid`/`original_ppid`、`start_time`、`executable.path`、`signing_id`、`team_id`、`cdhash`、`is_platform_binary`、`is_es_client`。用于目标 App 进程树还原时优先用 audit token 关系。

## 噪声与降噪

- 空闲 3 秒窗口约 1000 条事件（OPEN/CLOSE/WRITE 为主），Top 来源常为 Spotlight（corespotlightd/mds_stores）、duetexpertd、BiomeAgent、nehelper、Cursor/Chrome helper、终端/agent 进程；活跃时 3–5 秒窗口可达 7,500–41,000 条。
- `es_mute_path(client, path, ES_MUTE_PATH_TYPE_LITERAL/PREFIX)`：受控实验 200 个文件（600 条事件）mute helper 路径后投递 **0** 条（`ES_RETURN_SUCCESS`）。注意路径按 symlink 解析后匹配（`/tmp` → `/private/tmp`）；`PREFIX/LITERAL` 匹配发起程序路径，`TARGET_PREFIX/TARGET_LITERAL`（macOS 13+）匹配事件目标路径且仅部分事件支持。
- `es_mute_process(client, &audit_token)`：收到首条事件后动态 mute，600 条中投递 2 条（首条 + 已排队），后续全部抑制；audit token 必须对应存活进程，进程退出自动解除，同名新进程不继承规则。
- `es_unmute_all_paths(client)` 可恢复全部路径规则。
- 事件投递全局（`es_subscribe` 无 per-process 过滤）；`es_new_descendants_client` 只监控调用者后代，不适用于任意目标 App。产品需全局订阅 + 用户态目标进程树过滤 + 噪声路径/进程 mute。
- `es_invert_muting`（macOS 13+）可做白名单反转，但需为每个目标进程/子进程建立规则并拿到其 audit token，原型阶段再评估。

## 进程归属边界（2026-12-16 实测）

- 直接 fork/exec 父子链完整：EXEC 事件 target 带 `parent_audit_token`/`ppid`/`original_ppid`，`(pid, pidversion)` 标识每次 exec。
- 双 fork/孤儿进程：父 shell 退出后 `ppid=1`、`parent_audit_token→launchd`，但 **`original_ppid` 保留原始父 pid**；只有监控在进程创建前运行并缓存 EXEC lineage 才能继续追溯，否则断链。
- LaunchServices `open -n App.app`：被启动 App 的 `ppid=1`、`origPpid=1`、`parentTokenPid=1`、`respPid=自身`；调用者 `open` 不出现在任何字段中，**进程树/责任进程无法归因给调用者**；只能按目标 App 的 bundle id/签名/路径识别。coalition（jetsam/resource）与该调用者不同。
- coalition 字段（`message.version >= 12`）按头文件可把 leader App 与其 XPC services/extensions 分组，需真实 App 原型复核。
- 通过已运行系统守护进程/XPC/AppleEvents/URL scheme 唤起其他 App 完成的文件操作，实际 submitter 是外部进程，ES 无 IPC 因果链，**无法归因给发起者**；`responsible_audit_token` 不可靠（本机指向环境祖先或自身）。
- 产品范围应表述为“目标 App 自身及进程树/coalition 成员的直接行为”，外部进程代做操作显示为外部行为；匹配不到 lineage 标 `unattributed`，不要猜测归因。

## 过滤开销初测（2026-12-16）

- 最小客户端 6 类 notify 事件、仅计数/路径统计：5s 无 mute 9314 事件，CPU 0.014s（约 0.28% 单核），max RSS 4.73 MiB。
- mute 前 5 个高频来源路径后：1947 事件（-79%），CPU 0.003s，max RSS 4.87 MiB。真实成本主要在后续解析/落盘/UI。

## macOS 27 `es_new_descendants_client`（实测 + 头文件）

- 作用域：只接收调用者自身 notify 事件 + 其后代子树（创建时已存在 + 之后递归 fork/exec）的 auth+notify 事件，其他进程完全不可见。
- 权限：**不需要 root、不需要 TCC FDA**（仍需要 ES entitlement + 有效 profile）；本地非 root 实测返回 0，能收到自己子进程 touch 的文件事件（CREATE/CLOSE），兄弟进程写文件不可见。
- 限制：process mute 只对子树内进程有效，外部进程返回 `ES_RETURN_ERROR`；path/target-path mute 正常；若调用者 euid != 0，调用者及后代不能 exec setuid/setgid 二进制（被杀死且无 EXEC 事件，只见 NOTIFY_EXIT）。
- 配套 API（macOS 27+）：`es_set_deadline_min_milliseconds`（仅 descendants client 可用，给 auth 事件设 deadline 下限，排除 bootstrap auth 事件）、`es_set_deadline_max_milliseconds`、`es_set_deadline_miss_mode` / `es_get_deadline_miss_mode`（默认 KILL；FAIL_CLOSED 时队列满丢弃的 AUTH 会 DENY 而非 ALLOW）。
- 对 ProcessLens：主场景（监控用户已运行/任意目标 App）不适用，因为目标 App 不是 ProcessLens 的后代；仅适合 ProcessLens 自己拉起/监管子进程的模式，或作为 macOS 27+ 可选优化。可用 `@available(macOS 27.0, *)` 条件使用，低版本回退全局 `es_new_client`（root + FDA）。

## 公证与最低版本

- 公证流程已验证：Developer ID + hardened runtime + 安全时间戳 → zip → `notarytool submit --wait` Accepted → `stapler staple/validate` → `spctl` accepted（Notarized Developer ID）。
- API 可用性：ES 基础 10.15+；`es_mute_process_events` 12.0+；target path mute / `es_invert_muting` 13.0+；`es_new_descendants_client` 等 27.0+；`coalition` 需 `message.version >= 12`。仅本机 macOS 27.3 实测，低版本需在 13 真机/VM smoke test。

## 对产品的直接含义

- 文件事件可强归因到进程（pid/exec/signing id/team id），但拿不到单次写入字节数；macOS 侧字节统计需依赖其他数据源（如文件 stat 差值或明确标注不可得）。
- 必须实现噪声过滤策略（系统守护进程路径 mute + 目标进程树白名单过滤），否则高频事件会造成可观的用户态唤醒与处理开销。
- 监控应在目标 App 启动前开始并缓存 EXEC lineage；目标识别以 bundle id/签名/路径/coalition 为主，进程树仅辅助。
