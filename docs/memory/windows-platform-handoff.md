# Windows 平台交接记忆

- 平台交接文档：`docs/handoff/Windows-平台交接.md`（2026-12-16 生成）。
- 权威实测：`docs/analysis/08-windows-采集路径实测.md`（2026-09-27，Windows 11 build 26200 / SDK 10.0.26100，11 项全部通过）。
- 已验证：ETW Kernel-File 通道与操作覆盖、PID 归属、WFP net events 含 appId/userId 但无 PID/bytes、用户态 WFP 拿不到 ALE_AUTH 成功建连、ETW Kernel-Network 含 PID+端点+size+connid+生命周期、基线快照免管理员可用、DNS-Client/DNS 缓存、Authenticode、Rust 工具链。
- 已知约束：FileObject→path 映射是 Windows 文件侧主体工程；全系统流无 PID 内核过滤，用户态过滤成本需计入性能预算；采集服务需管理员权限，特权服务内采集 + 认证 IPC。
- G1 剩余 Windows 验证两项：FileObject→path 映射准确率；4.6 万条/2 秒事件量下用户态过滤 CPU/内存成本。
