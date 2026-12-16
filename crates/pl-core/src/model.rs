use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// 文件事件的归一化操作语义（对应 PRD FR-3.1）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Read,
    Write,
    Create,
    Delete,
    Rename,
}

/// 单条文件事件。`path` 为空时按 PRD 风险条款降级为 `fallback_object_id`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvent {
    /// 事件发生时间（Unix 毫秒）。
    pub timestamp_ms: i64,
    /// 发起事件的进程 PID。
    pub pid: u32,
    /// 归一化后的操作类型。
    pub operation: FileOp,
    /// 规范化后的 Windows 路径；映射失败时为 None。
    pub path: Option<String>,
    /// 仅 RENAME 使用：重命名前的源路径。
    pub source_path: Option<String>,
    /// 映射失败时的降级标识（FileObject 或 FileKey 指针值）。
    pub fallback_object_id: Option<u64>,
    /// 文件 IO 字节数（Read/Write 事件携带 IOSize）。
    pub bytes: Option<u64>,
    /// 结果/状态说明（可选）。
    pub result: Option<String>,
}

/// 协议类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// 网络事件生命周期类型（对应 Kernel-Network opcode）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetKind {
    Send,
    Recv,
    Connect,
    Accept,
    Disconnect,
    Reconnect,
    Fail,
    Retransmit,
    Copy,
}

/// 单条网络元数据事件；不包含任何 payload。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEvent {
    /// 事件发生时间（Unix 毫秒）。
    pub timestamp_ms: i64,
    /// 发起事件的进程 PID（来自 Kernel-Network 事件的 PID 字段）。
    pub pid: u32,
    /// TCP 或 UDP。
    pub protocol: Protocol,
    /// 事件类型。
    pub kind: NetKind,
    /// 本地端点。
    pub local: SocketAddr,
    /// 远端端点。
    pub remote: SocketAddr,
    /// 本次事件的字节数（Send/Recv 事件携带 size），事件本身无字节数时为 None。
    pub bytes: Option<u64>,
    /// 网络连接标识（Kernel-Network connid）。
    pub conn_id: u64,
}

/// Session 元数据（PRD §6）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMeta {
    pub target_app: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub os_version: String,
    pub app_version: String,
    pub permissions: String,
    pub lost_events: u64,
}
