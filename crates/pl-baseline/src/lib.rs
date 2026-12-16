//! Session 启动基线快照（FR-2.6 / GAP-02）。
//!
//! 在 Start 时枚举既有连接、DNS 缓存、进程列表与可执行文件签名身份：
//! - `GetExtendedTcpTable`（等价 Get-NetTCPConnection）枚举既有 TCP 连接与 OwningProcess PID；
//! - DNS 查询用于 hostname 关联（对应 FR-4.4）；
//! - `Get-AuthenticodeSignature` 等价物（WinVerifyTrust）提供 App Identity 签名信号；
//! - ToolHelp 进程快照给出 PID→可执行路径映射。
//!
//! 这些能力均无需管理员权限。

pub mod dns;
pub mod identity;
pub mod process;
pub mod tcp;

pub use dns::{DnsCacheEntry, resolve_hostname, reverse_lookup};
pub use identity::{AppIdentity, SignatureStatus, inspect_identity};
pub use process::{ProcessEntry, snapshot_processes};
pub use tcp::{TcpConnection, snapshot_tcp_connections};

use serde::{Deserialize, Serialize};

/// 基线快照汇总。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub timestamp_ms: i64,
    pub tcp_connections: Vec<TcpConnection>,
    pub processes: Vec<ProcessEntry>,
    pub dns_cache: Vec<DnsCacheEntry>,
}

impl BaselineSnapshot {
    /// 采集当前系统的完整基线快照。
    pub fn capture(pid_filter: Option<&[u32]>) -> Self {
        let tcp_connections = snapshot_tcp_connections(pid_filter);
        let processes = snapshot_processes(pid_filter);
        let dns_cache = dns::snapshot_dns_cache();
        Self {
            timestamp_ms: now_unix_ms(),
            tcp_connections,
            processes,
            dns_cache,
        }
    }

    /// 过滤出指定 PID 的基线条目。
    pub fn filter_pid(&self, pid: u32) -> (Vec<&TcpConnection>, Option<&ProcessEntry>) {
        let conns = self.tcp_connections.iter().filter(|c| c.pid == pid).collect();
        let proc = self.processes.iter().find(|p| p.pid == pid);
        (conns, proc)
    }
}

/// 当前 Unix 毫秒时间戳。
pub fn now_unix_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
