//! ETW 实时采集器（Windows G1 PoC）。
//!
//! 订阅 `Microsoft-Windows-Kernel-File` 与 `Microsoft-Windows-Kernel-Network`：
//! - 文件事件：解析路径/指针/IO 字段，经 `FileMapPipeline` 补全路径并规范化；
//! - 网络事件：解析 PID、端点四元组、size、connid，聚合为 NetFlow；
//! - 回调内按目标 PID 过滤后写入有界 ring buffer；
//! - 统计原始/保留/丢弃事件数与会话侧 `EventsLost`。
//!
//! 所有订阅均为全系统流（Windows 无 PID 内核过滤），过滤发生在用户态。

pub mod filter;
pub mod network;
pub mod parse;
pub mod session;

use pl_core::model::{FileEvent, NetEvent};
use pl_core::ring::EventRing;
use pl_core::stats::CaptureStats;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub use session::{CollectorConfig, CollectorSession};

/// 文件提供程序 GUID：Microsoft-Windows-Kernel-File。
pub const KERNEL_FILE_GUID: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
/// 网络提供程序 GUID：Microsoft-Windows-Kernel-Network。
pub const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";

/// 采集共享上下文：由文件与网络两个回调共享。
pub struct CollectorShared {
    /// 归属 PID 过滤结果（只对目标 App 进程的事件入队）。
    pub target_pids: pl_core::PidFilter,
    /// 文件事件 ring buffer。
    pub file_ring: EventRing<FileEvent>,
    /// 网络事件 ring buffer。
    pub net_ring: EventRing<NetEvent>,
    pub raw_events: AtomicU64,
    pub kept_events: AtomicU64,
    pub filtered_events: AtomicU64,
    pub etw_events_lost: AtomicU64,
    pub parse_errors: AtomicU64,
    pub unmapped_paths: AtomicU64,
    pub ignored_events: AtomicU64,
}

impl CollectorShared {
    /// 以目标 PID 集合与 ring 容量构造共享上下文。
    pub fn new(target_pids: impl IntoIterator<Item = u32>, ring_capacity: usize) -> Self {
        Self {
            target_pids: pl_core::PidFilter::new(target_pids),
            file_ring: EventRing::new(ring_capacity),
            net_ring: EventRing::new(ring_capacity),
            raw_events: AtomicU64::new(0),
            kept_events: AtomicU64::new(0),
            filtered_events: AtomicU64::new(0),
            etw_events_lost: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            unmapped_paths: AtomicU64::new(0),
            ignored_events: AtomicU64::new(0),
        }
    }

    /// 汇总当前统计快照（含 ring 丢弃数与 ETW 丢失数）。
    pub fn stats(&self) -> CaptureStats {
        CaptureStats {
            raw_events: self.raw_events.load(Ordering::Relaxed),
            kept_events: self.kept_events.load(Ordering::Relaxed),
            filtered_events: self.filtered_events.load(Ordering::Relaxed),
            ring_dropped: self.file_ring.dropped() + self.net_ring.dropped(),
            etw_events_lost: self.etw_events_lost.load(Ordering::Relaxed),
            unmapped_paths: self.unmapped_paths.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
            ignored_events: self.ignored_events.load(Ordering::Relaxed),
        }
    }
}

/// 共享上下文以 `Arc<CollectorShared>` 在采集器中传递。
pub type SharedRef = Arc<CollectorShared>;
