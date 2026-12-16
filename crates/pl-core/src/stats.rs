use serde::{Deserialize, Serialize};

/// 采集统计，供压测报告与 Session 元数据使用。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    /// ETW 回调收到的原始事件数。
    pub raw_events: u64,
    /// 通过 PID/归属过滤并进入 ring buffer 的事件数。
    pub kept_events: u64,
    /// 被过滤（非目标进程）的事件数。
    pub filtered_events: u64,
    /// ring buffer 溢出丢弃数。
    pub ring_dropped: u64,
    /// ETW 会话侧报告的丢失事件数（logger statistics）。
    pub etw_events_lost: u64,
    /// 路径映射失败的降级事件数。
    pub unmapped_paths: u64,
    /// 解析失败的 ETW 事件数。
    pub parse_errors: u64,
    /// 不产出用户事件的事件数（非映射/非网络相关事件 ID，以及只维护映射的 Create/NameCreate/Close 等）。
    pub ignored_events: u64,
}
