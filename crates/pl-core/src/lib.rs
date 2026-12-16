//! ProcessLens 跨平台核心模型与 Windows 采集公共组件。
//!
//! 本 crate 不依赖特权 API 即可编译与测试，提供：
//! - 统一事件模型（文件事件、网络事件、流聚合）；
//! - Windows 内核设备路径规范化；
//! - 目标 PID 过滤；
//! - 有界 ring buffer 与丢弃计数；
//! - 采集统计结构。

pub mod device_map;
pub mod filter;
pub mod flow;
pub mod model;
pub mod path_norm;
pub mod ring;
pub mod stats;

pub use filter::PidFilter;
pub use flow::{aggregate_flows, NetFlow};
pub use model::{FileEvent, FileOp, NetEvent, NetKind, Protocol, SessionMeta};
pub use path_norm::normalize_path;
pub use ring::EventRing;
pub use stats::CaptureStats;
