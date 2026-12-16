use crate::filter::parse_file_event;
use crate::network::parse_network_event;
use crate::{CollectorShared, KERNEL_FILE_GUID, KERNEL_NETWORK_GUID, SharedRef};
use ferrisetw2::provider::Provider;
use ferrisetw2::trace::{TraceProperties, TraceTrait, UserTrace, RealTimeTraceTrait};
use ferrisetw2::trace::TraceError;
use pl_core::path_norm::{DeviceMap, normalize_path};
use pl_filemap::{FileMapPipeline, MapStats};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 采集器配置。
#[derive(Clone, Debug)]
pub struct CollectorConfig {
    /// ETW 会话名称（进程内唯一即可）。
    pub session_name: String,
    /// 目标 App 的初始归属 PID 列表。
    pub target_pids: Vec<u32>,
    /// 文件/网络 ring buffer 各自容量。
    pub ring_capacity: usize,
    /// 可选：把 ETW 事件同时落盘为 ETL（排障与复现）。
    pub etl_dump_path: Option<PathBuf>,
    /// ETW 会话缓冲参数。
    pub buffer_size_kb: u32,
    pub min_buffers: u32,
    pub max_buffers: u32,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            session_name: format!("processlens-g1-{}", std::process::id()),
            target_pids: Vec::new(),
            ring_capacity: 100_000,
            etl_dump_path: None,
            buffer_size_kb: 128,
            min_buffers: 16,
            max_buffers: 512,
        }
    }
}

/// 运行中的采集会话。
///
/// `trace` 持有 ETW 会话与消费线程句柄；`shared` 供调用方读取事件与统计。
pub struct CollectorSession {
    trace: Option<UserTrace>,
    shared: SharedRef,
    pipeline: Arc<Mutex<FileMapPipeline>>,
    device_map: Arc<DeviceMap>,
    config: CollectorConfig,
}

impl CollectorSession {
    /// 启动 ETW 会话并注册文件/网络两个 provider 的回调。
    ///
    /// 需要管理员权限；普通权限下 `start` 返回错误（系统拒绝创建会话）。
    pub fn start(config: CollectorConfig) -> Result<Self, TraceError> {
        let shared: SharedRef = Arc::new(CollectorShared::new(
            config.target_pids.iter().copied(),
            config.ring_capacity,
        ));
        let pipeline = Arc::new(Mutex::new(FileMapPipeline::new()));
        // 设备映射查询失败不影响采集，映射为空时设备路径按原样保留
        let device_map = Arc::new(pl_core::device_map::query_device_map());

        // ---- Kernel-File 回调 ----
        let file_shared = Arc::clone(&shared);
        let file_pipeline = Arc::clone(&pipeline);
        let file_map = Arc::clone(&device_map);
        let file_provider = Provider::by_guid(KERNEL_FILE_GUID)
            .level(5)
            .add_callback(move |record, schema_locator| {
                file_shared.raw_events.fetch_add(1, Ordering::Relaxed);
                if !crate::filter::is_mapping_event(record.event_id()) {
                    file_shared.ignored_events.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let raw = match parse_file_event(record, schema_locator) {
                    Some(r) => r,
                    None => {
                        file_shared.parse_errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
                let mut guard = match file_pipeline.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        file_shared.parse_errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
                let ev = match guard.process(&raw) {
                    Some(e) => e,
                    None => {
                        // 只维护映射或不属于用户可见事件（NameCreate/Close/Create 打开等）
                        file_shared.ignored_events.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
                drop(guard);
                // 所有进程的事件都经过映射管线维持 FileObject/FileKey 表，
                // 但只有归属 PID 的事件进入 ring buffer（非归属事件不持久化）
                if !file_shared.target_pids.contains(ev.pid) {
                    file_shared.filtered_events.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let mut ev = ev;
                normalize_file_paths(&mut ev, &file_map);
                if ev.path.is_none() {
                    file_shared.unmapped_paths.fetch_add(1, Ordering::Relaxed);
                }
                if file_shared.file_ring.push(ev) {
                    file_shared.kept_events.fetch_add(1, Ordering::Relaxed);
                }
            })
            .build();

        // ---- Kernel-Network 回调 ----
        let net_shared = Arc::clone(&shared);
        let net_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .level(5)
            .add_callback(move |record, schema_locator| {
                net_shared.raw_events.fetch_add(1, Ordering::Relaxed);
                if crate::network::classify_event(record.event_id()).is_none() {
                    net_shared.ignored_events.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let ev = match parse_network_event(record, schema_locator) {
                    Some(e) => e,
                    None => {
                        net_shared.parse_errors.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
                if !net_shared.target_pids.contains(ev.pid) {
                    net_shared.filtered_events.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if net_shared.net_ring.push(ev) {
                    net_shared.kept_events.fetch_add(1, Ordering::Relaxed);
                }
            })
            .build();

        let props = TraceProperties {
            buffer_size: config.buffer_size_kb,
            min_buffer: config.min_buffers,
            max_buffer: config.max_buffers,
            flush_timer: Duration::from_secs(1),
            ..Default::default()
        };
        let mut builder = UserTrace::new()
            .named(config.session_name.clone())
            .set_trace_properties(props)
            .enable(file_provider)
            .enable(net_provider)
            .stop_if_exist(true);
        if let Some(path) = &config.etl_dump_path {
            builder = builder.set_etl_dump_file(ferrisetw2::trace::DumpFileParams {
                file_path: path.clone(),
                file_logging_mode: ferrisetw2::trace::DumpFileLoggingMode::EVENT_TRACE_FILE_MODE_SEQUENTIAL,
                max_size: None,
            });
        }
        log::info!(
            "启动 ETW 会话 {}（目标 PID {:?}，ring 容量 {}）",
            config.session_name,
            config.target_pids,
            config.ring_capacity
        );
        let trace = builder.start_and_process()?;
        Ok(Self {
            trace: Some(trace),
            shared,
            pipeline,
            device_map,
            config,
        })
    }

    /// 共享上下文（读取事件与统计）。
    pub fn shared(&self) -> &SharedRef {
        &self.shared
    }

    /// 更新归属 PID 列表（目标 App 新启动子进程时调用）。
    pub fn set_target_pids(&self, pids: impl IntoIterator<Item = u32>) {
        self.shared.target_pids.replace(pids);
    }

    /// 文件映射管线统计快照。
    pub fn map_stats(&self) -> MapStats {
        self.pipeline.lock().map(|g| g.stats()).unwrap_or_default()
    }

    /// 映射管线句柄（供其他线程读取映射统计；管线本身留在回调线程更新）。
    pub fn pipeline_handle(&self) -> Arc<Mutex<FileMapPipeline>> {
        Arc::clone(&self.pipeline)
    }

    /// 查询 ETW 会话侧统计（包括 EventsLost），并同步到共享计数。
    pub fn poll_etw_statistics(&mut self) -> Result<ferrisetw2::trace::TraceStatistics, TraceError> {
        let trace = match self.trace.as_mut() {
            Some(t) => t,
            None => return Err(TraceError::InvalidTraceName),
        };
        let stats = trace.statistics()?;
        self.shared
            .etw_events_lost
            .store(u64::from(stats.events_lost), Ordering::Relaxed);
        Ok(stats)
    }

    /// 配置。
    pub fn config(&self) -> &CollectorConfig {
        &self.config
    }

    /// 设备映射。
    pub fn device_map(&self) -> &DeviceMap {
        &self.device_map
    }
}

impl Drop for CollectorSession {
    fn drop(&mut self) {
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
    }
}

/// 规范化文件事件中的路径字段。
fn normalize_file_paths(ev: &mut pl_core::model::FileEvent, map: &DeviceMap) {
    if let Some(p) = ev.path.take() {
        ev.path = Some(normalize_path(&p, map));
    }
    if let Some(p) = ev.source_path.take() {
        ev.source_path = Some(normalize_path(&p, map));
    }
}
