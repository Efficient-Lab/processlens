//! 特权采集服务骨架（Windows service）。
//!
//! 提供：
//! - 服务控制管理器（SCM）注册与安装/卸载/启动；
//! - 命名管道 IPC 服务循环：认证客户端后处理白名单请求；
//! - 采集会话管理：启动/停止 ETW、拉取过滤后的事件、统计与基线快照。

use pl_etw::{CollectorConfig, CollectorSession};
use pl_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
use pl_ipc::{PeerPolicy, PipeConnection, PipeServer};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 服务默认名称（SCM 中注册名）。
pub const SERVICE_NAME: &str = "ProcessLensG1";
/// 服务显示名称。
pub const SERVICE_DISPLAY_NAME: &str = "ProcessLens G1 Collector";
/// 默认 IPC 管道名。
pub const DEFAULT_PIPE: &str = pl_ipc::DEFAULT_PIPE_NAME;

/// 服务运行参数。
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// 监听管道名。
    pub pipe_name: String,
    /// 客户端认证策略（默认与当前服务可执行文件同路径或同哈希）。
    pub peer_policy: PeerPolicy,
    /// 覆盖管道 DACL 中允许访问的用户 SID（服务以 SYSTEM 运行时使用）。
    pub allowed_user_sid: Option<String>,
    /// 服务停止标志（由 SCM 控制处理器或控制台 Ctrl-C 设置）。
    pub shutdown: Arc<AtomicBool>,
}

impl ServiceConfig {
    /// 默认配置：管道名 `\\.\pipe\processlens-g1`，认证策略为 SameAs 当前 exe。
    pub fn default_with_shutdown(shutdown: Arc<AtomicBool>) -> Self {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        Self {
            pipe_name: DEFAULT_PIPE.to_string(),
            peer_policy: PeerPolicy::SameAs(exe),
            allowed_user_sid: None,
            shutdown,
        }
    }
}

/// 单个客户端会话状态。
pub struct SessionState {
    session_id: String,
    collector: CollectorSession,
    map_pipeline: Arc<Mutex<pl_filemap::FileMapPipeline>>,
}

/// 服务端共享状态：同一时刻只允许一个活动采集会话。
pub struct ServiceState {
    active: Option<SessionState>,
}

impl ServiceState {
    /// 创建空会话状态（供服务循环与自测工具使用）。
    pub fn new() -> Self {
        Self { active: None }
    }
}

/// 处理一次已认证客户端连接上的请求，直到对端断开或请求结束。
///
/// 返回 `Ok(())` 表示对端正常断开；`Err` 表示协议/IO 错误。
pub fn handle_connection(
    conn: &PipeConnection,
    state: &Arc<Mutex<ServiceState>>,
    shutdown: &AtomicBool,
) -> Result<(), String> {
    let peer = conn.peer();
    log::info!("IPC 会话开始: client_pid={} path={}", peer.pid, peer.image_path);
    // 首个请求必须是 Hello（握手与版本校验）
    let first: Request = conn.recv().map_err(|e| format!("读取握手请求失败: {e}"))?;
    match &first {
        Request::Hello { version } => {
            if *version != PROTOCOL_VERSION {
                let _ = conn.send(&Response::Error {
                    code: "version_mismatch".into(),
                    message: format!("预期协议版本 {PROTOCOL_VERSION}，收到 {version}"),
                });
                return Err("协议版本不匹配".into());
            }
            conn.send(&Response::HelloAck {
                version: PROTOCOL_VERSION,
                server: format!("pl-service pid={}", std::process::id()),
            })?;
        }
        _ => {
            let _ = conn.send(&Response::Error {
                code: "handshake_required".into(),
                message: "首个请求必须是 hello".into(),
            });
            return Err("未握手".into());
        }
    }
    if let Err(e) = first.validate() {
        return Err(e);
    }

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        let req: Request = match conn.recv() {
            Ok(r) => r,
            Err(_) => break, // 对端断开
        };
        if let Err(reason) = req.validate() {
            let _ = conn.send(&Response::Error {
                code: "invalid_request".into(),
                message: reason,
            });
            continue;
        }
        let response = dispatch_request(req, state);
        if conn.send(&response).is_err() {
            break;
        }
    }
    log::info!("IPC 会话结束: client_pid={}", peer.pid);
    Ok(())
}

/// 分派白名单请求并生成响应。
fn dispatch_request(req: Request, state: &Arc<Mutex<ServiceState>>) -> Response {
    match req {
        Request::Hello { version } => {
            if version != PROTOCOL_VERSION {
                Response::Error {
                    code: "version_mismatch".into(),
                    message: format!("预期协议版本 {PROTOCOL_VERSION}，收到 {version}"),
                }
            } else {
                Response::HelloAck {
                    version: PROTOCOL_VERSION,
                    server: format!("pl-service pid={}", std::process::id()),
                }
            }
        }
        Request::StartSession {
            session_id,
            target_pids,
            ring_capacity,
        } => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Response::Error {
                        code: "state_poisoned".into(),
                        message: "服务状态锁失效".into(),
                    }
                }
            };
            if guard.active.is_some() {
                return Response::Error {
                    code: "session_active".into(),
                    message: "已有活动会话，请先停止".into(),
                };
            }
            let cfg = CollectorConfig {
                target_pids,
                ring_capacity: ring_capacity as usize,
                ..Default::default()
            };
            match CollectorSession::start(cfg) {
                Ok(collector) => {
                    let pipeline = collector.pipeline_handle();
                    guard.active = Some(SessionState {
                        session_id: session_id.clone(),
                        collector,
                        map_pipeline: pipeline,
                    });
                    log::info!("采集会话已启动: session_id={session_id}");
                    Response::SessionStarted { session_id }
                }
                Err(e) => {
                    log::error!("启动 ETW 采集会话失败: {e:?}");
                    Response::Error {
                        code: "etw_start_failed".into(),
                        message: format!("启动 ETW 失败（需要管理员权限）: {e:?}"),
                    }
                }
            }
        }
        Request::StopSession => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Response::Error {
                        code: "state_poisoned".into(),
                        message: "服务状态锁失效".into(),
                    }
                }
            };
            match guard.active.take() {
                Some(mut st) => {
                    let _ = st.collector.poll_etw_statistics();
                    let stats = st.collector.shared().stats();
                    log::info!("采集会话已停止: session_id={}", st.session_id);
                    // 先显式停止 ETW 会话，再释放
                    drop(st);
                    Response::SessionStopped { stats }
                }
                None => Response::Error {
                    code: "no_active_session".into(),
                    message: "当前没有活动会话".into(),
                },
            }
        }
        Request::FetchEvents { max_events } => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Response::Error {
                        code: "state_poisoned".into(),
                        message: "服务状态锁失效".into(),
                    }
                }
            };
            let st = match guard.active.as_mut() {
                Some(s) => s,
                None => {
                    return Response::Error {
                        code: "no_active_session".into(),
                        message: "当前没有活动会话".into(),
                    }
                }
            };
            let _ = st.collector.poll_etw_statistics();
            let file_events = st
                .collector
                .shared()
                .file_ring
                .drain_up_to(max_events as usize);
            let remaining = max_events as usize - file_events.len();
            let net_events = st.collector.shared().net_ring.drain_up_to(remaining);
            let stats = st.collector.shared().stats();
            let has_more = !st.collector.shared().file_ring.is_empty()
                || !st.collector.shared().net_ring.is_empty();
            Response::Events {
                file_events,
                net_events,
                has_more,
                stats,
            }
        }
        Request::GetStats => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Response::Error {
                        code: "state_poisoned".into(),
                        message: "服务状态锁失效".into(),
                    }
                }
            };
            let st = match guard.active.as_mut() {
                Some(s) => s,
                None => {
                    return Response::Error {
                        code: "no_active_session".into(),
                        message: "当前没有活动会话".into(),
                    }
                }
            };
            let _ = st.collector.poll_etw_statistics();
            let stats = st.collector.shared().stats();
            let map = st
                .map_pipeline
                .lock()
                .map(|g| g.stats())
                .unwrap_or_default();
            Response::Stats { stats, map }
        }
        Request::SnapshotBaseline { target_pids } => {
            let snapshot = pl_baseline::BaselineSnapshot::capture(Some(&target_pids));
            Response::Baseline { snapshot }
        }
    }
}

/// 运行服务主循环：监听管道并串行处理客户端连接。
///
/// 该函数会阻塞，直到 `shutdown` 被置位。
pub fn run_pipe_loop(config: ServiceConfig) -> Result<(), String> {
    let state = Arc::new(Mutex::new(ServiceState::new()));
    let mut server = PipeServer::new(config.pipe_name.clone())
        .with_user_sid(config.allowed_user_sid.clone());
    log::info!("监听命名管道: {}", config.pipe_name);
    while !config.shutdown.load(Ordering::Relaxed) {
        match server.accept(&config.peer_policy) {
            Ok(conn) => {
                // 单连接串行处理；结束后断开并关闭句柄
                let _ = handle_connection(&conn, &state, &config.shutdown);
                conn.disconnect();
            }
            Err(reason) => {
                // 认证失败或创建实例失败：记录并继续监听（防止一个坏连接终止服务）
                if config.shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if reason.contains("认证") || reason.contains("path not allowed")
                    || reason.contains("hash not allowed") || reason.contains("not allowed")
                {
                    log::warn!("拒绝未认证连接: {reason}");
                    continue;
                }
                log::debug!("等待连接/管道错误: {reason}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    log::info!("IPC 管道循环退出");
    Ok(())
}

/// 在控制台前台运行服务逻辑（供 `pl-service run` 与调试使用）。
pub fn run_console(config: ServiceConfig) -> Result<(), String> {
    run_pipe_loop(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_without_session_returns_error() {
        let state = Arc::new(Mutex::new(ServiceState::new()));
        let resp = dispatch_request(Request::StopSession, &state);
        assert!(matches!(resp, Response::Error { code, .. } if code == "no_active_session"));
        let resp = dispatch_request(Request::GetStats, &state);
        assert!(matches!(resp, Response::Error { code, .. } if code == "no_active_session"));
    }

    #[test]
    fn hello_dispatch_checks_version() {
        let state = Arc::new(Mutex::new(ServiceState::new()));
        let ok = dispatch_request(Request::Hello { version: PROTOCOL_VERSION }, &state);
        assert!(matches!(ok, Response::HelloAck { version, .. } if version == PROTOCOL_VERSION));
        let bad = dispatch_request(Request::Hello { version: PROTOCOL_VERSION + 1 }, &state);
        assert!(matches!(bad, Response::Error { code, .. } if code == "version_mismatch"));
    }
}
