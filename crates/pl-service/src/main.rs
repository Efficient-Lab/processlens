//! ProcessLens G1 特权服务可执行程序。
//!
//! 子命令：
//! - `run [--pipe NAME]`：控制台前台运行管道服务循环（调试用，需要管理员以启动 ETW）；
//! - `service`：SCM 服务入口（由 Windows 服务管理器调用）；
//! - `install [--pipe NAME]`：注册为按需启动的本地服务（需要管理员）；
//! - `uninstall`：停止并删除服务（需要管理员）；
//! - `start` / `stop`：启动/停止已注册服务（需要管理员）。

use pl_ipc::PeerPolicy;
use pl_service::{run_pipe_loop, ServiceConfig, DEFAULT_PIPE, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
use windows::Win32::System::Services::{
    ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    StartServiceW, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, CloseServiceHandle,
};

/// 服务退出标志（SCM 控制处理器置位，主循环轮询）。
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// 服务状态句柄以整数形式保存，便于在 extern "system" 回调中访问。
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

/// 将字符串转成带 NUL 结尾的 UTF-16。
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// 根据当前可执行文件路径与管道名构造 ServiceConfig。
fn config_from_args(pipe_name: String) -> ServiceConfig {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let shutdown = Arc::new(AtomicBool::new(false));
    // 服务以 SYSTEM 运行时，默认 DACL 只放行 SYSTEM，交互用户需要显式提供 SID
    // （环境变量 PROCESSLENS_USER_SID，或控制台提权运行时默认当前用户）
    let allowed_user_sid = std::env::var("PROCESSLENS_USER_SID").ok();
    // 默认只信任与自身同路径/同哈希的客户端；可通过 PROCESSLENS_ALLOW_PEER 追加
    // 一个允许的客户端可执行文件路径（G1 PoC 阶段 GUI/工具尚未签名）。
    let mut policies = vec![PeerPolicy::SameAs(exe)];
    if let Ok(peer) = std::env::var("PROCESSLENS_ALLOW_PEER") {
        if !peer.trim().is_empty() {
            policies.push(PeerPolicy::Path(peer));
        }
    }
    ServiceConfig {
        pipe_name,
        peer_policy: PeerPolicy::Any(policies),
        allowed_user_sid,
        shutdown,
    }
}

/// 解析可选的 `--pipe NAME` 参数。
fn parse_pipe_arg(args: &[String]) -> String {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--pipe" && i + 1 < args.len() {
            return args[i + 1].clone();
        }
        i += 1;
    }
    DEFAULT_PIPE.to_string()
}

/// 构造服务状态的辅助函数。
fn make_status(state: SERVICE_STATUS_CURRENT_STATE, controls: u32) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    }
}

/// SCM 控制处理器：收到 STOP/SHUTDOWN 时置位退出标志。
unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SHUTDOWN.store(true, Ordering::SeqCst);
            let handle = SERVICE_STATUS_HANDLE(STATUS_HANDLE.load(Ordering::SeqCst) as *mut _);
            if !handle.is_invalid() {
                let status = make_status(SERVICE_STOP_PENDING, 0);
                let _ = SetServiceStatus(handle, &status);
            }
            0
        }
        _ => 0,
    }
}

/// 服务主函数：注册控制处理器并启动管道服务循环。
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name_wide = to_wide(SERVICE_NAME);
    let handle = match RegisterServiceCtrlHandlerExW(
        PCWSTR(name_wide.as_ptr()),
        Some(service_ctrl_handler),
        None,
    ) {
        Ok(h) => h,
        Err(e) => {
            log::error!("RegisterServiceCtrlHandlerExW 失败: {e}");
            return;
        }
    };
    STATUS_HANDLE.store(handle.0 as usize, Ordering::SeqCst);
    let running = make_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    let _ = SetServiceStatus(handle, &running);

    // 服务运行期间管道循环在后台线程执行，主线程等待退出标志
    SHUTDOWN.store(false, Ordering::SeqCst);
    let mut cfg = config_from_args(DEFAULT_PIPE.to_string());
    // 让服务循环读取同一个全局退出标志
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    cfg.shutdown = shutdown_flag;
    let worker_flag = Arc::clone(&cfg.shutdown);
    let join = std::thread::spawn(move || {
        if let Err(e) = run_pipe_loop(cfg) {
            log::error!("服务管道循环异常退出: {e}");
        }
    });
    while !SHUTDOWN.load(Ordering::SeqCst) {
        worker_flag.store(SHUTDOWN.load(Ordering::SeqCst), Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    worker_flag.store(true, Ordering::SeqCst);
    let _ = join.join();
    let stopped = make_status(SERVICE_STOPPED, 0);
    let _ = SetServiceStatus(handle, &stopped);
}

/// 以 SCM 服务方式运行（由服务管理器启动）。
fn run_as_service() -> Result<(), String> {
    let name_wide = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name_wide.as_ptr() as *mut u16),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|e| format!("StartServiceCtrlDispatcherW 失败: {e}"))
}

/// 安装服务：注册为按需启动，二进制路径附带 `service` 子命令。
fn install_service() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("获取当前 exe 失败: {e}"))?;
    let bin_path = format!("\"{}\" service", exe.to_string_lossy());
    let name_wide = to_wide(SERVICE_NAME);
    let display_wide = to_wide(SERVICE_DISPLAY_NAME);
    let bin_wide = to_wide(&bin_path);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .map_err(|e| format!("OpenSCManagerW 失败（需要管理员）: {e}"))?;
        let svc = CreateServiceW(
            scm,
            PCWSTR(name_wide.as_ptr()),
            PCWSTR(display_wide.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin_wide.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        );
        let _ = CloseServiceHandle(scm);
        match svc {
            Ok(h) => {
                let _ = CloseServiceHandle(h);
                log::info!("服务 {SERVICE_NAME} 安装成功: {bin_path}");
                Ok(())
            }
            Err(e) => Err(format!("CreateServiceW 失败（可能已存在或权限不足）: {e}")),
        }
    }
}

/// 停止并删除服务。
fn uninstall_service() -> Result<(), String> {
    let name_wide = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS)
            .map_err(|e| format!("OpenSCManagerW 失败（需要管理员）: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(name_wide.as_ptr()), SERVICE_STOP | 0x00020000)
            .map_err(|e| format!("OpenServiceW 失败: {e}"))?;
        let mut status = SERVICE_STATUS::default();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        std::thread::sleep(std::time::Duration::from_millis(500));
        let res = DeleteService(svc);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("DeleteService 失败: {e}"))?;
    }
    log::info!("服务 {SERVICE_NAME} 已卸载");
    Ok(())
}

/// 启动服务并等待进入 RUNNING 状态（最多 10 秒）。
fn start_service() -> Result<(), String> {
    let name_wide = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW 失败（需要管理员）: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(name_wide.as_ptr()), SERVICE_START)
            .map_err(|e| format!("OpenServiceW 失败: {e}"))?;
        let res = StartServiceW(svc, None);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("StartServiceW 失败: {e}"))?;
    }
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let st = query_service_state()?;
        if st == SERVICE_RUNNING {
            log::info!("服务已进入 RUNNING 状态");
            return Ok(());
        }
    }
    Err("等待服务启动超时".into())
}

/// 查询服务名的当前状态。
pub fn query_service_state() -> Result<SERVICE_STATUS_CURRENT_STATE, String> {
    let name_wide = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW 失败: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(name_wide.as_ptr()), 0x0004 /* SERVICE_QUERY_STATUS */)
            .map_err(|e| format!("OpenServiceW 失败: {e}"))?;
        let mut buf = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
        let mut needed = 0u32;
        let res = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buf),
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("QueryServiceStatusEx 失败: {e}"))?;
        let spp = &*(buf.as_ptr() as *const SERVICE_STATUS_PROCESS);
        Ok(spp.dwCurrentState)
    }
}

/// 发送 STOP 控制并等待服务停止（最多 10 秒）。
fn stop_service() -> Result<(), String> {
    let name_wide = to_wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW 失败（需要管理员）: {e}"))?;
        let svc = OpenServiceW(scm, PCWSTR(name_wide.as_ptr()), SERVICE_STOP)
            .map_err(|e| format!("OpenServiceW 失败: {e}"))?;
        let mut status = SERVICE_STATUS::default();
        let res = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("ControlService(STOP) 失败: {e}"))?;
    }
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if query_service_state()? == SERVICE_STOPPED {
            return Ok(());
        }
    }
    Err("等待服务停止超时".into())
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let result = match cmd {
        "run" => {
            let pipe = parse_pipe_arg(&args[1..]);
            let cfg = config_from_args(pipe);
            log::info!("以控制台模式运行服务，管道 {}", cfg.pipe_name);
            run_pipe_loop(cfg)
        }
        "service" => run_as_service(),
        "install" => install_service(),
        "uninstall" => uninstall_service(),
        "start" => start_service(),
        "stop" => stop_service(),
        _ => {
            eprintln!("用法: pl-service <run [--pipe NAME] | service | install | uninstall | start | stop>");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        log::error!("命令失败: {e}");
        eprintln!("错误: {e}");
        std::process::exit(1);
    }
}

// 占位：避免未使用导入警告（HANDLE/WIN32_ERROR 在某些 feature 组合下未用到）
#[allow(dead_code)]
fn _unused(_: HANDLE, _: WIN32_ERROR) {}
