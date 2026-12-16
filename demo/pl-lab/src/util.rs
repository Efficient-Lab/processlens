//! 实验工具通用辅助：参数解析、管理员检测、进程 CPU/内存统计。

use std::collections::HashMap;

/// 解析 `--key value` 形式的参数；无值开关视为 `"true"`。
pub fn parse_flags(args: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(key) = a.strip_prefix("--") {
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(key.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(key.to_string(), "true".to_string());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    map
}

/// 读取 u64 参数（带默认值）。
pub fn get_u64(map: &HashMap<String, String>, key: &str, default: u64) -> u64 {
    map.get(key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// 读取可选字符串参数；标志值为 `"true"` 时视为未提供。
pub fn get_opt(map: &HashMap<String, String>, key: &str) -> Option<String> {
    match map.get(key) {
        Some(v) if v != "true" && !v.is_empty() => Some(v.clone()),
        _ => None,
    }
}

/// 当前进程是否以提升权限（管理员）运行。
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        let res = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut core::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let _ = CloseHandle(token);
        res.is_ok() && elev.TokenIsElevated != 0
    }
}

/// 进程 CPU 时间与内存快照。
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcUsage {
    /// 用户态 + 内核态 CPU 时间（100ns 单位）。
    pub cpu_100ns: u64,
    /// 当前工作集字节数。
    pub working_set: u64,
}

/// 读取当前进程（或指定 PID）的 CPU/内存占用。
pub fn query_usage(pid: Option<u32>) -> ProcUsage {
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let (handle, owned) = match pid {
            Some(p) => match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p) {
                Ok(h) => (h, true),
                Err(_) => return ProcUsage::default(),
            },
            None => (GetCurrentProcess(), false),
        };
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).is_ok();
        let cpu_100ns = if ok {
            let k = ((kernel.dwHighDateTime as u64) << 32) | kernel.dwLowDateTime as u64;
            let u = ((user.dwHighDateTime as u64) << 32) | user.dwLowDateTime as u64;
            k + u
        } else {
            0
        };
        let mut mem = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        let _ = GetProcessMemoryInfo(handle, &mut mem, mem.cb);
        if owned {
            let _ = CloseHandle(handle as HANDLE);
        }
        ProcUsage {
            cpu_100ns,
            working_set: mem.WorkingSetSize as u64,
        }
    }
}
