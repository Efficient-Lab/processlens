use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};

/// 进程快照条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub executable: Option<String>,
    pub working_set_bytes: Option<u64>,
}

/// 枚举当前系统进程（ToolHelp + QueryFullProcessImageNameW），无需管理员。
pub fn snapshot_processes(pid_filter: Option<&[u32]>) -> Vec<ProcessEntry> {
    let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) => h,
        Err(e) => {
            log::debug!("CreateToolhelp32Snapshot 失败: {e}");
            return Vec::new();
        }
    };
    if snapshot == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut entries = Vec::new();
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ok = unsafe { Process32FirstW(snapshot, &mut pe) }.is_ok();
    while ok {
        let name = wide_to_string(&pe.szExeFile);
        let pid = pe.th32ProcessID;
        if pid_filter.is_none() || pid_filter.unwrap().contains(&pid) {
            let executable = query_image_path(pid);
            let working_set_bytes = query_working_set(pid);
            entries.push(ProcessEntry {
                pid,
                ppid: pe.th32ParentProcessID,
                name,
                executable,
                working_set_bytes,
            });
        }
        ok = unsafe { Process32NextW(snapshot, &mut pe) }.is_ok();
    }
    let _ = unsafe { CloseHandle(snapshot) };
    log::debug!("进程基线快照: {} 个进程", entries.len());
    entries
}

/// 查询 PID 的完整可执行文件路径。
pub fn query_image_path(pid: u32) -> Option<String> {
    let handle: HANDLE = match unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
    } {
        Ok(h) => h,
        Err(_) => return None,
    };
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let res = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    let _ = unsafe { CloseHandle(handle) };
    if res.is_ok() && len > 0 {
        Some(wide_to_string(&buf[..len as usize]))
    } else {
        None
    }
}

/// 查询 PID 的工作集大小（字节）。
fn query_working_set(pid: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let ok = unsafe { GetProcessMemoryInfo(handle, &mut counters, counters.cb) }.is_ok();
    let _ = unsafe { CloseHandle(handle) };
    if ok {
        Some(counters.WorkingSetSize as u64)
    } else {
        None
    }
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end]).to_string_lossy().to_string()
}
