//! 命名管道传输层（Windows only）。
//!
//! - 服务端创建带受限 DACL 的命名管道：仅 SYSTEM 与当前用户 SID 可连接，
//!   并设置 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程客户端；
//! - 连接建立后通过 `GetNamedPipeClientProcessId` 获取客户端 PID，并交给
//!   `auth::authenticate_client` 校验路径/哈希/签名，未认证立即断开；
//! - 帧格式为 `u32 LE 长度 + JSON`，长度上限见 `protocol::MAX_FRAME_BYTES`；
//! - 服务端/客户端均为同步阻塞读写，调用方自行决定超时与中止。

use crate::auth::{authenticate_client, PeerInfo, PeerPolicy};
use crate::protocol::codec;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::GetCurrentProcess;

/// 默认管道名（G1 PoC 固定名称，服务安装时可配置）。
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\processlens-g1";

/// 将 Rust 字符串转成带 NUL 结尾的 UTF-16 向量。
fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// 查询当前进程用户 SID 并返回字符串形式（用于构造管道 DACL）。
pub fn current_user_sid_string() -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        windows::Win32::System::Threading::OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| format!("OpenProcessToken 失败: {e}"))?;
        // 先查询所需缓冲区长度
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return Err("GetTokenInformation 返回长度为 0".into());
        }
        let mut buf = vec![0u8; needed as usize];
        let res = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        res.map_err(|e| format!("GetTokenInformation 失败: {e}"))?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_str = windows::core::PWSTR::null();
        ConvertSidToStringSidW(tu.User.Sid, &mut sid_str)
            .map_err(|e| format!("ConvertSidToStringSidW 失败: {e}"))?;
        let out = sid_str.to_string().map_err(|e| format!("SID 转字符串失败: {e}"))?;
        LocalFree(Some(HLOCAL(sid_str.0 as *mut _)));
        Ok(out)
    }
}

/// 构造管道安全描述符：SYSTEM 完全控制 + 当前用户完全控制。
///
/// SDDL 形式：`D:P(A;;GA;;;SY)(A;;GA;;;<userSid>)`，`D:P` 表示受保护 DACL。
fn build_pipe_security_attributes(
    allowed_sid: Option<&str>,
) -> Result<(SECURITY_ATTRIBUTES, PSECURITY_DESCRIPTOR), String> {
    // 默认放行当前进程用户；服务以 SYSTEM 运行时可通过配置显式指定交互用户 SID
    let sid = match allowed_sid {
        Some(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => current_user_sid_string()?,
    };
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})");
    let wide = to_wide(&sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide.as_ptr()),
            1, // SDDL_REVISION_1
            &mut sd,
            None,
        )
        .map_err(|e| format!("安全描述符转换失败: {e}"))?;
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    Ok((sa, sd))
}

/// 安全描述符释放守卫。
struct SdGuard(PSECURITY_DESCRIPTOR);
impl Drop for SdGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                LocalFree(Some(HLOCAL(self.0 .0)));
            }
        }
    }
}

/// 管道句柄封装（自动关闭）。
struct PipeHandle(HANDLE);
impl Drop for PipeHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// 向管道句柄写满全部字节。
fn write_all(handle: HANDLE, data: &[u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < data.len() {
        let mut written = 0u32;
        unsafe {
            WriteFile(handle, Some(&data[offset..]), Some(&mut written), None)
                .map_err(|e| format!("WriteFile 失败: {e}"))?;
        }
        if written == 0 {
            return Err("WriteFile 写入 0 字节".into());
        }
        offset += written as usize;
    }
    Ok(())
}

/// 从管道句柄读满指定字节数。
fn read_exact(handle: HANDLE, buf: &mut [u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut read = 0u32;
        let res = unsafe { ReadFile(handle, Some(&mut buf[offset..]), Some(&mut read), None) };
        if let Err(e) = res {
            let code = e.code().0 as u32;
            if code == ERROR_BROKEN_PIPE.0 {
                return Err("对端已关闭管道".into());
            }
            return Err(format!("ReadFile 失败: {e}"));
        }
        if read == 0 {
            return Err("管道读到 0 字节（对端关闭）".into());
        }
        offset += read as usize;
    }
    Ok(())
}

/// 发送一条消息（自动 JSON 编码与长度前缀）。
pub fn send_message<T: Serialize>(handle: HANDLE, msg: &T) -> Result<(), String> {
    let frame = codec::encode_frame(msg)?;
    write_all(handle, &frame)
}

/// 接收一条消息并在读体前校验长度上限。
pub fn recv_message<T: DeserializeOwned>(handle: HANDLE) -> Result<T, String> {
    let mut header = [0u8; 4];
    read_exact(handle, &mut header)?;
    let len = codec::decode_len(&header)?;
    let mut body = vec![0u8; len];
    read_exact(handle, &mut body)?;
    codec::decode_body(&body)
}

/// 命名管道服务端。
pub struct PipeServer {
    name: String,
    /// 首次创建使用 FILE_FLAG_FIRST_PIPE_INSTANCE，避免抢占已有同名管道；
    /// 后续实例循环复用普通创建标志。
    first_instance: bool,
    /// 覆盖 DACL 中允许访问的用户 SID（服务以 SYSTEM 运行时使用）。
    allowed_sid: Option<String>,
}

impl PipeServer {
    /// 以默认 ACL 初始化服务端描述。
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            first_instance: true,
            allowed_sid: None,
        }
    }

    /// 指定额外放行的用户 SID（覆盖默认的当前进程用户 SID）。
    pub fn with_user_sid(mut self, sid: Option<String>) -> Self {
        self.allowed_sid = sid;
        self
    }

    /// 阻塞等待一个客户端连接；连接后校验客户端身份。
    ///
    /// 返回 `(连接句柄, 客户端身份信息)`。校验失败返回 Err，且连接已关闭。
    /// 句柄所有权交给调用方（通过 [`PipeConnection`] 管理）。
    pub fn accept(&mut self, policy: &PeerPolicy) -> Result<PipeConnection, String> {
        let (sa, sd) = build_pipe_security_attributes(self.allowed_sid.as_deref())?;
        let _sd_guard = SdGuard(sd);
        let wide_name = to_wide(&self.name);
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if self.first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa as *const SECURITY_ATTRIBUTES),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err("CreateNamedPipeW 失败（可能权限不足或管道名被占用）".into());
        }
        self.first_instance = false;
        let pipe = PipeHandle(handle);

        // 同步等待客户端连接；客户端先于 ConnectNamedPipe 打开时返回 ERROR_PIPE_CONNECTED
        match unsafe { ConnectNamedPipe(pipe.0, None) } {
            Ok(()) => {}
            Err(e) if e.code().0 as u32 == ERROR_PIPE_CONNECTED.0 => {}
            Err(e) => return Err(format!("ConnectNamedPipe 失败: {e}")),
        }

        // 获取客户端 PID 并认证
        let mut client_pid = 0u32;
        unsafe { GetNamedPipeClientProcessId(pipe.0, &mut client_pid) }
            .map_err(|e| format!("GetNamedPipeClientProcessId 失败: {e}"))?;
        match authenticate_client(client_pid, policy) {
            Ok(info) => {
                log::info!("管道连接通过认证: pid={} path={}", info.pid, info.image_path);
                Ok(PipeConnection { pipe, peer: info })
            }
            Err(reason) => {
                log::warn!("管道连接认证失败（拒绝）: pid={client_pid} reason={reason}");
                // 主动断开，丢弃未认证连接；PipeHandle Drop 会关闭句柄
                let _ = unsafe { DisconnectNamedPipe(pipe.0) };
                Err(reason)
            }
        }
    }
}

/// 已认证的管道连接。
pub struct PipeConnection {
    pipe: PipeHandle,
    peer: PeerInfo,
}

impl PipeConnection {
    /// 对端身份信息。
    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// 原始句柄（供传输层收发消息）。
    pub fn raw(&self) -> HANDLE {
        self.pipe.0
    }

    /// 发送一条消息。
    pub fn send<T: Serialize>(&self, msg: &T) -> Result<(), String> {
        send_message(self.pipe.0, msg)
    }

    /// 接收一条消息。
    pub fn recv<T: DeserializeOwned>(&self) -> Result<T, String> {
        recv_message(self.pipe.0)
    }

    /// 刷新管道写缓冲。
    pub fn flush(&self) -> Result<(), String> {
        unsafe { FlushFileBuffers(self.pipe.0) }.map_err(|e| format!("FlushFileBuffers 失败: {e}"))
    }

    /// 主动断开当前客户端（服务端用于复用实例前清理）。
    pub fn disconnect(&self) {
        let _ = unsafe { DisconnectNamedPipe(self.pipe.0) };
    }
}

/// 命名管道客户端。
pub struct PipeClient {
    pipe: PipeHandle,
}

impl PipeClient {
    /// 连接指定名称的管道（最多等待 timeout_ms 毫秒）。
    pub fn connect(name: &str, timeout_ms: u32) -> Result<Self, String> {
        let wide_name = to_wide(name);
        // 先尝试等待实例可用；若管道已存在则继续打开
        let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), timeout_ms) };
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide_name.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|e| format!("连接管道 {name} 失败: {e}"))?;
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err(format!("连接管道 {name} 失败：无效句柄"));
        }
        Ok(Self {
            pipe: PipeHandle(handle),
        })
    }

    /// 原始句柄。
    pub fn raw(&self) -> HANDLE {
        self.pipe.0
    }

    /// 发送一条消息。
    pub fn send<T: Serialize>(&self, msg: &T) -> Result<(), String> {
        send_message(self.pipe.0, msg)
    }

    /// 接收一条消息。
    pub fn recv<T: DeserializeOwned>(&self) -> Result<T, String> {
        recv_message(self.pipe.0)
    }
}
