use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, FreeMibTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// 既有 TCP 连接快照条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpConnection {
    pub pid: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// MIB_TCP_STATE 数值（5 = ESTABLISHED）。
    pub state: u32,
}

/// 枚举当前所有 IPv4/IPv6 TCP 连接（等价 `Get-NetTCPConnection`），无需管理员。
///
/// `pid_filter` 为 Some 时只返回指定 PID 的连接。
pub fn snapshot_tcp_connections(pid_filter: Option<&[u32]>) -> Vec<TcpConnection> {
    let mut out = Vec::new();
    collect_v4(&mut out);
    collect_v6(&mut out);
    if let Some(pids) = pid_filter {
        out.retain(|c| pids.contains(&c.pid));
    }
    log::debug!("TCP 基线快照: {} 条连接", out.len());
    out
}

fn collect_v4(out: &mut Vec<TcpConnection>) {
    let mut size: u32 = 0;
    // 第一次调用获取所需缓冲区大小
    let status = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER.0 && status != 0 {
        log::debug!("GetExtendedTcpTable(IPv4) 首次查询失败: status={status}");
        return;
    }
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            u32::from(AF_INET.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        log::debug!("GetExtendedTcpTable(IPv4) 查询失败: status={status}");
        return;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe {
        std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
            count,
        )
    };
    for row in rows {
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        out.push(TcpConnection {
            pid: row.dwOwningPid,
            local: SocketAddr::new(IpAddr::V4(local_ip), local_port),
            remote: SocketAddr::new(IpAddr::V4(remote_ip), remote_port),
            state: row.dwState,
        });
    }
}

fn collect_v6(out: &mut Vec<TcpConnection>) {
    let mut size: u32 = 0;
    let status = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            u32::from(AF_INET6.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER.0 && status != 0 {
        log::debug!("GetExtendedTcpTable(IPv6) 首次查询失败: status={status}");
        return;
    }
    if size == 0 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let status = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            u32::from(AF_INET6.0),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != 0 {
        log::debug!("GetExtendedTcpTable(IPv6) 查询失败: status={status}");
        return;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe {
        std::slice::from_raw_parts(
            table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
            count,
        )
    };
    for row in rows {
        let local_ip = Ipv6Addr::from(row.ucLocalAddr);
        let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        out.push(TcpConnection {
            pid: row.dwOwningPid,
            local: SocketAddr::new(IpAddr::V6(local_ip), local_port),
            remote: SocketAddr::new(IpAddr::V6(remote_ip), remote_port),
            state: row.dwState,
        });
    }
}

/// 释放 MIB 表内存（保留导出供调用方在自定义查询后清理）。
pub fn free_mib_table(ptr: *const core::ffi::c_void) {
    unsafe { FreeMibTable(ptr) }
}
