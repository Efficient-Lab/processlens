use crate::parse::filetime_to_unix_ms;
use ferrisetw2::parser::Parser;
use ferrisetw2::{EventRecord, SchemaLocator};
use pl_core::model::{NetEvent, NetKind, Protocol};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// 解析 Kernel-Network 事件为统一网络元数据事件。
///
/// 事件 ID 与生命周期映射（依据 manifest 与 2026-12-16 实机 ETL）：
/// - TCPv4：10 Send / 11 Recv / 12 Connect / 13 Disconnect / 14 Retransmit /
///   15 Accept / 16 Reconnect / 17 Fail / 18 Copy
/// - TCPv6：26..34 与 TCPv4 一一对应（33 Fail）
/// - UDPv4：42 Send / 43 Recv / 49 Fail
/// - UDPv6：58 Send / 59 Recv
///
/// 归属 PID 来自事件负载的 `PID` 字段（实测事件头 ProcessID 为 0）。
pub fn parse_network_event(record: &EventRecord, schema_locator: &SchemaLocator) -> Option<NetEvent> {
    let id = record.event_id();
    let (protocol, kind) = classify_event(id)?;

    let schema = match schema_locator.event_schema(record) {
        Ok(s) => s,
        Err(e) => {
            log::debug!("Kernel-Network 事件 {} schema 解析失败: {e:?}", id);
            return None;
        }
    };
    let parser = Parser::create(record, &schema);

    let pid = parse_uint(&parser, "PID")
        .map(|v| v as u32)
        .unwrap_or_else(|| record.process_id());
    let saddr = parse_ip(&parser, "saddr")?;
    let daddr = parse_ip(&parser, "daddr")?;
    let sport = parse_uint(&parser, "sport")? as u16;
    let dport = parse_uint(&parser, "dport")? as u16;
    let size = parse_uint(&parser, "size");
    let conn_id = parse_uint(&parser, "connid").unwrap_or(0);

    // 实机 loopback 样本核对：Accept 事件的 saddr/sport 即本地监听端点，
    // daddr/dport 为远端客户端端点；所有事件统一 local=source、remote=dest。
    let local = SocketAddr::new(saddr, sport);
    let remote = SocketAddr::new(daddr, dport);

    Some(NetEvent {
        timestamp_ms: filetime_to_unix_ms(record.raw_timestamp()),
        pid,
        protocol,
        kind,
        local,
        remote,
        bytes: size,
        conn_id,
    })
}

/// 根据事件 ID 判定协议与生命周期类型。
pub fn classify_event(id: u16) -> Option<(Protocol, NetKind)> {
    let v = match id {
        10 => (Protocol::Tcp, NetKind::Send),
        11 => (Protocol::Tcp, NetKind::Recv),
        12 => (Protocol::Tcp, NetKind::Connect),
        13 => (Protocol::Tcp, NetKind::Disconnect),
        14 => (Protocol::Tcp, NetKind::Retransmit),
        15 => (Protocol::Tcp, NetKind::Accept),
        16 => (Protocol::Tcp, NetKind::Reconnect),
        17 => (Protocol::Tcp, NetKind::Fail),
        18 => (Protocol::Tcp, NetKind::Copy),
        26 => (Protocol::Tcp, NetKind::Send),
        27 => (Protocol::Tcp, NetKind::Recv),
        28 => (Protocol::Tcp, NetKind::Connect),
        29 => (Protocol::Tcp, NetKind::Disconnect),
        30 => (Protocol::Tcp, NetKind::Retransmit),
        31 => (Protocol::Tcp, NetKind::Accept),
        32 => (Protocol::Tcp, NetKind::Reconnect),
        33 => (Protocol::Tcp, NetKind::Fail),
        34 => (Protocol::Tcp, NetKind::Copy),
        42 => (Protocol::Udp, NetKind::Send),
        43 => (Protocol::Udp, NetKind::Recv),
        49 => (Protocol::Udp, NetKind::Fail),
        58 => (Protocol::Udp, NetKind::Send),
        59 => (Protocol::Udp, NetKind::Recv),
        _ => return None,
    };
    Some(v)
}

/// 读取整数字段，兼容 u32/u64/u16/u8。
fn parse_uint(parser: &Parser<'_, '_>, name: &str) -> Option<u64> {
    if let Ok(v) = parser.try_parse::<u64>(name) {
        return Some(v);
    }
    if let Ok(v) = parser.try_parse::<u32>(name) {
        return Some(u64::from(v));
    }
    if let Ok(v) = parser.try_parse::<u16>(name) {
        return Some(u64::from(v));
    }
    if let Ok(v) = parser.try_parse::<u8>(name) {
        return Some(u64::from(v));
    }
    None
}

/// 解析 IP 字段，兼容 TDH Ipv4/Ipv6 输出类型与字符串输出。
fn parse_ip(parser: &Parser<'_, '_>, name: &str) -> Option<IpAddr> {
    if let Ok(ip) = parser.try_parse::<IpAddr>(name) {
        return Some(ip);
    }
    if let Ok(s) = parser.try_parse::<String>(name) {
        if let Ok(ip) = s.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    if let Ok(v) = parser.try_parse::<u32>(name) {
        return Some(IpAddr::V4(Ipv4Addr::from(v)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_tcp_v4_and_v6_lifecycle() {
        assert_eq!(classify_event(10), Some((Protocol::Tcp, NetKind::Send)));
        assert_eq!(classify_event(12), Some((Protocol::Tcp, NetKind::Connect)));
        assert_eq!(classify_event(15), Some((Protocol::Tcp, NetKind::Accept)));
        assert_eq!(classify_event(17), Some((Protocol::Tcp, NetKind::Fail)));
        assert_eq!(classify_event(28), Some((Protocol::Tcp, NetKind::Connect)));
        assert_eq!(classify_event(31), Some((Protocol::Tcp, NetKind::Accept)));
        assert_eq!(classify_event(33), Some((Protocol::Tcp, NetKind::Fail)));
        assert_eq!(classify_event(42), Some((Protocol::Udp, NetKind::Send)));
        assert_eq!(classify_event(59), Some((Protocol::Udp, NetKind::Recv)));
        assert_eq!(classify_event(999), None);
    }
}
