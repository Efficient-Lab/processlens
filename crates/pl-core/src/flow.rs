use crate::model::{NetEvent, NetKind, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;

/// 按四元组聚合后的网络流（对应 PRD FR-4.1/FR-4.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFlow {
    pub pid: u32,
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub connections: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// 将原始网络事件聚合为流。
///
/// Send 计入上行字节，Recv 计入下行字节；Connect/Accept 计一次连接；
/// 聚合键为 `(pid, protocol, local, remote)`，与 connid 无关（端口复用归并）。
pub fn aggregate_flows(events: &[NetEvent]) -> Vec<NetFlow> {
    let mut map: HashMap<(u32, Protocol, SocketAddr, SocketAddr), NetFlow> = HashMap::new();
    for ev in events {
        let key = (ev.pid, ev.protocol, ev.local, ev.remote);
        let entry = map.entry(key).or_insert_with(|| NetFlow {
            pid: ev.pid,
            protocol: ev.protocol,
            local: ev.local,
            remote: ev.remote,
            connections: 0,
            bytes_out: 0,
            bytes_in: 0,
            first_seen_ms: ev.timestamp_ms,
            last_seen_ms: ev.timestamp_ms,
        });
        entry.first_seen_ms = entry.first_seen_ms.min(ev.timestamp_ms);
        entry.last_seen_ms = entry.last_seen_ms.max(ev.timestamp_ms);
        match ev.kind {
            NetKind::Send => entry.bytes_out += ev.bytes.unwrap_or(0),
            NetKind::Recv => entry.bytes_in += ev.bytes.unwrap_or(0),
            NetKind::Connect | NetKind::Accept => entry.connections += 1,
            _ => {}
        }
    }
    let mut out: Vec<NetFlow> = map.into_values().collect();
    out.sort_by_key(|f| (f.pid, f.protocol, f.local.to_string(), f.remote.to_string()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn sock(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn ev(kind: NetKind, bytes: Option<u64>, ts: i64) -> NetEvent {
        NetEvent {
            timestamp_ms: ts,
            pid: 42,
            protocol: Protocol::Tcp,
            kind,
            local: sock(10, 0, 0, 8, 50000),
            remote: sock(1, 1, 1, 1, 443),
            bytes,
            conn_id: 7,
        }
    }

    #[test]
    fn aggregates_bytes_and_connection_lifecycle() {
        let events = vec![
            ev(NetKind::Connect, Some(0), 100),
            ev(NetKind::Send, Some(120), 110),
            ev(NetKind::Recv, Some(80), 120),
            ev(NetKind::Send, Some(30), 130),
            ev(NetKind::Disconnect, Some(0), 140),
        ];
        let flows = aggregate_flows(&events);
        assert_eq!(flows.len(), 1);
        let f = &flows[0];
        assert_eq!(f.connections, 1);
        assert_eq!(f.bytes_out, 150);
        assert_eq!(f.bytes_in, 80);
        assert_eq!(f.first_seen_ms, 100);
        assert_eq!(f.last_seen_ms, 140);
    }

    #[test]
    fn keeps_distinct_remotes_separate() {
        let mut other = ev(NetKind::Send, Some(5), 200);
        other.remote = sock(8, 8, 8, 8, 53);
        let flows = aggregate_flows(&[ev(NetKind::Send, Some(10), 100), other]);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows.iter().map(|f| f.bytes_out).sum::<u64>(), 15);
    }
}
