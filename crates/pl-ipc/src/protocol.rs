use pl_baseline::BaselineSnapshot;
use pl_core::model::{FileEvent, NetEvent};
use pl_core::stats::CaptureStats;
use pl_filemap::MapStats;
use serde::{Deserialize, Serialize};

/// IPC 协议版本。
pub const PROTOCOL_VERSION: u32 = 1;
/// 单帧最大字节数（防止恶意长度导致 OOM）。
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// 单次 FetchEvents 最大返回事件数。
pub const MAX_FETCH_EVENTS: u32 = 5000;
/// 单条字符串字段最大长度（用于 schema 校验）。
pub const MAX_STRING_LEN: usize = 1024;

/// 客户端 → 服务的请求（白名单控制指令 + 筛选后的 Session 数据查询）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// 握手与版本协商。
    Hello { version: u32 },
    /// 启动监控 Session（仅限目标 App PID）。
    StartSession {
        session_id: String,
        target_pids: Vec<u32>,
        ring_capacity: u32,
    },
    /// 停止当前 Session。
    StopSession,
    /// 拉取 ring buffer 中已过滤的目标 App 事件（不含非目标进程数据）。
    FetchEvents { max_events: u32 },
    /// 查询采集统计与映射统计。
    GetStats,
    /// 采集指定 PID 的启动基线快照。
    SnapshotBaseline { target_pids: Vec<u32> },
}

/// 服务 → 客户端的响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    HelloAck { version: u32, server: String },
    SessionStarted { session_id: String },
    SessionStopped { stats: CaptureStats },
    Events {
        file_events: Vec<FileEvent>,
        net_events: Vec<NetEvent>,
        has_more: bool,
        stats: CaptureStats,
    },
    Stats {
        stats: CaptureStats,
        map: MapStats,
    },
    Baseline {
        snapshot: BaselineSnapshot,
    },
    Error { code: String, message: String },
}

impl Request {
    /// schema 校验：字段长度、数量上限、版本范围。不通过返回 Err(原因)。
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Request::Hello { version } => {
                if *version == 0 || *version > 1024 {
                    return Err("invalid protocol version".into());
                }
            }
            Request::StartSession {
                session_id,
                target_pids,
                ring_capacity,
            } => {
                validate_str(session_id, "session_id")?;
                validate_pids(target_pids)?;
                if *ring_capacity == 0 || *ring_capacity > 5_000_000 {
                    return Err("ring_capacity out of range".into());
                }
            }
            Request::StopSession => {}
            Request::FetchEvents { max_events } => {
                if *max_events == 0 || *max_events > MAX_FETCH_EVENTS {
                    return Err("max_events out of range".into());
                }
            }
            Request::GetStats => {}
            Request::SnapshotBaseline { target_pids } => {
                validate_pids(target_pids)?;
            }
        }
        Ok(())
    }
}

fn validate_str(s: &str, name: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > MAX_STRING_LEN {
        return Err(format!("{name} length invalid"));
    }
    Ok(())
}

fn validate_pids(pids: &[u32]) -> Result<(), String> {
    if pids.is_empty() || pids.len() > 1024 {
        return Err("target_pids count invalid".into());
    }
    if pids.iter().any(|p| *p == 0) {
        return Err("target pid 0 invalid".into());
    }
    Ok(())
}

/// 长度前缀 JSON 编解码辅助。
pub mod codec {
    use super::MAX_FRAME_BYTES;
    use serde::de::DeserializeOwned;
    use serde::Serialize;

    /// 将消息编码为 `u32 LE 长度 + JSON`。
    pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
        let json = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        if json.len() > MAX_FRAME_BYTES {
            return Err("frame too large".into());
        }
        let mut out = Vec::with_capacity(4 + json.len());
        out.extend_from_slice(&(json.len() as u32).to_le_bytes());
        out.extend_from_slice(&json);
        Ok(out)
    }

    /// 解析消息长度并做上限校验。
    pub fn decode_len(header: &[u8]) -> Result<usize, String> {
        if header.len() != 4 {
            return Err("bad header".into());
        }
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err("invalid frame length".into());
        }
        Ok(len)
    }

    /// 解析 JSON 帧体。
    pub fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, String> {
        serde_json::from_slice(body).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validation_rejects_bad_inputs() {
        assert!(Request::Hello { version: 1 }.validate().is_ok());
        assert!(Request::Hello { version: 0 }.validate().is_err());
        assert!(Request::StartSession {
            session_id: "s".into(),
            target_pids: vec![1],
            ring_capacity: 10
        }
        .validate()
        .is_ok());
        assert!(Request::StartSession {
            session_id: String::new(),
            target_pids: vec![1],
            ring_capacity: 10
        }
        .validate()
        .is_err());
        assert!(Request::StartSession {
            session_id: "s".into(),
            target_pids: vec![],
            ring_capacity: 10
        }
        .validate()
        .is_err());
        assert!(Request::StartSession {
            session_id: "s".into(),
            target_pids: vec![1],
            ring_capacity: 0
        }
        .validate()
        .is_err());
        assert!(Request::FetchEvents { max_events: 0 }.validate().is_err());
        assert!(Request::FetchEvents { max_events: MAX_FETCH_EVENTS + 1 }
            .validate()
            .is_err());
        assert!(Request::FetchEvents { max_events: 10 }.validate().is_ok());
    }

    #[test]
    fn codec_roundtrip_and_length_guard() {
        let req = Request::Hello { version: 1 };
        let frame = codec::encode_frame(&req).unwrap();
        let len = codec::decode_len(&frame[..4]).unwrap();
        let decoded: Request = codec::decode_body(&frame[4..4 + len]).unwrap();
        assert_eq!(decoded, req);
        assert!(codec::decode_len(&[0, 0, 0, 0]).is_err());
        assert!(codec::decode_len(&u32::MAX.to_le_bytes()).is_err());
    }

    #[test]
    fn unknown_message_type_is_rejected() {
        let raw = br#"{"type":"evil","x":1}"#;
        let res: Result<Request, _> = serde_json::from_slice(raw);
        assert!(res.is_err());
    }
}
