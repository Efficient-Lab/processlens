//! 特权服务与客户端之间的认证 IPC（Windows 命名管道）。
//!
//! 模块：
//! - `protocol`：请求/响应白名单枚举与 schema 校验；
//! - `auth`：基于对端进程镜像路径/哈希/签名证书指纹的身份认证；
//! - `pipe`：受限 DACL 的命名管道服务端/客户端与长度前缀 JSON 帧收发。

pub mod auth;
pub mod pipe;
pub mod protocol;

pub use auth::{authenticate_client, PeerInfo, PeerPolicy};
pub use pipe::{
    current_user_sid_string, PipeClient, PipeConnection, PipeServer, DEFAULT_PIPE_NAME,
};
pub use protocol::{Request, Response, PROTOCOL_VERSION};
