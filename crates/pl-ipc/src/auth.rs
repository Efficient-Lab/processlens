//! 客户端对端身份认证（对应 SEC-FR-1 / T-01）。
//!
//! 命名管道 ACL 限定连接者为本机用户；连接建立后再校验客户端进程身份：
//! 优先签名证书指纹，其次可执行文件路径/SHA-256 哈希（未签名开发构建的 fallback）。

use pl_baseline::identity::{inspect_identity, SignatureStatus};
use pl_baseline::process::query_image_path;
use serde::{Deserialize, Serialize};

/// 客户端进程认证策略。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerPolicy {
    /// 可执行文件路径（大小写不敏感）必须与指定路径一致。
    Path(String),
    /// 可执行文件 SHA-256 必须与指定值一致（开发构建 fallback）。
    Sha256(String),
    /// 签名证书 SHA-1 指纹必须与指定值一致（正式分发推荐）。
    SignerThumbprint(String),
    /// 与给定基准可执行文件同路径或同哈希（用于服务与 GUI 同一构建、自测）。
    SameAs(String),
    /// 多条策略取并集：任一子策略通过即视为认证通过（用于 GUI + 测试工具共存）。
    Any(Vec<PeerPolicy>),
}

/// 认证通过的客户端信息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub pid: u32,
    pub image_path: String,
    pub signature_status: SignatureStatus,
    pub matched_by: String,
}

/// 校验客户端进程身份。任何一步失败都返回 Err，调用方应拒绝连接。
pub fn authenticate_client(pid: u32, policy: &PeerPolicy) -> Result<PeerInfo, String> {
    // 并集策略：任一子策略通过即放行，全部失败时汇总原因
    if let PeerPolicy::Any(policies) = policy {
        if policies.is_empty() {
            return Err("no peer policy configured".into());
        }
        let mut last_err = String::new();
        for p in policies {
            match authenticate_client(pid, p) {
                Ok(info) => return Ok(info),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }
    let image_path = query_image_path(pid).ok_or_else(|| "cannot resolve client image".to_string())?;
    let identity = inspect_identity(&image_path);
    let matched_by = match policy {
        PeerPolicy::Path(expected) => {
            if eq_path(&image_path, expected) {
                "path".to_string()
            } else {
                return Err("client path not allowed".into());
            }
        }
        PeerPolicy::Sha256(expected) => {
            let actual = identity
                .sha256
                .clone()
                .or_else(|| pl_baseline::identity::file_sha256(&image_path).ok())
                .ok_or_else(|| "cannot hash client image".to_string())?;
            if actual.eq_ignore_ascii_case(expected) {
                "sha256".to_string()
            } else {
                return Err("client hash not allowed".into());
            }
        }
        PeerPolicy::SignerThumbprint(expected) => {
            if identity.signature_status != SignatureStatus::Valid {
                return Err("client not validly signed".into());
            }
            match identity.thumbprint.as_deref() {
                Some(t) if t.eq_ignore_ascii_case(expected) => "signer".to_string(),
                _ => return Err("client signer not allowed".into()),
            }
        }
        PeerPolicy::Any(_) => unreachable!("已在函数开头处理"),
        PeerPolicy::SameAs(reference) => {
            if eq_path(&image_path, reference) {
                "path".to_string()
            } else {
                let reference_sha = pl_baseline::identity::file_sha256(reference)
                    .map_err(|_| "cannot hash reference image".to_string())?;
                let actual = identity.sha256.clone().unwrap_or_default();
                if !actual.is_empty() && actual.eq_ignore_ascii_case(&reference_sha) {
                    "sha256".to_string()
                } else {
                    return Err("client identity not allowed".into());
                }
            }
        }
    };
    log::info!(
        "IPC 客户端认证通过: pid={pid} path={image_path} matched_by={matched_by}"
    );
    Ok(PeerInfo {
        pid,
        image_path,
        signature_status: identity.signature_status,
        matched_by,
    })
}

fn eq_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_comparison_is_case_insensitive() {
        assert!(eq_path(r"C:\Apps\ProcessLens.exe", r"c:/apps/processlens.exe"));
        assert!(!eq_path(r"C:\Apps\A.exe", r"C:\Apps\B.exe"));
    }

    #[test]
    fn authenticate_rejects_unknown_pid_and_current_pid_policy() {
        // PID 0 无法解析路径
        assert!(authenticate_client(0, &PeerPolicy::Path("C:\\x.exe".into())).is_err());
        // 当前进程路径应能通过 Path 策略
        let exe = std::env::current_exe().unwrap();
        let exe_s = exe.to_string_lossy().to_string();
        let info = authenticate_client(std::process::id(), &PeerPolicy::Path(exe_s)).unwrap();
        assert_eq!(info.matched_by, "path");
        // 不匹配路径应拒绝
        assert!(authenticate_client(
            std::process::id(),
            &PeerPolicy::Path(r"C:\definitely\not\me.exe".into())
        )
        .is_err());
    }
}
