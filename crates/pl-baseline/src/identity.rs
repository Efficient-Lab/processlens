use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Security::Cryptography::{
    CertGetCertificateContextProperty, CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_SHA1_HASH_PROP_ID,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrustEx, CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_SGNR, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Foundation::HWND;

/// 签名校验结果（对应 Get-AuthenticodeSignature 的分层状态）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Valid,
    NotSigned,
    UnknownError,
    HashMismatch,
    NotTrusted,
    Other,
}

/// App Identity：分层 fallback（签名 > 可执行路径 + 哈希）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    pub path: String,
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    pub thumbprint: Option<String>,
    /// 可执行文件内容 SHA-256（签名缺失时的 fallback 信号）。
    pub sha256: Option<String>,
}

/// 检查可执行文件的签名与身份信号。
pub fn inspect_identity(path: &str) -> AppIdentity {
    let (signature_status, signer, thumbprint) = verify_signature(path);
    let sha256 = if signature_status == SignatureStatus::Valid {
        None
    } else {
        file_sha256(path).ok()
    };
    AppIdentity {
        path: path.to_string(),
        signature_status,
        signer,
        thumbprint,
        sha256,
    }
}

/// 调用 WinVerifyTrust 校验文件签名并提取签名者名称与证书指纹。
fn verify_signature(path: &str) -> (SignatureStatus, Option<String>, Option<String>) {
    let wide_path: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: windows::Win32::Foundation::HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };

    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe { WinVerifyTrustEx(HWND::default(), &mut action, &mut data) };
    let (mut signer, mut thumbprint) = (None, None);
    if status == 0 {
        // 校验成功：从 provider state 中取签名链首证书
        unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let sgnr: *mut CRYPT_PROVIDER_SGNR =
                    WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                if !sgnr.is_null() {
                    let cert: *mut CRYPT_PROVIDER_CERT = WTHelperGetProvCertFromChain(sgnr, 0);
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        let ctx = (*cert).pCert;
                        let mut name_buf = vec![0u16; 512];
                        let n = CertGetNameStringW(
                            ctx,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            None,
                            Some(&mut name_buf),
                        );
                        if n > 1 {
                            signer = Some(String::from_utf16_lossy(&name_buf[..(n as usize - 1)]));
                        }
                        thumbprint = cert_sha1(ctx);
                    }
                }
            }
        }
    }
    // 释放 WinVerifyTrust 状态
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let mut action2: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        WinVerifyTrustEx(HWND::default(), &mut action2, &mut data);
    }

    let mapped = map_status(status);
    log::debug!("签名校验 {path}: status={status:#x} => {mapped:?}");
    (mapped, signer, thumbprint)
}

/// 将 WinVerifyTrust 返回码映射为 SignatureStatus。
fn map_status(code: i32) -> SignatureStatus {
    // TRUST_E_NOSIGNATURE
    if code == 0x800B0100u32 as i32 {
        return SignatureStatus::NotSigned;
    }
    // TRUST_E_EXPLICIT_DISTRUST / TRUST_E_SUBJECT_NOT_TRUSTED
    if code == 0x800B0111u32 as i32 || code == 0x800B0004u32 as i32 {
        return SignatureStatus::NotTrusted;
    }
    // TRUST_E_BAD_DIGEST
    if code == 0x80096010u32 as i32 {
        return SignatureStatus::HashMismatch;
    }
    if code == 0 {
        return SignatureStatus::Valid;
    }
    if code == 0x800B0001u32 as i32 {
        return SignatureStatus::UnknownError;
    }
    SignatureStatus::Other
}

/// 读取证书 SHA-1 指纹。
fn cert_sha1(ctx: *const windows::Win32::Security::Cryptography::CERT_CONTEXT) -> Option<String> {
    let mut size = 0u32;
    unsafe {
        let _ = CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, None, &mut size);
    }
    if size == 0 || size > 64 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        CertGetCertificateContextProperty(
            ctx,
            CERT_SHA1_HASH_PROP_ID,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut size,
        )
    }
    .is_ok();
    if ok {
        Some(buf.iter().map(|b| format!("{b:02X}")).collect())
    } else {
        None
    }
}

/// 计算文件 SHA-256（仅用于未签名 App 的 fallback 身份）。
pub fn file_sha256(path: &str) -> std::io::Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    Ok(sha256_hex(&data))
}

/// 纯 Rust SHA-256 实现，避免为单个 fallback 字段引入额外依赖。
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn status_mapping_covers_unsigned_and_invalid() {
        assert_eq!(map_status(0), SignatureStatus::Valid);
        assert_eq!(map_status(0x800B0100u32 as i32), SignatureStatus::NotSigned);
        assert_eq!(map_status(0x80096010u32 as i32), SignatureStatus::HashMismatch);
        assert_eq!(map_status(0x800B0004u32 as i32), SignatureStatus::NotTrusted);
    }
}
