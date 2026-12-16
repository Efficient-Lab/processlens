use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use windows::core::{PCWSTR, w};
use windows::Win32::NetworkManagement::Dns::{
    DnsFree, DnsQuery_W, DNS_QUERY_CACHE_ONLY, DNS_RECORDA, DNS_TYPE_A, DNS_TYPE_AAAA,
    DNS_TYPE_PTR,
};

/// DNS 缓存条目（用于 hostname 关联，FR-4.4）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCacheEntry {
    pub hostname: String,
    pub record_type: u16,
    pub addresses: Vec<IpAddr>,
    pub ttl_seconds: u32,
}

/// 采集 DNS 缓存快照（免管理员）。
///
/// 通过 `dnsapi.dll` 的稳定导出 `DnsGetCacheDataTable` 枚举缓存主机名，
/// 再对每个主机名以 `DNS_QUERY_CACHE_ONLY` 查询 A/AAAA 记录。
/// `DnsGetCacheDataTable` 未在 windows crate 生成绑定，这里动态解析；
/// 任一环节失败返回空列表并记录日志，不阻断基线快照。
pub fn snapshot_dns_cache() -> Vec<DnsCacheEntry> {
    let hosts = match enumerate_cache_hosts() {
        Some(h) => h,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    for host in hosts {
        if let Some(entry) = query_cached_host(&host) {
            out.push(entry);
        }
    }
    log::debug!("DNS 缓存快照: {} 个主机名", out.len());
    out
}

/// 将 hostname 解析为 IP 列表（仅查本地缓存，不发起网络请求）。
pub fn resolve_hostname(hostname: &str) -> Option<DnsCacheEntry> {
    query_cached_host(hostname)
}

/// 反向解析 IP → hostname（仅查 PTR 缓存）。
pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let ptr_name = match ip {
        IpAddr::V4(v4) => format!(
            "{}.{}.{}.{}.in-addr.arpa",
            v4.octets()[3],
            v4.octets()[2],
            v4.octets()[1],
            v4.octets()[0]
        ),
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            let mut s = String::new();
            for b in octets.iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0x0f, b >> 4));
            }
            format!("{s}ip6.arpa")
        }
    };
    let wide: Vec<u16> = ptr_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
    let status = unsafe {
        DnsQuery_W(
            PCWSTR(wide.as_ptr()),
            DNS_TYPE_PTR,
            DNS_QUERY_CACHE_ONLY,
            None,
            &mut results,
            None,
        )
    };
    if status.0 != 0 || results.is_null() {
        return None;
    }
    let mut found = None;
    let mut cur = results;
    while !cur.is_null() {
        let rec = unsafe { &*cur };
        if rec.wType == DNS_TYPE_PTR.0 {
            let name_ptr = unsafe { rec.Data.PTR.pNameHost };
            if !name_ptr.is_null() {
                let name = unsafe { name_ptr.to_string() }.ok();
                if let Some(n) = name {
                    if !n.is_empty() {
                        found = Some(n);
                        break;
                    }
                }
            }
        }
        cur = rec.pNext;
    }
    unsafe { DnsFree(Some(results.cast()), windows::Win32::NetworkManagement::Dns::DnsFreeRecordList) };
    found
}

/// 查询单个主机名的本地缓存 A/AAAA 记录。
fn query_cached_host(host: &str) -> Option<DnsCacheEntry> {
    let mut addresses = Vec::new();
    let mut ttl = 0u32;
    let mut record_type = DNS_TYPE_A.0;
    for (qtype, is_v4) in [(DNS_TYPE_A, true), (DNS_TYPE_AAAA, false)] {
        let wide: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
        let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
        let status = unsafe {
            DnsQuery_W(
                PCWSTR(wide.as_ptr()),
                qtype,
                DNS_QUERY_CACHE_ONLY,
                None,
                &mut results,
                None,
            )
        };
        if status.0 != 0 || results.is_null() {
            continue;
        }
        let mut cur = results;
        while !cur.is_null() {
            let rec = unsafe { &*cur };
            if rec.wType == qtype.0 {
                if is_v4 {
                    let addr = unsafe { rec.Data.A.IpAddress };
                    if addr != 0 {
                        addresses.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(addr))));
                        ttl = ttl.max(rec.dwTtl);
                        record_type = DNS_TYPE_A.0;
                    }
                } else {
                    let bytes = unsafe { rec.Data.AAAA.Ip6Address.IP6Byte };
                    if bytes != [0u8; 16] {
                        addresses.push(IpAddr::V6(std::net::Ipv6Addr::from(bytes)));
                        ttl = ttl.max(rec.dwTtl);
                        if record_type == DNS_TYPE_A.0 && addresses.len() == 1 {
                            record_type = DNS_TYPE_AAAA.0;
                        }
                    }
                }
            }
            cur = rec.pNext;
        }
        unsafe { DnsFree(Some(results.cast()), windows::Win32::NetworkManagement::Dns::DnsFreeRecordList) };
    }
    if addresses.is_empty() {
        None
    } else {
        Some(DnsCacheEntry {
            hostname: host.to_string(),
            record_type,
            addresses,
            ttl_seconds: ttl,
        })
    }
}

/// 通过 `DnsGetCacheDataTable`（dnsapi.dll 导出）枚举缓存主机名。
///
/// 结构定义来自公共文档：`DnsGetCacheDataTable(PDNS_CACHE_ENTRY)` 返回链表，
/// `Next` 指向下一条，`pszName` 指向主机名。
fn enumerate_cache_hosts() -> Option<Vec<String>> {
    type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut DnsCacheEntryRaw) -> u32;

    #[repr(C)]
    struct DnsCacheEntryRaw {
        next: *mut DnsCacheEntryRaw,
        name: windows::core::PWSTR,
        wtype: u16,
        dwflags: u32,
        dwttl: u32,
        dwreserved: u32,
    }

    let module = unsafe {
        windows::Win32::System::LibraryLoader::GetModuleHandleW(PCWSTR(w!("dnsapi.dll").as_ptr()))
    };
    let module = match module {
        Ok(h) => h,
        Err(e) => {
            log::debug!("加载 dnsapi.dll 失败: {e}");
            return None;
        }
    };
    let proc = unsafe {
        windows::Win32::System::LibraryLoader::GetProcAddress(
            module,
            windows::core::s!("DnsGetCacheDataTable"),
        )
    };
    let func: DnsGetCacheDataTableFn = match proc {
        Some(p) => unsafe { std::mem::transmute(p) },
        None => {
            log::debug!("dnsapi.dll 未导出 DnsGetCacheDataTable");
            return None;
        }
    };
    let mut head = DnsCacheEntryRaw {
        next: std::ptr::null_mut(),
        name: windows::core::PWSTR::null(),
        wtype: 0,
        dwflags: 0,
        dwttl: 0,
        dwreserved: 0,
    };
    let count = unsafe { func(&mut head) };
    log::debug!("DnsGetCacheDataTable 返回 {count} 条");
    let mut hosts = Vec::new();
    let mut cur = head.next;
    let mut guard = 0usize;
    while !cur.is_null() && guard < 4096 {
        let entry = unsafe { &*cur };
        if !entry.name.is_null() {
            let name = unsafe { entry.name.to_string() }.unwrap_or_default();
            if !name.is_empty() {
                hosts.push(name);
            }
        }
        cur = entry.next;
        guard += 1;
    }
    Some(hosts)
}
