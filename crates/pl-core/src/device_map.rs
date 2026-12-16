use crate::path_norm::DeviceMap;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

/// 查询当前系统的盘符 → 设备路径映射，构建用于规范化的 `DeviceMap`。
///
/// 对 A–Z 每个可能盘符调用 `QueryDosDeviceW`；不存在的盘符直接跳过，
/// 失败仅记录 debug 日志而不中断（例如无权限或空驱动器）。
pub fn query_device_map() -> DeviceMap {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
        if len == 0 {
            continue;
        }
        // QueryDosDeviceW 可返回多个以 NUL 分隔的设备名，取第一个有效项
        let end = buf.iter().position(|&c| c == 0).unwrap_or(len as usize);
        let os = OsString::from_wide(&buf[..end]);
        let device = os.to_string_lossy().to_string();
        if !device.is_empty() {
            log::debug!("QueryDosDeviceW: {drive} -> {device}");
            pairs.push((device, drive));
        } else {
            log::debug!("QueryDosDeviceW: {drive} 返回空设备名");
        }
    }
    let map = DeviceMap::from_pairs(pairs);
    log::debug!("设备映射加载完成，共 {} 条", map.len());
    map
}
