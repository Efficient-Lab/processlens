use crate::device_map;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// 把 Windows 内核设备路径转换为盘符路径的映射表。
///
/// 条目形如 `\Device\HarddiskVolume4` → `C:`，来自 `QueryDosDeviceW`。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMap {
    /// 按设备前缀长度降序保存，保证最长前缀优先匹配。
    entries: Vec<(String, String)>,
}

impl DeviceMap {
    /// 从 `(设备前缀, 盘符)` 对构造，自动去除末尾反斜杠并排序。
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut entries: Vec<(String, String)> = pairs
            .into_iter()
            .map(|(dev, drive)| (trim_device_prefix(&dev), trim_drive_prefix(&drive)))
            .filter(|(dev, drive)| !dev.is_empty() && !drive.is_empty())
            .collect();
        entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        entries.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
        Self { entries }
    }

    /// 条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 将内核设备路径前缀替换为盘符；无匹配时返回 None。
    pub fn map_device_path(&self, path: &str) -> Option<String> {
        for (dev, drive) in &self.entries {
            if let Some(rest) = strip_prefix_ignore_case(path, dev) {
                let rest = rest.trim_start_matches('\\');
                if rest.is_empty() {
                    return Some(format!("{drive}\\"));
                }
                return Some(format!("{drive}\\{rest}"));
            }
        }
        None
    }
}

/// 去除设备前缀末尾多余的反斜杠（保留 `\Device\Xxx` 形式）。
fn trim_device_prefix(dev: &str) -> String {
    let mut s = dev.trim().to_string();
    while s.ends_with('\\') && s.len() > 1 {
        s.pop();
    }
    s
}

/// 规范化盘符为 `X:` 大写形式（接受 `C:`、`C:\`、`c`）。
fn trim_drive_prefix(drive: &str) -> String {
    let s = drive.trim().trim_end_matches(['\\', '/']);
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        format!("{}{}", (bytes[0] as char).to_ascii_uppercase(), ':')
    } else if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        s.to_string()
    }
}

/// 大小写不敏感前缀剥离，返回剩余部分。
fn strip_prefix_ignore_case<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if path.len() < prefix.len() {
        return None;
    }
    let (head, rest) = path.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(rest)
    } else {
        None
    }
}

/// 进程级缓存的系统设备映射。
pub fn system_device_map() -> &'static DeviceMap {
    static MAP: OnceLock<DeviceMap> = OnceLock::new();
    MAP.get_or_init(device_map::query_device_map)
}

/// 规范化 Windows 路径：
/// - 剥离 `\\?\` 长路径前缀与 `\\?\UNC\`；
/// - 将 `\Device\HarddiskVolumeN\...` 转为盘符路径（依据 `map`）；
/// - 合并重复反斜杠（保留 UNC 开头双反斜杠）；
/// - 不做文件系统访问，可在单测中离线验证。
pub fn normalize_path(raw: &str, map: &DeviceMap) -> String {
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        return String::new();
    }

    let mut s = trimmed.to_string();

    // `\\?\UNC\server\share` → `\\server\share`
    if s.len() >= 8 && s[..8].eq_ignore_ascii_case("\\\\?\\UNC\\") {
        s = format!("\\\\{}", &s[8..]);
    } else if let Some(rest) = s.strip_prefix("\\\\?\\") {
        s = rest.to_string();
    }

    // 设备路径映射（未匹配时保留原始内核路径作为降级展示）
    let is_device = s.len() >= 8 && s[..8].eq_ignore_ascii_case("\\Device\\");
    if is_device {
        if let Some(mapped) = map.map_device_path(&s) {
            s = mapped;
        } else {
            return collapse_separators(&s, false);
        }
    }

    let is_unc = s.starts_with("\\\\");
    s = collapse_separators(&s, is_unc);
    if !is_unc && !is_device {
        if s.len() >= 2 && s.as_bytes()[1] == b':' && !s[2..].starts_with('\\') && s.len() > 2 {
            s.insert(2, '\\');
        }
    }
    s
}

/// 合并重复的反斜杠，`keep_leading_double` 为 true 时保留 UNC 开头双斜杠。
fn collapse_separators(input: &str, keep_leading_double: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_backslash = false;
    for (idx, ch) in input.chars().enumerate() {
        if ch == '/' || ch == '\\' {
            if prev_backslash {
                if keep_leading_double && idx == 1 && out.len() == 1 {
                    out.push('\\');
                }
                continue;
            }
            out.push('\\');
            prev_backslash = true;
            continue;
        }
        prev_backslash = false;
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_map() -> DeviceMap {
        DeviceMap::from_pairs([
            (r"\Device\HarddiskVolume4".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume1\".to_string(), "D:".to_string()),
        ])
    }

    #[test]
    fn maps_device_path_to_drive_letter() {
        let m = test_map();
        assert_eq!(
            normalize_path(r"\Device\HarddiskVolume4\Users\alice\a.txt", &m),
            r"C:\Users\alice\a.txt"
        );
        assert_eq!(
            normalize_path(r"\Device\HarddiskVolume1\work\b.txt", &m),
            r"D:\work\b.txt"
        );
    }

    #[test]
    fn keeps_longest_device_prefix() {
        let m = DeviceMap::from_pairs([
            (r"\Device\HarddiskVolume1".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume10".to_string(), "E:".to_string()),
        ]);
        assert_eq!(normalize_path(r"\Device\HarddiskVolume10\x", &m), r"E:\x");
        assert_eq!(normalize_path(r"\Device\HarddiskVolume1\x", &m), r"D:\x");
    }

    #[test]
    fn maps_device_path_case_insensitively() {
        let m = test_map();
        assert_eq!(
            normalize_path(r"\device\harddiskvolume4\tmp\x.txt", &m),
            r"C:\tmp\x.txt"
        );
    }

    #[test]
    fn unmapped_device_path_is_preserved() {
        let m = test_map();
        let raw = r"\Device\HarddiskVolume9\secret\x";
        assert_eq!(normalize_path(raw, &m), raw);
    }

    #[test]
    fn strips_long_path_prefix_and_unc_prefix() {
        let m = test_map();
        assert_eq!(normalize_path(r"\\?\C:\a\b.txt", &m), r"C:\a\b.txt");
        assert_eq!(
            normalize_path(r"\\?\UNC\server\share\file.txt", &m),
            r"\\server\share\file.txt"
        );
    }

    #[test]
    fn collapses_duplicate_separators() {
        let m = test_map();
        assert_eq!(normalize_path(r"C:\\a\\\\b.txt", &m), r"C:\a\b.txt");
        assert_eq!(
            normalize_path(r"\\server\\share//file.txt", &m),
            r"\\server\share\file.txt"
        );
    }

    #[test]
    fn trims_nul_and_whitespace_terminators() {
        let m = test_map();
        assert_eq!(normalize_path("C:\\a\\b.txt\0", &m), r"C:\a\b.txt");
        assert_eq!(normalize_path("   ", &m), "");
    }

    #[test]
    fn accepts_drive_forms() {
        let m = DeviceMap::from_pairs([(r"\Device\X".into(), r"c:\".into())]);
        assert_eq!(normalize_path(r"\Device\X\a", &m), r"C:\a");
        assert_eq!(m.len(), 1);
    }
}
