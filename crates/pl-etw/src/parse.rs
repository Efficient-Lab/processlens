use ferrisetw2::parser::Parser;

/// Windows FILETIME（1601-01-01 起的 100ns 计数）转 Unix 毫秒。
pub fn filetime_to_unix_ms(quad: i64) -> i64 {
    const SECONDS_BETWEEN_1601_AND_1970: i64 = 11_644_473_600;
    quad / 10_000 - SECONDS_BETWEEN_1601_AND_1970 * 1000
}

/// 依次尝试 u64/u32/u16/u8 读取无符号整数字段。
///
/// ferrisetw2 的 `try_parse` 要求目标类型宽度与属性字节长度一致，
/// 而 Kernel-File/Kernel-Network 的同一字段在不同 Windows 版本可能是 u32 或 u64。
pub fn parse_uint(parser: &Parser<'_, '_>, name: &str) -> Option<u64> {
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

/// 解析 ETW 字符串字段（FileName/FilePath 等）。
pub fn parse_string(parser: &Parser<'_, '_>, name: &str) -> Option<String> {
    parser.try_parse::<String>(name).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_epoch_conversion() {
        // 1970-01-01 00:00:00 UTC 对应 FILETIME 116444736000000000
        assert_eq!(filetime_to_unix_ms(116_444_736_000_000_000), 0);
        // 多 1 秒
        assert_eq!(filetime_to_unix_ms(116_444_736_010_000_000), 1000);
    }
}
