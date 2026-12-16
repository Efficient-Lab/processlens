use crate::parse::{filetime_to_unix_ms, parse_string, parse_uint};
use ferrisetw2::parser::Parser;
use ferrisetw2::{EventRecord, SchemaLocator};
use pl_filemap::{RawFileEvent, event_id};

/// 判断事件是否属于 FileObject→path 映射需要处理的范围。
pub fn is_mapping_event(event_id: u16) -> bool {
    matches!(
        event_id,
        event_id::NAME_CREATE
            | event_id::NAME_DELETE
            | event_id::CREATE
            | event_id::CREATE_NEW_FILE
            | event_id::CLOSE
            | event_id::READ
            | event_id::WRITE
            | event_id::SET_DELETE
            | event_id::RENAME
            | event_id::DELETE_PATH
            | event_id::RENAME_PATH
    )
}

/// 解析 Kernel-File 事件为原始文件事件。
///
/// 字段映射依据 2026-12-16 实机 ETL 解码结果：
/// - 10/11（NameCreate/NameDelete）：FileKey + FileName
/// - 12/30（Create/CreateNewFile）：Irp + FileObject + FileName
/// - 15/16（Read/Write）：Irp + FileObject + FileKey + IOSize
/// - 26/27（DeletePath/RenamePath）：Irp + FileObject + FileKey + FilePath
/// - 14（Close）：Irp + FileObject + FileKey
pub fn parse_file_event(record: &EventRecord, schema_locator: &SchemaLocator) -> Option<RawFileEvent> {
    let id = record.event_id();
    if !is_mapping_event(id) {
        return None;
    }
    let schema = match schema_locator.event_schema(record) {
        Ok(s) => s,
        Err(e) => {
            log::debug!("Kernel-File 事件 {} schema 解析失败: {e:?}", id);
            return None;
        }
    };
    let parser = Parser::create(record, &schema);

    let path = match id {
        event_id::DELETE_PATH | event_id::RENAME_PATH => {
            parse_string(&parser, "FilePath").or_else(|| parse_string(&parser, "FileName"))
        }
        _ => parse_string(&parser, "FileName"),
    };

    Some(RawFileEvent {
        event_id: id,
        timestamp_ms: filetime_to_unix_ms(record.raw_timestamp()),
        pid: record.process_id(),
        irp: parse_uint(&parser, "Irp"),
        file_object: parse_uint(&parser, "FileObject"),
        file_key: parse_uint(&parser, "FileKey"),
        path,
        io_size: parse_uint(&parser, "IOSize"),
        status: parse_uint(&parser, "Status").map(|v| v as u32),
        info_class: parse_uint(&parser, "InfoClass").map(|v| v as u32),
        extra_information: parse_uint(&parser, "ExtraInformation"),
        create_options: parse_uint(&parser, "CreateOptions").map(|v| v as u32),
    })
}
