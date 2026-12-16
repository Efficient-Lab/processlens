//! FileObject→path 映射管线（Windows 文件侧主体工程）。
//!
//! Kernel-File 的 Read/Write 事件只携带 FileObject/FileKey 指针与 IOSize，
//! 不带路径。本模块消费 Create/NameCreate/RenamePath/Close 等路径事件维护
//! 指针到路径的映射，并为 Read/Write/Delete/Rename 等事件补全路径。
//!
//! 映射失败时按 PRD 风险条款降级：`path = None`，保留 `fallback_object_id`；
//! 同时累计 `misses` 供 G1 准确率统计。

use pl_core::model::{FileEvent, FileOp};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Kernel-File 事件 ID（与 `Microsoft-Windows-Kernel-File` manifest 对应）。
pub mod event_id {
    pub const NAME_CREATE: u16 = 10;
    pub const NAME_DELETE: u16 = 11;
    pub const CREATE: u16 = 12;
    pub const CLEANUP: u16 = 13;
    pub const CLOSE: u16 = 14;
    pub const READ: u16 = 15;
    pub const WRITE: u16 = 16;
    pub const SET_INFORMATION: u16 = 17;
    pub const SET_DELETE: u16 = 18;
    pub const RENAME: u16 = 19;
    pub const DELETE_PATH: u16 = 26;
    pub const RENAME_PATH: u16 = 27;
    pub const CREATE_NEW_FILE: u16 = 30;
}

/// 从 ETW Kernel-File 解析出的原始事件（仅保留映射所需字段）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFileEvent {
    pub event_id: u16,
    pub timestamp_ms: i64,
    pub pid: u32,
    pub irp: Option<u64>,
    pub file_object: Option<u64>,
    pub file_key: Option<u64>,
    /// Create/CreateNewFile/NameCreate/DeletePath/RenamePath 等事件的路径字段。
    pub path: Option<String>,
    pub io_size: Option<u64>,
    pub status: Option<u32>,
    pub info_class: Option<u32>,
    pub extra_information: Option<u64>,
    pub create_options: Option<u32>,
}

/// 映射管线统计，供 G1 映射准确率验证使用。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapStats {
    /// 路径查表总次数（Read/Write/Delete/Rename/Close 等需要路径的事件）。
    pub lookups: u64,
    /// 通过 FileObject 命中映射的次数。
    pub object_hits: u64,
    /// 通过 FileKey 命中映射的次数。
    pub key_hits: u64,
    /// 查询未命中的次数（映射失败，降级展示）。
    pub misses: u64,
    /// 记录的 Create 路径映射数。
    pub creates: u64,
    /// FileObject 被重新绑定到不同路径的次数（对象复用/重建）。
    pub object_rebindings: u64,
    /// 映射因容量上限被淘汰的次数。
    pub evictions: u64,
    /// 已解析的 Rename 事件数。
    pub renames: u64,
    /// Rename 事件缺少旧路径（仅知道新路径）的次数。
    pub rename_missing_source: u64,
}

/// 对象表 / 键表的容量上限，防止 Close 丢失时无限增长。
const MAX_ENTRIES: usize = 65_536;

/// 映射管线。
#[derive(Debug, Default)]
pub struct FileMapPipeline {
    /// FileObject → 最新已知路径。
    objects: HashMap<u64, String>,
    /// FileKey → 最新已知路径。
    keys: HashMap<u64, String>,
    stats: MapStats,
}

impl FileMapPipeline {
    /// 创建空管线。
    pub fn new() -> Self {
        Self::default()
    }

    /// 处理一条原始事件，产出 0..=1 条归一化文件事件。
    pub fn process(&mut self, ev: &RawFileEvent) -> Option<FileEvent> {
        use event_id::*;
        match ev.event_id {
            // FileKey→路径登记（NameCreate），本身不产出用户可见事件
            NAME_CREATE => {
                if let (Some(key), Some(path)) = (ev.file_key, ev.path.as_deref()) {
                    self.upsert_key(key, path);
                }
                None
            }
            // FileKey 失效
            NAME_DELETE => {
                if let Some(key) = ev.file_key {
                    self.keys.remove(&key);
                }
                None
            }
            // Create（打开/新建通用）：只登记映射，不产出用户可见事件。
            // 实测每次打开已有文件都会触发 12，把它当 Create 会把 Rename/Delete 前的打开误报为新建。
            CREATE => {
                if let Some(path) = ev.path.as_deref() {
                    if let Some(obj) = ev.file_object {
                        self.upsert_object(obj, path);
                    }
                    if let Some(key) = ev.file_key {
                        self.upsert_key(key, path);
                    }
                    self.stats.creates += 1;
                }
                None
            }
            // CreateNewFile：新建文件，建立 FileObject/FileKey 映射并产出 Create
            CREATE_NEW_FILE => {
                self.stats.creates += 1;
                let mut mapped_path: Option<String> = None;
                if let Some(obj) = ev.file_object {
                    if let Some(path) = ev.path.as_deref() {
                        self.upsert_object(obj, path);
                        mapped_path = Some(path.to_string());
                    }
                }
                if let Some(key) = ev.file_key {
                    if let Some(path) = ev.path.as_deref() {
                        self.upsert_key(key, path);
                        if mapped_path.is_none() {
                            mapped_path = Some(path.to_string());
                        }
                    }
                }
                let has_path = mapped_path.is_some();
                if !has_path {
                    self.stats.misses += 1;
                }
                Some(FileEvent {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    operation: FileOp::Create,
                    path: mapped_path,
                    source_path: None,
                    fallback_object_id: if has_path {
                        None
                    } else {
                        ev.file_object.or(ev.file_key)
                    },
                    bytes: None,
                    result: None,
                })
            }
            // Read / Write：仅指针 + IOSize，需查映射
            READ | WRITE => {
                let path = self.resolve(ev);
                let op = if ev.event_id == READ {
                    FileOp::Read
                } else {
                    FileOp::Write
                };
                Some(FileEvent {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    operation: op,
                    fallback_object_id: if path.is_none() { primary_id(ev) } else { None },
                    path,
                    source_path: None,
                    bytes: ev.io_size,
                    result: None,
                })
            }
            // SetDelete：删除标记阶段，与 DeletePath 同时触发会重复计数；
            // 实测 DeletePath(26) 与真值删除次数一致，统一由 DeletePath 产出 Delete。
            SET_DELETE => None,
            // DeletePath：带新/目标 FilePath
            DELETE_PATH => {
                let (old_path, hit) = self.resolve_with_hit(ev);
                let _ = hit;
                if let Some(obj) = ev.file_object {
                    if let Some(p) = ev.path.as_deref() {
                        self.upsert_object(obj, p);
                    }
                }
                let final_path = ev.path.clone().or(old_path);
                Some(FileEvent {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    operation: FileOp::Delete,
                    fallback_object_id: if final_path.is_none() { primary_id(ev) } else { None },
                    path: final_path,
                    source_path: None,
                    bytes: None,
                    result: None,
                })
            }
            // RenamePath：旧路径来自既有映射，新路径来自 FilePath
            RENAME_PATH => {
                self.stats.renames += 1;
                let old_path = self.resolve(ev);
                if old_path.is_none() {
                    self.stats.rename_missing_source += 1;
                }
                if let Some(obj) = ev.file_object {
                    if let Some(p) = ev.path.as_deref() {
                        self.upsert_object(obj, p);
                    }
                }
                if let Some(key) = ev.file_key {
                    if let Some(p) = ev.path.as_deref() {
                        self.upsert_key(key, p);
                    }
                }
                let new_path = ev.path.clone();
                Some(FileEvent {
                    timestamp_ms: ev.timestamp_ms,
                    pid: ev.pid,
                    operation: FileOp::Rename,
                    fallback_object_id: if new_path.is_none() && old_path.is_none() {
                        primary_id(ev)
                    } else {
                        None
                    },
                    path: new_path,
                    source_path: old_path,
                    bytes: None,
                    result: None,
                })
            }
            // 旧式 Rename(19)：只有指针，无新路径；与 RenamePath(27) 成对触发会重复产出，
            // 且用旧路径充当新路径会制造错配，因此只作为映射维护、不产出用户事件。
            RENAME => None,
            CLEANUP => None,
            // Close 是对象生命周期的终点：移除 FileObject 映射，避免指针复用后错配
            CLOSE => {
                if let Some(obj) = ev.file_object {
                    self.objects.remove(&obj);
                }
                None
            }
            _ => None,
        }
    }

    /// 查询 FileObject/FileKey 映射到的路径；未命中计入 misses。
    fn resolve(&mut self, ev: &RawFileEvent) -> Option<String> {
        let (path, hit) = self.resolve_with_hit(ev);
        if hit {
            self.stats.lookups += 1;
            if ev
                .file_object
                .map(|o| self.objects.contains_key(&o))
                .unwrap_or(false)
                && path.is_some()
            {
                self.stats.object_hits += 1;
            } else if path.is_some() {
                self.stats.key_hits += 1;
            }
        } else {
            self.stats.lookups += 1;
            self.stats.misses += 1;
        }
        path
    }

    /// 查询映射且不修改统计，返回 (路径, 是否命中)。
    fn resolve_with_hit(&self, ev: &RawFileEvent) -> (Option<String>, bool) {
        if let Some(obj) = ev.file_object {
            if let Some(p) = self.objects.get(&obj) {
                return (Some(p.clone()), true);
            }
        }
        if let Some(key) = ev.file_key {
            if let Some(p) = self.keys.get(&key) {
                return (Some(p.clone()), true);
            }
        }
        (None, false)
    }

    fn upsert_object(&mut self, obj: u64, path: &str) {
        if let Some(prev) = self.objects.get(&obj) {
            if prev != path {
                self.stats.object_rebindings += 1;
            }
        }
        if self.objects.len() >= MAX_ENTRIES && !self.objects.contains_key(&obj) {
            if let Some(k) = self.objects.keys().next().copied() {
                self.objects.remove(&k);
                self.stats.evictions += 1;
            }
        }
        self.objects.insert(obj, path.to_string());
    }

    fn upsert_key(&mut self, key: u64, path: &str) {
        if self.keys.len() >= MAX_ENTRIES && !self.keys.contains_key(&key) {
            if let Some(k) = self.keys.keys().next().copied() {
                self.keys.remove(&k);
                self.stats.evictions += 1;
            }
        }
        self.keys.insert(key, path.to_string());
    }

    /// 当前映射统计快照。
    pub fn stats(&self) -> MapStats {
        self.stats.clone()
    }

    /// 当前 FileObject 映射数。
    pub fn object_entries(&self) -> usize {
        self.objects.len()
    }

    /// 当前 FileKey 映射数。
    pub fn key_entries(&self) -> usize {
        self.keys.len()
    }
}

/// 降级时优先展示的对象标识。
fn primary_id(ev: &RawFileEvent) -> Option<u64> {
    ev.file_object.or(ev.file_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(id: u16, ts: i64, pid: u32, obj: Option<u64>, key: Option<u64>, path: Option<&str>) -> RawFileEvent {
        RawFileEvent {
            event_id: id,
            timestamp_ms: ts,
            pid,
            irp: Some(1),
            file_object: obj,
            file_key: key,
            path: path.map(str::to_string),
            io_size: None,
            status: None,
            info_class: None,
            extra_information: None,
            create_options: None,
        }
    }

    #[test]
    fn create_new_file_emits_event_and_registers_object() {
        let mut p = FileMapPipeline::new();
        let ev = p
            .process(&create(30, 1000, 42, Some(0xABC), None, Some(r"\Device\HarddiskVolume4\a.txt")))
            .expect("create new file yields event");
        assert_eq!(ev.operation, FileOp::Create);
        assert_eq!(ev.path.as_deref(), Some(r"\Device\HarddiskVolume4\a.txt"));
        assert_eq!(ev.pid, 42);
        assert_eq!(p.object_entries(), 1);
        assert_eq!(p.stats().creates, 1);
    }

    #[test]
    fn open_existing_create_registers_mapping_without_emitting_create() {
        let mut p = FileMapPipeline::new();
        // 12 只是打开已有文件（带 FileName），不得产出 Create 事件，否则把打开误报为新建
        assert!(p
            .process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\Device\HarddiskVolume4\a.txt")))
            .is_none());
        assert_eq!(p.object_entries(), 1);
        assert_eq!(p.stats().creates, 1);
        let mut w = create(16, 1001, 42, Some(0xABC), None, None);
        w.io_size = Some(8);
        let ev = p.process(&w).unwrap();
        assert_eq!(ev.path.as_deref(), Some(r"\Device\HarddiskVolume4\a.txt"));
    }

    #[test]
    fn legacy_rename_event_does_not_emit_duplicate_or_fake_new_path() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\tmp\a.txt")));
        // 19（Rename 旧式事件）与 27(RenamePath) 成对出现，只由 27 产出 Rename
        assert!(p.process(&create(19, 1001, 42, Some(0xABC), None, None)).is_none());
    }

    #[test]
    fn write_resolves_path_via_file_object_and_keeps_io_size() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\Device\HarddiskVolume4\a.txt")));
        let mut w = create(16, 1001, 42, Some(0xABC), Some(0x111), None);
        w.io_size = Some(4096);
        let ev = p.process(&w).expect("write yields event");
        assert_eq!(ev.operation, FileOp::Write);
        assert_eq!(ev.path.as_deref(), Some(r"\Device\HarddiskVolume4\a.txt"));
        assert_eq!(ev.bytes, Some(4096));
        assert_eq!(ev.fallback_object_id, None);
        assert_eq!(p.stats().object_hits, 1);
        assert_eq!(p.stats().misses, 0);
    }

    #[test]
    fn name_create_registers_file_key_for_read_fallback() {
        let mut p = FileMapPipeline::new();
        p.process(&create(10, 900, 42, None, Some(0x555), Some(r"\tmp\b.txt")));
        let mut r = create(15, 1000, 42, Some(0x1), Some(0x555), None);
        r.io_size = Some(64);
        let ev = p.process(&r).unwrap();
        assert_eq!(ev.operation, FileOp::Read);
        assert_eq!(ev.path.as_deref(), Some(r"\tmp\b.txt"));
        assert_eq!(ev.bytes, Some(64));
        assert_eq!(p.stats().key_hits, 1);
    }

    #[test]
    fn close_removes_object_mapping_and_later_write_degrades() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), Some(0x111), Some(r"\tmp\a.txt")));
        assert!(p.process(&create(14, 1001, 42, Some(0xABC), Some(0x111), None)).is_none());
        assert_eq!(p.object_entries(), 0);
        // FileKey 仍在，仍可命中
        let w = p.process(&create(16, 1002, 42, Some(0xABC), Some(0x111), None)).unwrap();
        assert_eq!(w.path.as_deref(), Some(r"\tmp\a.txt"));
        // 清理 FileKey 后彻底失配 -> 降级
        p.process(&create(11, 1003, 42, None, Some(0x111), Some(r"\tmp\a.txt")));
        let w2 = p.process(&create(16, 1004, 42, Some(0xABC), Some(0x111), None)).unwrap();
        assert_eq!(w2.path, None);
        assert_eq!(w2.fallback_object_id, Some(0xABC));
        assert_eq!(p.stats().misses, 1);
    }

    #[test]
    fn rename_path_updates_mapping_and_reports_source_and_destination() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), Some(0x111), Some(r"\tmp\a.txt")));
        let rn = p
            .process(&create(27, 1001, 42, Some(0xABC), Some(0x111), Some(r"\tmp\b.txt")))
            .unwrap();
        assert_eq!(rn.operation, FileOp::Rename);
        assert_eq!(rn.source_path.as_deref(), Some(r"\tmp\a.txt"));
        assert_eq!(rn.path.as_deref(), Some(r"\tmp\b.txt"));
        assert_eq!(p.stats().renames, 1);
        assert_eq!(p.stats().rename_missing_source, 0);
        // 后续 Write 解析到新路径
        let w = p.process(&create(16, 1002, 42, Some(0xABC), Some(0x111), None)).unwrap();
        assert_eq!(w.path.as_deref(), Some(r"\tmp\b.txt"));
    }

    #[test]
    fn rename_without_source_is_counted() {
        let mut p = FileMapPipeline::new();
        let rn = p
            .process(&create(27, 1001, 42, Some(0x9999), None, Some(r"\tmp\new.txt")))
            .unwrap();
        assert_eq!(rn.operation, FileOp::Rename);
        assert_eq!(rn.source_path, None);
        assert_eq!(rn.path.as_deref(), Some(r"\tmp\new.txt"));
        assert_eq!(p.stats().rename_missing_source, 1);
    }

    #[test]
    fn delete_path_emits_delete_event() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\tmp\a.txt")));
        let d = p
            .process(&create(26, 1001, 42, Some(0xABC), None, Some(r"\tmp\a.txt")))
            .unwrap();
        assert_eq!(d.operation, FileOp::Delete);
        assert_eq!(d.path.as_deref(), Some(r"\tmp\a.txt"));
    }

    #[test]
    fn set_delete_is_mapping_only_and_delete_path_emits_delete() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\tmp\a.txt")));
        // 18（SetDelete）与 26（DeletePath）成对出现，只由 26 产出 Delete，避免重复
        assert!(p.process(&create(18, 1001, 42, Some(0xABC), None, None)).is_none());
        let d = p
            .process(&create(26, 1002, 42, Some(0xABC), None, Some(r"\tmp\a.txt")))
            .unwrap();
        assert_eq!(d.operation, FileOp::Delete);
        assert_eq!(d.path.as_deref(), Some(r"\tmp\a.txt"));
    }

    #[test]
    fn object_rebinding_is_counted_as_potential_reuse() {
        let mut p = FileMapPipeline::new();
        p.process(&create(12, 1000, 42, Some(0xABC), None, Some(r"\tmp\a.txt")));
        // 未收到 Close 时同一指针绑定到不同路径
        p.process(&create(12, 1001, 42, Some(0xABC), None, Some(r"\tmp\other.txt")));
        assert_eq!(p.stats().object_rebindings, 1);
    }

    #[test]
    fn unknown_event_ids_are_ignored() {
        let mut p = FileMapPipeline::new();
        assert!(p.process(&create(99, 1000, 42, Some(1), None, None)).is_none());
        assert_eq!(p.stats(), MapStats::default());
    }
}
