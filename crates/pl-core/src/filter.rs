use std::collections::HashSet;
use std::sync::RwLock;

/// 目标进程 PID 过滤器。
///
/// 支持运行期更新（目标 App 新启动 Helper/子进程时由归属层加入）。
/// 空集合表示当前不归属任何进程，所有事件都会被过滤。
#[derive(Debug, Default)]
pub struct PidFilter {
    pids: RwLock<HashSet<u32>>,
}

impl PidFilter {
    /// 以初始 PID 集合创建过滤器。
    pub fn new(pids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            pids: RwLock::new(pids.into_iter().collect()),
        }
    }

    /// 加入一个归属 PID。
    pub fn add(&self, pid: u32) -> bool {
        self.pids.write().unwrap().insert(pid)
    }

    /// 移除一个 PID。
    pub fn remove(&self, pid: u32) -> bool {
        self.pids.write().unwrap().remove(&pid)
    }

    /// 判断 PID 是否归属目标 App。
    pub fn contains(&self, pid: u32) -> bool {
        self.pids.read().unwrap().contains(&pid)
    }

    /// 返回当前 PID 快照。
    pub fn snapshot(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.pids.read().unwrap().iter().copied().collect();
        v.sort_unstable();
        v
    }

    /// 替换全部 PID。
    pub fn replace(&self, pids: impl IntoIterator<Item = u32>) {
        *self.pids.write().unwrap() = pids.into_iter().collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_filter_rejects_everything() {
        let f = PidFilter::new([]);
        assert!(!f.contains(1));
        assert!(f.snapshot().is_empty());
    }

    #[test]
    fn add_remove_and_replace_track_pids() {
        let f = PidFilter::new([10, 20]);
        assert!(f.contains(20));
        assert!(f.add(30));
        assert!(!f.add(30));
        assert_eq!(f.snapshot(), vec![10, 20, 30]);
        assert!(f.remove(10));
        assert!(!f.contains(10));
        f.replace([99]);
        assert_eq!(f.snapshot(), vec![99]);
    }
}
