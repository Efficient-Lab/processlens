use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// 简单有界 ring buffer（按时间顺序入队，消费者整体 drain）。
///
/// 溢出时丢弃新入队项并累加 `dropped`，满足 NFR-1.2/SEC-FR-9：
/// 事件丢失必须可计数、可披露。
pub struct EventRing<T> {
    inner: Mutex<VecDeque<T>>,
    capacity: usize,
    dropped: AtomicU64,
    pushed: AtomicU64,
}

impl<T> EventRing<T> {
    /// 创建容量为 `capacity` 的 ring buffer。
    /// 不预分配 `VecDeque` 容量，避免大容量配置下启动即占用大量 RSS（事件量少时按需增长）。
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            capacity: capacity.max(1),
            dropped: AtomicU64::new(0),
            pushed: AtomicU64::new(0),
        }
    }

    /// 尝试入队；队列已满时返回 false 且丢弃该元素。
    pub fn push(&self, item: T) -> bool {
        let mut q = self.inner.lock().unwrap();
        if q.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        q.push_back(item);
        self.pushed.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// 取出当前全部元素（保持入队顺序）。
    pub fn drain(&self) -> Vec<T> {
        let mut q = self.inner.lock().unwrap();
        q.drain(..).collect()
    }

    /// 最多取出 `max` 个元素（保持入队顺序），剩余元素留在队列中。
    ///
    /// 用于 IPC 分页拉取，避免一次拉取过多事件或丢失未返回数据。
    pub fn drain_up_to(&self, max: usize) -> Vec<T> {
        let mut q = self.inner.lock().unwrap();
        let n = max.min(q.len());
        q.drain(..n).collect()
    }

    /// 当前队列长度。
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 累计因容量不足丢弃的数量。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 累计成功入队数量。
    pub fn pushed(&self) -> u64 {
        self.pushed.load(Ordering::Relaxed)
    }

    /// 容量。
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_drops_overflow_and_counts_it() {
        let ring = EventRing::new(2);
        assert!(ring.push(1));
        assert!(ring.push(2));
        assert!(!ring.push(3));
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.dropped(), 1);
        assert_eq!(ring.pushed(), 2);
        assert_eq!(ring.drain(), vec![1, 2]);
        assert!(ring.is_empty());
    }

    #[test]
    fn ring_accepts_after_drain() {
        let ring = EventRing::new(1);
        assert!(ring.push("a"));
        assert!(!ring.push("b"));
        assert_eq!(ring.drain(), vec!["a"]);
        assert!(ring.push("b"));
        assert_eq!(ring.dropped(), 1);
    }

    #[test]
    fn drain_up_to_keeps_remaining_events() {
        let ring = EventRing::new(4);
        for i in 0..4 {
            assert!(ring.push(i));
        }
        assert_eq!(ring.drain_up_to(2), vec![0, 1]);
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.drain_up_to(10), vec![2, 3]);
        assert!(ring.is_empty());
    }

    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let ring = EventRing::new(0);
        assert_eq!(ring.capacity(), 1);
        assert!(ring.push(7));
    }
}
