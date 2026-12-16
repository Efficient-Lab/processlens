//! 文件/网络负载子进程：执行已知真值操作并记录真值 JSON，用于映射准确率与性能压测。
//!
//! 作为独立子进程运行，使 ETW 事件归属 PID 与压测父进程隔离；真值记录写在工作目录之外。

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 真值操作记录。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TruthOp {
    /// 归一化操作类型：create/write/read/rename/delete。
    pub op: String,
    /// 操作目标路径（rename 为新路径）。
    pub path: String,
    /// rename 时的源路径。
    pub source_path: Option<String>,
    /// 写入/读取字节数。
    pub bytes: Option<u64>,
}

/// 子进程运行参数。
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub dir: PathBuf,
    pub out_file: PathBuf,
    pub duration_sec: u64,
    pub threads: usize,
    /// 若指定，子进程等待该文件出现后再开始负载（供父进程先启动 ETW 采集）。
    pub wait_for_file: Option<PathBuf>,
    /// 是否附带 loopback TCP 流量（产生 Kernel-Network 事件）。
    pub net: bool,
}

/// 运行负载并写出真值文件。
pub fn run_worker(cfg: &WorkerConfig) -> Result<(), String> {
    if let Some(go) = &cfg.wait_for_file {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !go.exists() {
            if Instant::now() > deadline {
                return Err("等待启动信号文件超时".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fs::create_dir_all(&cfg.dir).map_err(|e| format!("创建负载目录失败: {e}"))?;
    // 真值中统一使用规范化的绝对路径（反斜杠形式）
    let base = normalize_dir(&cfg.dir);
    let truth: Arc<Mutex<Vec<TruthOp>>> = Arc::new(Mutex::new(Vec::new()));
    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.duration_sec);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let mut handles = Vec::new();
    for tid in 0..cfg.threads.max(1) {
        let base = base.clone();
        let truth = Arc::clone(&truth);
        let stop = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || {
            worker_loop(tid, &base, deadline, &truth, &stop);
        }));
    }
    if cfg.net {
        let stop_net = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || {
            net_loop(stop_net);
        }));
    }
    // 监控线程：到达截止时间后置位停止标志，确保 loopback 网络线程也能退出
    let stop_watch = Arc::clone(&stop);
    std::thread::spawn(move || {
        let now = Instant::now();
        if deadline > now {
            std::thread::sleep(deadline - now);
        }
        stop_watch.store(true, std::sync::atomic::Ordering::Relaxed);
    });
    for h in handles {
        let _ = h.join();
    }
    let ops = truth.lock().unwrap().clone();
    fs::write(&cfg.out_file, serde_json::to_vec(&ops).unwrap_or_default())
        .map_err(|e| format!("写入真值文件失败: {e}"))?;
    Ok(())
}

/// 将目录路径转为反斜杠形式，保证与 ETW 规范化输出可比。
/// 先做 canonicalize 去除 8.3 短名与 `\\?\` 前缀，避免真值与 ETW 路径不一致。
fn normalize_dir(dir: &Path) -> String {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let s = canon.to_string_lossy().to_string();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.replace('/', "\\").trim_end_matches('\\').to_string()
}

/// 单个线程的压力循环：create → write → read → rename → delete。
fn worker_loop(
    tid: usize,
    base: &str,
    deadline: Instant,
    truth: &Arc<Mutex<Vec<TruthOp>>>,
    stop: &Arc<std::sync::atomic::AtomicBool>,
) {
    let mut seq = 0u64;
    let payload = vec![0xA5u8; 4096];
    while Instant::now() < deadline && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        seq += 1;
        let p_create = format!("{base}\\t{tid}_s{seq}.a");
        let p_rename = format!("{base}\\t{tid}_s{seq}.b");
        // Create（读写句柄，后续 write 后还能 seek 回读，保证 read 真值成立）
        let mut file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p_create)
        {
            Ok(f) => f,
            Err(_) => continue,
        };
        record(truth, "create", &p_create, None, None);
        // Write
        if file.write_all(&payload).is_ok() {
            let _ = file.flush();
            record(truth, "write", &p_create, None, Some(payload.len() as u64));
        }
        // Read（先回到开头）
        let _ = file.seek(SeekFrom::Start(0));
        let mut buf = vec![0u8; payload.len()];
        if file.read_exact(&mut buf).is_ok() {
            record(truth, "read", &p_create, None, Some(buf.len() as u64));
        }
        drop(file);
        // Rename（追加序号避免冲突，同时形成 rename 链）
        if fs::rename(&p_create, &p_rename).is_ok() {
            record(truth, "rename", &p_rename, Some(p_create.clone()), None);
            // 删除新路径
            if fs::remove_file(&p_rename).is_ok() {
                record(truth, "delete", &p_rename, None, None);
            }
        } else {
            let _ = fs::remove_file(&p_create);
        }
    }
}

/// 追加一条真值记录。
fn record(
    truth: &Arc<Mutex<Vec<TruthOp>>>,
    op: &str,
    path: &str,
    source: Option<String>,
    bytes: Option<u64>,
) {
    truth.lock().unwrap().push(TruthOp {
        op: op.to_string(),
        path: path.to_string(),
        source_path: source,
        bytes,
    });
}

/// loopback TCP 流量循环：同一进程内服务端与客户端，产生该 PID 的网络事件。
fn net_loop(stop: Arc<std::sync::atomic::AtomicBool>) {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => return,
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(_) => return,
    };
    let stop_client = Arc::clone(&stop);
    let client = std::thread::spawn(move || {
        let payload = [0x5Au8; 256];
        let mut buf = [0u8; 256];
        while !stop_client.load(std::sync::atomic::Ordering::Relaxed) {
            match TcpStream::connect(addr) {
                Ok(mut stream) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.write_all(&payload);
                    let _ = stream.read_exact(&mut buf);
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                Err(_) => break,
            }
        }
    });
    // 服务端循环接受连接直到客户端退出（强制停止时通过超时退出）
    let _ = listener.set_nonblocking(true);
    let mut accepted = 0u32;
    while accepted < 10_000 && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                accepted += 1;
                let _ = stream.set_nonblocking(false);
                let mut buf = [0u8; 256];
                if stream.read_exact(&mut buf).is_ok() {
                    let _ = stream.write_all(&buf);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    let _ = stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = client.join();
}

// 避免未使用导入警告（OpenOptions 预留给后续扩展）
#[allow(dead_code)]
fn _keep(_: OpenOptions) {}
