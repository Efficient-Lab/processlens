//! ProcessLens G1 Windows 采集 PoC 实验工具（pl-lab）。
//!
//! 子命令：
//! - `baseline [--pid N]`：基线快照（TCP 连接 / 进程 / DNS 缓存），免管理员；
//! - `identity <exe>`：App Identity 签名与哈希检查，免管理员；
//! - `etw-smoke [--duration-sec S] [--etl PATH]`：ETW 通道连通性冒烟，需管理员；
//! - `map-accuracy [--duration-sec S] [--threads N] [--etl PATH]`：FileObject→path 映射准确率；
//! - `perf [--duration-sec S] [--threads N] [--etl PATH]`：用户态过滤性能压测（CPU/RSS/lost）；
//! - `ipc-selftest`：命名管道认证 IPC 自测（正向握手 + 未认证拒绝）；
//! - `worker ...`：内部负载子进程，由 `map-accuracy` / `perf` 调用。

mod util;
mod worker;

use pl_baseline::BaselineSnapshot;
use pl_core::model::{FileEvent, FileOp, NetEvent};
use pl_etw::{CollectorConfig, CollectorSession};
use pl_ipc::protocol::{Request, Response, PROTOCOL_VERSION};
use pl_ipc::{PeerPolicy, PipeClient, PipeServer};
use pl_service::{handle_connection, ServiceState};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use util::{get_opt, get_u64, is_elevated, parse_flags, query_usage, ProcUsage};

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = &args[1..];
    let result = match cmd {
        "baseline" => cmd_baseline(rest),
        "identity" => cmd_identity(rest),
        "etw-smoke" => cmd_etw_smoke(rest),
        "map-accuracy" => cmd_map_accuracy(rest),
        "perf" => cmd_perf(rest),
        "ipc-selftest" => cmd_ipc_selftest(),
        "worker" => cmd_worker(rest),
        _ => {
            eprintln!("用法: pl-lab <baseline|identity|etw-smoke|map-accuracy|perf|ipc-selftest> [选项]");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("错误: {e}");
        std::process::exit(1);
    }
}

/// 输出 JSON 到标准输出。
fn print_json<T: Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// 命令：基线快照（免管理员）。
fn cmd_baseline(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args);
    let pids: Option<Vec<u32>> = get_opt(&flags, "pid").map(|s| {
        s.split(',')
            .filter_map(|x| x.trim().parse::<u32>().ok())
            .collect()
    });
    let snapshot = BaselineSnapshot::capture(pids.as_deref());
    print_json(&snapshot);
    Ok(())
}

/// 命令：App Identity。
fn cmd_identity(args: &[String]) -> Result<(), String> {
    // 位置参数：第一个不是 -- 开头的参数作为路径
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| "用法: pl-lab identity <exe>".to_string())?;
    let id = pl_baseline::inspect_identity(path);
    print_json(&id);
    Ok(())
}

/// 命令：ETW 通道冒烟。
fn cmd_etw_smoke(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args);
    let duration = get_u64(&flags, "duration-sec", 5);
    let etl = get_opt(&flags, "etl").map(PathBuf::from);
    let elevated = is_elevated();
    log::info!("etw-smoke: 管理员={elevated} 时长={duration}s");
    let cfg = CollectorConfig {
        target_pids: vec![std::process::id()],
        etl_dump_path: etl.clone(),
        ..Default::default()
    };
    let mut session = match CollectorSession::start(cfg) {
        Ok(s) => s,
        Err(e) => {
            let report = serde_json::json!({
                "elevated": elevated,
                "ok": false,
                "error": format!("{e:?}"),
            });
            print_json(&report);
            return Err(format!("启动 ETW 失败（需要管理员）: {e:?}"));
        }
    };
    // 期间制造少量文件 IO 以保证本进程有事件产生
    let probe = std::env::temp_dir().join(format!("pl_etw_smoke_{}.tmp", std::process::id()));
    let end = Instant::now() + Duration::from_secs(duration);
    let mut iterations = 0u64;
    while Instant::now() < end {
        let _ = fs::write(&probe, b"processlens-etw-smoke");
        let _ = fs::read(&probe);
        iterations += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_file(&probe);
    let etw_stats = session.poll_etw_statistics().ok();
    let stats = session.shared().stats();
    let map = session.map_stats();
    drop(session);
    let report = serde_json::json!({
        "elevated": elevated,
        "ok": true,
        "duration_sec": duration,
        "iterations": iterations,
        "stats": stats,
        "map": map,
        "etw_events_lost": etw_stats.map(|s| s.events_lost),
        "real_time_buffers_lost": etw_stats.map(|s| s.real_time_buffers_lost),
    });
    print_json(&report);
    Ok(())
}

/// 命令：内部负载子进程。
fn cmd_worker(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args);
    let dir = get_opt(&flags, "dir").ok_or("worker 缺少 --dir")?;
    let out = get_opt(&flags, "out").ok_or("worker 缺少 --out")?;
    let cfg = worker::WorkerConfig {
        dir: PathBuf::from(dir),
        out_file: PathBuf::from(out),
        duration_sec: get_u64(&flags, "duration-sec", 5),
        threads: get_u64(&flags, "threads", 2) as usize,
        wait_for_file: get_opt(&flags, "wait-for").map(PathBuf::from),
        net: flags.get("net").map(|v| v == "true").unwrap_or(false),
    };
    worker::run_worker(&cfg)
}

/// 临时目录（位于系统 TEMP 下，任务结束清理）。
fn make_work_root(tag: &str) -> Result<PathBuf, String> {
    let root = std::env::temp_dir().join(format!("pl_g1_{tag}_{}_{}", std::process::id(), now_ms()));
    fs::create_dir_all(&root).map_err(|e| format!("创建临时目录失败: {e}"))?;
    Ok(root)
}

fn now_ms() -> i64 {
    pl_baseline::now_unix_ms()
}

/// 启动负载子进程并返回 (子进程, 负载目录, 真值文件, go 信号文件, 根目录)。
fn spawn_worker(
    root: &Path,
    duration: u64,
    threads: usize,
    net: bool,
) -> Result<(std::process::Child, PathBuf, PathBuf, PathBuf), String> {
    let work_dir = root.join("work");
    fs::create_dir_all(&work_dir).map_err(|e| format!("创建负载目录失败: {e}"))?;
    let truth_file = root.join("truth.json");
    let go_file = root.join("go.flag");
    let exe = std::env::current_exe().map_err(|e| format!("获取当前 exe 失败: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("worker")
        .arg("--dir")
        .arg(&work_dir)
        .arg("--out")
        .arg(&truth_file)
        .arg("--duration-sec")
        .arg(duration.to_string())
        .arg("--threads")
        .arg(threads.to_string())
        .arg("--wait-for")
        .arg(&go_file);
    if net {
        cmd.arg("--net");
    }
    let child = cmd.spawn().map_err(|e| format!("启动 worker 子进程失败: {e}"))?;
    Ok((child, work_dir, truth_file, go_file))
}

/// 将路径规范为比较键：反斜杠、去 `\\?\`、小写。
fn cmp_key(p: &str) -> String {
    let mut s = p.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s.trim_end_matches('\\').to_ascii_lowercase()
}

/// 目录真值规范化（长路径、反斜杠、无末尾分隔符）。
fn canonical_dir_key(dir: &Path) -> String {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let s = canon.to_string_lossy().to_string();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    s.replace('/', "\\").trim_end_matches('\\').to_string()
}

/// 带时长运行采集并收集目标 PID 的事件。
struct CollectedEvents {
    target_pid: u32,
    file_events: Vec<FileEvent>,
    net_events: Vec<NetEvent>,
    stats: pl_core::stats::CaptureStats,
    map: pl_filemap::MapStats,
    etw_events_lost: u64,
    real_time_buffers_lost: u64,
    usage_start: ProcUsage,
    usage_end: ProcUsage,
    peak_working_set: u64,
    elapsed_sec: f64,
}

/// 启动采集会话 + 负载子进程，按秒采样，结束时停止并汇总。
fn run_collection(
    duration: u64,
    threads: usize,
    etl: Option<PathBuf>,
    net: bool,
    root: &Path,
) -> Result<CollectedEvents, String> {
    let (mut child, _work_dir, _truth, go_file) = spawn_worker(root, duration, threads, net)?;
    let target_pid = child.id();
    log::info!("负载子进程 PID={target_pid}，启动 ETW 采集（时长 {duration}s）");
    let cfg = CollectorConfig {
        session_name: format!("processlens-g1-lab-{}", std::process::id()),
        target_pids: vec![target_pid],
        ring_capacity: 500_000,
        etl_dump_path: etl,
        ..Default::default()
    };
    let mut session = match CollectorSession::start(cfg) {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("启动 ETW 失败（需要管理员）: {e:?}"));
        }
    };
    let usage_start = query_usage(None);
    let mut peak_working_set = usage_start.working_set;
    // 写入 go 信号让子进程开始负载
    fs::write(&go_file, b"go").map_err(|e| format!("写启动信号失败: {e}"))?;
    let started = Instant::now();
    let mut file_events = Vec::new();
    let mut net_events = Vec::new();
    let deadline = started + Duration::from_secs(duration);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        // 周期性 drain，防止 ring 溢出；同时轮询 ETW 统计
        let _ = session.poll_etw_statistics();
        file_events.extend(session.shared().file_ring.drain());
        net_events.extend(session.shared().net_ring.drain());
        let u = query_usage(None);
        peak_working_set = peak_working_set.max(u.working_set);
        // 子进程提前退出（异常）则终止等待
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
    }
    // 等待子进程写完真值并退出
    let _ = child.wait();
    let etw_stats = session.poll_etw_statistics().ok();
    file_events.extend(session.shared().file_ring.drain());
    net_events.extend(session.shared().net_ring.drain());
    let stats = session.shared().stats();
    let map = session.map_stats();
    let usage_end = query_usage(None);
    let elapsed_sec = started.elapsed().as_secs_f64();
    drop(session);
    Ok(CollectedEvents {
        target_pid,
        file_events,
        net_events,
        stats,
        map,
        etw_events_lost: etw_stats.map(|s| s.events_lost as u64).unwrap_or(0),
        real_time_buffers_lost: etw_stats.map(|s| s.real_time_buffers_lost as u64).unwrap_or(0),
        usage_start,
        usage_end,
        peak_working_set,
        elapsed_sec,
    })
}

/// 映射准确率报告。
#[derive(Serialize)]
struct AccuracyReport {
    generated_at_ms: i64,
    elevated: bool,
    duration_sec: u64,
    threads: usize,
    target_pid: u32,
    elapsed_sec: f64,
    truth_total: usize,
    truth_by_op: BTreeMap<String, usize>,
    /// 真值中落在负载目录内、按 (op, path) 去重的集合大小。
    truth_in_scope_pairs: usize,
    /// 捕获事件中路径位于负载目录内的去重 (op, path) 集合大小。
    captured_in_scope_pairs: usize,
    /// 双方同时存在的 (op, path) 对数量。
    matched_pairs: usize,
    /// 捕获集合中有、真值集合中没有的 (op, path) 对（路径错配或额外事件），最多输出前 50 条。
    spurious_pairs: Vec<String>,
    /// 错配对总数（不截断；完整明细可通过 `--dump-pairs` 扩展，本轮避免报告膨胀）。
    spurious_total: usize,
    /// 真值有、捕获集合中没有的 (op, path) 对（漏采），最多输出前 50 条。
    missed_truth_pairs: Vec<String>,
    /// 漏采对总数。
    missed_total: usize,
    /// 捕获集合相对真值的精确率与召回率。
    precision: f64,
    recall: f64,
    /// 捕获事件统计（按操作类型）。
    captured_by_op: BTreeMap<String, usize>,
    /// 捕获的 RENAME 事件中源路径正确的数量与总数。
    rename_total: usize,
    rename_source_correct: usize,
    rename_source_missing: usize,
    /// 捕获事件中路径位于负载目录外（App 自身镜像/系统文件）的数量。
    captured_out_of_scope: usize,
    /// 路径解析失败（path=None）的事件数量。
    captured_unresolved: usize,
    captured_resolved: usize,
    /// 未解析率与错配率（spurious / captured_in_scope_pairs）。
    unresolved_rate: f64,
    mismatch_rate: f64,
    stats: pl_core::stats::CaptureStats,
    map: pl_filemap::MapStats,
    etw_events_lost: u64,
    real_time_buffers_lost: u64,
    pass_threshold_mismatch: f64,
    passed: bool,
}

/// 命令：映射准确率实验。
fn cmd_map_accuracy(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args);
    let duration = get_u64(&flags, "duration-sec", 10);
    let threads = get_u64(&flags, "threads", 2) as usize;
    let etl = get_opt(&flags, "etl").map(PathBuf::from);
    let elevated = is_elevated();
    if !elevated {
        eprintln!("提示：map-accuracy 需要管理员权限启动 ETW 会话");
    }
    let root = make_work_root("map")?;
    let work_dir = root.join("work");
    let truth_file = root.join("truth.json");
    // 先确定目录键（负载目录在 spawn 前已创建）
    fs::create_dir_all(&work_dir).map_err(|e| format!("创建负载目录失败: {e}"))?;
    let dir_key = canonical_dir_key(&work_dir);

    // run_collection 内部会再次创建 work_dir（已存在则忽略）并派生子进程
    let collected = run_collection(duration, threads, etl.clone(), false, &root)?;

    // 读取真值
    let truth_ops: Vec<worker::TruthOp> = fs::read(&truth_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let mut truth_by_op: BTreeMap<String, usize> = BTreeMap::new();
    let mut truth_pairs: HashSet<(String, String)> = HashSet::new();
    let mut truth_renames: HashSet<(String, String)> = HashSet::new();
    for op in &truth_ops {
        *truth_by_op.entry(op.op.clone()).or_default() += 1;
        let key_path = cmp_key(&op.path);
        if in_dir(&key_path, &dir_key) {
            truth_pairs.insert((op.op.clone(), key_path.clone()));
            if op.op == "rename" {
                if let Some(src) = &op.source_path {
                    truth_renames.insert((cmp_key(src), key_path));
                }
            }
        }
    }

    let mut captured_pairs: HashSet<(String, String)> = HashSet::new();
    let mut captured_by_op: BTreeMap<String, usize> = BTreeMap::new();
    let mut captured_out_of_scope = 0usize;
    let mut captured_unresolved = 0usize;
    let mut captured_resolved = 0usize;
    let mut rename_total = 0usize;
    let mut rename_source_correct = 0usize;
    let mut rename_source_missing = 0usize;
    for ev in &collected.file_events {
        let op = file_op_name(ev.operation);
        *captured_by_op.entry(op.to_string()).or_default() += 1;
        let op_owned = op.to_string();
        match &ev.path {
            None => captured_unresolved += 1,
            Some(p) => {
                captured_resolved += 1;
                let pk = cmp_key(p);
                if !in_dir(&pk, &dir_key) {
                    captured_out_of_scope += 1;
                    continue;
                }
                if ev.operation == FileOp::Rename {
                    rename_total += 1;
                    match &ev.source_path {
                        Some(s) => {
                            let sk = cmp_key(s);
                            if truth_renames.contains(&(sk.clone(), pk.clone()))
                                || truth_renames.iter().any(|(ts, tn)| *ts == sk && *tn == pk)
                            {
                                rename_source_correct += 1;
                            }
                        }
                        None => rename_source_missing += 1,
                    }
                }
                captured_pairs.insert((op_owned.clone(), pk));
            }
        }
    }

    let matched_pairs = truth_pairs.intersection(&captured_pairs).count();
    let spurious: Vec<String> = captured_pairs
        .difference(&truth_pairs)
        .map(|(op, p)| format!("{op}:{p}"))
        .collect();
    let missed: Vec<String> = truth_pairs
        .difference(&captured_pairs)
        .map(|(op, p)| format!("{op}:{p}"))
        .collect();
    let precision = if captured_pairs.is_empty() {
        0.0
    } else {
        matched_pairs as f64 / captured_pairs.len() as f64
    };
    let recall = if truth_pairs.is_empty() {
        0.0
    } else {
        matched_pairs as f64 / truth_pairs.len() as f64
    };
    let unresolved_rate = if captured_resolved + captured_unresolved == 0 {
        0.0
    } else {
        captured_unresolved as f64 / (captured_resolved + captured_unresolved) as f64
    };
    let mismatch_rate = if captured_pairs.is_empty() {
        0.0
    } else {
        spurious.len() as f64 / captured_pairs.len() as f64
    };
    let threshold = 0.01;
    let passed = mismatch_rate < threshold && recall > 0.95;
    let report = AccuracyReport {
        generated_at_ms: now_ms(),
        elevated,
        duration_sec: duration,
        threads,
        target_pid: collected.target_pid,
        elapsed_sec: collected.elapsed_sec,
        truth_total: truth_ops.len(),
        truth_by_op,
        truth_in_scope_pairs: truth_pairs.len(),
        captured_in_scope_pairs: captured_pairs.len(),
        matched_pairs,
        spurious_total: spurious.len(),
        spurious_pairs: spurious.into_iter().take(50).collect(),
        missed_total: missed.len(),
        missed_truth_pairs: missed.into_iter().take(50).collect(),
        precision,
        recall,
        captured_by_op,
        rename_total,
        rename_source_correct,
        rename_source_missing,
        captured_out_of_scope,
        captured_unresolved,
        captured_resolved,
        unresolved_rate,
        mismatch_rate,
        stats: collected.stats,
        map: collected.map,
        etw_events_lost: collected.etw_events_lost,
        real_time_buffers_lost: collected.real_time_buffers_lost,
        pass_threshold_mismatch: threshold,
        passed,
    };
    print_json(&report);
    if flags.get("keep").is_none() {
        let _ = fs::remove_dir_all(&root);
    } else {
        eprintln!("保留临时目录: {}", root.display());
    }
    Ok(())
}

fn in_dir(key_path: &str, dir_key_lower: &str) -> bool {
    let dk = dir_key_lower.to_ascii_lowercase();
    key_path == dk || key_path.starts_with(&format!("{dk}\\"))
}

fn file_op_name(op: FileOp) -> &'static str {
    match op {
        FileOp::Read => "read",
        FileOp::Write => "write",
        FileOp::Create => "create",
        FileOp::Delete => "delete",
        FileOp::Rename => "rename",
    }
}

/// 性能压测报告。
#[derive(Serialize)]
struct PerfReport {
    generated_at_ms: i64,
    elevated: bool,
    duration_sec: u64,
    threads: usize,
    elapsed_sec: f64,
    stats: pl_core::stats::CaptureStats,
    map: pl_filemap::MapStats,
    raw_events_per_sec: f64,
    filtered_events_per_sec: f64,
    kept_events_per_sec: f64,
    cpu_seconds: f64,
    /// 采集进程单核折算 CPU 占用率（%）。
    cpu_percent_single_core: f64,
    rss_start_bytes: u64,
    rss_end_bytes: u64,
    peak_working_set_bytes: u64,
    peak_working_set_mb: f64,
    etw_events_lost: u64,
    real_time_buffers_lost: u64,
    file_events_captured: usize,
    net_events_captured: usize,
    file_events_by_op: BTreeMap<String, usize>,
    net_events_by_kind: BTreeMap<String, usize>,
    net_event_samples: Vec<String>,
}

/// 命令：用户态过滤性能压测。
fn cmd_perf(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args);
    let duration = get_u64(&flags, "duration-sec", 30);
    let threads = get_u64(&flags, "threads", 2) as usize;
    let etl = get_opt(&flags, "etl").map(PathBuf::from);
    let elevated = is_elevated();
    if !elevated {
        eprintln!("提示：perf 需要管理员权限启动 ETW 会话");
    }
    let root = make_work_root("perf")?;
    let collected = run_collection(duration, threads, etl.clone(), true, &root)?;
    let cpu_seconds =
        (collected.usage_end.cpu_100ns.saturating_sub(collected.usage_start.cpu_100ns)) as f64
            / 1e7;
    let elapsed = collected.elapsed_sec.max(0.001);
    let cpu_percent = cpu_seconds / elapsed * 100.0;
    let stats = &collected.stats;
    let mut file_events_by_op: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &collected.file_events {
        *file_events_by_op
            .entry(file_op_name(ev.operation).to_string())
            .or_default() += 1;
    }
    let mut net_events_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &collected.net_events {
        *net_events_by_kind
            .entry(format!("{:?}/{:?}", ev.protocol, ev.kind))
            .or_default() += 1;
    }
    let net_samples: Vec<String> = collected
        .net_events
        .iter()
        .take(5)
        .map(|e| {
            format!(
                "pid={} {:?} {:?} {} -> {} bytes={:?} conn={}",
                e.pid, e.protocol, e.kind, e.local, e.remote, e.bytes, e.conn_id
            )
        })
        .collect();
    let report = PerfReport {
        generated_at_ms: now_ms(),
        elevated,
        duration_sec: duration,
        threads,
        elapsed_sec: elapsed,
        stats: collected.stats.clone(),
        map: collected.map,
        raw_events_per_sec: stats.raw_events as f64 / elapsed,
        filtered_events_per_sec: stats.filtered_events as f64 / elapsed,
        kept_events_per_sec: stats.kept_events as f64 / elapsed,
        cpu_seconds,
        cpu_percent_single_core: cpu_percent,
        rss_start_bytes: collected.usage_start.working_set,
        rss_end_bytes: collected.usage_end.working_set,
        peak_working_set_bytes: collected.peak_working_set,
        peak_working_set_mb: collected.peak_working_set as f64 / (1024.0 * 1024.0),
        etw_events_lost: collected.etw_events_lost,
        real_time_buffers_lost: collected.real_time_buffers_lost,
        file_events_captured: collected.file_events.len(),
        net_events_captured: collected.net_events.len(),
        file_events_by_op,
        net_events_by_kind,
        net_event_samples: net_samples,
    };
    print_json(&report);
    if flags.get("keep").is_none() {
        let _ = fs::remove_dir_all(&root);
    } else {
        eprintln!("保留临时目录: {}", root.display());
    }
    Ok(())
}

/// IPC 自测报告。
#[derive(Serialize)]
struct IpcReport {
    pipe_name: String,
    hello_ok: bool,
    baseline_ok: bool,
    stop_without_session_rejected: bool,
    unauthenticated_client_rejected: bool,
    authenticated_peer_path: String,
}

/// 命令：认证 IPC 自测。
fn cmd_ipc_selftest() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("获取当前 exe 失败: {e}"))?
        .to_string_lossy()
        .to_string();
    let pipe_name = format!(r"\\.\pipe\processlens-g1-selftest-{}", std::process::id());

    // 正向测试：策略 SameAs 当前 exe，应通过认证并完成握手与基线请求
    let server_pipe = pipe_name.clone();
    let policy_exe = exe.clone();
    let server_thread = std::thread::spawn(move || -> Result<String, String> {
        let shutdown = AtomicBool::new(false);
        let state = Arc::new(Mutex::new(ServiceState::new()));
        let mut server = PipeServer::new(server_pipe);
        let conn = server.accept(&PeerPolicy::SameAs(policy_exe))?;
        let peer_path = conn.peer().image_path.clone();
        handle_connection(&conn, &state, &shutdown)?;
        conn.disconnect();
        Ok(peer_path)
    });

    // 等待服务端创建管道实例
    let mut client = None;
    for _ in 0..50 {
        match PipeClient::connect(&pipe_name, 200) {
            Ok(c) => {
                client = Some(c);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let client = client.ok_or("无法连接自测管道")?;
    client.send(&Request::Hello { version: PROTOCOL_VERSION })?;
    let ack: Response = client.recv()?;
    let hello_ok = matches!(ack, Response::HelloAck { version, .. } if version == PROTOCOL_VERSION);

    client.send(&Request::SnapshotBaseline {
        target_pids: vec![std::process::id()],
    })?;
    let base: Response = client.recv()?;
    let baseline_ok = match &base {
        Response::Baseline { snapshot } => snapshot
            .processes
            .iter()
            .any(|p| p.pid == std::process::id()),
        _ => false,
    };

    client.send(&Request::StopSession)?;
    let stop: Response = client.recv()?;
    let stop_rejected =
        matches!(stop, Response::Error { ref code, .. } if code == "no_active_session");
    drop(client);
    let peer_path = server_thread
        .join()
        .map_err(|_| "服务端线程崩溃".to_string())??;

    // 负向测试：策略仅允许不存在的路径，客户端连接应被拒绝
    let bad_pipe = format!(r"\\.\pipe\processlens-g1-selftest-bad-{}", std::process::id());
    let bad_pipe_server = bad_pipe.clone();
    let server_bad = std::thread::spawn(move || -> bool {
        let mut server = PipeServer::new(bad_pipe_server);
        server
            .accept(&PeerPolicy::Path(r"C:\definitely\not\allowed.exe".into()))
            .is_err()
    });
    let mut bad_client = None;
    for _ in 0..50 {
        match PipeClient::connect(&bad_pipe, 200) {
            Ok(c) => {
                bad_client = Some(c);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let rejected = match bad_client {
        Some(c) => {
            // 服务端认证失败应断开；客户端后续读取应出错或立即断开
            let _ = c.send(&Request::Hello { version: PROTOCOL_VERSION });
            let recv_failed = c.recv::<Response>().is_err();
            drop(c);
            recv_failed
        }
        None => true,
    };
    let server_rejected = server_bad.join().map_err(|_| "负向服务端线程崩溃".to_string())?;
    let unauthenticated_rejected = rejected && server_rejected;

    let report = IpcReport {
        pipe_name,
        hello_ok,
        baseline_ok,
        stop_without_session_rejected: stop_rejected,
        unauthenticated_client_rejected: unauthenticated_rejected,
        authenticated_peer_path: peer_path,
    };
    print_json(&report);
    if !(hello_ok && baseline_ok && stop_rejected && unauthenticated_rejected) {
        return Err("IPC 自测存在失败项".into());
    }
    Ok(())
}
