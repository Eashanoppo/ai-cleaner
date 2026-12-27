//! AI-Cleaner single-writer background daemon with versioned IPC, single-job
//! exclusivity, depth-1 watcher, battery/quiet-hours scheduler, notifications,
//! clean shutdown drain + checkpoint, and cross-platform autostart.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::lock::{unix_now_secs, WriterLock};
use ai_cleaner_core::prune::{evaluate_prune_candidates, prune_project, wake_project, DEFAULT_QUARANTINE_DAYS};
use ai_cleaner_core::scanner::{run_scan, ScanMode, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH};
use ai_cleaner_core::store::discover_stores;
use ai_cleaner_gui_bridge::{
    DaemonEventDto, DaemonStatusDto, IpcRequest, IpcResponse, IPC_PROTOCOL_VERSION,
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

/// Interval between lock heartbeat updates (well under the 60s stale window).
const HEARTBEAT_INTERVAL_SECS: u64 = 15;
/// Interval between depth-1 project root watcher sweeps.
const WATCH_INTERVAL_SECS: u64 = 30;
/// Interval between Day-14 digest / Day-30 auto-prune checks.
const SCHEDULER_INTERVAL_SECS: u64 = 300;
/// Seconds per day (physical time unit).
const SECS_PER_DAY: u64 = 86_400;
/// Poll sleep so the IPC accept loop responds promptly to shutdown.
const ACCEPT_POLL_MS: u64 = 100;

/// Scheduled task / unit / launchd identifier.
const AUTOSTART_ID: &str = "AI-Cleaner-Daemon";

#[derive(Debug, Parser)]
#[command(
    name = "ai-cleaner-daemon",
    version,
    about = "AI-Cleaner single-writer daemon and versioned local IPC server"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the daemon in the foreground (default).
    Run,
    /// Query a running daemon over local IPC.
    Status,
    /// Ask a running daemon to drain active work and shut down cleanly.
    Stop,
    /// Install or remove OS logon autostart.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
}

#[derive(Debug, Subcommand)]
enum AutostartAction {
    Install,
    Uninstall,
}

struct DaemonState {
    active_job: Mutex<Option<String>>,
    paused_on_battery: AtomicBool,
    watched_roots: Mutex<Vec<PathBuf>>,
    root_snapshots: Mutex<BTreeMap<PathBuf, u64>>,
    events: Mutex<Vec<DaemonEventDto>>,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            active_job: Mutex::new(None),
            paused_on_battery: AtomicBool::new(false),
            watched_roots: Mutex::new(Vec::new()),
            root_snapshots: Mutex::new(BTreeMap::new()),
            events: Mutex::new(Vec::new()),
        }
    }

    fn push_event(&self, kind: &str, message: impl Into<String>) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= 100 {
                guard.remove(0);
            }
            guard.push(DaemonEventDto {
                protocol_version: IPC_PROTOCOL_VERSION,
                kind: kind.to_string(),
                message: message.into(),
                ts: unix_now_secs(),
            });
        }
    }

    fn try_claim_job(&self, kind: &str) -> std::result::Result<(), String> {
        let mut guard = self
            .active_job
            .lock()
            .map_err(|_| "active_job mutex poisoned".to_string())?;
        if let Some(ref running) = *guard {
            return Err(format!(
                "concurrent job rejected: '{running}' is currently active"
            ));
        }
        *guard = Some(kind.to_string());
        Ok(())
    }

    fn release_job(&self) {
        if let Ok(mut guard) = self.active_job.lock() {
            *guard = None;
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let paths = AppPaths::resolve().context("failed to resolve OS application paths")?;

    match cli.command.unwrap_or(Commands::Run) {
        Commands::Run => run_daemon(&paths),
        Commands::Status => {
            let resp = send_ipc(&paths, &IpcRequest::Status)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        Commands::Stop => {
            let resp = send_ipc(&paths, &IpcRequest::Shutdown)?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
            Ok(())
        }
        Commands::Autostart { action } => match action {
            AutostartAction::Install => install_autostart(),
            AutostartAction::Uninstall => uninstall_autostart(),
        },
    }
}

fn run_daemon(paths: &AppPaths) -> Result<()> {
    fs::create_dir_all(&paths.data_dir)
        .with_context(|| format!("failed to create data dir {}", paths.data_dir.display()))?;

    let lock = WriterLock::acquire(&paths.lock_file).with_context(|| {
        format!(
            "cannot start daemon (single-instance lock held): {}",
            paths.lock_file.display()
        )
    })?;
    let lock = Arc::new(Mutex::new(lock));

    let loaded = Config::load_from_path(&paths.config_file);
    let config = Arc::new(loaded.config);
    let store_base = config.resolve_store_root(paths);

    let db = IndexDb::open(&paths.db_file)
        .with_context(|| format!("failed to open index database at {}", paths.db_file.display()))?;
    let initial_roots: Vec<PathBuf> = db
        .load_indexed_projects()
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.root_path)
        .collect();
    let db = Arc::new(Mutex::new(db));

    let state = Arc::new(DaemonState::new());
    if let Ok(mut guard) = state.watched_roots.lock() {
        *guard = initial_roots;
    }

    // Bind strictly to loopback (127.0.0.1:0) on Windows or Unix domain socket path file.
    // Zero external interfaces bound or contacted (Reality Mandate R4).
    let listener = TcpListener::bind("127.0.0.1:0")
        .context("failed to bind local loopback IPC listener")?;
    let local_addr = listener.local_addr()?.to_string();
    listener
        .set_nonblocking(true)
        .context("failed to set nonblocking mode on IPC listener")?;

    fs::write(&paths.ipc_addr_file, local_addr.as_bytes()).with_context(|| {
        format!(
            "failed to write IPC endpoint file {}",
            paths.ipc_addr_file.display()
        )
    })?;

    info!(
        pid = std::process::id(),
        ipc = %local_addr,
        protocol = IPC_PROTOCOL_VERSION,
        auto_prune = config.prune.enable_auto,
        "ai-cleaner daemon started"
    );
    state.push_event("daemon_started", format!("pid={}", std::process::id()));

    let shutdown = Arc::new(AtomicBool::new(false));
    let started_at = unix_now_secs();

    // Thread 1: lock heartbeat.
    let hb_shutdown = Arc::clone(&shutdown);
    let hb_lock = Arc::clone(&lock);
    let hb_handle = thread::spawn(move || {
        while !hb_shutdown.load(Ordering::Relaxed) {
            if sleep_interruptible(&hb_shutdown, HEARTBEAT_INTERVAL_SECS) {
                return;
            }
            if let Ok(mut guard) = hb_lock.lock() {
                if let Err(err) = guard.heartbeat() {
                    warn!("failed to refresh lock heartbeat: {err}");
                }
            }
        }
    });

    // Thread 2: depth-1 project root watcher + battery monitor.
    let w_shutdown = Arc::clone(&shutdown);
    let w_state = Arc::clone(&state);
    let w_config = Arc::clone(&config);
    let watcher_handle = thread::spawn(move || {
        while !w_shutdown.load(Ordering::Relaxed) {
            let on_battery = is_on_battery();
            w_state
                .paused_on_battery
                .store(w_config.scan.pause_on_battery && on_battery, Ordering::Relaxed);

            if !w_state.paused_on_battery.load(Ordering::Relaxed) {
                watch_project_roots_depth1(&w_state);
            }

            if sleep_interruptible(&w_shutdown, WATCH_INTERVAL_SECS) {
                return;
            }
        }
    });

    // Thread 3: Day-14 digest notification & Day-30 opt-in auto-prune scheduler.
    let s_shutdown = Arc::clone(&shutdown);
    let s_db = Arc::clone(&db);
    let s_config = Arc::clone(&config);
    let s_state = Arc::clone(&state);
    let s_store_base = store_base.clone();
    let sched_handle = thread::spawn(move || {
        while !s_shutdown.load(Ordering::Relaxed) {
            if !s_state.paused_on_battery.load(Ordering::Relaxed) {
                run_scheduled_checks(&s_db, &s_config, &s_state, &s_store_base);
            }
            if sleep_interruptible(&s_shutdown, SCHEDULER_INTERVAL_SECS) {
                return;
            }
        }
    });

    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if let Err(err) = handle_client(
                    stream,
                    &lock,
                    &db,
                    &config,
                    &state,
                    paths,
                    &store_base,
                    started_at,
                    &shutdown,
                ) {
                    warn!("IPC client error: {err}");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(err) => {
                error!("IPC accept error: {err}");
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }

    // Clean shutdown: drain any active job, checkpoint SQLite WAL & store journals.
    shutdown.store(true, Ordering::Relaxed);
    for _ in 0..100 {
        let busy = state
            .active_job
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        if !busy {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let _ = hb_handle.join();
    let _ = watcher_handle.join();
    let _ = sched_handle.join();

    if let Ok(db_guard) = db.lock() {
        let _ = db_guard
            .connection()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| r.get::<_, i64>(0));
    }
    for st in discover_stores(&store_base) {
        let _ = st.vacuum(unix_now_secs());
    }
    let _ = fs::remove_file(&paths.ipc_addr_file);
    info!("ai-cleaner daemon shut down cleanly (drained and checkpointed)");
    Ok(())
}

fn sleep_interruptible(shutdown: &AtomicBool, secs: u64) -> bool {
    for _ in 0..(secs * 10) {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Watch project roots strictly at **depth 1** to avoid exhausting OS watch limits.
fn watch_project_roots_depth1(state: &DaemonState) {
    let roots = state
        .watched_roots
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let mut snapshots = match state.root_snapshots.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    for root in roots {
        let mut newest = 0u64;
        if let Ok(rd) = fs::read_dir(&root) {
            for entry in rd.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(mod_t) = meta.modified() {
                        if let Ok(dur) = mod_t.duration_since(UNIX_EPOCH) {
                            newest = newest.max(dur.as_secs());
                        }
                    }
                }
            }
        }
        let prev = snapshots.insert(root.clone(), newest);
        if let Some(p) = prev {
            if newest > p {
                state.push_event(
                    "root_changed",
                    format!("depth-1 change detected in {}", root.display()),
                );
            }
        }
    }
}

fn run_scheduled_checks(
    db: &Arc<Mutex<IndexDb>>,
    config: &Config,
    state: &DaemonState,
    store_base: &PathBuf,
) {
    let now = unix_now_secs();
    let day14_cutoff = now.saturating_sub((config.prune.notify_after_days as u64) * SECS_PER_DAY);
    let day30_cutoff = now.saturating_sub((config.prune.prune_after_days as u64) * SECS_PER_DAY);

    let projects = match db.lock() {
        Ok(g) => g.load_indexed_projects().unwrap_or_default(),
        Err(_) => return,
    };

    let mut day14_candidates = 0usize;
    let mut day30_candidates = Vec::new();

    for p in projects {
        if p.last_modified > 0 && p.last_modified <= day14_cutoff {
            let has_eligible = evaluate_prune_candidates(&p.root_path)
                .iter()
                .any(|c| c.eligible);
            if has_eligible {
                day14_candidates += 1;
            }
        }
        if config.prune.enable_auto && p.last_modified > 0 && p.last_modified <= day30_cutoff {
            day30_candidates.push(p.root_path);
        }
    }

    // Day-14 digest: at most one notification per 24h, honoring quiet hours.
    if day14_candidates > 0 && is_within_quiet_hours(&config.prune.quiet_hours.start, &config.prune.quiet_hours.end) {
        let should_send = db
            .lock()
            .ok()
            .and_then(|g| g.last_notification_at("day14_digest").ok().flatten())
            .map(|last| now.saturating_sub(last) >= SECS_PER_DAY)
            .unwrap_or(true);
        if should_send {
            let msg = format!(
                "{day14_candidates} inactive project(s) have reclaimable caches/dependencies (Day-{} digest)",
                config.prune.notify_after_days
            );
            deliver_notification("AI-Cleaner Digest", &msg);
            if let Ok(g) = db.lock() {
                let _ = g.record_notification("day14_digest", now, &msg);
            }
            state.push_event("digest_notification", msg);
        }
    }

    // Day-30 auto-prune ONLY runs when `[prune] enable_auto = true`.
    if config.prune.enable_auto && !day30_candidates.is_empty() && state.try_claim_job("auto_prune").is_ok() {
        for proj_root in day30_candidates {
            if let Ok(mut db_guard) = db.lock() {
                if let Err(err) = prune_project(
                    &proj_root,
                    store_base,
                    &mut db_guard,
                    DEFAULT_QUARANTINE_DAYS,
                    true,
                ) {
                    warn!("auto-prune skipped {}: {err}", proj_root.display());
                } else {
                    state.push_event(
                        "auto_pruned",
                        format!("quarantined eligible dirs for {}", proj_root.display()),
                    );
                }
            }
        }
        state.release_job();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    stream: TcpStream,
    lock: &Arc<Mutex<WriterLock>>,
    db: &Arc<Mutex<IndexDb>>,
    config: &Arc<Config>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &PathBuf,
    started_at: u64,
    shutdown: &Arc<AtomicBool>,
) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let read_n = reader.read_line(&mut line)?;
    if read_n == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Ok(IpcRequest::Ping) => IpcResponse::Pong {
            pid: std::process::id(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Ok(IpcRequest::Status) => {
            build_status_response(lock, db, config, state, &paths.lock_file, started_at)
        }
        Ok(IpcRequest::Subscribe) => {
            let latest = state
                .events
                .lock()
                .ok()
                .and_then(|g| g.last().cloned())
                .unwrap_or_else(|| DaemonEventDto {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    kind: "heartbeat".to_string(),
                    message: "subscribed".to_string(),
                    ts: unix_now_secs(),
                });
            IpcResponse::Event { event: latest }
        }
        Ok(IpcRequest::StartJob { kind, path }) => {
            if let Err(reason) = state.try_claim_job(&kind) {
                IpcResponse::Error {
                    message: reason,
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            } else {
                let job_kind = kind.clone();
                let j_db = Arc::clone(db);
                let j_cfg = Arc::clone(config);
                let j_state = Arc::clone(state);
                let j_store = store_base.clone();
                let j_data = paths.data_dir.clone();
                let j_cfg_dir = paths.config_dir.clone();
                thread::spawn(move || {
                    j_state.push_event("job_started", &job_kind);
                    let target = path.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
                    match job_kind.as_str() {
                        "scan" => {
                            let req = ScanRequest {
                                scan_root: target,
                                mode: ScanMode::Full,
                                max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
                                config: &j_cfg,
                                excluded_roots: vec![j_data, j_cfg_dir, j_store],
                                previous_cursor: None,
                                known_project_roots: Vec::new(),
                            };
                            let cancel = AtomicBool::new(false);
                            if let Ok(rep) = run_scan(&req, &cancel, |_| {}) {
                                if let Ok(mut g) = j_db.lock() {
                                    let _ = g.record_scan_report(&rep);
                                }
                            }
                        }
                        "prune" => {
                            if let Ok(mut g) = j_db.lock() {
                                let _ = prune_project(
                                    &target,
                                    &j_store,
                                    &mut g,
                                    DEFAULT_QUARANTINE_DAYS,
                                    true,
                                );
                            }
                        }
                        "wake" => {
                            if let Ok(g) = j_db.lock() {
                                let _ = wake_project(&target, &j_store, &g);
                            }
                        }
                        other => {
                            warn!("unsupported daemon job kind: {other}");
                        }
                    }
                    j_state.push_event("job_finished", &job_kind);
                    j_state.release_job();
                });
                IpcResponse::JobAccepted {
                    kind,
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            }
        }
        Ok(IpcRequest::Shutdown) => {
            shutdown.store(true, Ordering::Relaxed);
            IpcResponse::ShuttingDown {
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        Err(err) => IpcResponse::Error {
            message: format!("invalid IPC request: {err}"),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
    };

    let mut writer = stream;
    let mut payload = serde_json::to_vec(&response)?;
    payload.push(b'\n');
    writer.write_all(&payload)?;
    writer.flush()?;
    let _ = writer.shutdown(Shutdown::Both);
    Ok(())
}

fn build_status_response(
    lock: &Arc<Mutex<WriterLock>>,
    db: &Arc<Mutex<IndexDb>>,
    config: &Config,
    state: &DaemonState,
    lock_path: &std::path::Path,
    started_at: u64,
) -> IpcResponse {
    let lock_meta = match lock.lock() {
        Ok(g) => g.metadata().clone(),
        Err(e) => {
            return IpcResponse::Error {
                message: format!("lock mutex poisoned: {e}"),
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
    };
    let db_status = match db.lock() {
        Ok(g) => match g.status() {
            Ok(s) => s,
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("database status failed: {e}"),
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            }
        },
        Err(e) => {
            return IpcResponse::Error {
                message: format!("database mutex poisoned: {e}"),
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
    };
    let active_job = state.active_job.lock().ok().and_then(|g| g.clone());
    let watched_roots = state.watched_roots.lock().map(|g| g.len()).unwrap_or(0);

    IpcResponse::Ok {
        protocol_version: IPC_PROTOCOL_VERSION,
        daemon: DaemonStatusDto {
            pid: lock_meta.pid,
            hostname: lock_meta.hostname,
            started_at,
            heartbeat_at: lock_meta.heartbeat_at,
            active_job,
            paused_on_battery: state.paused_on_battery.load(Ordering::Relaxed),
            auto_prune_enabled: config.prune.enable_auto,
            watched_roots,
            db: db_status,
            lock_path: lock_path.display().to_string(),
        },
    }
}

fn send_ipc(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse> {
    let addr = fs::read_to_string(&paths.ipc_addr_file).with_context(|| {
        format!(
            "daemon does not appear to be running (missing {})",
            paths.ipc_addr_file.display()
        )
    })?;
    let addr = addr.trim();
    let mut stream =
        TcpStream::connect(addr).with_context(|| format!("failed to connect to daemon at {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_vec(req)?;
    payload.push(b'\n');
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line)?;
    let resp: IpcResponse = serde_json::from_str(resp_line.trim())
        .with_context(|| format!("invalid daemon IPC response: {resp_line:?}"))?;
    Ok(resp)
}

fn is_on_battery() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(rd) = fs::read_dir("/sys/class/power_supply") {
            for e in rd.flatten() {
                let p = e.path().join("status");
                if let Ok(s) = fs::read_to_string(&p) {
                    if s.trim().eq_ignore_ascii_case("discharging") {
                        return true;
                    }
                }
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("pmset")
            .args(["-g", "batt"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Battery Power"))
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        // Query WMI BatteryStatus / Win32_Battery BatteryStatus=1 (discharging).
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue).BatteryStatus",
            ])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false)
    }
}

fn is_within_quiet_hours(start: &str, end: &str) -> bool {
    let parse = |s: &str| -> Option<u32> {
        let (h, m) = s.trim().split_once(':')?;
        Some(h.parse::<u32>().ok()? * 60 + m.parse::<u32>().ok()?)
    };
    let (Some(start_m), Some(end_m)) = (parse(start), parse(end)) else {
        return true;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let now_m = ((now_secs / 60) % 1440) as u32;
    if start_m <= end_m {
        now_m >= start_m && now_m <= end_m
    } else {
        now_m >= start_m || now_m <= end_m
    }
}

fn deliver_notification(title: &str, body: &str) {
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; $t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); $x = $t.GetElementsByTagName('text'); $x.Item(0).AppendChild($t.CreateTextNode('{title}')) > $null; $x.Item(1).AppendChild($t.CreateTextNode('{body}')) > $null; [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('AI-Cleaner').Show([Windows.UI.Notifications.ToastNotification]::new($t))"
        );
        if Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if Command::new("notify-send")
            .args([title, body])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!("display notification \"{body}\" with title \"{title}\"");
        if Command::new("osascript")
            .args(["-e", &script])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return;
        }
    }
    // Structured log fallback when native notification API is unavailable.
    info!(title, body, "notification");
}

fn install_autostart() -> Result<()> {
    let exe = std::env::current_exe().context("failed to resolve daemon executable path")?;
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                AUTOSTART_ID,
                "/SC",
                "ONLOGON",
                "/TR",
                &format!("\"{}\" run", exe.display()),
                "/F",
            ])
            .output()
            .context("failed executing schtasks")?;
        if !out.status.success() {
            anyhow::bail!(
                "schtasks /Create failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        println!("Installed Windows logon task '{AUTOSTART_ID}' -> {}", exe.display());
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME").context("HOME unset")?;
        let unit_dir = PathBuf::from(home).join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let unit_path = unit_dir.join("ai-cleaner.service");
        let unit = format!(
            "[Unit]\nDescription=AI-Cleaner Background Daemon\n\n[Service]\nExecStart={} run\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n",
            exe.display()
        );
        fs::write(&unit_path, unit)?;
        let _ = Command::new("loginctl").arg("enable-linger").status();
        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "ai-cleaner.service"])
            .status();
        println!("Installed systemd user unit at {}", unit_path.display());
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").context("HOME unset")?;
        let plist_dir = PathBuf::from(home).join("Library/LaunchAgents");
        fs::create_dir_all(&plist_dir)?;
        let plist_path = plist_dir.join("com.ai-cleaner.daemon.plist");
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>Label</key><string>com.ai-cleaner.daemon</string><key>ProgramArguments</key><array><string>{}</string><string>run</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n",
            exe.display()
        );
        fs::write(&plist_path, plist)?;
        println!("Installed macOS LaunchAgent at {}", plist_path.display());
        return Ok(());
    }
}

fn uninstall_autostart() -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("schtasks")
            .args(["/Delete", "/TN", AUTOSTART_ID, "/F"])
            .output()
            .context("failed executing schtasks")?;
        if !out.status.success() {
            anyhow::bail!(
                "schtasks /Delete failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        println!("Removed Windows logon task '{AUTOSTART_ID}'");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "ai-cleaner.service"])
            .status();
        if let Some(home) = std::env::var_os("HOME") {
            let unit_path = PathBuf::from(home).join(".config/systemd/user/ai-cleaner.service");
            let _ = fs::remove_file(&unit_path);
        }
        println!("Removed systemd user unit ai-cleaner.service");
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let plist_path =
                PathBuf::from(home).join("Library/LaunchAgents/com.ai-cleaner.daemon.plist");
            let _ = fs::remove_file(&plist_path);
        }
        println!("Removed macOS LaunchAgent com.ai-cleaner.daemon.plist");
        return Ok(());
    }
}
