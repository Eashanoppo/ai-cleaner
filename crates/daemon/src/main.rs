//! AI-Cleaner single-writer background daemon with versioned IPC, single-job
//! exclusivity, depth-1 watcher, battery/quiet-hours scheduler, notifications,
//! clean shutdown drain + checkpoint, and cross-platform autostart.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

mod watcher;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ai_cleaner_core::cache::sweep_caches;
use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::dedupe::{run_dedupe_project, undo_batch};
use ai_cleaner_core::delete_project::{
    delete_project_transactional, empty_project_quarantine, ProjectDeleteMode,
};
use ai_cleaner_core::duplicates::{
    detect_duplicates, DuplicateCandidate, DEFAULT_MIN_FUZZY_SIMILARITY,
};
use ai_cleaner_core::env_setup::{
    apply_env_plans, managed_cache_env_vars, plan_shell_profile_edit, resolve_user_shell_profile,
    revert_env_changes,
};
use ai_cleaner_core::lock::{unix_now_secs, WriterLock};
use ai_cleaner_core::ports::{
    execute_kill_with_toctou, KillTargetSnapshot, GRACEFUL_WAIT_SECS, SUPERVISOR_REBIND_WINDOW_SECS,
};
use ai_cleaner_core::prune::{
    clean_unity_library_cache_with_progress, evaluate_prune_candidates, prune_project,
    prune_project_with_classes, purge_class_a_caches_with_progress, wake_project,
    DEFAULT_QUARANTINE_DAYS,
};
use ai_cleaner_core::scanner::{
    run_multi_root_scan, run_scan, ScanMode, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH,
};
use ai_cleaner_core::store::discover_stores;
use ai_cleaner_core::sys::SocketProtocol;
use ai_cleaner_gui_bridge::{
    ConfigUpdateDto, DaemonEventDto, DaemonStatusDto, IpcRequest, IpcResponse, IPC_PROTOCOL_VERSION,
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

/// Interval between lock heartbeat updates (well under the 60s stale window).
const HEARTBEAT_INTERVAL_SECS: u64 = 15;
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
    cancel_requested: AtomicBool,
    paused_on_battery: AtomicBool,
    watched_roots: Mutex<Vec<PathBuf>>,
    events: Mutex<Vec<DaemonEventDto>>,
    latest_job_progress: Mutex<Option<DaemonEventDto>>,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            active_job: Mutex::new(None),
            cancel_requested: AtomicBool::new(false),
            paused_on_battery: AtomicBool::new(false),
            watched_roots: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            latest_job_progress: Mutex::new(None),
        }
    }

    fn push_event(&self, kind: &str, message: impl Into<String>) {
        let ev = DaemonEventDto {
            protocol_version: IPC_PROTOCOL_VERSION,
            kind: kind.to_string(),
            message: message.into(),
            ts: unix_now_secs(),
            phase: None,
            current: None,
            total: None,
            bytes: None,
            eta_secs: None,
        };
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= 200 {
                guard.remove(0);
            }
            guard.push(ev);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_progress(
        &self,
        kind: &str,
        message: impl Into<String>,
        phase: Option<String>,
        current: Option<u64>,
        total: Option<u64>,
        bytes: Option<u64>,
        eta_secs: Option<u64>,
    ) {
        let ev = DaemonEventDto {
            protocol_version: IPC_PROTOCOL_VERSION,
            kind: kind.to_string(),
            message: message.into(),
            ts: unix_now_secs(),
            phase,
            current,
            total,
            bytes,
            eta_secs,
        };
        if let Ok(mut jp) = self.latest_job_progress.lock() {
            *jp = Some(ev.clone());
        }
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= 200 {
                guard.remove(0);
            }
            guard.push(ev);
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

    let db = IndexDb::open(&paths.db_file).with_context(|| {
        format!(
            "failed to open index database at {}",
            paths.db_file.display()
        )
    })?;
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
    let listener =
        TcpListener::bind("127.0.0.1:0").context("failed to bind local loopback IPC listener")?;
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

    // Thread 2: unelevated `notify`-based project root watcher + battery monitor + drift check.
    let w_shutdown = Arc::clone(&shutdown);
    let w_state = Arc::clone(&state);
    let w_config = Arc::clone(&config);
    let w_db = Arc::clone(&db);
    let w_store_base = store_base.clone();
    let w_excluded = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        store_base.clone(),
    ];
    let watcher_handle = thread::spawn(move || {
        let initial = w_state
            .watched_roots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut watcher = match watcher::ProjectWatcher::start(
            initial,
            Duration::from_millis(watcher::DEFAULT_DEBOUNCE_MS),
        ) {
            Ok(w) => Some(w),
            Err(err) => {
                warn!("failed to start notify watcher: {err}");
                None
            }
        };

        while !w_shutdown.load(Ordering::Relaxed) {
            let on_battery = is_on_battery();
            let paused = w_config.scan.pause_on_battery && on_battery;
            w_state.paused_on_battery.store(paused, Ordering::Relaxed);

            let job_busy = w_state
                .active_job
                .lock()
                .map(|g| g.is_some())
                .unwrap_or(false);

            if !job_busy {
                if let Some(ref mut w) = watcher {
                    if let Ok(roots) = w_state.watched_roots.lock() {
                        w.sync_roots(&roots);
                    }
                    let ctx = watcher::PollContext {
                        paused_on_battery: paused,
                        db: &w_db,
                        config: &w_config,
                        store_base: &w_store_base,
                        excluded_roots: &w_excluded,
                        check_drift: false,
                    };
                    w.poll_and_process(&ctx, |kind, msg| w_state.push_event(kind, msg));
                }
            }

            if sleep_interruptible(&w_shutdown, 1) {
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
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                r.get::<_, i64>(0)
            });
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

fn run_scheduled_checks(
    db: &Arc<Mutex<IndexDb>>,
    config: &Config,
    state: &DaemonState,
    store_base: &Path,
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
    if day14_candidates > 0
        && is_within_quiet_hours(
            &config.prune.quiet_hours.start,
            &config.prune.quiet_hours.end,
        )
    {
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
    if config.prune.enable_auto
        && !day30_candidates.is_empty()
        && state.try_claim_job("auto_prune").is_ok()
    {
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

struct JobReleaseGuard<'a>(&'a DaemonState);

impl Drop for JobReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0.release_job();
    }
}

fn format_scan_event_message(
    root_label: Option<&str>,
    ev: &ai_cleaner_core::scanner::ScanProgress,
) -> String {
    let prefix = root_label.map(|r| format!("{r}: ")).unwrap_or_default();
    if ev.phase == "discover" {
        format!(
            "{prefix}Discovering — {} folders checked, {} project(s) found",
            ev.files_processed, ev.projects_done
        )
    } else {
        format!(
            "{prefix}Measuring — {}/{} project(s), {} files",
            ev.projects_done, ev.projects_total, ev.files_processed
        )
    }
}

fn push_daemon_error(state: &DaemonState, msg: String) {
    warn!("{msg}");
    state.push_progress(
        "job_error",
        msg,
        Some("done".to_string()),
        Some(1),
        Some(1),
        None,
        Some(0),
    );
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
                .latest_job_progress
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| DaemonEventDto {
                    protocol_version: IPC_PROTOCOL_VERSION,
                    kind: "heartbeat".to_string(),
                    message: "idle".to_string(),
                    ts: unix_now_secs(),
                    phase: Some("done".to_string()),
                    current: None,
                    total: None,
                    bytes: None,
                    eta_secs: None,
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
                state.cancel_requested.store(false, Ordering::Relaxed);
                thread::spawn(move || {
                    let _release_guard = JobReleaseGuard(&j_state);
                    j_state.push_progress(
                        "job_started",
                        format!("Starting {job_kind}..."),
                        Some("discover".to_string()),
                        Some(0),
                        Some(0),
                        Some(0),
                        None,
                    );
                    let target = path
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."));
                    let mut finished_msg = format!("{job_kind} finished");
                    match job_kind.as_str() {
                        "scan" => {
                            let req = ScanRequest {
                                scan_root: target.clone(),
                                mode: ScanMode::Full,
                                max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
                                config: &j_cfg,
                                excluded_roots: vec![j_data, j_cfg_dir, j_store],
                                previous_cursor: None,
                                known_project_roots: Vec::new(),
                            };
                            let target_label = target.display().to_string();
                            match run_scan(&req, &j_state.cancel_requested, |ev| {
                                j_state.push_progress(
                                    "progress",
                                    format_scan_event_message(Some(&target_label), ev),
                                    Some(ev.phase.clone()),
                                    Some(ev.projects_done as u64),
                                    Some(ev.projects_total as u64),
                                    Some(if ev.phase == "discover" {
                                        ev.files_processed
                                    } else {
                                        ev.apparent_bytes
                                    }),
                                    ev.eta_seconds.map(|s| s.max(0.0) as u64),
                                );
                            }) {
                                Ok(rep) => {
                                    let count = rep.projects.len();
                                    let cancelled = rep.cancelled;
                                    if let Ok(mut g) = j_db.lock() {
                                        let _ = g.record_scan_report(&rep);
                                    }
                                    if let Ok(mut roots) = j_state.watched_roots.lock() {
                                        *roots = rep
                                            .projects
                                            .iter()
                                            .map(|p| p.root_path.clone())
                                            .collect();
                                    }
                                    finished_msg = if cancelled {
                                        format!("Scan cancelled ({count} project(s) recorded)")
                                    } else {
                                        format!("Scan complete: {count} project(s) found")
                                    };
                                }
                                Err(err) => {
                                    push_daemon_error(&j_state, format!("Scan failed: {err}"));
                                    return;
                                }
                            }
                        }
                        "prune" => {
                            if let Ok(mut g) = j_db.lock() {
                                if is_indexed_project(&g, &target) {
                                    let _ = prune_project(
                                        &target,
                                        &j_store,
                                        &mut g,
                                        DEFAULT_QUARANTINE_DAYS,
                                        true,
                                    );
                                } else {
                                    warn!(
                                        "refusing prune for unindexed path: {}",
                                        target.display()
                                    );
                                }
                            }
                        }
                        "wake" => {
                            if let Ok(g) = j_db.lock() {
                                if is_indexed_project(&g, &target) {
                                    let _ = wake_project(&target, &j_store, &g);
                                } else {
                                    warn!("refusing wake for unindexed path: {}", target.display());
                                }
                            }
                        }
                        other => {
                            warn!("unsupported daemon job kind: {other}");
                        }
                    }
                    j_state.push_progress(
                        "job_finished",
                        finished_msg,
                        Some("done".to_string()),
                        Some(1),
                        Some(1),
                        None,
                        Some(0),
                    );
                });
                IpcResponse::JobAccepted {
                    kind,
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            }
        }
        Ok(IpcRequest::CancelActiveJob) => {
            state.cancel_requested.store(true, Ordering::Relaxed);
            state.push_event("job_cancelling", "Cancellation requested by user");
            IpcResponse::ActionOk {
                kind: "cancel_job".to_string(),
                summary: "Cancellation requested for active job".to_string(),
                undo_token: None,
                payload_json: None,
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        Ok(IpcRequest::ScanDrives { roots }) => {
            if roots.is_empty()
                || roots
                    .iter()
                    .any(|r| r.trim().is_empty() || r.contains('\0'))
            {
                ipc_err("scan_drives requires at least one valid root path")
            } else if let Err(reason) = state.try_claim_job("scan_drives") {
                ipc_err(reason)
            } else {
                state.cancel_requested.store(false, Ordering::Relaxed);
                let j_db = Arc::clone(db);
                let j_cfg = Arc::new(Config::load_from_path(&paths.config_file).config);
                let j_state = Arc::clone(state);
                let j_store = store_base.clone();
                let j_data = paths.data_dir.clone();
                let j_cfg_dir = paths.config_dir.clone();
                let root_paths: Vec<PathBuf> = roots.into_iter().map(PathBuf::from).collect();
                thread::spawn(move || {
                    let _release_guard = JobReleaseGuard(&j_state);
                    j_state.push_progress(
                        "job_started",
                        format!(
                            "Starting deep scan of {} drive/root(s)...",
                            root_paths.len()
                        ),
                        Some("discover".to_string()),
                        Some(0),
                        Some(0),
                        Some(0),
                        None,
                    );
                    let excluded = vec![j_data, j_cfg_dir, j_store];
                    match run_multi_root_scan(
                        &root_paths,
                        ScanMode::Full,
                        DEFAULT_DISCOVERY_MAX_DEPTH,
                        &j_cfg,
                        &excluded,
                        None,
                        &j_state.cancel_requested,
                        |root, ev| {
                            let root_label = root.display().to_string();
                            j_state.push_progress(
                                "progress",
                                format_scan_event_message(Some(&root_label), ev),
                                Some(ev.phase.clone()),
                                Some(ev.projects_done as u64),
                                Some(ev.projects_total as u64),
                                Some(if ev.phase == "discover" {
                                    ev.files_processed
                                } else {
                                    ev.apparent_bytes
                                }),
                                ev.eta_seconds.map(|s| s.max(0.0) as u64),
                            );
                        },
                    ) {
                        Ok(multi) => {
                            let mut all_roots = Vec::new();
                            if let Ok(mut g) = j_db.lock() {
                                for rep in &multi.reports {
                                    let _ = g.record_scan_report(rep);
                                    all_roots
                                        .extend(rep.projects.iter().map(|p| p.root_path.clone()));
                                }
                            }
                            if let Ok(mut watched) = j_state.watched_roots.lock() {
                                *watched = all_roots;
                            }
                            let msg = if multi.cancelled {
                                format!(
                                    "Deep scan cancelled ({} project(s) indexed)",
                                    multi.total_projects
                                )
                            } else {
                                format!(
                                    "Deep scan complete: {} project(s) across {} drive/root(s)",
                                    multi.total_projects,
                                    multi.reports.len()
                                )
                            };
                            j_state.push_progress(
                                "job_finished",
                                msg,
                                Some("done".to_string()),
                                Some(1),
                                Some(1),
                                Some(multi.total_allocated_bytes),
                                Some(0),
                            );
                        }
                        Err(err) => {
                            push_daemon_error(&j_state, format!("Deep scan failed: {err}"));
                        }
                    }
                });
                IpcResponse::JobAccepted {
                    kind: "scan_drives".to_string(),
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            }
        }
        Ok(IpcRequest::UpdateScanSettings {
            disabled_default_exclusions,
            custom_skip_paths,
        }) => handle_update_scan_settings(paths, &disabled_default_exclusions, &custom_skip_paths),
        Ok(IpcRequest::DeleteProject {
            project_root,
            mode,
            typed_confirm,
            confirmed_yes,
        }) => handle_delete_project(
            db,
            state,
            paths,
            store_base,
            &project_root,
            &mode,
            typed_confirm.as_deref(),
            confirmed_yes,
        ),
        Ok(IpcRequest::EmptyProjectQuarantine { typed_confirm }) => {
            handle_empty_project_quarantine(db, state, store_base, &typed_confirm)
        }
        Ok(IpcRequest::ApplyDedupe {
            project_root,
            confirmed_yes,
        }) => handle_apply_dedupe(
            db,
            config,
            state,
            paths,
            store_base,
            &project_root,
            confirmed_yes,
        ),
        Ok(IpcRequest::RunBatchDedupe {
            project_roots,
            confirmed_yes,
        }) => handle_run_batch_dedupe(
            db,
            config,
            state,
            paths,
            store_base,
            project_roots,
            confirmed_yes,
        ),
        Ok(IpcRequest::ApplyPrune {
            project_root,
            confirmed_yes,
        }) => handle_apply_prune(db, state, store_base, &project_root, confirmed_yes),
        Ok(IpcRequest::RunBatchPruneCaches {
            project_roots,
            purge_immediately,
            confirmed_yes,
        }) => handle_run_batch_prune_caches(
            db,
            state,
            store_base,
            project_roots,
            purge_immediately,
            confirmed_yes,
        ),
        Ok(IpcRequest::CleanUnityLibraries {
            project_roots,
            purge_immediately,
            confirmed_yes,
        }) => handle_clean_unity_libraries(
            db,
            state,
            store_base,
            project_roots,
            purge_immediately,
            confirmed_yes,
        ),
        Ok(IpcRequest::RunSelectedOptions {
            dedupe_roots,
            cache_roots,
            unity_roots,
            purge_immediately,
            confirmed_yes,
        }) => handle_run_selected_options(
            db,
            config,
            state,
            paths,
            store_base,
            dedupe_roots,
            cache_roots,
            unity_roots,
            purge_immediately,
            confirmed_yes,
        ),
        Ok(IpcRequest::WakeProject { project_root }) => {
            handle_wake_project(db, state, store_base, &project_root)
        }
        Ok(IpcRequest::UndoBatch { batch_id }) => {
            handle_undo_batch(db, state, store_base, batch_id.as_deref())
        }
        Ok(IpcRequest::SweepCaches {
            categories,
            confirmed_yes,
        }) => handle_sweep_caches(state, &categories, confirmed_yes),
        Ok(IpcRequest::ApplyEnvSetup {
            include_agents: _,
            confirmed_yes,
        }) => handle_apply_env_setup(db, state, store_base, confirmed_yes),
        Ok(IpcRequest::RevertEnvSetup { confirmed_yes }) => {
            handle_revert_env_setup(db, state, confirmed_yes)
        }
        Ok(IpcRequest::UpdateConfig { update }) => handle_update_config(paths, &update),
        Ok(IpcRequest::KillPort {
            port,
            expected_pid,
            expected_start_time,
            expected_cmdline,
        }) => handle_kill_port(
            db,
            state,
            port,
            expected_pid,
            expected_start_time,
            &expected_cmdline,
        ),
        Ok(IpcRequest::UninstallPurge {
            purge_store,
            confirmed_yes,
        }) => handle_uninstall_purge(
            db,
            state,
            paths,
            store_base,
            purge_store,
            confirmed_yes,
            shutdown,
        ),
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

fn ipc_err(msg: impl Into<String>) -> IpcResponse {
    IpcResponse::Error {
        message: msg.into(),
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn is_indexed_project(db: &IndexDb, candidate: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/").to_lowercase();
    let target = norm(candidate);
    db.load_indexed_projects()
        .unwrap_or_default()
        .into_iter()
        .any(|p| norm(&p.root_path) == target)
}

fn validate_hhmm(s: &str) -> bool {
    let Some((h, m)) = s.trim().split_once(':') else {
        return false;
    };
    let Ok(hh) = h.parse::<u32>() else {
        return false;
    };
    let Ok(mm) = m.parse::<u32>() else {
        return false;
    };
    hh < 24 && mm < 60
}

fn handle_apply_dedupe(
    db: &Arc<Mutex<IndexDb>>,
    config: &Arc<Config>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &Path,
    project_root: &str,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("dedupe apply requires explicit confirmation");
    }
    if project_root.is_empty() || project_root.contains('\0') {
        return ipc_err("invalid project_root");
    }
    if let Err(e) = state.try_claim_job("dedupe") {
        return ipc_err(e);
    }
    let proj_path = PathBuf::from(project_root);
    let excluded = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        store_base.to_path_buf(),
    ];
    let cancel = AtomicBool::new(false);
    let result = {
        let Ok(mut db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        if !is_indexed_project(&db_guard, &proj_path) {
            state.release_job();
            return ipc_err("refusing dedupe: path is not an indexed project");
        }
        run_dedupe_project(
            &proj_path,
            store_base,
            &excluded,
            config,
            &mut db_guard,
            true,
            true,
            &cancel,
            |p| {
                state.push_progress(
                    "progress",
                    format!("dedupe {}: {}/{}", p.phase, p.files_done, p.files_total),
                    Some(p.phase.clone()),
                    Some(p.files_done as u64),
                    Some(p.files_total as u64),
                    Some(p.bytes_processed),
                    None,
                );
            },
        )
    };
    state.release_job();
    match result {
        Ok(rep) => IpcResponse::ActionOk {
            kind: "dedupe".to_string(),
            summary: format!(
                "Linked {} file(s), stored {} new blob(s), reclaimed {} allocated bytes",
                rep.files_linked, rep.blobs_stored, rep.reclaimed_allocated_bytes
            ),
            undo_token: rep.undo_token.clone(),
            payload_json: serde_json::to_string(&rep).ok(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("dedupe failed: {err}")),
    }
}

fn handle_apply_prune(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_root: &str,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("prune apply requires explicit confirmation");
    }
    if project_root.is_empty() || project_root.contains('\0') {
        return ipc_err("invalid project_root");
    }
    if let Err(e) = state.try_claim_job("prune") {
        return ipc_err(e);
    }
    let proj_path = PathBuf::from(project_root);
    let result = {
        let Ok(mut db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        if !is_indexed_project(&db_guard, &proj_path) {
            state.release_job();
            return ipc_err("refusing prune: path is not an indexed project");
        }
        prune_project(
            &proj_path,
            store_base,
            &mut db_guard,
            DEFAULT_QUARANTINE_DAYS,
            true,
        )
    };
    state.release_job();
    match result {
        Ok(rep) => IpcResponse::ActionOk {
            kind: "prune".to_string(),
            summary: format!(
                "Quarantined {} directory(ies), {} allocated bytes moved to quarantine",
                rep.quarantined_dirs.len(),
                rep.total_quarantined_allocated_bytes
            ),
            undo_token: rep.manifest_path.as_ref().map(|p| p.display().to_string()),
            payload_json: serde_json::to_string(&rep).ok(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("prune failed: {err}")),
    }
}

fn validate_batch_roots(roots: &[String], empty_msg: &str) -> Result<(), String> {
    if roots.is_empty() {
        return Err(empty_msg.to_string());
    }
    for r in roots {
        if r.trim().is_empty() || r.contains('\0') {
            return Err("invalid project_root in batch".to_string());
        }
    }
    Ok(())
}

fn verify_indexed_roots(
    db: &Arc<Mutex<IndexDb>>,
    roots: &[String],
    action: &str,
) -> Result<(), String> {
    let Ok(db_guard) = db.lock() else {
        return Err("database mutex poisoned".to_string());
    };
    for raw in roots {
        let proj_path = PathBuf::from(raw);
        if !is_indexed_project(&db_guard, &proj_path) {
            return Err(format!(
                "refusing {action}: {raw} is not an indexed project"
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_dedupe_roots_with_progress(
    db: &Arc<Mutex<IndexDb>>,
    config: &Config,
    state: &Arc<DaemonState>,
    excluded: &[PathBuf],
    store_base: &Path,
    project_roots: &[String],
    total_reclaimed: &mut u64,
    skipped: &mut Vec<String>,
) -> Result<(u64, u64, bool), String> {
    let Ok(mut db_guard) = db.lock() else {
        return Err("database mutex poisoned".to_string());
    };
    let total_projs = project_roots.len();
    let mut total_linked = 0u64;
    let mut total_stored = 0u64;
    let mut cancelled = false;

    for (idx, raw) in project_roots.iter().enumerate() {
        if state.cancel_requested.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let proj_path = PathBuf::from(raw);
        let proj_label = proj_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw.as_str())
            .to_string();
        state.push_progress(
            "progress",
            format!(
                "Deduplicating project {}/{total_projs}: {proj_label}",
                idx + 1
            ),
            Some("dedupe".to_string()),
            Some(idx as u64),
            Some(total_projs as u64),
            Some(*total_reclaimed),
            None,
        );
        let base_reclaimed = *total_reclaimed;
        let rep = match run_dedupe_project(
            &proj_path,
            store_base,
            excluded,
            config,
            &mut db_guard,
            true,
            true,
            &state.cancel_requested,
            |ev| {
                let done = ev.files_done as u64;
                let total = ev.files_total.max(1) as u64;
                let pct = ((done.saturating_mul(100)) / total).min(100);
                let tail = ev
                    .current_item
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" — {s}"))
                    .unwrap_or_default();
                let verb = if ev.phase == "hash" {
                    "Hashing"
                } else {
                    "Linking"
                };
                state.push_progress(
                    "progress",
                    format!(
                        "{verb} {}/{total_projs} ({proj_label}): {pct}% ({done}/{total} files){tail}",
                        idx + 1,
                    ),
                    Some("dedupe".to_string()),
                    Some(done),
                    Some(total),
                    Some(base_reclaimed.saturating_add(ev.bytes_processed)),
                    None,
                );
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                // Skip blocked/locked project safely and continue the batch.
                let reason = format!("{proj_label}: {e}");
                skipped.push(reason.clone());
                state.push_progress(
                    "progress",
                    format!("Skipped {}/{total_projs} ({proj_label}) — {e}", idx + 1),
                    Some("dedupe".to_string()),
                    Some((idx + 1) as u64),
                    Some(total_projs as u64),
                    Some(*total_reclaimed),
                    None,
                );
                continue;
            }
        };
        total_linked = total_linked.saturating_add(rep.files_linked);
        total_stored = total_stored.saturating_add(rep.blobs_stored);
        *total_reclaimed = total_reclaimed.saturating_add(rep.reclaimed_allocated_bytes);
        if rep.cancelled {
            cancelled = true;
            break;
        }
    }
    Ok((total_linked, total_stored, cancelled))
}

fn run_cache_roots_with_progress(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_roots: &[String],
    purge_immediately: bool,
    total_reclaimed: &mut u64,
    skipped: &mut Vec<String>,
) -> Result<bool, String> {
    let total_projs = project_roots.len();
    for (idx, raw) in project_roots.iter().enumerate() {
        if state.cancel_requested.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let proj_path = PathBuf::from(raw);
        let proj_label = proj_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw.as_str())
            .to_string();
        let base_reclaimed = *total_reclaimed;
        state.push_progress(
            "progress",
            format!(
                "Cleaning Class A build caches {}/{total_projs}: {proj_label}",
                idx + 1
            ),
            Some("prune_caches".to_string()),
            Some(0),
            Some(1),
            Some(base_reclaimed),
            None,
        );
        if purge_immediately {
            match purge_class_a_caches_with_progress(&proj_path, &state.cancel_requested, |ev| {
                let pct = ((ev.files_done.saturating_mul(100)) / ev.files_total.max(1)).min(100);
                let tail = if ev.current_path.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", ev.current_path)
                };
                state.push_progress(
                        "progress",
                        format!(
                            "Deleting caches {}/{total_projs} ({proj_label}): {pct}% ({}/{} files){tail}",
                            idx + 1,
                            ev.files_done,
                            ev.files_total
                        ),
                        Some("prune_caches".to_string()),
                        Some(ev.files_done),
                        Some(ev.files_total),
                        Some(base_reclaimed.saturating_add(ev.bytes_freed)),
                        None,
                    );
            }) {
                Ok(bytes) => *total_reclaimed = total_reclaimed.saturating_add(bytes),
                Err(e) => {
                    skipped.push(format!("{proj_label}: {e}"));
                    state.push_progress(
                        "progress",
                        format!(
                            "Skipped caches {}/{total_projs} ({proj_label}) — {e}",
                            idx + 1
                        ),
                        Some("prune_caches".to_string()),
                        Some((idx + 1) as u64),
                        Some(total_projs as u64),
                        Some(*total_reclaimed),
                        None,
                    );
                }
            }
        } else {
            let Ok(mut db_guard) = db.lock() else {
                return Err("database mutex poisoned".to_string());
            };
            match prune_project_with_classes(
                &proj_path,
                store_base,
                &mut db_guard,
                DEFAULT_QUARANTINE_DAYS,
                true,
                true,
                false,
            ) {
                Ok(rep) => {
                    *total_reclaimed =
                        total_reclaimed.saturating_add(rep.total_quarantined_allocated_bytes);
                }
                Err(e) => {
                    skipped.push(format!("{proj_label}: {e}"));
                    state.push_progress(
                        "progress",
                        format!(
                            "Skipped caches {}/{total_projs} ({proj_label}) — {e}",
                            idx + 1
                        ),
                        Some("prune_caches".to_string()),
                        Some((idx + 1) as u64),
                        Some(total_projs as u64),
                        Some(*total_reclaimed),
                        None,
                    );
                }
            }
        }
    }
    Ok(false)
}

fn run_unity_roots_with_progress(
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_roots: &[String],
    purge_immediately: bool,
    total_reclaimed: &mut u64,
    skipped: &mut Vec<String>,
) -> Result<bool, String> {
    let total_projs = project_roots.len();
    for (idx, raw) in project_roots.iter().enumerate() {
        if state.cancel_requested.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let proj_path = PathBuf::from(raw);
        let proj_label = proj_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw.as_str())
            .to_string();
        let base_reclaimed = *total_reclaimed;
        state.push_progress(
            "progress",
            format!(
                "Cleaning Unity Library cache {}/{total_projs}: {proj_label}",
                idx + 1
            ),
            Some("unity_library".to_string()),
            Some(0),
            Some(1),
            Some(base_reclaimed),
            None,
        );
        match clean_unity_library_cache_with_progress(
            &proj_path,
            store_base,
            true,
            purge_immediately,
            &state.cancel_requested,
            |ev| {
                let pct = ((ev.files_done.saturating_mul(100)) / ev.files_total.max(1)).min(100);
                let tail = if ev.current_path.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", ev.current_path)
                };
                let verb = if purge_immediately {
                    "Deleting"
                } else {
                    "Quarantining"
                };
                state.push_progress(
                    "progress",
                    format!(
                        "{verb} Unity Library {}/{total_projs} ({proj_label}): {pct}% ({}/{} files){tail}",
                        idx + 1,
                        ev.files_done,
                        ev.files_total
                    ),
                    Some("unity_library".to_string()),
                    Some(ev.files_done),
                    Some(ev.files_total),
                    Some(base_reclaimed.saturating_add(ev.bytes_freed)),
                    None,
                );
            },
        ) {
            Ok(rep) => *total_reclaimed = total_reclaimed.saturating_add(rep.allocated_bytes),
            Err(e) => {
                skipped.push(format!("{proj_label}: {e}"));
                state.push_progress(
                    "progress",
                    format!(
                        "Skipped Unity {}/{total_projs} ({proj_label}) — {e}",
                        idx + 1
                    ),
                    Some("unity_library".to_string()),
                    Some((idx + 1) as u64),
                    Some(total_projs as u64),
                    Some(*total_reclaimed),
                    None,
                );
            }
        }
    }
    Ok(false)
}

fn handle_run_batch_dedupe(
    db: &Arc<Mutex<IndexDb>>,
    config: &Arc<Config>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &Path,
    project_roots: Vec<String>,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("batch dedupe requires explicit confirmation");
    }
    if let Err(e) = validate_batch_roots(&project_roots, "no projects selected for batch dedupe") {
        return ipc_err(e);
    }
    if let Err(e) = verify_indexed_roots(db, &project_roots, "dedupe") {
        return ipc_err(e);
    }
    if let Err(e) = state.try_claim_job("batch_dedupe") {
        return ipc_err(e);
    }
    state.cancel_requested.store(false, Ordering::Relaxed);
    let j_db = Arc::clone(db);
    let j_cfg = Arc::clone(config);
    let j_state = Arc::clone(state);
    let j_store = store_base.to_path_buf();
    let excluded = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        j_store.clone(),
    ];
    let total_projs = project_roots.len();
    thread::spawn(move || {
        let _release_guard = JobReleaseGuard(&j_state);
        j_state.push_progress(
            "job_started",
            format!("Starting batch dedupe across {total_projs} project(s)..."),
            Some("dedupe".to_string()),
            Some(0),
            Some(total_projs as u64),
            Some(0),
            None,
        );
        let mut total_reclaimed = 0u64;
        let mut skipped = Vec::new();
        match run_dedupe_roots_with_progress(
            &j_db,
            &j_cfg,
            &j_state,
            &excluded,
            &j_store,
            &project_roots,
            &mut total_reclaimed,
            &mut skipped,
        ) {
            Ok((total_linked, total_stored, cancelled)) => {
                let skip_suffix = if skipped.is_empty() {
                    String::new()
                } else {
                    format!(
                        " | Skipped {} locked/failed: {}",
                        skipped.len(),
                        skipped.join("; ")
                    )
                };
                let msg = if cancelled {
                    format!(
                        "Batch dedupe cancelled (linked {total_linked} file(s), stored {total_stored} blob(s), reclaimed {total_reclaimed} bytes){skip_suffix}"
                    )
                } else {
                    format!(
                        "Deduplicated {total_projs} project(s): linked {total_linked} file(s), stored {total_stored} blob(s), reclaimed {total_reclaimed} bytes{skip_suffix}"
                    )
                };
                j_state.push_progress(
                    "job_finished",
                    msg,
                    Some("done".to_string()),
                    Some(1),
                    Some(1),
                    Some(total_reclaimed),
                    Some(0),
                );
            }
            Err(err) => push_daemon_error(&j_state, err),
        }
    });
    IpcResponse::JobAccepted {
        kind: "batch_dedupe".to_string(),
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn handle_run_batch_prune_caches(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_roots: Vec<String>,
    purge_immediately: bool,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("batch cache prune requires explicit confirmation");
    }
    if let Err(e) = validate_batch_roots(&project_roots, "no projects selected for cache prune") {
        return ipc_err(e);
    }
    if let Err(e) = verify_indexed_roots(db, &project_roots, "cache prune") {
        return ipc_err(e);
    }
    if let Err(e) = state.try_claim_job("batch_prune_caches") {
        return ipc_err(e);
    }
    state.cancel_requested.store(false, Ordering::Relaxed);
    let j_db = Arc::clone(db);
    let j_state = Arc::clone(state);
    let j_store = store_base.to_path_buf();
    let total_projs = project_roots.len();
    thread::spawn(move || {
        let _release_guard = JobReleaseGuard(&j_state);
        j_state.push_progress(
            "job_started",
            format!("Cleaning Class A build caches across {total_projs} project(s)..."),
            Some("prune_caches".to_string()),
            Some(0),
            Some(total_projs as u64),
            Some(0),
            None,
        );
        let mut total_reclaimed = 0u64;
        let mut skipped = Vec::new();
        match run_cache_roots_with_progress(
            &j_db,
            &j_state,
            &j_store,
            &project_roots,
            purge_immediately,
            &mut total_reclaimed,
            &mut skipped,
        ) {
            Ok(cancelled) => {
                let skip_suffix = if skipped.is_empty() {
                    String::new()
                } else {
                    format!(
                        " | Skipped {} locked/failed: {}",
                        skipped.len(),
                        skipped.join("; ")
                    )
                };
                let msg = if cancelled {
                    format!(
                        "Cache cleanup cancelled ({total_reclaimed} bytes processed){skip_suffix}"
                    )
                } else if purge_immediately {
                    format!(
                        "Cleared Class A build caches across {total_projs} project(s): freed {total_reclaimed} bytes{skip_suffix}"
                    )
                } else {
                    format!(
                        "Quarantined Class A build caches across {total_projs} project(s): {total_reclaimed} bytes{skip_suffix}"
                    )
                };
                j_state.push_progress(
                    "job_finished",
                    msg,
                    Some("done".to_string()),
                    Some(1),
                    Some(1),
                    Some(total_reclaimed),
                    Some(0),
                );
            }
            Err(err) => push_daemon_error(&j_state, err),
        }
    });
    IpcResponse::JobAccepted {
        kind: "batch_prune_caches".to_string(),
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn handle_clean_unity_libraries(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_roots: Vec<String>,
    purge_immediately: bool,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("Unity Library cleanup requires explicit confirmation");
    }
    if let Err(e) = validate_batch_roots(&project_roots, "no Unity projects selected") {
        return ipc_err(e);
    }
    if let Err(e) = verify_indexed_roots(db, &project_roots, "Unity cleanup") {
        return ipc_err(e);
    }
    if let Err(e) = state.try_claim_job("clean_unity_libraries") {
        return ipc_err(e);
    }
    state.cancel_requested.store(false, Ordering::Relaxed);
    let j_state = Arc::clone(state);
    let j_store = store_base.to_path_buf();
    let total_projs = project_roots.len();
    thread::spawn(move || {
        let _release_guard = JobReleaseGuard(&j_state);
        j_state.push_progress(
            "job_started",
            format!("Cleaning Unity Library/ caches across {total_projs} project(s)..."),
            Some("unity_library".to_string()),
            Some(0),
            Some(total_projs as u64),
            Some(0),
            None,
        );
        let mut total_reclaimed = 0u64;
        let mut skipped = Vec::new();
        match run_unity_roots_with_progress(
            &j_state,
            &j_store,
            &project_roots,
            purge_immediately,
            &mut total_reclaimed,
            &mut skipped,
        ) {
            Ok(cancelled) => {
                let skip_suffix = if skipped.is_empty() {
                    String::new()
                } else {
                    format!(
                        " | Skipped {} locked/failed: {}",
                        skipped.len(),
                        skipped.join("; ")
                    )
                };
                let msg = if cancelled {
                    format!("Unity Library cleanup cancelled ({total_reclaimed} bytes reclaimed){skip_suffix}")
                } else {
                    format!(
                        "Cleaned Unity Library/ caches across {total_projs} project(s): reclaimed {total_reclaimed} bytes{skip_suffix}"
                    )
                };
                j_state.push_progress(
                    "job_finished",
                    msg,
                    Some("done".to_string()),
                    Some(1),
                    Some(1),
                    Some(total_reclaimed),
                    Some(0),
                );
            }
            Err(err) => push_daemon_error(&j_state, err),
        }
    });
    IpcResponse::JobAccepted {
        kind: "clean_unity_libraries".to_string(),
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_run_selected_options(
    db: &Arc<Mutex<IndexDb>>,
    config: &Arc<Config>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &Path,
    dedupe_roots: Vec<String>,
    cache_roots: Vec<String>,
    unity_roots: Vec<String>,
    purge_immediately: bool,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("selected options execution requires explicit confirmation");
    }
    if dedupe_roots.is_empty() && cache_roots.is_empty() && unity_roots.is_empty() {
        return ipc_err("no optimization targets selected");
    }
    for r in dedupe_roots
        .iter()
        .chain(cache_roots.iter())
        .chain(unity_roots.iter())
    {
        if r.trim().is_empty() || r.contains('\0') {
            return ipc_err("invalid project_root in selected options");
        }
    }
    if let Err(e) = verify_indexed_roots(db, &dedupe_roots, "dedupe") {
        return ipc_err(e);
    }
    if let Err(e) = verify_indexed_roots(db, &cache_roots, "cache prune") {
        return ipc_err(e);
    }
    if let Err(e) = verify_indexed_roots(db, &unity_roots, "Unity cleanup") {
        return ipc_err(e);
    }
    if let Err(e) = state.try_claim_job("selected_options") {
        return ipc_err(e);
    }
    state.cancel_requested.store(false, Ordering::Relaxed);
    let j_db = Arc::clone(db);
    let j_cfg = Arc::clone(config);
    let j_state = Arc::clone(state);
    let j_store = store_base.to_path_buf();
    let excluded = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        j_store.clone(),
    ];
    thread::spawn(move || {
        let _release_guard = JobReleaseGuard(&j_state);
        j_state.push_progress(
            "job_started",
            format!(
                "Starting selected optimizations ({} dedupe, {} cache, {} Unity)...",
                dedupe_roots.len(),
                cache_roots.len(),
                unity_roots.len()
            ),
            Some("selected_options".to_string()),
            Some(0),
            Some(1),
            Some(0),
            None,
        );
        let mut total_reclaimed = 0u64;
        let mut total_linked = 0u64;
        let mut cancelled = false;
        let mut skipped = Vec::new();

        if !dedupe_roots.is_empty() {
            match run_dedupe_roots_with_progress(
                &j_db,
                &j_cfg,
                &j_state,
                &excluded,
                &j_store,
                &dedupe_roots,
                &mut total_reclaimed,
                &mut skipped,
            ) {
                Ok((linked, _stored, was_cancelled)) => {
                    total_linked = linked;
                    cancelled = was_cancelled;
                }
                Err(err) => {
                    skipped.push(format!("dedupe phase: {err}"));
                }
            }
        }
        if !cancelled && !cache_roots.is_empty() {
            match run_cache_roots_with_progress(
                &j_db,
                &j_state,
                &j_store,
                &cache_roots,
                purge_immediately,
                &mut total_reclaimed,
                &mut skipped,
            ) {
                Ok(was_cancelled) => cancelled = was_cancelled,
                Err(err) => {
                    skipped.push(format!("cache phase: {err}"));
                }
            }
        }
        if !cancelled && !unity_roots.is_empty() {
            match run_unity_roots_with_progress(
                &j_state,
                &j_store,
                &unity_roots,
                purge_immediately,
                &mut total_reclaimed,
                &mut skipped,
            ) {
                Ok(was_cancelled) => cancelled = was_cancelled,
                Err(err) => {
                    skipped.push(format!("unity phase: {err}"));
                }
            }
        }

        let skip_suffix = if skipped.is_empty() {
            String::new()
        } else {
            format!(
                " | Skipped {} locked/failed: {}",
                skipped.len(),
                skipped.join("; ")
            )
        };
        let summary = if cancelled {
            format!(
                "Selected optimizations cancelled ({total_linked} linked, {total_reclaimed} bytes reclaimed){skip_suffix}"
            )
        } else {
            format!(
                "Applied selected optimizations: linked {total_linked} file(s), reclaimed {total_reclaimed} bytes{skip_suffix}"
            )
        };
        j_state.push_progress(
            "job_finished",
            summary,
            Some("done".to_string()),
            Some(1),
            Some(1),
            Some(total_reclaimed),
            Some(0),
        );
    });
    IpcResponse::JobAccepted {
        kind: "selected_options".to_string(),
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn handle_wake_project(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    project_root: &str,
) -> IpcResponse {
    if project_root.is_empty() || project_root.contains('\0') {
        return ipc_err("invalid project_root");
    }
    if let Err(e) = state.try_claim_job("wake") {
        return ipc_err(e);
    }
    let proj_path = PathBuf::from(project_root);
    let result = {
        let Ok(db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        if !is_indexed_project(&db_guard, &proj_path) {
            state.release_job();
            return ipc_err("refusing wake: path is not an indexed project");
        }
        wake_project(&proj_path, store_base, &db_guard)
    };
    state.release_job();
    match result {
        Ok(rep) => IpcResponse::ActionOk {
            kind: "wake".to_string(),
            summary: format!(
                "Restored {} directory(ies) from quarantine, {} file(s) from store ({} missing)",
                rep.dirs_restored_by_rename,
                rep.files_relinked_from_store,
                rep.files_missing_from_store
            ),
            undo_token: None,
            payload_json: serde_json::to_string(&rep).ok(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("wake failed: {err}")),
    }
}

fn handle_undo_batch(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    batch_id: Option<&str>,
) -> IpcResponse {
    if let Some(b) = batch_id {
        if b.contains('\0') || b.len() > 128 {
            return ipc_err("invalid batch_id");
        }
    }
    if let Err(e) = state.try_claim_job("undo") {
        return ipc_err(e);
    }
    let result = {
        let Ok(db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        undo_batch(&db_guard, store_base, batch_id)
    };
    state.release_job();
    match result {
        Ok(rep) => IpcResponse::ActionOk {
            kind: "undo".to_string(),
            summary: format!(
                "Restored {} file(s) to private writable copies ({} skipped already private)",
                rep.files_restored, rep.skipped_already_private
            ),
            undo_token: Some(rep.batch_id.clone()),
            payload_json: serde_json::to_string(&rep).ok(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("undo failed: {err}")),
    }
}

fn handle_sweep_caches(
    state: &Arc<DaemonState>,
    categories: &[String],
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("cache sweep requires explicit confirmation");
    }
    const ALLOWED: &[&str] = &[
        "playwright",
        "huggingface",
        "npm",
        "pip",
        "uv",
        "yarn",
        "cargo",
        "gradle",
    ];
    if categories.is_empty() {
        return ipc_err("no cache category selected");
    }
    for c in categories {
        if !ALLOWED.contains(&c.as_str()) {
            return ipc_err(format!("unknown cache category: {c}"));
        }
    }
    if let Err(e) = state.try_claim_job("cache_sweep") {
        return ipc_err(e);
    }
    let mut total_reclaimed = 0u64;
    let mut swept_names = Vec::new();
    for cat in categories {
        match sweep_caches(Some(cat.as_str()), true, &|entry| {
            entry.open_handle_pids.is_empty()
        }) {
            Ok(rep) => {
                total_reclaimed =
                    total_reclaimed.saturating_add(rep.total_reclaimed_allocated_bytes);
                for c in rep.categories {
                    if c.swept {
                        swept_names.push(c.category);
                    }
                }
            }
            Err(err) => {
                state.release_job();
                return ipc_err(format!("cache sweep failed for {cat}: {err}"));
            }
        }
    }
    state.release_job();
    IpcResponse::ActionOk {
        kind: "cache_sweep".to_string(),
        summary: format!(
            "Swept {} cache category(ies) ({}), reclaimed {} allocated bytes",
            swept_names.len(),
            swept_names.join(", "),
            total_reclaimed
        ),
        undo_token: None,
        payload_json: None,
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn handle_apply_env_setup(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("env-setup apply requires explicit confirmation");
    }
    let Some(profile) = resolve_user_shell_profile() else {
        return ipc_err("unable to resolve user shell profile path");
    };
    let kvs = managed_cache_env_vars(store_base);
    let plan = match plan_shell_profile_edit(&profile, &kvs, cfg!(target_os = "windows")) {
        Ok(p) => p,
        Err(err) => return ipc_err(format!("failed to plan env setup: {err}")),
    };
    let Ok(db_guard) = db.lock() else {
        return ipc_err("database mutex poisoned");
    };
    match apply_env_plans(&db_guard, &[plan]) {
        Ok(count) => {
            state.push_event("env_setup", format!("updated {count} file(s)"));
            IpcResponse::ActionOk {
                kind: "env_setup_apply".to_string(),
                summary: format!("Updated {count} shell profile file(s) without PATH shims"),
                undo_token: None,
                payload_json: None,
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        Err(err) => ipc_err(format!("env-setup failed: {err}")),
    }
}

fn handle_revert_env_setup(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("env-setup revert requires explicit confirmation");
    }
    let Ok(db_guard) = db.lock() else {
        return ipc_err("database mutex poisoned");
    };
    match revert_env_changes(&db_guard) {
        Ok(count) => {
            state.push_event("env_revert", format!("reverted {count} file(s)"));
            IpcResponse::ActionOk {
                kind: "env_setup_revert".to_string(),
                summary: format!("Reverted {count} file(s) to exact prior bytes"),
                undo_token: None,
                payload_json: None,
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        Err(err) => ipc_err(format!("env-setup revert failed: {err}")),
    }
}

fn handle_update_config(paths: &AppPaths, update: &ConfigUpdateDto) -> IpcResponse {
    if update.store_size_cap_gb == 0 || update.store_size_cap_gb > 100_000 {
        return ipc_err("store_size_cap_gb must be between 1 and 100000");
    }
    if !validate_hhmm(&update.quiet_start) || !validate_hhmm(&update.quiet_end) {
        return ipc_err("quiet hours must use valid 24-hour HH:MM format");
    }
    let mut cfg = Config::load_from_path(&paths.config_file).config;
    cfg.store.size_cap_gb = update.store_size_cap_gb;
    cfg.prune.quiet_hours.start = update.quiet_start.trim().to_string();
    cfg.prune.quiet_hours.end = update.quiet_end.trim().to_string();
    cfg.prune.enable_auto = update.auto_prune_enabled;
    let toml_text = match cfg.to_toml_string() {
        Ok(t) => t,
        Err(err) => return ipc_err(format!("failed to serialize config: {err}")),
    };
    if let Some(parent) = paths.config_file.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            return ipc_err(format!("failed to create config dir: {err}"));
        }
    }
    if let Err(err) = fs::write(&paths.config_file, toml_text) {
        return ipc_err(format!("failed to write config: {err}"));
    }
    IpcResponse::ActionOk {
        kind: "config_update".to_string(),
        summary: "Saved configuration (restart daemon for scheduled jobs to reload)".to_string(),
        undo_token: None,
        payload_json: None,
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

fn handle_update_scan_settings(
    paths: &AppPaths,
    disabled_default_exclusions: &[String],
    custom_skip_paths: &[String],
) -> IpcResponse {
    if custom_skip_paths.iter().any(|p| p.contains('\0'))
        || disabled_default_exclusions
            .iter()
            .any(|id| id.contains('\0'))
    {
        return ipc_err("invalid NUL byte in scan settings");
    }
    let mut cfg = Config::load_from_path(&paths.config_file).config;
    cfg.scan.disabled_default_exclusions = disabled_default_exclusions
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    cfg.scan.skip_paths = custom_skip_paths
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();

    let toml_text = match cfg.to_toml_string() {
        Ok(t) => t,
        Err(err) => return ipc_err(format!("failed to serialize config: {err}")),
    };
    if let Some(parent) = paths.config_file.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            return ipc_err(format!("failed to create config dir: {err}"));
        }
    }
    if let Err(err) = fs::write(&paths.config_file, toml_text) {
        return ipc_err(format!("failed to write config: {err}"));
    }
    IpcResponse::ActionOk {
        kind: "scan_settings_update".to_string(),
        summary: "Saved scan exclusion settings".to_string(),
        undo_token: None,
        payload_json: None,
        protocol_version: IPC_PROTOCOL_VERSION,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_delete_project(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &Path,
    project_root: &str,
    mode_str: &str,
    typed_confirm: Option<&str>,
    confirmed_yes: bool,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("project deletion requires explicit confirmation");
    }
    if project_root.trim().is_empty() || project_root.contains('\0') {
        return ipc_err("invalid project_root");
    }
    let mode = match mode_str.trim().to_ascii_lowercase().as_str() {
        "quarantine" => ProjectDeleteMode::Quarantine,
        "trash" | "recycle_bin" => ProjectDeleteMode::Trash,
        "permanent" => ProjectDeleteMode::Permanent,
        other => return ipc_err(format!("unknown delete mode: {other}")),
    };
    if let Err(e) = state.try_claim_job("delete_project") {
        return ipc_err(e);
    }
    let cfg = Config::load_from_path(&paths.config_file).config;
    let target = PathBuf::from(project_root);
    let result = {
        let Ok(mut db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        let indexed = db_guard.load_indexed_projects().unwrap_or_default();
        let all_known: Vec<PathBuf> = indexed.iter().map(|r| r.root_path.clone()).collect();
        let dup_candidates: Vec<DuplicateCandidate> = indexed
            .iter()
            .map(|r| {
                let remote_url_sanitized = match (
                    r.git_remote_host.as_deref(),
                    r.git_remote_owner.as_deref(),
                    r.git_remote_repo.as_deref(),
                ) {
                    (Some(h), Some(o), Some(repo)) => Some(format!("https://{h}/{o}/{repo}")),
                    _ => None,
                };
                DuplicateCandidate {
                    root_path: r.root_path.clone(),
                    is_git: r.is_git,
                    package_manager: r.package_manager.clone(),
                    remote_url_sanitized,
                }
            })
            .collect();
        let dup_report = detect_duplicates(&dup_candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
        delete_project_transactional(
            &target,
            mode,
            typed_confirm,
            &all_known,
            Some(&dup_report),
            store_base,
            Some(paths),
            &cfg,
            &mut db_guard,
        )
    };
    state.release_job();
    match result {
        Ok(rep) => IpcResponse::ActionOk {
            kind: "delete_project".to_string(),
            summary: format!(
                "Deleted {} via {:?} ({} bytes, {} project_links decremented)",
                rep.project_root.display(),
                rep.mode,
                rep.allocated_bytes_reclaimed,
                rep.project_links_removed
            ),
            undo_token: Some(rep.batch_id.clone()),
            payload_json: serde_json::to_string(&rep).ok(),
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("delete project failed: {err}")),
    }
}

fn handle_empty_project_quarantine(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    store_base: &Path,
    typed_confirm: &str,
) -> IpcResponse {
    if let Err(e) = state.try_claim_job("empty_quarantine") {
        return ipc_err(e);
    }
    let result = {
        let Ok(mut db_guard) = db.lock() else {
            state.release_job();
            return ipc_err("database mutex poisoned");
        };
        empty_project_quarantine(store_base, typed_confirm, &mut db_guard)
    };
    state.release_job();
    match result {
        Ok((count, bytes)) => IpcResponse::ActionOk {
            kind: "empty_quarantine".to_string(),
            summary: format!("Permanently purged {count} quarantined project(s) ({bytes} bytes)"),
            undo_token: None,
            payload_json: None,
            protocol_version: IPC_PROTOCOL_VERSION,
        },
        Err(err) => ipc_err(format!("empty quarantine failed: {err}")),
    }
}

fn handle_kill_port(
    _db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    port: u16,
    expected_pid: u32,
    expected_start_time: Option<u64>,
    expected_cmdline: &str,
) -> IpcResponse {
    if port == 0 || expected_pid <= 4 {
        return ipc_err("invalid port or protected system PID");
    }
    let Some(start_time) = expected_start_time else {
        return ipc_err("missing expected_start_time snapshot for TOCTOU guard");
    };
    let target = KillTargetSnapshot {
        port,
        protocol: SocketProtocol::Tcp,
        pid: expected_pid,
        process_name: String::new(),
        exe_path: None,
        project_root: None,
        start_time,
        age_secs: 0,
        cmdline: expected_cmdline.to_string(),
    };
    match execute_kill_with_toctou(
        &target,
        Duration::from_secs(GRACEFUL_WAIT_SECS),
        Duration::from_secs(SUPERVISOR_REBIND_WINDOW_SECS),
    ) {
        Ok(rep) => {
            state.push_event("kill_port", format!("port={port} pid={expected_pid}"));
            IpcResponse::ActionOk {
                kind: "kill_port".to_string(),
                summary: rep.message.clone(),
                undo_token: None,
                payload_json: serde_json::to_string(&rep).ok(),
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        Err(err) => ipc_err(format!("stop aborted: {err}")),
    }
}

fn handle_uninstall_purge(
    db: &Arc<Mutex<IndexDb>>,
    state: &Arc<DaemonState>,
    paths: &AppPaths,
    store_base: &PathBuf,
    purge_store: bool,
    confirmed_yes: bool,
    shutdown: &Arc<AtomicBool>,
) -> IpcResponse {
    if !confirmed_yes {
        return ipc_err("uninstall/purge requires explicit confirmation");
    }
    let reverted = db
        .lock()
        .ok()
        .and_then(|g| revert_env_changes(&g).ok())
        .unwrap_or(0);
    let _ = uninstall_autostart();
    let mut removed = Vec::new();
    if purge_store && store_base.exists() && fs::remove_dir_all(store_base).is_ok() {
        removed.push(store_base.display().to_string());
    }
    if paths.config_file.exists() && fs::remove_file(&paths.config_file).is_ok() {
        removed.push(paths.config_file.display().to_string());
    }
    state.push_event("uninstall_purge", format!("reverted={reverted}"));
    shutdown.store(true, Ordering::Relaxed);
    IpcResponse::ActionOk {
        kind: "uninstall_purge".to_string(),
        summary: format!(
            "Reverted {reverted} shell env edit(s); removed: {}",
            if removed.is_empty() {
                "none".to_string()
            } else {
                removed.join(", ")
            }
        ),
        undo_token: None,
        payload_json: None,
        protocol_version: IPC_PROTOCOL_VERSION,
    }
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
    let db_status = match db.try_lock() {
        Ok(g) => match g.status_lightweight() {
            Ok(s) => s,
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("database status failed: {e}"),
                    protocol_version: IPC_PROTOCOL_VERSION,
                }
            }
        },
        Err(std::sync::TryLockError::WouldBlock) => ai_cleaner_core::db::DbStatus {
            path: PathBuf::new(),
            journal_mode: "wal".to_string(),
            schema_version: ai_cleaner_core::db::LATEST_SCHEMA_VERSION,
            integrity_ok: true,
            recovered_from_corrupt: false,
            table_counts: std::collections::BTreeMap::new(),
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
    let mut stream = TcpStream::connect(addr)
        .with_context(|| format!("failed to connect to daemon at {addr}"))?;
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
        println!(
            "Installed Windows logon task '{AUTOSTART_ID}' -> {}",
            exe.display()
        );
        Ok(())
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
        Ok(())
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
        Ok(())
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
        Ok(())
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
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let plist_path =
                PathBuf::from(home).join("Library/LaunchAgents/com.ai-cleaner.daemon.plist");
            let _ = fs::remove_file(&plist_path);
        }
        println!("Removed macOS LaunchAgent com.ai-cleaner.daemon.plist");
        Ok(())
    }
}
