//! AI-Cleaner CLI and live `ratatui` terminal UI.
//!
//! Exit codes (CLI Contract):
//! - 0: success
//! - 1: usage / argument error
//! - 2: precondition / abort (nothing mutated)
//! - 3: partial failure (listed)
//! - 4: store integrity error
//! - 5: lock held

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::error::CleanerError;
use ai_cleaner_core::fs_identity;
use ai_cleaner_core::hasher::{scan_and_hash_tree, HashCache, HashOptions};
use ai_cleaner_core::lock::{LockStatus, WriterLock};
use ai_cleaner_core::scanner::{
    run_scan, ScanMode, ScanReport, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH,
};
use ai_cleaner_core::sys;
use ai_cleaner_gui_bridge::{
    ConfigSnapshotDto, DbStatusDto, DoctorReportDto, ErrorDto, FilesystemDto, HashReportDto,
    IpcRequest, IpcResponse, JsonEnvelope, LockStatusDto,
};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ratatui::crossterm::event::{self, Event, KeyCode};
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table};
use ratatui::Frame;

const EXIT_SUCCESS: u8 = 0;
const EXIT_USAGE: u8 = 1;
const EXIT_PRECONDITION: u8 = 2;
const EXIT_PARTIAL: u8 = 3;
const EXIT_STORE_INTEGRITY: u8 = 4;
const EXIT_LOCK_HELD: u8 = 5;

#[derive(Debug, Parser)]
#[command(
    name = "ai-cleaner",
    version,
    about = "Cross-platform disk auditor, dependency deduplicator, and Git/GitHub project radar"
)]
struct Cli {
    /// Emit structured JSON DTO output conforming to schema_version 1.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Show resolved platform paths and effective configuration.
    Config,
    /// List mounted filesystems and live capabilities.
    Fs,
    /// Initialize (if needed) and inspect the single-writer SQLite index.
    Db,
    /// Inspect the single-writer lock status (and active daemon if running).
    Lock,
    /// Diagnose OS environment, real filesystem probes, long-path state, inotify limits, and lock state.
    Doctor,
    /// Phase 0 read-only two-pass project and dependency scanner.
    Scan {
        /// Root directory to scan (defaults to current working directory).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Force a full two-pass walk (default when neither flag is supplied).
        #[arg(long, conflicts_with = "incremental")]
        full: bool,
        /// Use OS incremental change journal (USN/inotify) with documented full-walk fallback.
        #[arg(long, conflicts_with = "full")]
        incremental: bool,
    },
    /// Stream-hash candidate duplicates in a directory using BLAKE3.
    Hash {
        /// Directory path to inspect.
        path: PathBuf,
        /// Hash files larger than `hash_max_mb` as well.
        #[arg(long)]
        thorough: bool,
        /// Override maximum file size (in MiB) before skipping unless `--thorough`.
        #[arg(long)]
        hash_max_mb: Option<u64>,
    },
    /// Open a live read-only terminal dashboard showing real system measurements.
    Tui,
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let json_flag = std::env::args().any(|a| a == "--json");

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return ExitCode::from(EXIT_SUCCESS);
                }
                _ => {
                    let _ = err.print();
                    return ExitCode::from(EXIT_USAGE);
                }
            }
        }
    };

    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let code = map_error_to_exit_code(&err);
            if json_flag {
                let envelope = JsonEnvelope::new(
                    "error",
                    ErrorDto {
                        error: format!("{err:#}"),
                        exit_code: i32::from(code),
                    },
                    vec![format!("{err:#}")],
                );
                if let Ok(text) = serde_json::to_string_pretty(&envelope) {
                    println!("{text}");
                }
            } else {
                eprintln!("error: {err:#}");
            }
            ExitCode::from(code)
        }
    }
}

fn map_error_to_exit_code(err: &anyhow::Error) -> u8 {
    if let Some(cleaner) = err.downcast_ref::<CleanerError>() {
        return match cleaner {
            CleanerError::LockHeld { .. } => EXIT_LOCK_HELD,
            CleanerError::StoreIntegrity { .. } => EXIT_STORE_INTEGRITY,
            CleanerError::UnsupportedFilesystem { .. }
            | CleanerError::PreconditionFailed { .. }
            | CleanerError::Aborted { .. }
            | CleanerError::Cancelled => EXIT_PRECONDITION,
            CleanerError::Io { .. }
            | CleanerError::Database(_)
            | CleanerError::Config(_)
            | CleanerError::Serialization(_) => EXIT_PRECONDITION,
        };
    }
    EXIT_PRECONDITION
}

fn dispatch(cli: Cli) -> Result<u8> {
    let paths = AppPaths::resolve().context("failed to resolve OS application paths")?;
    let loaded = Config::load_from_path(&paths.config_file);

    match cli.command {
        Commands::Config => cmd_config(&paths, &loaded, cli.json),
        Commands::Fs => cmd_fs(&loaded, cli.json),
        Commands::Db => cmd_db(&paths, &loaded, cli.json),
        Commands::Lock => cmd_lock(&paths, &loaded, cli.json),
        Commands::Doctor => cmd_doctor(&paths, &loaded, cli.json),
        Commands::Scan {
            path,
            full: _,
            incremental,
        } => cmd_scan(&paths, &loaded, path, incremental, cli.json),
        Commands::Hash {
            path,
            thorough,
            hash_max_mb,
        } => cmd_hash(&loaded, &path, thorough, hash_max_mb, cli.json),
        Commands::Tui => {
            cmd_tui(&paths, &loaded)?;
            Ok(EXIT_SUCCESS)
        }
    }
}

fn collect_config_warnings(loaded: &ai_cleaner_core::config::LoadedConfig) -> Vec<String> {
    loaded.warning.iter().cloned().collect()
}

fn cmd_config(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    json: bool,
) -> Result<u8> {
    let store_root = loaded.config.resolve_store_root(paths);
    if json {
        let dto = ConfigSnapshotDto {
            paths: paths.clone(),
            config: loaded.config.clone(),
            used_defaults: loaded.used_defaults,
            warning: loaded.warning.clone(),
            resolved_store_root: store_root.display().to_string(),
        };
        let env = JsonEnvelope::new("config", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("config file : {}", paths.config_file.display());
        println!("data dir    : {}", paths.data_dir.display());
        println!("lock file   : {}", paths.lock_file.display());
        println!("db file     : {}", paths.db_file.display());
        println!("store root  : {}", store_root.display());
        if let Some(warn) = &loaded.warning {
            println!("warning     : {warn}");
        }
        println!("\n{}", loaded.config.to_toml_string()?);
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_fs(loaded: &ai_cleaner_core::config::LoadedConfig, json: bool) -> Result<u8> {
    let list = fs_identity::list_filesystems();
    if json {
        let dtos: Vec<FilesystemDto> = list.into_iter().map(Into::into).collect();
        let env = JsonEnvelope::new("fs", dtos, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if list.is_empty() {
        println!("No mounted filesystems reported by the operating system.");
    } else {
        for fs in list {
            let reason = fs.reason.as_deref().unwrap_or("ok");
            println!(
                "{}  {}  kind={}  hardlink={}  reflink={}  ro={}  avail={} B  total={} B  ({})",
                fs.device_hex,
                fs.mount_point.display(),
                fs.fs_kind,
                fs.supports_hardlinks,
                fs.supports_reflinks,
                fs.is_readonly,
                fs.available_bytes,
                fs.total_bytes,
                reason
            );
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_db(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    json: bool,
) -> Result<u8> {
    let status = match query_daemon_status(paths) {
        Some(daemon) => daemon.db,
        None => {
            let _lock = WriterLock::acquire(&paths.lock_file).with_context(|| {
                format!(
                    "could not acquire single-writer lock at {}",
                    paths.lock_file.display()
                )
            })?;
            let db = IndexDb::open(&paths.db_file)?;
            db.status()?
        }
    };

    if json {
        let dto: DbStatusDto = status.into();
        let env = JsonEnvelope::new("db", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("db path         : {}", status.path.display());
        println!("journal_mode    : {}", status.journal_mode);
        println!("schema_version  : {}", status.schema_version);
        println!("integrity_ok    : {}", status.integrity_ok);
        println!("corrupt_rebuild : {}", status.recovered_from_corrupt);
        println!("table row counts:");
        for (table, count) in &status.table_counts {
            println!("  {table:<18} {count}");
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_lock(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    json: bool,
) -> Result<u8> {
    let status = WriterLock::inspect(&paths.lock_file)?;
    if json {
        let dto = LockStatusDto::from_status(paths.lock_file.display().to_string(), status);
        let env = JsonEnvelope::new("lock", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        match status {
            LockStatus::Unlocked => {
                println!("lock {} : unlocked", paths.lock_file.display());
            }
            LockStatus::Held { meta, is_stale } => {
                let state = if is_stale { "stale" } else { "held" };
                println!(
                    "lock {} : {} (pid={}, start_time={}, host={}, heartbeat={})",
                    paths.lock_file.display(),
                    state,
                    meta.pid,
                    meta.start_time,
                    meta.hostname,
                    meta.heartbeat_at
                );
            }
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_doctor(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    json: bool,
) -> Result<u8> {
    let os_name = sys::os_long_version();
    let arch = std::env::consts::ARCH.to_string();
    let is_elevated = sys::is_process_elevated();
    let long_paths_enabled = sys::are_long_paths_enabled();
    let inotify_max_user_watches = sys::read_inotify_limit();

    // Probe strictly inside the app's own data_dir so Phase 0 never writes outside it.
    let probe_dir = paths.data_dir.join("probe");
    let data_dir_probe = fs_identity::probe_hardlink(&probe_dir, &probe_dir);
    let _ = fs::remove_dir(&probe_dir);

    let data_dir_fs = fs_identity::inspect_path(&paths.data_dir)
        .ok()
        .map(|mut info| {
            info.link_probe = data_dir_probe.clone();
            FilesystemDto::from(info)
        });

    let lock_status = WriterLock::inspect(&paths.lock_file)?;
    let lock_dto = LockStatusDto::from_status(paths.lock_file.display().to_string(), lock_status);

    let filesystems: Vec<FilesystemDto> = fs_identity::list_filesystems()
        .into_iter()
        .map(|mut fs| {
            if let Some(ref df) = data_dir_fs {
                if fs.device_hex == df.device_hex {
                    fs.link_probe = data_dir_probe.clone();
                }
            }
            FilesystemDto::from(fs)
        })
        .collect();

    let warnings = collect_config_warnings(loaded);

    let report = DoctorReportDto {
        os_name,
        arch,
        is_elevated,
        long_paths_enabled,
        inotify_max_user_watches,
        data_dir_probe,
        data_dir_fs,
        lock: lock_dto,
        filesystems,
    };

    if json {
        let env = JsonEnvelope::new("doctor", report, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("OS                 : {} ({})", report.os_name, report.arch);
        println!("Elevated           : {}", report.is_elevated);
        match report.long_paths_enabled {
            Some(v) => println!("Windows LongPaths  : {}", if v { "enabled" } else { "disabled" }),
            None => println!("Windows LongPaths  : n/a"),
        }
        match report.inotify_max_user_watches {
            Some(v) => println!("inotify max_watches: {v}"),
            None => println!("inotify max_watches: n/a"),
        }
        println!(
            "Lock ({}) : {}",
            report.lock.path, report.lock.state
        );
        println!("Data-dir HL probe  : {:?}", report.data_dir_probe);
        println!("Mounted filesystems:");
        for fs in &report.filesystems {
            let note = fs.reason.as_deref().unwrap_or("ok");
            println!(
                "  {}  {}  fs={}  avail={} B  total={} B  probe={:?}  ({})",
                fs.device_hex,
                fs.mount_point,
                fs.fs_kind,
                fs.available_bytes,
                fs.total_bytes,
                fs.link_probe,
                note
            );
        }
        for w in &warnings {
            println!("warning: {w}");
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_scan(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_arg: Option<PathBuf>,
    incremental: bool,
    json: bool,
) -> Result<u8> {
    let scan_root = match path_arg {
        Some(p) => p,
        None => std::env::current_dir().context("failed to determine current working directory")?,
    };

    let mode = if incremental {
        ScanMode::Incremental
    } else {
        ScanMode::Full
    };

    // Hold single-writer lock only when persisting into our own data directory (`index.db`).
    let _writer_lock = WriterLock::acquire(&paths.lock_file)?;
    let mut db = IndexDb::open(&paths.db_file)?;
    let (known_project_roots, previous_cursor) = if mode == ScanMode::Incremental {
        db.load_incremental_state(&scan_root)?
    } else {
        (Vec::new(), None)
    };

    let store_root = loaded.config.resolve_store_root(paths);
    let excluded_roots = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        store_root,
    ];

    let req = ScanRequest {
        scan_root,
        mode,
        max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
        config: &loaded.config,
        excluded_roots,
        previous_cursor,
        known_project_roots,
    };

    let cancel = AtomicBool::new(false);
    let report: ScanReport = run_scan(&req, &cancel, |progress| {
        if !json {
            let eta_str = match progress.eta_seconds {
                Some(s) => format!("{s:.1}s"),
                None => "?".to_string(),
            };
            eprint!(
                "\r[{}/{} projects] {} files | {} B | {:.0} files/s | ETA {}   ",
                progress.projects_done,
                progress.projects_total,
                progress.files_processed,
                progress.apparent_bytes,
                progress.files_per_sec,
                eta_str
            );
            let _ = std::io::stderr().flush();
        }
    })?;
    if !json && !report.projects.is_empty() {
        eprintln!();
    }

    db.record_scan_report(&report)?;

    let mut warnings = collect_config_warnings(loaded);
    warnings.extend(report.warnings.iter().cloned());
    for issue in &report.issues {
        warnings.push(format!("{}: {}", issue.path.display(), issue.message));
    }

    let exit_code = if report.has_partial_failures() {
        EXIT_PARTIAL
    } else {
        EXIT_SUCCESS
    };

    if json {
        let env = JsonEnvelope::new("scan", report, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        print_scan_human(&report, &warnings);
    }

    Ok(exit_code)
}

fn print_scan_human(report: &ScanReport, warnings: &[String]) {
    println!("Scan root           : {}", report.scan_root.display());
    println!(
        "Mode                : {:?} (effective: {:?})",
        report.requested_mode, report.effective_mode
    );
    if let Some(reason) = &report.fallback_reason {
        println!("Fallback reason     : {reason}");
    }
    println!(
        "Duration / rate     : {} ms ({:.1} files/s)",
        report.duration_ms, report.files_per_sec
    );
    println!("Projects found      : {}", report.projects.len());
    println!("Total files         : {}", report.total_files_seen);
    println!("Apparent bytes      : {}", report.total_apparent_bytes);
    println!("Allocated bytes     : {}", report.total_allocated_bytes);
    println!("Unique-inode bytes  : {}", report.total_unique_inode_bytes);
    println!(
        "Symlinks / escaped  : {} / {}",
        report.symlinks_seen, report.symlinks_escaped
    );
    println!(
        "Skipped (perm/gone/long/name/cycle): {}/{}/{}/{}/{}",
        report.skipped_permission_denied,
        report.skipped_vanished,
        report.skipped_too_long,
        report.skipped_invalid_name,
        report.skipped_cycles
    );

    if report.projects.is_empty() {
        println!("\n(empty state: no project manifests detected under scan root)");
    } else {
        println!("\nProjects:");
        for p in &report.projects {
            let pm = p.package_manager.as_deref().unwrap_or("none");
            let git_label = if p.is_worktree {
                "worktree"
            } else if p.is_git {
                "git"
            } else {
                "untracked"
            };
            println!(
                "  {}  [{} | pm={} | {} | files={} | app={} B | alloc={} B | uniq={} B | ghost_venv={}]",
                p.root_path.display(),
                p.ecosystem,
                pm,
                git_label,
                p.file_count,
                p.apparent_bytes,
                p.allocated_bytes,
                p.unique_inode_bytes,
                p.ghost_venvs.len()
            );
        }
    }

    for w in warnings {
        println!("warning: {w}");
    }
}

fn cmd_hash(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path: &Path,
    thorough: bool,
    hash_max_mb: Option<u64>,
    json: bool,
) -> Result<u8> {
    let opts = HashOptions {
        hash_max_mb: hash_max_mb.unwrap_or(loaded.config.scan.hash_max_mb),
        thorough,
        io_priority: loaded.config.scan.io_priority,
    };
    let mut cache = HashCache::new();
    let cancel = AtomicBool::new(false);
    let summary = scan_and_hash_tree(path, &mut cache, &opts, &cancel)?;

    if json {
        let dto: HashReportDto = summary.into();
        let env = JsonEnvelope::new("hash", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("target              : {}", path.display());
        println!("files_seen          : {}", summary.files_seen);
        println!("prefiltered_cand.   : {}", summary.candidates_prefiltered);
        println!("files_hashed        : {}", summary.files_hashed);
        println!("bytes_hashed        : {}", summary.bytes_hashed);
        println!("cache_hits / misses : {} / {}", summary.cache_hits, summary.cache_misses);
        println!("skipped_unique      : {}", summary.skipped_unique);
        println!("skipped_too_large   : {} (not hashed)", summary.skipped_too_large);
        println!("duplicate_groups    : {}", summary.duplicate_groups);
        println!("cancelled           : {}", summary.cancelled);
    }
    Ok(EXIT_SUCCESS)
}

fn query_daemon_status(paths: &AppPaths) -> Option<ai_cleaner_gui_bridge::DaemonStatusDto> {
    let addr = fs::read_to_string(&paths.ipc_addr_file).ok()?;
    let mut stream = TcpStream::connect(addr.trim()).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(2))).ok()?;

    let mut payload = serde_json::to_vec(&IpcRequest::Status).ok()?;
    payload.push(b'\n');
    stream.write_all(&payload).ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    match serde_json::from_str::<IpcResponse>(line.trim()).ok()? {
        IpcResponse::Ok { daemon } => Some(daemon),
        _ => None,
    }
}

struct TuiSnapshot {
    paths: AppPaths,
    config_warning: Option<String>,
    lock_label: String,
    db_label: String,
    filesystems: Vec<fs_identity::FilesystemInfo>,
}

fn cmd_tui(paths: &AppPaths, loaded: &ai_cleaner_core::config::LoadedConfig) -> Result<()> {
    let lock_status = WriterLock::inspect(&paths.lock_file)?;
    let lock_label = match lock_status {
        LockStatus::Unlocked => "unlocked (no active daemon)".to_string(),
        LockStatus::Held { meta, is_stale } => {
            if is_stale {
                format!("stale (pid {}, host {})", meta.pid, meta.hostname)
            } else {
                format!("held by pid {} on {}", meta.pid, meta.hostname)
            }
        }
    };

    let db_label = match query_daemon_status(paths) {
        Some(d) => format!(
            "via daemon IPC | mode={} | schema=v{} | integrity_ok={}",
            d.db.journal_mode, d.db.schema_version, d.db.integrity_ok
        ),
        None if paths.db_file.exists() => {
            "index.db exists (run `ai-cleaner db` to inspect)".to_string()
        }
        None => "empty state: index.db not yet initialized (run `ai-cleaner db`)".to_string(),
    };

    let snapshot = TuiSnapshot {
        paths: paths.clone(),
        config_warning: loaded.warning.clone(),
        lock_label,
        db_label,
        filesystems: fs_identity::list_filesystems(),
    };

    let mut terminal = ratatui::init();
    let res = run_tui_loop(&mut terminal, &snapshot);
    ratatui::restore();
    res
}

fn run_tui_loop(terminal: &mut ratatui::DefaultTerminal, snap: &TuiSnapshot) -> Result<()> {
    loop {
        terminal.draw(|frame| draw_tui(frame, snap))?;
        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    break;
                }
            }
        }
    }
    Ok(())
}

fn draw_tui(frame: &mut Frame<'_>, snap: &TuiSnapshot) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(7),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            " AI-Cleaner ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("— Live System Audit (no mock data; press q or Esc to exit)"),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(title, chunks[0]);

    let mut info_lines = vec![
        Line::from(format!("Config : {}", snap.paths.config_file.display())),
        Line::from(format!("Data   : {}", snap.paths.data_dir.display())),
        Line::from(format!("Lock   : {}", snap.lock_label)),
        Line::from(format!("DB     : {}", snap.db_label)),
    ];
    if let Some(w) = &snap.config_warning {
        info_lines.push(Line::from(Span::styled(
            format!("Notice : {w}"),
            Style::default().fg(Color::Yellow),
        )));
    }
    let info = Paragraph::new(info_lines)
        .block(Block::default().borders(Borders::ALL).title(" Runtime State "));
    frame.render_widget(info, chunks[1]);

    let rows: Vec<Row<'_>> = snap
        .filesystems
        .iter()
        .map(|fs| {
            Row::new(vec![
                fs.device_hex.clone(),
                fs.mount_point.display().to_string(),
                fs.fs_kind.clone(),
                if fs.supports_hardlinks { "yes" } else { "no" }.to_string(),
                if fs.supports_reflinks { "yes" } else { "no" }.to_string(),
                fs.available_bytes.to_string(),
                fs.reason.clone().unwrap_or_else(|| "ok".to_string()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(14),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(14),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            "Device",
            "Mount",
            "FS",
            "HL",
            "RL",
            "Avail (B)",
            "Notes",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Mounted Filesystems "),
    );
    frame.render_widget(table, chunks[2]);

    let footer = Paragraph::new("q / Esc: quit");
    frame.render_widget(footer, chunks[3]);
}
