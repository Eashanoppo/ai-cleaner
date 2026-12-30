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

use ai_cleaner_core::cache::sweep_caches;
use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::{IndexDb, IndexedProjectRow};
use ai_cleaner_core::dedupe::{
    inspect_project_packages, resolve_dedupe_targets, run_dedupe_project,
    summarize_project_libraries, undo_batch, verify_and_repair_links,
};
use ai_cleaner_core::delete_project::{
    delete_project_transactional, preview_delete_project, ProjectDeleteMode,
};
use ai_cleaner_core::duplicates::{
    detect_duplicates, estimate_reclaimable_npm_allocated, DuplicateCandidate,
    DEFAULT_MIN_FUZZY_SIMILARITY,
};
use ai_cleaner_core::env_setup::{
    apply_env_plans, managed_cache_env_vars, plan_agent_json_edit, plan_shell_profile_edit,
    resolve_user_shell_profile, revert_env_changes, EnvSetupReport,
};
use ai_cleaner_core::error::CleanerError;
use ai_cleaner_core::exclusions::{build_default_exclusion_rules, preview_drive_scan_exclusions};
use ai_cleaner_core::fs_identity;
use ai_cleaner_core::git::auth::{
    delete_token_from_keychain, load_token_from_keychain, minimum_oauth_scopes, poll_device_flow,
    start_device_flow, store_token_in_keychain, CurlTransport,
};
use ai_cleaner_core::git::identity::{
    apply_include_if, default_gitconfig_path, inspect_identity, plan_include_if,
};
use ai_cleaner_core::git::secrets::{scan_git_history, scan_repo_secrets};
use ai_cleaner_core::git::track_push::{prepare_track_push_preview, RepoVisibility};
use ai_cleaner_core::hasher::{scan_and_hash_tree, HashCache, HashOptions};
use ai_cleaner_core::lock::{unix_now_secs, LockStatus, WriterLock};
use ai_cleaner_core::metrics::{self, SpaceAccounting, SpaceAccumulator};
use ai_cleaner_core::ports::{
    execute_kill_with_toctou, inspect_ports, prepare_kill_target, GRACEFUL_WAIT_SECS,
    SUPERVISOR_REBIND_WINDOW_SECS,
};
use ai_cleaner_core::prune::{gc_quarantine, prune_project, wake_project, DEFAULT_QUARANTINE_DAYS};
use ai_cleaner_core::repos::{inspect_git_repo, strip_url_credentials};
use ai_cleaner_core::scanner::{
    run_multi_root_scan, run_scan, ScanMode, ScanReport, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH,
};
use ai_cleaner_core::share::ShareRedactor;
use ai_cleaner_core::store::{discover_stores, ContentStore};
use ai_cleaner_core::sys;
use ai_cleaner_core::untracked::score_untracked_batch;
use ai_cleaner_gui_bridge::{
    ConfigSnapshotDto, DbStatusDto, DeleteProjectPreviewDto, DeleteProjectReportDto,
    DoctorReportDto, DriveInfoDto, ErrorDto, FilesystemDto, HashReportDto, IpcRequest, IpcResponse,
    JsonEnvelope, LockStatusDto, PackageLibraryEntryDto, ProjectLibrarySummaryDto, PurgeReportDto,
    ReposReportDto, SharedStatusReportDto, StatusReportDto, UntrackedReportDto,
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
    /// List all system disk drives with capacity and dedupe/reflink readiness.
    Drives,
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
        /// Scan one or more specific drive roots (e.g., `--drive C:\ --drive D:\`).
        #[arg(long = "drive")]
        drives: Vec<PathBuf>,
        /// Deep-scan all mounted drives with default OS/cloud exclusions enforced.
        #[arg(long)]
        all_drives: bool,
        /// Show the active default exclusion rules and preflight skipped count before scanning.
        #[arg(long)]
        show_exclusions: bool,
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
    /// Show bloat summary computed from the real index (zero mutations).
    Status {
        /// Redact usernames, home paths, repo owner/name, and project names deterministically.
        #[arg(long)]
        share: bool,
    },
    /// List indexed projects from SQLite (read-only).
    Projects {
        /// Optional directory to scan in-memory instead of reading the index.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// List real Git repositories and credential-stripped remotes from `.git/config`.
    Repos {
        /// Optional directory to inspect directly without writing to the index.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// List risk-scored untracked (non-Git) projects using real filesystem signals.
    Untracked {
        /// Optional directory to inspect directly without writing to the index.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Detect exact Git clones (via gix root-commit SHA) and fuzzy non-Git duplicates.
    Duplicates {
        /// Optional directory to inspect directly without writing to the index.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Minimum content similarity percentage (0-100) for fuzzy non-Git matches.
        #[arg(long, default_value_t = DEFAULT_MIN_FUZZY_SIMILARITY)]
        min_similarity: u8,
    },
    /// Show two-level project library summary (or per-package `node_modules` breakdown for `--project`).
    Libraries {
        /// Inspect per-package `node_modules` breakdown for a specific project path.
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Safety-gated whole-project deletion (`quarantine` by default, `trash`, or typed-confirmed `permanent`).
    DeleteProject {
        /// Path to the project directory to delete.
        path: PathBuf,
        /// Deletion mode: `quarantine` (default), `trash` (OS Recycle Bin), or `permanent`.
        #[arg(long, default_value = "quarantine")]
        mode: String,
        /// Confirm deletion (dry-run preview if omitted).
        #[arg(long)]
        yes: bool,
        /// Typed confirmation (folder name or `DELETE`) required for `permanent` mode.
        #[arg(long)]
        typed_confirm: Option<String>,
    },
    /// Inspect, verify, garbage-collect, or vacuum the per-filesystem Content-Addressable Store.
    Store {
        #[command(subcommand)]
        action: StoreSubcommand,
    },
    /// Simulate (dry-run by default) or apply atomic `node_modules` deduplication.
    Dedupe {
        /// Mutate files on disk (default is dry-run).
        #[arg(long)]
        apply: bool,
        /// Explicit confirmation required for the first 3 `--apply` runs per project.
        #[arg(long)]
        yes: bool,
        /// Specific project ID or root path (defaults to all indexed projects with node_modules).
        #[arg(long)]
        project: Option<String>,
    },
    /// Verify `project_links` against stored BLAKE3 digests and optionally repair drifted blobs.
    Verify {
        /// Specific project ID or root path to verify.
        #[arg(long)]
        project: Option<String>,
        /// Re-fetch and re-link drifted blobs from recorded provenance (`blob_origins`).
        #[arg(long)]
        repair: bool,
    },
    /// Undo a deduplication batch, restoring verified private writable copies.
    Undo {
        /// Undo the most recent completed batch.
        #[arg(long)]
        last: bool,
        /// Specific batch undo token (`batch_id`) to roll back.
        #[arg(long)]
        batch: Option<String>,
    },
    /// Tiered Class A/B/C prune (dry-run by default; renames to same-FS quarantine, never `rm`).
    Prune {
        /// Move eligible directories into quarantine (default is dry-run).
        #[arg(long)]
        apply: bool,
        /// Confirm quarantine action without prompting.
        #[arg(long)]
        yes: bool,
        /// Specific project ID or root path.
        #[arg(long)]
        project: Option<String>,
        /// Also run quarantine GC for entries older than quarantine_days.
        #[arg(long)]
        gc: bool,
    },
    /// Wake a hibernated project (instant quarantine rename or manifest replay).
    Wake {
        /// Project root path to wake.
        project: PathBuf,
    },
    /// Inspect or sweep real OS/tooling hidden caches (Playwright, HuggingFace, npm, pip, uv, Yarn, Cargo, Gradle).
    Cache {
        #[command(subcommand)]
        action: CacheSubcommand,
    },
    /// Configure zero-interception cache environment variables (never creates PATH shims).
    EnvSetup {
        /// Apply edits to the shell profile / agent config after showing diff.
        #[arg(long)]
        apply: bool,
        /// Confirm edits without prompting.
        #[arg(long)]
        yes: bool,
        /// Revert all recorded `env_changes` to exact original file bytes.
        #[arg(long)]
        revert: bool,
        /// Optional JSON agent config file path to also update.
        #[arg(long)]
        agent_config: Option<PathBuf>,
    },
    /// Read-only Git identity inspection and `includeIf` configuration writer.
    Git {
        #[command(subcommand)]
        action: GitSubcommand,
    },
    /// Zero-persistence GitHub authentication (Device Flow + optional OS keychain).
    Auth {
        #[command(subcommand)]
        action: AuthSubcommand,
    },
    /// Tiered secret scanner for index, untracked non-ignored files, and opt-in history.
    Secrets {
        #[command(subcommand)]
        action: SecretsSubcommand,
    },
    /// Review and opt-in push a local project (default visibility: private, never automatic).
    TrackPush {
        /// Local project directory.
        dir: PathBuf,
        /// Target GitHub account / owner.
        #[arg(long)]
        account: String,
        /// Target repository name.
        #[arg(long)]
        repo: String,
        /// Repository visibility (`private` by default).
        #[arg(long, default_value = "private")]
        visibility: String,
        /// Branch name (validated against allowlist).
        #[arg(long, default_value = "main")]
        branch: String,
    },
    /// Inspect real OS listening sockets, classified dev servers, and proxy forwarders.
    Ports {
        /// Also list unclassified non-dev listeners (excluding protected agents/LSPs).
        #[arg(long)]
        all: bool,
    },
    /// Stop a classified dev-server process listening on `<port>` with two-step confirm + TOCTOU guard.
    Kill {
        /// TCP port of the dev-server listener to stop.
        port: u16,
        /// Confirm both verification steps non-interactively after preview.
        #[arg(long)]
        yes: bool,
    },
    /// Permanently destroy local index, CAS store, and config (reverts managed env changes first).
    Purge {
        /// Destroy index DB, content store, and config file.
        #[arg(long)]
        all: bool,
        /// Confirm permanent deletion non-interactively.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum GitSubcommand {
    /// Inspect effective identity, `git credential fill` username, and public SSH fingerprints.
    InspectIdentity {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, default_value = "github.com")]
        host: String,
    },
    /// Write an `includeIf "gitdir:..."` block into `~/.gitconfig` (backs up first, previews diff).
    SetupIdentity {
        #[arg(long)]
        gitdir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuthSubcommand {
    /// Initiate GitHub Device Flow (shows exact scopes before approval).
    Login {
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        org_scope: bool,
        #[arg(long)]
        persist: bool,
    },
    /// Check whether a token exists in the OS keychain for `account`.
    Status {
        #[arg(long)]
        account: String,
    },
    /// Delete a stored token from the OS keychain for `account`.
    Logout {
        #[arg(long)]
        account: String,
    },
}

#[derive(Debug, Subcommand)]
enum SecretsSubcommand {
    /// Scan Git index (`git ls-files`), untracked unignored files, and `.gitignore` completeness.
    Scan {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Explicit opt-in full-history scan across all commits.
    History {
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CacheSubcommand {
    /// Discover and optionally sweep real cache directories.
    Sweep {
        /// Delete confirmed caches (default is dry-run).
        #[arg(long)]
        apply: bool,
        /// Confirm sweeping without interactive per-category prompt.
        #[arg(long)]
        yes: bool,
        /// Restrict sweep to one category (playwright, huggingface, npm, pip, uv, yarn, cargo, gradle).
        #[arg(long)]
        category: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum StoreSubcommand {
    /// Show real store filesystem, blob count, allocated bytes, refcounts, shards, and quarantine.
    Status,
    /// Re-hash every stored blob against its recorded BLAKE3 digest.
    Verify,
    /// Evict refcount-0 blobs older than `gc_after_days` within `size_cap_gb` (LRU).
    Gc,
    /// Compact journal, purge expired quarantine entries, and checkpoint SQLite WAL.
    Vacuum,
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
        Commands::Drives => cmd_drives(&paths, &loaded, cli.json),
        Commands::Db => cmd_db(&paths, &loaded, cli.json),
        Commands::Lock => cmd_lock(&paths, &loaded, cli.json),
        Commands::Doctor => cmd_doctor(&paths, &loaded, cli.json),
        Commands::Scan {
            path,
            drives,
            all_drives,
            show_exclusions,
            full: _,
            incremental,
        } => cmd_scan(
            &paths,
            &loaded,
            path,
            drives,
            all_drives,
            show_exclusions,
            incremental,
            cli.json,
        ),
        Commands::Libraries { project } => cmd_libraries(&paths, &loaded, project, cli.json),
        Commands::DeleteProject {
            path,
            mode,
            yes,
            typed_confirm,
        } => cmd_delete_project(&paths, &loaded, &path, &mode, yes, typed_confirm, cli.json),
        Commands::Hash {
            path,
            thorough,
            hash_max_mb,
        } => cmd_hash(&loaded, &path, thorough, hash_max_mb, cli.json),
        Commands::Tui => {
            cmd_tui(&paths, &loaded)?;
            Ok(EXIT_SUCCESS)
        }
        Commands::Status { share } => cmd_status(&paths, &loaded, share, cli.json),
        Commands::Projects { path } => cmd_projects(&paths, &loaded, path, cli.json),
        Commands::Repos { path } => cmd_repos(&paths, &loaded, path, cli.json),
        Commands::Untracked { path } => cmd_untracked(&paths, &loaded, path, cli.json),
        Commands::Duplicates {
            path,
            min_similarity,
        } => cmd_duplicates(&paths, &loaded, path, min_similarity, cli.json),
        Commands::Store { action } => cmd_store(&paths, &loaded, action, cli.json),
        Commands::Dedupe {
            apply,
            yes,
            project,
        } => cmd_dedupe(&paths, &loaded, apply, yes, project, cli.json),
        Commands::Verify { project, repair } => {
            cmd_verify(&paths, &loaded, project, repair, cli.json)
        }
        Commands::Undo { last, batch } => cmd_undo(&paths, &loaded, last, batch, cli.json),
        Commands::Prune {
            apply,
            yes,
            project,
            gc,
        } => cmd_prune(&paths, &loaded, apply, yes, project, gc, cli.json),
        Commands::Wake { project } => cmd_wake(&paths, &loaded, &project, cli.json),
        Commands::Cache { action } => match action {
            CacheSubcommand::Sweep {
                apply,
                yes,
                category,
            } => cmd_cache_sweep(&loaded, apply, yes, category, cli.json),
        },
        Commands::EnvSetup {
            apply,
            yes,
            revert,
            agent_config,
        } => cmd_env_setup(&paths, &loaded, apply, yes, revert, agent_config, cli.json),
        Commands::Git { action } => cmd_git(&loaded, action, cli.json),
        Commands::Auth { action } => cmd_auth(&loaded, action, cli.json),
        Commands::Secrets { action } => cmd_secrets(&loaded, action, cli.json),
        Commands::TrackPush {
            dir,
            account,
            repo,
            visibility,
            branch,
        } => cmd_track_push(
            &loaded,
            &dir,
            &account,
            &repo,
            &visibility,
            &branch,
            cli.json,
        ),
        Commands::Ports { all } => cmd_ports(&paths, &loaded, all, cli.json),
        Commands::Kill { port, yes } => cmd_kill(&paths, &loaded, port, yes, cli.json),
        Commands::Purge { all, yes } => cmd_purge(&paths, &loaded, all, yes, cli.json),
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

    let mut warnings = collect_config_warnings(loaded);

    // Check real scan throughput from the index DB if present to surface AV/EDR guidance.
    let mut av_throttling_suspected = false;
    if paths.db_file.exists() {
        if let Ok(db) = IndexDb::open(&paths.db_file) {
            if let Ok((files_seen, started_at, finished_at)) = db.connection().query_row(
                "SELECT files_seen, started_at, finished_at FROM scans WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1;",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            ) {
                let elapsed_s = (finished_at - started_at).max(0);
                if files_seen >= 200 && elapsed_s > 0 {
                    let fps = (files_seen as f64) / (elapsed_s as f64);
                    if fps < 500.0 {
                        av_throttling_suspected = true;
                        warnings.push(format!(
                            "last scan averaged {fps:.0} files/s — real-time AV/EDR scanning may be throttling throughput; see docs/AV-EXCLUSIONS.md"
                        ));
                    }
                }
            }
        }
    }
    let av_exclusion_doc = "docs/AV-EXCLUSIONS.md".to_string();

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
        av_throttling_suspected,
        av_exclusion_doc,
    };

    if json {
        let env = JsonEnvelope::new("doctor", report, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("OS                 : {} ({})", report.os_name, report.arch);
        println!("Elevated           : {}", report.is_elevated);
        match report.long_paths_enabled {
            Some(v) => println!(
                "Windows LongPaths  : {}",
                if v { "enabled" } else { "disabled" }
            ),
            None => println!("Windows LongPaths  : n/a"),
        }
        match report.inotify_max_user_watches {
            Some(v) => println!("inotify max_watches: {v}"),
            None => println!("inotify max_watches: n/a"),
        }
        println!("Lock ({}) : {}", report.lock.path, report.lock.state);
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
        println!("AV exclusion guide : {}", report.av_exclusion_doc);
        if report.av_throttling_suspected {
            println!(
                "AV throttling      : SUSPECTED (review {})",
                report.av_exclusion_doc
            );
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_purge(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    all: bool,
    yes: bool,
    json: bool,
) -> Result<u8> {
    if !all {
        anyhow::bail!("specify --all to destroy the index, CAS store, and config");
    }
    let store_root = loaded.config.resolve_store_root(paths);
    let target_paths: Vec<String> = [
        paths.db_file.clone(),
        store_root.clone(),
        paths.config_file.clone(),
        paths.ipc_addr_file.clone(),
        paths.lock_file.clone(),
    ]
    .into_iter()
    .map(|p| p.display().to_string())
    .collect();

    if !yes {
        let dto = PurgeReportDto {
            dry_run: true,
            purged: false,
            env_files_reverted: 0,
            removed_paths: Vec::new(),
            target_paths,
        };
        if json {
            let env = JsonEnvelope::new(
                "purge",
                dto,
                vec![
                    "confirmation required: re-run with --all --yes to permanently delete"
                        .to_string(),
                ],
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("AI-Cleaner Purge (DRY-RUN — confirmation required)");
            println!("The following local paths would be permanently deleted:");
            for p in &dto.target_paths {
                println!("  {p}");
            }
            println!("\nRe-run with `ai-cleaner purge --all --yes` to revert managed env edits and purge.");
        }
        return Ok(EXIT_PRECONDITION);
    }

    let env_files_reverted = if paths.db_file.exists() {
        IndexDb::open(&paths.db_file)
            .ok()
            .and_then(|db| revert_env_changes(&db).ok())
            .unwrap_or(0)
    } else {
        0
    };

    let mut removed_paths = Vec::new();
    for p in [
        &paths.db_file,
        &paths.config_file,
        &paths.ipc_addr_file,
        &paths.lock_file,
    ] {
        if p.exists() {
            fs::remove_file(p).with_context(|| format!("failed removing {}", p.display()))?;
            removed_paths.push(p.display().to_string());
        }
    }
    if store_root.exists() {
        fs::remove_dir_all(&store_root)
            .with_context(|| format!("failed removing store {}", store_root.display()))?;
        removed_paths.push(store_root.display().to_string());
    }

    let dto = PurgeReportDto {
        dry_run: false,
        purged: true,
        env_files_reverted,
        removed_paths,
        target_paths,
    };
    if json {
        let env = JsonEnvelope::new("purge", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("Purged AI-Cleaner local data (reverted {env_files_reverted} env file(s)):");
        for p in &dto.removed_paths {
            println!("  removed: {p}");
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_drives(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    json: bool,
) -> Result<u8> {
    let store_root = loaded.config.resolve_store_root(paths);
    let drives: Vec<DriveInfoDto> = fs_identity::list_drives(Some(&store_root));
    if json {
        let env = JsonEnvelope::new("drives", drives, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if drives.is_empty() {
        println!("No mounted disk drives reported by the operating system.");
    } else {
        println!("System Disk Drives ({}):", drives.len());
        for d in drives {
            println!(
                "  {:<24} fs={:<8} total={}  avail={}  badge={:?}  {}",
                d.name,
                d.fs_kind,
                metrics::format_bytes(d.total_bytes),
                metrics::format_bytes(d.available_bytes),
                d.capability_badge,
                d.capability_summary
            );
        }
    }
    Ok(EXIT_SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_scan(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_arg: Option<PathBuf>,
    drive_args: Vec<PathBuf>,
    all_drives: bool,
    show_exclusions: bool,
    incremental: bool,
    json: bool,
) -> Result<u8> {
    let rules = build_default_exclusion_rules(&loaded.config, Some(paths));
    if show_exclusions && !json {
        println!("Active Default Scan Exclusions ({}):", rules.len());
        for r in &rules {
            let state = if r.enabled { "ON " } else { "OFF" };
            println!("  [{state}] {:<36} — {}", r.label, r.reason);
        }
    }

    if all_drives || !drive_args.is_empty() {
        let targets: Vec<PathBuf> = if all_drives {
            fs_identity::list_drives(None)
                .into_iter()
                .map(|d| d.mount_point)
                .collect()
        } else {
            drive_args
        };
        if !json {
            for t in &targets {
                let pf = preview_drive_scan_exclusions(t, &rules);
                if let Some(w) = pf.warning {
                    eprintln!("WARNING: {w}");
                }
            }
        }
        let _writer_lock = WriterLock::acquire(&paths.lock_file)?;
        let mut db = IndexDb::open(&paths.db_file)?;
        let store_root = loaded.config.resolve_store_root(paths);
        let excluded_roots = vec![paths.data_dir.clone(), paths.config_dir.clone(), store_root];
        let cancel = AtomicBool::new(false);
        let mode = if incremental {
            ScanMode::Incremental
        } else {
            ScanMode::Full
        };
        let multi = run_multi_root_scan(
            &targets,
            mode,
            DEFAULT_DISCOVERY_MAX_DEPTH,
            &loaded.config,
            &excluded_roots,
            None,
            &cancel,
            |root, progress| {
                if !json {
                    let eta_str = match progress.eta_seconds {
                        Some(s) => format!("{s:.1}s"),
                        None => "?".to_string(),
                    };
                    eprint!(
                        "\r[{} | {}/{}] {} files | ETA {}   ",
                        root.display(),
                        progress.projects_done,
                        progress.projects_total,
                        progress.files_processed,
                        eta_str
                    );
                    let _ = std::io::stderr().flush();
                }
            },
        )?;
        if !json {
            eprintln!();
        }
        for rep in &multi.reports {
            db.record_scan_report(rep)?;
        }
        if json {
            let env = JsonEnvelope::new("scan", multi, collect_config_warnings(loaded));
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!(
                "Scanned {} drive(s)/root(s): {} projects found ({} allocated)",
                multi.reports.len(),
                multi.total_projects,
                metrics::format_bytes(multi.total_allocated_bytes)
            );
        }
        return Ok(EXIT_SUCCESS);
    }

    let scan_root = match path_arg {
        Some(p) => p,
        None => std::env::current_dir().context("failed to determine current working directory")?,
    };
    if !json {
        let pf = preview_drive_scan_exclusions(&scan_root, &rules);
        if let Some(w) = pf.warning {
            eprintln!("WARNING: {w}");
        }
    }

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
    let excluded_roots = vec![paths.data_dir.clone(), paths.config_dir.clone(), store_root];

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
    println!(
        "apparent_bytes      : {}  (sum(st_size))",
        report.total_apparent_bytes
    );
    println!(
        "allocated_bytes     : {}  (sum(st_blocks * 512) / AllocationSize)",
        report.total_allocated_bytes
    );
    println!(
        "unique_inode_bytes  : {}  (sum over DISTINCT (fs_id, inode) of allocated_bytes)",
        report.total_unique_inode_bytes
    );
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

/// Load real project rows either from an in-memory read-only scan of `path_override`
/// or from the existing SQLite index (never creates or mutates `index.db`).
fn load_projects_readonly(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_override: Option<&Path>,
) -> Result<(Vec<IndexedProjectRow>, bool, u64)> {
    let store_root = loaded.config.resolve_store_root(paths);
    let excluded_roots = vec![paths.data_dir.clone(), paths.config_dir.clone(), store_root];

    if let Some(root) = path_override {
        let req = ScanRequest {
            scan_root: root.to_path_buf(),
            mode: ScanMode::Full,
            max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
            config: &loaded.config,
            excluded_roots,
            previous_cursor: None,
            known_project_roots: Vec::new(),
        };
        let cancel = AtomicBool::new(false);
        let report = run_scan(&req, &cancel, |_| {})?;
        let rows = report
            .projects
            .into_iter()
            .map(|p| IndexedProjectRow {
                root_path: p.root_path,
                device_hex: p.device_hex,
                ecosystem: Some(p.ecosystem),
                package_manager: p.package_manager,
                lockfile_kind: p.lockfile_kind,
                is_git: p.is_git,
                is_worktree: p.is_worktree,
                git_remote_host: p.git_remote_host,
                git_remote_owner: p.git_remote_owner,
                git_remote_repo: p.git_remote_repo,
                has_patches: p.has_patches,
                is_excluded: p.is_excluded,
                last_modified: p.last_modified,
                last_scanned: p.last_scanned,
                apparent_bytes: p.apparent_bytes,
                allocated_bytes: p.allocated_bytes,
                unique_inode_bytes: p.unique_inode_bytes,
                file_count: p.file_count,
            })
            .collect();
        return Ok((rows, true, 1));
    }

    if !paths.db_file.exists() {
        return Ok((Vec::new(), false, 0));
    }

    let db = IndexDb::open_readonly_fast(&paths.db_file)?;
    let rows = db.load_indexed_projects()?;
    let scans = db.scan_count()?;
    Ok((rows, true, scans))
}

fn build_duplicate_candidates(rows: &[IndexedProjectRow]) -> Vec<DuplicateCandidate> {
    rows.iter()
        .map(|row| {
            let remote_url_sanitized = match (
                &row.git_remote_host,
                &row.git_remote_owner,
                &row.git_remote_repo,
            ) {
                (Some(h), Some(o), Some(r)) => {
                    Some(strip_url_credentials(&format!("https://{h}/{o}/{r}")))
                }
                _ => None,
            };
            DuplicateCandidate {
                root_path: row.root_path.clone(),
                is_git: row.is_git,
                package_manager: row.package_manager.clone(),
                remote_url_sanitized,
            }
        })
        .collect()
}

fn measure_store_allocated_bytes(store_root: &Path) -> (u64, bool) {
    if !store_root.exists() {
        return (0, false);
    }
    let (space, _count) = metrics::measure_tree_space(store_root);
    (space.unique_inode_bytes, true)
}

fn cmd_projects(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    let (rows, index_initialized, scan_count) =
        load_projects_readonly(paths, loaded, path.as_deref())?;
    let warnings = collect_config_warnings(loaded);

    let summary = if path.is_none() && index_initialized && paths.db_file.exists() {
        IndexDb::open_readonly_fast(&paths.db_file)
            .and_then(|db| db.load_gui_store_summary())
            .unwrap_or_default()
    } else {
        ai_cleaner_core::db::GuiStoreSummary::default()
    };

    if json {
        let linked_json: std::collections::BTreeMap<String, serde_json::Value> = summary
            .linked_projects
            .into_iter()
            .map(|(k, (cnt, bytes))| {
                (
                    k,
                    serde_json::json!({ "link_count": cnt, "link_bytes": bytes }),
                )
            })
            .collect();
        let dto = serde_json::json!({
            "projects": rows,
            "index_initialized": index_initialized,
            "scan_count": scan_count,
            "store_allocated_bytes": summary.store_allocated_bytes,
            "already_shared_paths": summary.already_shared_paths,
            "linked_projects": linked_json,
        });
        let env = JsonEnvelope::new("projects", dto, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if rows.is_empty() {
        println!("No indexed projects found. Run `ai-cleaner scan --path <dir>` first.");
    } else {
        println!("Indexed projects ({}, {} scan(s)):", rows.len(), scan_count);
        for row in &rows {
            let eco = row.ecosystem.as_deref().unwrap_or("unknown");
            println!(
                "  {} [{} | alloc={} B | files={}]",
                row.root_path.display(),
                eco,
                row.allocated_bytes,
                row.file_count
            );
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_status(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    share: bool,
    json: bool,
) -> Result<u8> {
    let (rows, index_initialized, scan_count) = load_projects_readonly(paths, loaded, None)?;
    let store_root = loaded.config.resolve_store_root(paths);
    let excluded_roots = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        store_root.clone(),
    ];

    let mut nm_acc = SpaceAccumulator::new();
    let mut venv_acc = SpaceAccumulator::new();
    let mut pm_pairs: Vec<(PathBuf, Option<String>)> = Vec::with_capacity(rows.len());
    let mut tracked_git_roots: Vec<PathBuf> = Vec::new();
    let mut untracked_candidates: Vec<PathBuf> = Vec::new();
    let mut all_paths: Vec<PathBuf> = Vec::with_capacity(rows.len());

    for row in &rows {
        all_paths.push(row.root_path.clone());
        let nm = row.root_path.join("node_modules");
        if nm.is_dir() {
            metrics::measure_tree_into(&nm, &mut nm_acc);
        }
        for venv_name in [".venv", "venv"] {
            let vdir = row.root_path.join(venv_name);
            if vdir.is_dir() {
                metrics::measure_tree_into(&vdir, &mut venv_acc);
            }
        }
        pm_pairs.push((row.root_path.clone(), row.package_manager.clone()));
        if row.is_git {
            tracked_git_roots.push(row.root_path.clone());
        } else {
            untracked_candidates.push(row.root_path.clone());
        }
    }

    let (reclaimable_npm, npm_shared_paths, store_backed_count) =
        estimate_reclaimable_npm_allocated(&pm_pairs);
    let untracked =
        score_untracked_batch(&untracked_candidates, &excluded_roots, &tracked_git_roots);
    let dup_candidates = build_duplicate_candidates(&rows);
    let dup_report = detect_duplicates(&dup_candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
    let (store_size_allocated_bytes, store_exists) = measure_store_allocated_bytes(&store_root);

    let already_shared_paths = npm_shared_paths.saturating_add(dup_report.already_shared_paths);
    let nm_space: SpaceAccounting = nm_acc.totals();
    let venv_space: SpaceAccounting = venv_acc.totals();

    let warnings = if share {
        let redactor = ShareRedactor::from_project_paths(&all_paths);
        collect_config_warnings(loaded)
            .into_iter()
            .map(|w| redactor.redact_text(&w))
            .collect()
    } else {
        collect_config_warnings(loaded)
    };

    if share {
        let redactor = ShareRedactor::from_project_paths(&all_paths);
        let shared_dto = SharedStatusReportDto {
            project_labels: redactor.labels(),
            project_count: rows.len(),
            node_modules_space: nm_space,
            venv_space,
            estimated_reclaimable_npm_allocated_bytes: reclaimable_npm,
            already_shared_paths,
            already_store_backed_projects: store_backed_count,
            untracked_count: untracked.len(),
            duplicate_count: dup_report.duplicate_count(),
            store_size_allocated_bytes,
        };

        if json {
            let env = JsonEnvelope::new("status", shared_dto, warnings);
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("AI-Cleaner Status (shared/redacted)");
            println!(
                "project_count                      : {}",
                shared_dto.project_count
            );
            if shared_dto.project_labels.is_empty() {
                println!("projects                           : (none indexed)");
            } else {
                println!(
                    "projects                           : {}",
                    shared_dto.project_labels.join(", ")
                );
            }
            println!(
                "node_modules_bytes (apparent)      : {} ({})",
                shared_dto.node_modules_space.apparent_bytes,
                metrics::format_bytes(shared_dto.node_modules_space.apparent_bytes)
            );
            println!(
                "node_modules_bytes (allocated)     : {} ({})",
                shared_dto.node_modules_space.allocated_bytes,
                metrics::format_bytes(shared_dto.node_modules_space.allocated_bytes)
            );
            println!(
                "node_modules_bytes (unique_inode)  : {} ({})",
                shared_dto.node_modules_space.unique_inode_bytes,
                metrics::format_bytes(shared_dto.node_modules_space.unique_inode_bytes)
            );
            println!(
                "venv_bytes (apparent)              : {} ({})",
                shared_dto.venv_space.apparent_bytes,
                metrics::format_bytes(shared_dto.venv_space.apparent_bytes)
            );
            println!(
                "venv_bytes (allocated)             : {} ({})",
                shared_dto.venv_space.allocated_bytes,
                metrics::format_bytes(shared_dto.venv_space.allocated_bytes)
            );
            println!(
                "venv_bytes (unique_inode)          : {} ({})",
                shared_dto.venv_space.unique_inode_bytes,
                metrics::format_bytes(shared_dto.venv_space.unique_inode_bytes)
            );
            println!(
                "reclaimable_npm_bytes (allocated)  : {} ({})",
                shared_dto.estimated_reclaimable_npm_allocated_bytes,
                metrics::format_bytes(shared_dto.estimated_reclaimable_npm_allocated_bytes)
            );
            println!(
                "already shared                     : {} paths",
                shared_dto.already_shared_paths
            );
            println!(
                "already store-backed               : {} projects",
                shared_dto.already_store_backed_projects
            );
            println!(
                "untracked_count                    : {}",
                shared_dto.untracked_count
            );
            println!(
                "duplicate_count                    : {}",
                shared_dto.duplicate_count
            );
            println!(
                "store_size_bytes (allocated)       : {} ({})",
                shared_dto.store_size_allocated_bytes,
                metrics::format_bytes(shared_dto.store_size_allocated_bytes)
            );
        }
        return Ok(EXIT_SUCCESS);
    }

    let dto = StatusReportDto {
        index_initialized,
        scan_count,
        project_count: rows.len(),
        node_modules_space: nm_space,
        venv_space,
        estimated_reclaimable_npm_allocated_bytes: reclaimable_npm,
        already_shared_paths,
        already_store_backed_projects: store_backed_count,
        untracked_count: untracked.len(),
        duplicate_count: dup_report.duplicate_count(),
        store_size_allocated_bytes,
        store_exists,
    };

    if json {
        let env = JsonEnvelope::new("status", dto, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if !dto.index_initialized {
        println!("(empty state: no index found yet — run `ai-cleaner scan --path <dir>` first)");
        println!(
            "store_size_bytes (allocated)       : {} ({})",
            dto.store_size_allocated_bytes,
            if dto.store_exists {
                metrics::format_bytes(dto.store_size_allocated_bytes)
            } else {
                "store not created".to_string()
            }
        );
    } else if dto.project_count == 0 {
        println!(
            "(empty state: index exists with 0 projects across {} scan(s))",
            dto.scan_count
        );
        println!(
            "store_size_bytes (allocated)       : {} ({})",
            dto.store_size_allocated_bytes,
            if dto.store_exists {
                metrics::format_bytes(dto.store_size_allocated_bytes)
            } else {
                "store not created".to_string()
            }
        );
    } else {
        println!("AI-Cleaner Status ({} scan(s))", dto.scan_count);
        println!("project_count                      : {}", dto.project_count);
        println!(
            "node_modules_bytes (apparent)      : {} ({})",
            dto.node_modules_space.apparent_bytes,
            metrics::format_bytes(dto.node_modules_space.apparent_bytes)
        );
        println!(
            "node_modules_bytes (allocated)     : {} ({})",
            dto.node_modules_space.allocated_bytes,
            metrics::format_bytes(dto.node_modules_space.allocated_bytes)
        );
        println!(
            "node_modules_bytes (unique_inode)  : {} ({})",
            dto.node_modules_space.unique_inode_bytes,
            metrics::format_bytes(dto.node_modules_space.unique_inode_bytes)
        );
        println!(
            "venv_bytes (apparent)              : {} ({})",
            dto.venv_space.apparent_bytes,
            metrics::format_bytes(dto.venv_space.apparent_bytes)
        );
        println!(
            "venv_bytes (allocated)             : {} ({})",
            dto.venv_space.allocated_bytes,
            metrics::format_bytes(dto.venv_space.allocated_bytes)
        );
        println!(
            "venv_bytes (unique_inode)          : {} ({})",
            dto.venv_space.unique_inode_bytes,
            metrics::format_bytes(dto.venv_space.unique_inode_bytes)
        );
        println!(
            "reclaimable_npm_bytes (allocated)  : {} ({})",
            dto.estimated_reclaimable_npm_allocated_bytes,
            metrics::format_bytes(dto.estimated_reclaimable_npm_allocated_bytes)
        );
        println!(
            "already shared                     : {} paths",
            dto.already_shared_paths
        );
        println!(
            "already store-backed               : {} projects",
            dto.already_store_backed_projects
        );
        println!(
            "untracked_count                    : {}",
            dto.untracked_count
        );
        println!(
            "duplicate_count                    : {}",
            dto.duplicate_count
        );
        println!(
            "store_size_bytes (allocated)       : {} ({})",
            dto.store_size_allocated_bytes,
            if dto.store_exists {
                metrics::format_bytes(dto.store_size_allocated_bytes)
            } else {
                "store not created".to_string()
            }
        );
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_repos(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_override: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    let (rows, index_initialized, _scans) =
        load_projects_readonly(paths, loaded, path_override.as_deref())?;

    let mut repos = Vec::new();
    for row in &rows {
        if row.is_git {
            if let Some(entry) =
                inspect_git_repo(&row.root_path, row.is_worktree, row.package_manager.clone())
            {
                repos.push(entry);
            }
        }
    }
    repos.sort_by(|a, b| a.root_path.cmp(&b.root_path));

    let dto = ReposReportDto {
        repo_count: repos.len(),
        repos,
    };

    if json {
        let env = JsonEnvelope::new("repos", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if !index_initialized {
        println!("(empty state: no index found yet — run `ai-cleaner scan --path <dir>` or pass `--path <dir>`)");
    } else if dto.repos.is_empty() {
        println!("(empty state: no Git repositories found)");
    } else {
        println!("Git repositories ({}):", dto.repo_count);
        for repo in &dto.repos {
            let wt = if repo.is_worktree { " [worktree]" } else { "" };
            let sb = if repo.already_store_backed {
                " [already store-backed]"
            } else {
                ""
            };
            let sha = repo.root_commit_sha.as_deref().unwrap_or("no-commits");
            println!(
                "  {}{}{}  root_sha={}",
                repo.root_path.display(),
                wt,
                sb,
                sha
            );
            if repo.remotes.is_empty() {
                println!("    (no remotes configured)");
            } else {
                for r in &repo.remotes {
                    println!("    remote {:<10} {}", r.name, r.sanitized_url);
                }
            }
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_untracked(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_override: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    let (rows, index_initialized, _scans) =
        load_projects_readonly(paths, loaded, path_override.as_deref())?;
    let store_root = loaded.config.resolve_store_root(paths);
    let excluded_roots = vec![paths.data_dir.clone(), paths.config_dir.clone(), store_root];

    let mut tracked_git_roots = Vec::new();
    let mut untracked_candidates = Vec::new();
    for row in &rows {
        if row.is_git {
            tracked_git_roots.push(row.root_path.clone());
        } else {
            untracked_candidates.push(row.root_path.clone());
        }
    }

    let projects =
        score_untracked_batch(&untracked_candidates, &excluded_roots, &tracked_git_roots);
    let dto = UntrackedReportDto {
        count: projects.len(),
        projects,
    };

    if json {
        let env = JsonEnvelope::new("untracked", dto, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if !index_initialized {
        println!("(empty state: no index found yet — run `ai-cleaner scan --path <dir>` or pass `--path <dir>`)");
    } else if dto.projects.is_empty() {
        println!("(empty state: no untracked projects met the >= 2 risk-signal threshold)");
    } else {
        println!("Untracked projects ({}):", dto.count);
        for p in &dto.projects {
            let env_label = if p.signals.env_files.is_empty() {
                "none".to_string()
            } else {
                p.signals.env_files.join(",")
            };
            let lock_label = p.signals.lockfile.as_deref().unwrap_or("none");
            let age_label = p
                .signals
                .newest_edit_age_days
                .map(|d| format!("{d:.1}d"))
                .unwrap_or_else(|| "n/a".to_string());
            println!(
                "  score={:.3}  signals={}  alloc={} ({})  {}",
                p.risk_score,
                p.signals.signals_present,
                p.allocated_bytes,
                metrics::format_bytes(p.allocated_bytes),
                p.root_path.display()
            );
            println!("    reason: {}", p.reason);
            println!(
                "    src={} ({:.3})  recency={} ({:.3})  env={} ({:.3})  lockfile={} ({:.3})",
                p.signals.source_file_count,
                p.signals.source_score,
                age_label,
                p.signals.recency_score,
                env_label,
                p.signals.env_score,
                lock_label,
                p.signals.lockfile_score
            );
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_duplicates(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path_override: Option<PathBuf>,
    min_similarity: u8,
    json: bool,
) -> Result<u8> {
    let (rows, index_initialized, _scans) =
        load_projects_readonly(paths, loaded, path_override.as_deref())?;
    let candidates = build_duplicate_candidates(&rows);
    let report = detect_duplicates(&candidates, min_similarity.min(100));

    if json {
        let env = JsonEnvelope::new("duplicates", report, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if !index_initialized {
        println!("(empty state: no index found yet — run `ai-cleaner scan --path <dir>` or pass `--path <dir>`)");
    } else {
        println!("already shared: {} paths", report.already_shared_paths);
        println!(
            "reclaimable (allocated): {} ({})",
            report.total_reclaimable_allocated_bytes,
            metrics::format_bytes(report.total_reclaimable_allocated_bytes)
        );

        if report.exact_git_clones.is_empty() {
            println!("\nExact Git clones: (empty state: none found)");
        } else {
            println!("\nExact Git clones ({}):", report.exact_git_clones.len());
            for g in &report.exact_git_clones {
                let remote = g.remote_url_tiebreak.as_deref().unwrap_or("none");
                let drive_note = if g.spans_multiple_drives {
                    " [DIFFERENT DRIVE — cannot be hard-linked; deletion decision only]"
                } else {
                    ""
                };
                println!(
                    "  root_sha={}  remote={}  reclaimable={} ({})  already_shared={}{}",
                    g.root_commit_sha,
                    remote,
                    g.reclaimable_allocated_bytes,
                    metrics::format_bytes(g.reclaimable_allocated_bytes),
                    g.already_shared_paths,
                    drive_note
                );
                for p in &g.paths {
                    println!("    - {}", p.display());
                }
            }
        }

        if report.fuzzy_duplicates.is_empty() {
            println!("\nFuzzy non-Git duplicates: (empty state: none found)");
        } else {
            println!(
                "\nFuzzy non-Git duplicates ({}):",
                report.fuzzy_duplicates.len()
            );
            for m in &report.fuzzy_duplicates {
                let drive_note = if m.spans_multiple_drives {
                    " [DIFFERENT DRIVE — cannot be hard-linked; deletion decision only]"
                } else {
                    ""
                };
                println!(
                    "  similarity={}%  matching={}/{}  reclaimable={} ({})  already_shared={}{}",
                    m.similarity,
                    m.matching_files,
                    m.union_files,
                    m.reclaimable_allocated_bytes,
                    metrics::format_bytes(m.reclaimable_allocated_bytes),
                    m.already_shared_paths,
                    drive_note
                );
                println!("    - {}", m.path_a.display());
                println!("    - {}", m.path_b.display());
            }
        }

        if report.already_store_backed.is_empty() {
            println!("\nStore-backed projects: (empty state: none found)");
        } else {
            println!(
                "\nAlready store-backed ({}):",
                report.already_store_backed.len()
            );
            for sb in &report.already_store_backed {
                println!(
                    "  - {} [{}] ({})",
                    sb.project_root.display(),
                    sb.package_manager,
                    sb.reason
                );
            }
        }
    }

    Ok(EXIT_SUCCESS)
}

fn collect_all_store_handles(paths: &AppPaths, store_base: &Path) -> Vec<ContentStore> {
    let mut stores = discover_stores(store_base);
    if paths.db_file.exists() {
        if let Ok(db) = IndexDb::open(&paths.db_file) {
            if let Ok(rows) = db.load_indexed_projects() {
                for r in rows {
                    if let Ok(info) = fs_identity::inspect_path(&r.root_path) {
                        if let Ok(st) = ContentStore::resolve_same_filesystem(store_base, &info) {
                            if !stores.iter().any(|s| s.root() == st.root()) && st.root().exists() {
                                stores.push(st);
                            }
                        }
                    }
                }
            }
        }
    }
    stores
}

fn cmd_store(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    action: StoreSubcommand,
    json: bool,
) -> Result<u8> {
    let store_base = loaded.config.resolve_store_root(paths);
    let warnings = collect_config_warnings(loaded);

    match action {
        StoreSubcommand::Status => {
            let mut stores = collect_all_store_handles(paths, &store_base);
            if stores.is_empty() {
                if let Ok(base_fs) = fs_identity::inspect_path(&paths.data_dir) {
                    if let Ok(st) = ContentStore::resolve_same_filesystem(&store_base, &base_fs) {
                        stores.push(st);
                    }
                }
            }
            let mut statuses = Vec::new();
            for st in stores {
                statuses.push(st.status()?);
            }
            if json {
                let env = JsonEnvelope::new("store.status", statuses, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else if statuses.is_empty() || statuses.iter().all(|s| !s.exists) {
                println!(
                    "(empty state: no store created yet under {})",
                    store_base.display()
                );
            } else {
                for s in &statuses {
                    println!("Store root                : {}", s.store_root.display());
                    println!(
                        "Filesystem                : {} ({}{})",
                        s.device_hex,
                        s.fs_kind,
                        s.btrfs_subvol_id
                            .map(|id| format!(", subvol={id}"))
                            .unwrap_or_default()
                    );
                    println!("Blobs                     : {}", s.blob_count);
                    println!("Shards                    : {}", s.shard_count);
                    println!(
                        "Allocated bytes           : {} ({})",
                        s.allocated_bytes,
                        metrics::format_bytes(s.allocated_bytes)
                    );
                    println!(
                        "Unique-inode bytes        : {} ({})",
                        s.unique_inode_bytes,
                        metrics::format_bytes(s.unique_inode_bytes)
                    );
                    println!(
                        "Quarantine bytes (alloc)  : {} ({})",
                        s.quarantine_allocated_bytes,
                        metrics::format_bytes(s.quarantine_allocated_bytes)
                    );
                    println!(
                        "Journal                   : {} B ({} entries)",
                        s.journal_bytes, s.journal_entries
                    );
                    if s.refcount_histogram.is_empty() {
                        println!("Refcount histogram        : (empty)");
                    } else {
                        let hist: Vec<String> = s
                            .refcount_histogram
                            .iter()
                            .map(|(rc, cnt)| format!("ref={rc}:{cnt}"))
                            .collect();
                        println!("Refcount histogram        : {}", hist.join(", "));
                    }
                    println!();
                }
            }
            Ok(EXIT_SUCCESS)
        }
        StoreSubcommand::Verify => {
            let stores = collect_all_store_handles(paths, &store_base);
            let mut reports = Vec::new();
            let mut any_issue = false;
            for st in stores {
                let rep = st.verify_all()?;
                if !rep.issues.is_empty() {
                    any_issue = true;
                }
                reports.push(rep);
            }
            if json {
                let env = JsonEnvelope::new("store.verify", reports, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else if reports.is_empty() {
                println!("(empty state: no store present to verify)");
            } else {
                for r in &reports {
                    println!(
                        "Store {} : verified {} blobs, {} shards, {} issue(s)",
                        r.store_root.display(),
                        r.blobs_verified,
                        r.shards_verified,
                        r.issues.len()
                    );
                    for issue in &r.issues {
                        println!(
                            "  [{:?}] {} shard={} ({})",
                            issue.kind,
                            issue.digest_hex,
                            issue.shard_index,
                            issue.path.display()
                        );
                    }
                }
            }
            Ok(if any_issue {
                EXIT_STORE_INTEGRITY
            } else {
                EXIT_SUCCESS
            })
        }
        StoreSubcommand::Gc => {
            let _lock = WriterLock::acquire(&paths.lock_file)?;
            let stores = collect_all_store_handles(paths, &store_base);
            let now = unix_now_secs();
            let mut reports = Vec::new();
            for st in stores {
                reports.push(st.gc(
                    loaded.config.store.gc_after_days,
                    loaded.config.store.size_cap_gb,
                    now,
                )?);
            }
            if json {
                let env = JsonEnvelope::new("store.gc", reports, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else if reports.is_empty() {
                println!("(empty state: no store present for garbage collection)");
            } else {
                for r in &reports {
                    println!(
                        "GC {} : evicted={} blobs, freed={} ({}), protected_by_manifest={}, remaining={}",
                        r.store_root.display(),
                        r.blobs_evicted,
                        r.bytes_freed_allocated,
                        metrics::format_bytes(r.bytes_freed_allocated),
                        r.skipped_protected_by_manifest,
                        metrics::format_bytes(r.remaining_allocated_bytes)
                    );
                }
            }
            Ok(EXIT_SUCCESS)
        }
        StoreSubcommand::Vacuum => {
            let _lock = WriterLock::acquire(&paths.lock_file)?;
            let stores = collect_all_store_handles(paths, &store_base);
            let now = unix_now_secs();
            let mut reports = Vec::new();
            for st in stores {
                reports.push(st.vacuum(now)?);
            }
            if paths.db_file.exists() {
                let db = IndexDb::open(&paths.db_file)?;
                let _ = db
                    .connection()
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                        r.get::<_, i64>(0)
                    });
            }
            if json {
                let env = JsonEnvelope::new("store.vacuum", reports, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else if reports.is_empty() {
                println!("(empty state: no store present to vacuum)");
            } else {
                for r in &reports {
                    println!(
                        "Vacuum {} : journal_compacted={} (pruned={}), quarantine_purged={} ({} freed), wal_ok={}",
                        r.store_root.display(),
                        r.journal_compacted,
                        r.journal_entries_pruned,
                        r.quarantine_entries_purged,
                        metrics::format_bytes(r.quarantine_bytes_freed),
                        r.wal_checkpoint_ok
                    );
                }
            }
            Ok(EXIT_SUCCESS)
        }
    }
}

fn cmd_dedupe(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    apply: bool,
    yes: bool,
    project: Option<String>,
    json: bool,
) -> Result<u8> {
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    let mut db = IndexDb::open(&paths.db_file)?;
    let targets = resolve_dedupe_targets(&db, project.as_deref())?;
    let store_base = loaded.config.resolve_store_root(paths);
    let excluded_roots = vec![
        paths.data_dir.clone(),
        paths.config_dir.clone(),
        store_base.clone(),
    ];
    let warnings = collect_config_warnings(loaded);

    if targets.is_empty() {
        if json {
            let env = JsonEnvelope::new(
                "dedupe",
                Vec::<ai_cleaner_core::dedupe::DedupeRunReport>::new(),
                warnings,
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("(empty state: no projects with node_modules found; pass `--project <path>` or run `ai-cleaner scan` first)");
        }
        return Ok(EXIT_SUCCESS);
    }

    let cancel = AtomicBool::new(false);
    let mut reports = Vec::new();
    for target in targets {
        if apply && !json {
            let proj_fs = fs_identity::inspect_path(&target)?;
            let pid = db.ensure_project_id(&target, &proj_fs)?;
            let prior = db.get_apply_count(pid)?;
            if prior < ai_cleaner_core::dedupe::INITIAL_CONFIRM_RUNS {
                eprintln!(
                    "WARNING: this will modify files in {} (apply run {} of first {} runs requires --yes)",
                    target.display(),
                    prior + 1,
                    ai_cleaner_core::dedupe::INITIAL_CONFIRM_RUNS
                );
            }
        }
        let rep = run_dedupe_project(
            &target,
            &store_base,
            &excluded_roots,
            &loaded.config,
            &mut db,
            apply,
            yes,
            &cancel,
            |p| {
                if !json {
                    eprint!(
                        "\r[{}] {}/{} files ({} B)   ",
                        p.phase, p.files_done, p.files_total, p.bytes_processed
                    );
                    let _ = std::io::stderr().flush();
                }
            },
        )?;
        if apply && !json && rep.files_linked > 0 {
            eprintln!();
        }
        reports.push(rep);
    }

    if json {
        let env = JsonEnvelope::new("dedupe", reports, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        for r in &reports {
            if let Some(sb_reason) = &r.already_store_backed_reason {
                println!("{} : skipped ({})", r.project_root.display(), sb_reason);
                continue;
            }
            let mode = if r.dry_run { "DRY-RUN" } else { "APPLIED" };
            println!("[{mode}] {}", r.project_root.display());
            println!("  strategy                  : {:?}", r.strategy);
            println!("  files_examined            : {}", r.files_examined);
            println!("  files_linked              : {}", r.files_linked);
            println!("  blobs_stored              : {}", r.blobs_stored);
            println!("  shards_created            : {}", r.shards_created);
            println!("  already_linked_noop       : {}", r.already_linked_noop);
            println!("  symlinks_skipped          : {}", r.symlinks_skipped);
            println!(
                "  before (app/alloc/uniq)   : {} / {} / {}",
                r.before_space.apparent_bytes,
                r.before_space.allocated_bytes,
                r.before_space.unique_inode_bytes
            );
            println!(
                "  after  (app/alloc/uniq)   : {} / {} / {}",
                r.after_space.apparent_bytes,
                r.after_space.allocated_bytes,
                r.after_space.unique_inode_bytes
            );
            println!(
                "  reclaimed (allocated)     : {} ({})",
                r.reclaimed_allocated_bytes,
                metrics::format_bytes(r.reclaimed_allocated_bytes)
            );
            if let Some(token) = &r.undo_token {
                println!("  undo_token                : {token}");
            }
        }
    }

    Ok(EXIT_SUCCESS)
}

fn cmd_verify(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    project: Option<String>,
    repair: bool,
    json: bool,
) -> Result<u8> {
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    if !paths.db_file.exists() {
        if json {
            let env = JsonEnvelope::new(
                "verify",
                ai_cleaner_core::dedupe::VerifyReport::default(),
                collect_config_warnings(loaded),
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("(empty state: no index found yet — nothing to verify)");
        }
        return Ok(EXIT_SUCCESS);
    }

    let db = if repair {
        IndexDb::open(&paths.db_file)?
    } else {
        IndexDb::open_readonly_fast(&paths.db_file)?
    };
    let store_base = loaded.config.resolve_store_root(paths);
    let report = verify_and_repair_links(&db, &store_base, project.as_deref(), repair)?;
    let has_unresolved = (report.drifted_count + report.missing_count) > report.repaired_count;

    if json {
        let env = JsonEnvelope::new("verify", report, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else if report.links_checked == 0 {
        println!("(empty state: 0 recorded project links to verify)");
    } else {
        println!(
            "Checked {} link(s): ok={}, drifted={}, missing={}, repaired={}, unrepairable={}",
            report.links_checked,
            report.ok_count,
            report.drifted_count,
            report.missing_count,
            report.repaired_count,
            report.unrepairable_count
        );
        for item in &report.items {
            let outcome = item.repair_outcome.as_deref().unwrap_or("unrepaired");
            println!(
                "  [{:?}] {} -> {} ({outcome})",
                item.status,
                item.full_path.display(),
                item.expected_blob
            );
        }
    }

    Ok(if has_unresolved {
        EXIT_STORE_INTEGRITY
    } else {
        EXIT_SUCCESS
    })
}

fn cmd_undo(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    last: bool,
    batch: Option<String>,
    json: bool,
) -> Result<u8> {
    if !last && batch.is_none() {
        anyhow::bail!("pass `--last` or `--batch <id>` to select a batch to undo");
    }
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    let db = IndexDb::open(&paths.db_file)?;
    let store_base = loaded.config.resolve_store_root(paths);
    let report = undo_batch(&db, &store_base, batch.as_deref())?;

    if json {
        let env = JsonEnvelope::new("undo", report, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!(
            "Undo batch {} complete: restored {} file(s) ({} / {})",
            report.batch_id,
            report.files_restored,
            report.bytes_restored,
            metrics::format_bytes(report.bytes_restored)
        );
        for w in &report.warnings {
            println!("warning: {w}");
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_prune(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    apply: bool,
    yes: bool,
    project: Option<String>,
    gc: bool,
    json: bool,
) -> Result<u8> {
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    let mut db = IndexDb::open(&paths.db_file)?;
    let store_base = loaded.config.resolve_store_root(paths);
    let warnings = collect_config_warnings(loaded);

    if gc {
        let rep = gc_quarantine(&db, unix_now_secs())?;
        if json {
            let env = JsonEnvelope::new("prune.gc", rep, warnings);
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!(
                "Quarantine GC: deleted={} entries, reclaimed={} ({}), skipped_pending_manifest={}",
                rep.entries_deleted,
                rep.bytes_reclaimed_allocated,
                metrics::format_bytes(rep.bytes_reclaimed_allocated),
                rep.skipped_pending_manifest
            );
        }
        return Ok(EXIT_SUCCESS);
    }

    let targets = if let Some(ref arg) = project {
        resolve_dedupe_targets(&db, Some(arg))?
    } else {
        db.load_indexed_projects()?
            .into_iter()
            .map(|p| p.root_path)
            .collect()
    };

    if targets.is_empty() {
        if json {
            let env = JsonEnvelope::new(
                "prune",
                Vec::<ai_cleaner_core::prune::PruneRunReport>::new(),
                warnings,
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("(empty state: no projects found to prune; pass `--project <path>` or run `ai-cleaner scan`)");
        }
        return Ok(EXIT_SUCCESS);
    }

    if apply && !yes {
        anyhow::bail!(
            "prune --apply moves directories to quarantine; re-run with `--yes` to confirm"
        );
    }

    let mut reports = Vec::new();
    for target in targets {
        let rep = prune_project(
            &target,
            &store_base,
            &mut db,
            DEFAULT_QUARANTINE_DAYS,
            apply,
        )?;
        reports.push(rep);
    }

    if json {
        let env = JsonEnvelope::new("prune", reports, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        for r in &reports {
            let mode = if r.dry_run { "DRY-RUN" } else { "PRUNED" };
            println!("[{mode}] {}", r.project_root.display());
            for c in &r.candidates {
                let status = if c.eligible {
                    "eligible".to_string()
                } else {
                    format!("skipped ({})", c.skip_reason.as_deref().unwrap_or("gated"))
                };
                println!(
                    "  {:<16} [{:?}] {:>10}  {}",
                    c.name,
                    c.class,
                    metrics::format_bytes(c.allocated_bytes),
                    status
                );
            }
            println!(
                "  total_quarantined (alloc): {} ({})",
                r.total_quarantined_allocated_bytes,
                metrics::format_bytes(r.total_quarantined_allocated_bytes)
            );
            if let Some(mp) = &r.manifest_path {
                println!("  manifest                 : {}", mp.display());
            }
            for q in &r.quarantined_dirs {
                println!(
                    "  quarantined              : {} -> {} ({})",
                    q.name,
                    q.quarantine_path.display(),
                    metrics::format_bytes(q.allocated_bytes)
                );
            }
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_wake(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    project: &Path,
    json: bool,
) -> Result<u8> {
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    let db = IndexDb::open(&paths.db_file)?;
    let store_base = loaded.config.resolve_store_root(paths);
    let rep = wake_project(project, &store_base, &db)?;

    if json {
        let env = JsonEnvelope::new("wake", rep, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!(
            "Woke {} (method={}): renamed={} dirs, relinked={} files, empty_caches={}, missing={}",
            rep.project_root.display(),
            rep.method,
            rep.dirs_restored_by_rename,
            rep.files_relinked_from_store,
            rep.empty_caches_recreated,
            rep.files_missing_from_store
        );
        if let Some(msg) = &rep.network_restore_message {
            println!("  {msg}");
        }
        if let Some(cmd) = &rep.network_restore_command {
            println!("  restore command `{cmd}` ok={:?}", rep.network_restore_ok);
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_cache_sweep(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    apply: bool,
    yes: bool,
    category: Option<String>,
    json: bool,
) -> Result<u8> {
    let rep = sweep_caches(category.as_deref(), apply, &|item| {
        if yes {
            return true;
        }
        if json {
            return false;
        }
        if let Some(w) = &item.warning {
            eprintln!("{w}");
        }
        eprint!(
            "Delete cache '{}' ({}, {})? [y/N] ",
            item.category,
            item.path.display(),
            metrics::format_bytes(item.unique_inode_bytes)
        );
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok()
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    })?;

    if json {
        let env = JsonEnvelope::new("cache.sweep", rep, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        let mode = if rep.dry_run { "DRY-RUN" } else { "SWEPT" };
        println!("Cache Sweep [{mode}]");
        for c in &rep.categories {
            let state = if c.swept {
                "deleted".to_string()
            } else if let Some(r) = &c.skip_reason {
                r.clone()
            } else {
                "would delete".to_string()
            };
            println!(
                "  {:<12} {:>10}  {}  [{}]",
                c.category,
                metrics::format_bytes(c.unique_inode_bytes),
                c.path.display(),
                state
            );
            if let Some(w) = &c.warning {
                println!("    {w}");
            }
        }
        println!(
            "Total allocated: {} ({}), reclaimed: {} ({})",
            rep.total_allocated_bytes,
            metrics::format_bytes(rep.total_allocated_bytes),
            rep.total_reclaimed_allocated_bytes,
            metrics::format_bytes(rep.total_reclaimed_allocated_bytes)
        );
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_env_setup(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    apply: bool,
    yes: bool,
    revert: bool,
    agent_config: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    let _lock = WriterLock::acquire(&paths.lock_file)?;
    let db = IndexDb::open(&paths.db_file)?;
    let warnings = collect_config_warnings(loaded);

    if revert {
        let count = revert_env_changes(&db)?;
        let rep = EnvSetupReport {
            dry_run: false,
            applied: false,
            reverted: true,
            plans: Vec::new(),
            files_reverted: count,
        };
        if json {
            let env = JsonEnvelope::new("env_setup.revert", rep, warnings);
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("Reverted {count} file(s) from recorded env_changes snapshots.");
        }
        return Ok(EXIT_SUCCESS);
    }

    let store_base = loaded.config.resolve_store_root(paths);
    let kvs = managed_cache_env_vars(&store_base);
    let mut plans = Vec::new();
    if let Some(profile) = resolve_user_shell_profile() {
        plans.push(plan_shell_profile_edit(
            &profile,
            &kvs,
            cfg!(target_os = "windows"),
        )?);
    }
    if let Some(agent_path) = agent_config {
        plans.push(plan_agent_json_edit(&agent_path, &kvs)?);
    }

    let mut applied = false;
    if apply {
        let any_change = plans.iter().any(|p| !p.already_applied);
        if any_change && !yes {
            anyhow::bail!("env-setup --apply modifies shell/config files; review diff above and re-run with `--yes`");
        }
        if any_change {
            apply_env_plans(&db, &plans)?;
            applied = true;
        }
    }

    let rep = EnvSetupReport {
        dry_run: !apply,
        applied,
        reverted: false,
        plans,
        files_reverted: 0,
    };

    if json {
        let env = JsonEnvelope::new("env_setup", rep, warnings);
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        for p in &rep.plans {
            println!("Target: {} [{}]", p.target_path.display(), p.kind);
            println!("{}", p.diff_preview);
        }
        if rep.applied {
            println!(
                "Applied environment setup (revert anytime with `ai-cleaner env-setup --revert`)."
            );
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_git(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    action: GitSubcommand,
    json: bool,
) -> Result<u8> {
    let warnings = collect_config_warnings(loaded);
    match action {
        GitSubcommand::InspectIdentity { path, host } => {
            let dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let info = inspect_identity(&dir, &host);
            if json {
                let env = JsonEnvelope::new("git.inspect_identity", info, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!(
                    "user.name          : {}",
                    info.effective_user_name.as_deref().unwrap_or("(unset)")
                );
                println!(
                    "user.email         : {}",
                    info.effective_user_email.as_deref().unwrap_or("(unset)")
                );
                println!(
                    "credential user    : {}",
                    info.credential_username.as_deref().unwrap_or("(none)")
                );
                println!("global conflict    : {}", info.conflicting_global_user);
                if info.ssh_public_fingerprints.is_empty() {
                    println!("ssh pub keys       : (none found)");
                } else {
                    for fp in &info.ssh_public_fingerprints {
                        println!(
                            "ssh pub key        : {} ({})",
                            fp.pub_key_path.display(),
                            fp.fingerprint_line
                        );
                    }
                }
            }
        }
        GitSubcommand::SetupIdentity {
            gitdir,
            name,
            email,
            config,
            apply,
            yes,
        } => {
            let gc_path = config
                .or_else(default_gitconfig_path)
                .context("could not resolve ~/.gitconfig path")?;
            let plan = plan_include_if(&gc_path, &gitdir, &name, &email)?;
            if apply && !plan.already_configured && !yes {
                anyhow::bail!(
                    "git setup-identity --apply modifies {}; review diff first and pass --yes",
                    gc_path.display()
                );
            }
            if apply {
                let res = apply_include_if(&plan)?;
                if json {
                    let env = JsonEnvelope::new("git.setup_identity", res, warnings);
                    println!("{}", serde_json::to_string_pretty(&env)?);
                } else {
                    println!(
                        "Updated {} (applied={})",
                        res.gitconfig_path.display(),
                        res.applied
                    );
                    if let Some(bak) = &res.backup_path {
                        println!("Backup : {}", bak.display());
                    }
                    println!("Profile: {}", res.profile_path.display());
                }
            } else if json {
                let env = JsonEnvelope::new("git.setup_identity.preview", plan, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!("Preview for {}:", plan.gitconfig_path.display());
                println!("{}", plan.diff_preview);
                if !plan.conflicting_user_entries.is_empty() {
                    println!(
                        "warning: existing global [user] entries: {}",
                        plan.conflicting_user_entries.join(", ")
                    );
                }
            }
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_auth(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    action: AuthSubcommand,
    json: bool,
) -> Result<u8> {
    let warnings = collect_config_warnings(loaded);
    match action {
        AuthSubcommand::Login {
            client_id,
            org_scope,
            persist,
        } => {
            let scopes = minimum_oauth_scopes(org_scope);
            eprintln!("Requested GitHub OAuth scopes: {}", scopes.join(", "));
            let transport = CurlTransport;
            let device = start_device_flow(&transport, &client_id, &scopes)?;
            eprintln!(
                "Open {} and enter code: {}",
                device.verification_uri, device.user_code
            );
            let token = poll_device_flow(
                &transport,
                &client_id,
                &device,
                &scopes,
                60,
                Duration::from_secs(device.interval.max(5)),
            )?;
            if persist {
                store_token_in_keychain(token.account(), &token)?;
            }
            if json {
                let env = JsonEnvelope::new(
                    "auth.login",
                    serde_json::json!({
                        "account": token.account(),
                        "scopes": token.scopes(),
                        "persisted_in_keychain": persist,
                    }),
                    warnings,
                );
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!(
                    "Authenticated as {} (scopes: {}, persisted_in_keychain={persist})",
                    token.account(),
                    token.scopes().join(", ")
                );
            }
        }
        AuthSubcommand::Status { account } => {
            let present = load_token_from_keychain(&account)?.is_some();
            if json {
                let env = JsonEnvelope::new(
                    "auth.status",
                    serde_json::json!({ "account": account, "in_keychain": present }),
                    warnings,
                );
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!("account={account} in_keychain={present}");
            }
        }
        AuthSubcommand::Logout { account } => {
            delete_token_from_keychain(&account)?;
            if json {
                let env = JsonEnvelope::new(
                    "auth.logout",
                    serde_json::json!({ "account": account, "removed": true }),
                    warnings,
                );
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!("Removed OS keychain entry for account={account} (if present).");
            }
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_secrets(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    action: SecretsSubcommand,
    json: bool,
) -> Result<u8> {
    let warnings = collect_config_warnings(loaded);
    match action {
        SecretsSubcommand::Scan { path } => {
            let dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let rep = scan_repo_secrets(&dir, &[])?;
            let exit = if rep.blocks_push() {
                EXIT_PRECONDITION
            } else {
                EXIT_SUCCESS
            };
            if json {
                let env = JsonEnvelope::new("secrets.scan", rep, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!(
                    "Secrets scan ({} files): CRITICAL={}, HIGH={}, LOW={}",
                    rep.scanned_files, rep.critical_count, rep.high_count, rep.low_count
                );
                if rep.findings.is_empty() {
                    println!("(empty state: no secrets detected)");
                } else {
                    for f in &rep.findings {
                        println!(
                            "  [{:?}] {} {}:{}  fp={}  {}",
                            f.severity, f.rule_id, f.path, f.line, f.fingerprint, f.remediation
                        );
                    }
                }
            }
            Ok(exit)
        }
        SecretsSubcommand::History { path } => {
            let dir = match path {
                Some(p) => p,
                None => std::env::current_dir()?,
            };
            let cancel = AtomicBool::new(false);
            let rep = scan_git_history(&dir, &[], &cancel, |n| {
                if !json {
                    eprint!("\rScanned {n} commit(s)...   ");
                    let _ = std::io::stderr().flush();
                }
            })?;
            if !json && rep.scanned_commits > 0 {
                eprintln!();
            }
            let exit = if rep.blocks_push() {
                EXIT_PRECONDITION
            } else {
                EXIT_SUCCESS
            };
            if json {
                let env = JsonEnvelope::new("secrets.history", rep, warnings);
                println!("{}", serde_json::to_string_pretty(&env)?);
            } else {
                println!(
                    "History scan ({} commits): CRITICAL={}, HIGH={}, LOW={}",
                    rep.scanned_commits, rep.critical_count, rep.high_count, rep.low_count
                );
                if rep.findings.is_empty() {
                    println!("(empty state: no secrets detected in history)");
                } else {
                    for f in &rep.findings {
                        let sha = f.commit_sha.as_deref().unwrap_or("?");
                        println!(
                            "  [{:?}] {} {}:{} (commit {})  fp={}",
                            f.severity,
                            f.rule_id,
                            f.path,
                            f.line,
                            &sha[..sha.len().min(10)],
                            f.fingerprint
                        );
                    }
                }
            }
            Ok(exit)
        }
    }
}

fn cmd_track_push(
    loaded: &ai_cleaner_core::config::LoadedConfig,
    dir: &Path,
    account: &str,
    repo: &str,
    visibility_str: &str,
    branch: &str,
    json: bool,
) -> Result<u8> {
    let visibility = if visibility_str.eq_ignore_ascii_case("public") {
        RepoVisibility::Public
    } else {
        RepoVisibility::Private
    };
    let preview = prepare_track_push_preview(dir, account, repo, visibility, branch)?;
    let has_blockers = !preview.blockers.is_empty();
    if json {
        let env = JsonEnvelope::new(
            "track_push.preview",
            preview,
            collect_config_warnings(loaded),
        );
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("Track & Push Preview");
        println!("  account    : {}", preview.account);
        println!("  repo       : {}", preview.repo_name);
        println!("  visibility : {}", preview.visibility);
        println!("  branch     : {}", preview.branch);
        if let Some(rem) = &preview.existing_remote {
            println!("  existing   : {rem}");
        }
        println!(
            "  secrets    : CRITICAL={}, HIGH={}, LOW={}",
            preview.secret_report.critical_count,
            preview.secret_report.high_count,
            preview.secret_report.low_count
        );
        if has_blockers {
            println!("  BLOCKERS:");
            for b in &preview.blockers {
                println!("    - {b}");
            }
        }
        println!("  {}", preview.confirmation_prompt);
    }
    Ok(if has_blockers {
        EXIT_PRECONDITION
    } else {
        EXIT_SUCCESS
    })
}

fn load_known_project_roots(paths: &AppPaths) -> Vec<PathBuf> {
    if !paths.db_file.exists() {
        return Vec::new();
    }
    IndexDb::open(&paths.db_file)
        .ok()
        .and_then(|db| db.load_indexed_projects().ok())
        .map(|rows| rows.into_iter().map(|r| r.root_path).collect())
        .unwrap_or_default()
}

fn format_age_short(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn cmd_ports(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    show_all: bool,
    json: bool,
) -> Result<u8> {
    let known = load_known_project_roots(paths);
    let report = inspect_ports(&known);

    if json {
        let env = JsonEnvelope::new("ports", report, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
        return Ok(EXIT_SUCCESS);
    }

    let mut rows: Vec<&ai_cleaner_core::ports::PortListenerEntry> =
        report.dev_servers.iter().collect();
    rows.extend(report.proxy_forwarded.iter());
    if show_all {
        rows.extend(report.other_listeners.iter());
    }

    if rows.is_empty() {
        println!(
            "(empty state: no dev-server or proxy listeners active; {} other listener(s), {} hard-excluded)",
            report.other_listeners.len(),
            report.excluded_count
        );
        println!("Note: {}", report.ram_note);
        return Ok(EXIT_SUCCESS);
    }

    println!(
        "{:<7} {:<8} {:<16} {:<24} {:<10} {:<12} EXPOSURE / NOTES",
        "PORT", "PID", "PROCESS", "PROJECT", "AGE", "RAM (~RSS)"
    );
    for entry in rows {
        let proj = entry
            .project_root
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "-".to_string());
        let age = format_age_short(entry.age_secs);
        let ram = format!("~{}", metrics::format_bytes(entry.approx_ram_bytes));
        let note = match &entry.disposition {
            ai_cleaner_core::ports::ListenerDisposition::ProxyForwarded { message } => {
                format!("{} | {message}", entry.exposure)
            }
            ai_cleaner_core::ports::ListenerDisposition::DevServer => {
                format!("{} | dev-server (score={})", entry.exposure, entry.score)
            }
            ai_cleaner_core::ports::ListenerDisposition::NonDevListener { score } => {
                format!("{} | listener (score={score})", entry.exposure)
            }
            ai_cleaner_core::ports::ListenerDisposition::Excluded { reason } => reason.clone(),
        };
        println!(
            "{:<7} {:<8} {:<16} {:<24} {:<10} {:<12} {}",
            entry.port, entry.pid, entry.process_name, proj, age, ram, note
        );
    }
    println!("\nNote: {}", report.ram_note);
    Ok(EXIT_SUCCESS)
}

fn cmd_kill(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    port: u16,
    yes: bool,
    json: bool,
) -> Result<u8> {
    let known = load_known_project_roots(paths);
    let snapshot = prepare_kill_target(port, &known, false)?;
    let proj_display = snapshot
        .project_root
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(unknown project)".to_string());
    let age = format_age_short(snapshot.age_secs);

    if !yes {
        if json {
            let env = JsonEnvelope::new(
                "kill.confirm_required",
                snapshot,
                collect_config_warnings(loaded),
            );
            println!("{}", serde_json::to_string_pretty(&env)?);
            return Ok(EXIT_PRECONDITION);
        }
        eprintln!(
            "Target: port={} | pid={} | process={} | project={} | age={}",
            snapshot.port, snapshot.pid, snapshot.process_name, proj_display, age
        );
        eprint!("Step 1/2 — Type 'yes' to confirm stopping this dev server: ");
        let _ = std::io::stderr().flush();
        let mut s1 = String::new();
        std::io::stdin().read_line(&mut s1)?;
        if !s1.trim().eq_ignore_ascii_case("yes") {
            anyhow::bail!("aborted by user at confirmation step 1");
        }
        eprint!("Step 2/2 — Type PID {} to confirm: ", snapshot.pid);
        let _ = std::io::stderr().flush();
        let mut s2 = String::new();
        std::io::stdin().read_line(&mut s2)?;
        if s2.trim() != snapshot.pid.to_string() {
            anyhow::bail!("aborted by user at confirmation step 2 (PID mismatch)");
        }
    }

    let rep = execute_kill_with_toctou(
        &snapshot,
        Duration::from_secs(GRACEFUL_WAIT_SECS),
        Duration::from_secs(SUPERVISOR_REBIND_WINDOW_SECS),
    )?;
    if json {
        let env = JsonEnvelope::new("kill", rep, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!("{}", rep.message);
    }
    Ok(EXIT_SUCCESS)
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
        println!(
            "cache_hits / misses : {} / {}",
            summary.cache_hits, summary.cache_misses
        );
        println!("skipped_unique      : {}", summary.skipped_unique);
        println!(
            "skipped_too_large   : {} (not hashed)",
            summary.skipped_too_large
        );
        println!("duplicate_groups    : {}", summary.duplicate_groups);
        println!("cancelled           : {}", summary.cancelled);
    }
    Ok(EXIT_SUCCESS)
}

fn query_daemon_status(paths: &AppPaths) -> Option<ai_cleaner_gui_bridge::DaemonStatusDto> {
    let addr = fs::read_to_string(&paths.ipc_addr_file).ok()?;
    let mut stream = TcpStream::connect(addr.trim()).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .ok()?;

    let mut payload = serde_json::to_vec(&IpcRequest::Status).ok()?;
    payload.push(b'\n');
    stream.write_all(&payload).ok()?;
    stream.flush().ok()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    match serde_json::from_str::<IpcResponse>(line.trim()).ok()? {
        IpcResponse::Ok { daemon, .. } => Some(daemon),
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
    let info = Paragraph::new(info_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Runtime State "),
    );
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

fn cmd_libraries(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    project: Option<PathBuf>,
    json: bool,
) -> Result<u8> {
    let (rows, _, _) = load_projects_readonly(paths, loaded, None)?;
    let all_roots: Vec<PathBuf> = rows.iter().map(|r| r.root_path.clone()).collect();
    let store_root = loaded.config.resolve_store_root(paths);
    let db_opt = if paths.db_file.exists() {
        IndexDb::open(&paths.db_file).ok()
    } else {
        None
    };

    if let Some(proj) = project {
        let pkgs: Vec<PackageLibraryEntryDto> =
            inspect_project_packages(&proj, &all_roots, db_opt.as_ref())?;
        if json {
            let env = JsonEnvelope::new("libraries", pkgs, collect_config_warnings(loaded));
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!(
                "Packages in {}/node_modules ({}):",
                proj.display(),
                pkgs.len()
            );
            for p in pkgs {
                println!(
                    "  {:<32} v{:<12} {:>10}  [{:?}]",
                    p.package_name,
                    p.version.as_deref().unwrap_or("?"),
                    metrics::format_bytes(p.allocated_bytes),
                    p.status
                );
            }
        }
    } else {
        let summaries: Vec<ProjectLibrarySummaryDto> =
            summarize_project_libraries(&all_roots, Some(&store_root), db_opt.as_ref());
        if json {
            let env = JsonEnvelope::new("libraries", summaries, collect_config_warnings(loaded));
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("Project Libraries Summary ({}):", summaries.len());
            for s in summaries {
                println!(
                    "  {} [{}]  node_modules={}  shared={} ({} pkgs)  unique={}  already_linked={}",
                    s.project_root.display(),
                    s.fs_kind,
                    metrics::format_bytes(s.node_modules_total_bytes),
                    metrics::format_bytes(s.shared_with_other_projects_bytes),
                    s.shared_package_count,
                    metrics::format_bytes(s.unique_bytes),
                    metrics::format_bytes(s.already_linked_bytes),
                );
                for other in s.other_libraries {
                    println!(
                        "    - {} ({}) [{:?}: {}]",
                        other.dir_name,
                        metrics::format_bytes(other.allocated_bytes),
                        other.handling,
                        other.reason
                    );
                }
            }
        }
    }
    Ok(EXIT_SUCCESS)
}

fn cmd_delete_project(
    paths: &AppPaths,
    loaded: &ai_cleaner_core::config::LoadedConfig,
    path: &Path,
    mode_str: &str,
    yes: bool,
    typed_confirm: Option<String>,
    json: bool,
) -> Result<u8> {
    let mode = match mode_str.trim().to_ascii_lowercase().as_str() {
        "quarantine" => ProjectDeleteMode::Quarantine,
        "trash" | "recycle_bin" => ProjectDeleteMode::Trash,
        "permanent" => ProjectDeleteMode::Permanent,
        other => {
            anyhow::bail!("unknown delete mode '{other}' (expected quarantine|trash|permanent)")
        }
    };
    let _writer_lock = WriterLock::acquire(&paths.lock_file)?;
    let mut db = IndexDb::open(&paths.db_file)?;
    let indexed = db.load_indexed_projects().unwrap_or_default();
    let all_known: Vec<PathBuf> = indexed.iter().map(|r| r.root_path.clone()).collect();
    let dup_candidates = build_duplicate_candidates(&indexed);
    let dup_report = detect_duplicates(&dup_candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
    let store_root = loaded.config.resolve_store_root(paths);

    if !yes {
        let preview: DeleteProjectPreviewDto = preview_delete_project(
            path,
            &all_known,
            Some(&dup_report),
            Some(paths),
            &loaded.config,
            Some(&db),
        )?;
        let can_delete = preview.can_delete;
        if json {
            let env = JsonEnvelope::new("delete-project", preview, collect_config_warnings(loaded));
            println!("{}", serde_json::to_string_pretty(&env)?);
        } else {
            println!("Delete Project Preview: {}", preview.project_root.display());
            println!("  size: {}", metrics::format_bytes(preview.allocated_bytes));
            println!("  can_delete: {}", preview.can_delete);
            for b in &preview.hard_blocks {
                println!("  BLOCKED: {}", b.message());
            }
            for w in &preview.warnings {
                println!("  WARNING: {w}");
            }
            if preview.can_delete {
                println!("  Pass --yes to execute ({mode:?} mode).");
            }
        }
        return Ok(if can_delete {
            EXIT_SUCCESS
        } else {
            EXIT_PRECONDITION
        });
    }

    let report: DeleteProjectReportDto = delete_project_transactional(
        path,
        mode,
        typed_confirm.as_deref(),
        &all_known,
        Some(&dup_report),
        &store_root,
        Some(paths),
        &loaded.config,
        &mut db,
    )?;
    if json {
        let env = JsonEnvelope::new("delete-project", report, collect_config_warnings(loaded));
        println!("{}", serde_json::to_string_pretty(&env)?);
    } else {
        println!(
            "Deleted {} via {:?} (reclaimed {}, {} project_links decremented)",
            report.project_root.display(),
            report.mode,
            metrics::format_bytes(report.allocated_bytes_reclaimed),
            report.project_links_removed
        );
    }
    Ok(EXIT_SUCCESS)
}

#[cfg(test)]
mod tests {
    #[test]
    fn product_identity_is_consistent() {
        // The binary name, the package name, and the data directory must agree.
        // These are read from the build, not hardcoded, so a rename fails here
        // instead of in a user's home directory.
        assert_eq!(env!("CARGO_PKG_NAME"), "ai-cleaner-cli");
        assert_eq!(env!("CARGO_BIN_NAME"), "ai-cleaner");
    }
}
