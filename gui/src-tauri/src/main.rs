//! AI-Cleaner Tauri v2 Desktop Client.
//!
//! Architecture & Security guarantees:
//! - The GUI is a CLIENT: it never opens SQLite directly and never mutates the
//!   filesystem directly. All mutations go through `ai-cleaner-daemon` over
//!   loopback IPC (`127.0.0.1`).
//! - Zero shell plugin, zero arbitrary fs plugin, zero eval, zero telemetry.
//! - Every command runs asynchronously (`spawn_blocking`) so the webview never blocks.
//! - Every mutating command strictly validates input shape before contacting the daemon.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ai_cleaner_core::cache::sweep_caches;
use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::IndexedProjectRow;
use ai_cleaner_core::duplicates::{
    detect_duplicates, detect_store_backed_project, estimate_reclaimable_npm_allocated,
    DuplicateCandidate, DEFAULT_MIN_FUZZY_SIMILARITY,
};
use ai_cleaner_core::env_setup::{
    managed_cache_env_vars, plan_shell_profile_edit, resolve_user_shell_profile,
};
use ai_cleaner_core::fs_identity;
use ai_cleaner_core::git::track_push::{prepare_track_push_preview, RepoVisibility};
use ai_cleaner_core::lock::unix_now_secs;
use ai_cleaner_core::metrics::{self, SpaceAccumulator};
use ai_cleaner_core::ports::inspect_ports;
use ai_cleaner_core::prune::{evaluate_prune_candidates, REASON_NOT_REPRODUCIBLE};
use ai_cleaner_core::repos::inspect_git_repo;
use ai_cleaner_core::store::discover_stores;
use ai_cleaner_core::untracked::score_untracked_batch;
use ai_cleaner_gui_bridge::{
    CacheSweepReportDto, ConfigUpdateDto, DaemonStatusDto, GuiActionResultDto, GuiDedupePreviewDto,
    GuiDedupeRowDto, GuiGitHubReportDto, GuiGithubAccountGroupDto, GuiHealthCheckDto,
    GuiOverviewDto, GuiProgressEventDto, GuiProjectBarDto, GuiPruneOutcomesDto, GuiPrunePageDto,
    GuiPruneRowDto, GuiSettingsDto, GuiSkipGroupDto, GuiTrackPushPreviewDto, IpcRequest,
    IpcResponse, PortsReportDto,
};
use serde_json::Value;
use tauri::{AppHandle, Emitter};

const SECS_PER_DAY: u64 = 86_400;
const IDLE_DAYS_THRESHOLD: u64 = 14;
const ALLOWED_CACHE_CATEGORIES: &[&str] = &[
    "playwright",
    "huggingface",
    "npm",
    "pip",
    "uv",
    "yarn",
    "cargo",
    "gradle",
];
const MAX_PAGE_LIMIT: usize = 500;

fn validate_non_empty_no_nul(value: &str, field: &str, max_len: usize) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} cannot be empty"));
    }
    if trimmed.len() > max_len {
        return Err(format!("{field} exceeds maximum length ({max_len})"));
    }
    if trimmed.contains('\0') {
        return Err(format!("{field} contains invalid NUL byte"));
    }
    Ok(trimmed.to_string())
}

fn validate_hhmm(value: &str, field: &str) -> Result<String, String> {
    let clean = validate_non_empty_no_nul(value, field, 8)?;
    let Some((h, m)) = clean.split_once(':') else {
        return Err(format!("{field} must be HH:MM (24-hour)"));
    };
    let hh: u32 = h
        .parse()
        .map_err(|_| format!("{field} hour must be numeric"))?;
    let mm: u32 = m
        .parse()
        .map_err(|_| format!("{field} minute must be numeric"))?;
    if hh >= 24 || mm >= 60 {
        return Err(format!("{field} out of range (00:00..23:59)"));
    }
    Ok(format!("{hh:02}:{mm:02}"))
}

fn normalize_path_key(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_lowercase()
}

fn resolve_sibling_binary(bin_stem: &str) -> Option<PathBuf> {
    let bin_name = if cfg!(target_os = "windows") {
        format!("{bin_stem}.exe")
    } else {
        bin_stem.to_string()
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let direct = dir.join(&bin_name);
            if direct.exists() {
                return Some(direct);
            }
            for anc in dir.ancestors().take(5) {
                let candidate_debug = anc.join("target").join("debug").join(&bin_name);
                if candidate_debug.exists() {
                    return Some(candidate_debug);
                }
                let candidate_rel = anc.join("target").join("release").join(&bin_name);
                if candidate_rel.exists() {
                    return Some(candidate_rel);
                }
            }
        }
    }
    let manifest_fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target");
    for profile in ["debug", "release"] {
        let p = manifest_fallback.join(profile).join(&bin_name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn send_ipc_once(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse, String> {
    let addr_raw = fs::read_to_string(&paths.ipc_addr_file)
        .map_err(|_| "daemon is not running".to_string())?;
    let addr = addr_raw.trim();
    let mut stream = TcpStream::connect(addr)
        .map_err(|e| format!("failed to reach daemon IPC at {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut payload =
        serde_json::to_vec(req).map_err(|e| format!("failed to encode IPC request: {e}"))?;
    payload.push(b'\n');
    stream
        .write_all(&payload)
        .map_err(|e| format!("failed writing IPC request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing IPC request: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading IPC response: {e}"))?;
    if n == 0 {
        return Err("daemon closed IPC connection without responding".to_string());
    }
    serde_json::from_str::<IpcResponse>(line.trim())
        .map_err(|e| format!("invalid daemon IPC response: {e}"))
}

fn ensure_daemon_and_send(paths: &AppPaths, req: &IpcRequest) -> Result<IpcResponse, String> {
    if let Ok(resp) = send_ipc_once(paths, req) {
        return Ok(resp);
    }
    let daemon_bin = resolve_sibling_binary("ai-cleaner-daemon").ok_or_else(|| {
        "ai-cleaner-daemon binary not found; build the workspace first".to_string()
    })?;
    Command::new(&daemon_bin)
        .arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to start daemon {}: {e}", daemon_bin.display()))?;

    for _ in 0..30 {
        thread::sleep(Duration::from_millis(120));
        if matches!(send_ipc_once(paths, &IpcRequest::Ping), Ok(IpcResponse::Pong { .. })) {
            return send_ipc_once(paths, req);
        }
    }
    Err("daemon did not become ready on loopback IPC".to_string())
}

fn query_daemon_status(paths: &AppPaths) -> Option<DaemonStatusDto> {
    match send_ipc_once(paths, &IpcRequest::Status) {
        Ok(IpcResponse::Ok { daemon, .. }) => Some(daemon),
        _ => None,
    }
}

/// Read indexed projects strictly via the sibling CLI `--json` or daemon — never opening SQLite.
fn load_projects_via_cli(paths: &AppPaths) -> (Vec<IndexedProjectRow>, bool, u64, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(cli_bin) = resolve_sibling_binary("ai-cleaner") else {
        warnings.push("ai-cleaner CLI binary not found; run cargo build to enable index reads".to_string());
        return (Vec::new(), false, 0, warnings);
    };
    let out = match Command::new(&cli_bin)
        .args(["--json", "projects"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            warnings.push(format!("failed to invoke CLI: {e}"));
            return (Vec::new(), false, 0, warnings);
        }
    };
    // Fallback gracefully: if `projects` subcommand isn't present, read `status` metadata + `repos`/`untracked`.
    let db_exists = paths.db_file.exists();
    if !out.status.success() {
        let mut scan_count = 0u64;
        if let Some(ds) = query_daemon_status(paths) {
            scan_count = *ds.db.table_counts.get("scans").unwrap_or(&0);
        }
        let mut rows = Vec::new();
        if let Ok(rep_out) = Command::new(&cli_bin)
            .args(["--json", "repos"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if rep_out.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&rep_out.stdout) {
                    if let Some(arr) = val["data"]["repos"].as_array() {
                        for r in arr {
                            if let Some(root) = r["root_path"].as_str() {
                                let root_path = PathBuf::from(root);
                                let mut acc = SpaceAccumulator::new();
                                metrics::measure_tree_into(&root_path, &mut acc);
                                let totals = acc.totals();
                                let file_count = acc.file_count();
                                let first_rem = r["remotes"].as_array().and_then(|a| a.first());
                                rows.push(IndexedProjectRow {
                                    root_path,
                                    device_hex: String::new(),
                                    ecosystem: Some(if r["package_manager"].is_string() {
                                        "node".to_string()
                                    } else {
                                        "git".to_string()
                                    }),
                                    package_manager: r["package_manager"].as_str().map(String::from),
                                    lockfile_kind: None,
                                    is_git: true,
                                    is_worktree: r["is_worktree"].as_bool().unwrap_or(false),
                                    git_remote_host: first_rem.and_then(|x| x["host"].as_str()).map(String::from),
                                    git_remote_owner: first_rem.and_then(|x| x["owner"].as_str()).map(String::from),
                                    git_remote_repo: first_rem.and_then(|x| x["repo"].as_str()).map(String::from),
                                    has_patches: false,
                                    is_excluded: false,
                                    last_modified: 0,
                                    last_scanned: 0,
                                    apparent_bytes: totals.apparent_bytes,
                                    allocated_bytes: totals.allocated_bytes,
                                    unique_inode_bytes: totals.unique_inode_bytes,
                                    file_count,
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Ok(un_out) = Command::new(&cli_bin)
            .args(["--json", "untracked"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if un_out.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&un_out.stdout) {
                    if let Some(arr) = val["data"]["projects"].as_array() {
                        for u in arr {
                            if let Some(root) = u["root_path"].as_str() {
                                let root_path = PathBuf::from(root);
                                let alloc = u["allocated_bytes"].as_u64().unwrap_or(0);
                                rows.push(IndexedProjectRow {
                                    root_path,
                                    device_hex: String::new(),
                                    ecosystem: Some("unknown".to_string()),
                                    package_manager: None,
                                    lockfile_kind: u["signals"]["lockfile"].as_str().map(String::from),
                                    is_git: false,
                                    is_worktree: false,
                                    git_remote_host: None,
                                    git_remote_owner: None,
                                    git_remote_repo: None,
                                    has_patches: false,
                                    is_excluded: false,
                                    last_modified: u["signals"]["newest_edit_unix"].as_u64().unwrap_or(0),
                                    last_scanned: 0,
                                    apparent_bytes: alloc,
                                    allocated_bytes: alloc,
                                    unique_inode_bytes: alloc,
                                    file_count: u["signals"]["source_file_count"].as_u64().unwrap_or(0),
                                });
                            }
                        }
                    }
                }
            }
        }
        return (rows, db_exists, scan_count, warnings);
    }

    let parsed: Result<Value, _> = serde_json::from_slice(&out.stdout);
    let Ok(val) = parsed else {
        return (Vec::new(), db_exists, 0, warnings);
    };
    let rows = val["data"]["projects"]
        .as_array()
        .and_then(|a| serde_json::from_value::<Vec<IndexedProjectRow>>(Value::Array(a.clone())).ok())
        .unwrap_or_default();
    let scan_count = val["data"]["scan_count"].as_u64().unwrap_or(0);
    (rows, db_exists, scan_count, warnings)
}

fn verify_indexed_project_path(paths: &AppPaths, raw: &str) -> Result<String, String> {
    let clean = validate_non_empty_no_nul(raw, "project_root", 4096)?;
    let (rows, _, _, _) = load_projects_via_cli(paths);
    let target = normalize_path_key(Path::new(&clean));
    if rows.iter().any(|r| normalize_path_key(&r.root_path) == target) {
        Ok(clean)
    } else {
        Err("path is not an indexed project; refusing arbitrary path mutation".to_string())
    }
}

fn measure_store_allocated(store_base: &Path) -> (u64, bool) {
    if !store_base.exists() {
        return (0, false);
    }
    let mut acc = SpaceAccumulator::new();
    for st in discover_stores(store_base) {
        metrics::measure_tree_into(st.root(), &mut acc);
    }
    if acc.totals().allocated_bytes == 0 {
        metrics::measure_tree_into(store_base, &mut acc);
    }
    (acc.totals().allocated_bytes, true)
}

fn compute_prune_row(proj: &IndexedProjectRow, now: u64) -> GuiPruneRowDto {
    let name = proj
        .root_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| proj.root_path.display().to_string());
    let manifest_path = proj.root_path.join(".ai-cleaner").join("prune-manifest.json");
    let has_manifest = manifest_path.is_file();
    let fs_cloud = fs_identity::inspect_path(&proj.root_path)
        .map(|i| i.is_cloud_synced)
        .unwrap_or(false);
    let idle_days = if proj.last_modified > 0 && now > proj.last_modified {
        (now - proj.last_modified) / SECS_PER_DAY
    } else {
        0
    };

    let decisions = evaluate_prune_candidates(&proj.root_path);
    let eligible_dirs: Vec<String> = decisions
        .iter()
        .filter(|d| d.eligible)
        .map(|d| d.name.clone())
        .collect();
    let eligible_allocated_bytes: u64 = decisions
        .iter()
        .filter(|d| d.eligible)
        .map(|d| d.allocated_bytes)
        .sum();
    let no_lockfile = decisions
        .iter()
        .any(|d| d.skip_reason.as_deref() == Some(REASON_NOT_REPRODUCIBLE));
    let first_skip = decisions.iter().find_map(|d| d.skip_reason.clone());

    let (status_badge, hibernated, can_wake, can_prune) = if proj.is_excluded {
        ("Excluded".to_string(), false, false, false)
    } else if fs_cloud {
        ("Cloud-Synced".to_string(), false, false, false)
    } else if has_manifest {
        ("Hibernated".to_string(), true, true, false)
    } else if no_lockfile && eligible_dirs.is_empty() {
        ("No Lockfile".to_string(), false, false, false)
    } else if idle_days >= IDLE_DAYS_THRESHOLD {
        ("14d Idle".to_string(), false, false, !eligible_dirs.is_empty())
    } else {
        ("Active".to_string(), false, false, !eligible_dirs.is_empty())
    };

    GuiPruneRowDto {
        project_root: proj.root_path.display().to_string(),
        project_name: name,
        ecosystem: proj.ecosystem.clone().unwrap_or_else(|| "unknown".to_string()),
        status_badge,
        idle_days,
        allocated_bytes: proj.allocated_bytes,
        eligible_dirs,
        eligible_allocated_bytes,
        skip_reason: if proj.is_excluded {
            Some("project is excluded in index/config".to_string())
        } else if fs_cloud {
            Some("cloud-synced directory".to_string())
        } else {
            first_skip
        },
        has_manifest,
        hibernated,
        can_wake,
        can_prune,
    }
}

fn tally_outcomes(rows: &[GuiPruneRowDto]) -> GuiPruneOutcomesDto {
    let mut o = GuiPruneOutcomesDto {
        active: 0,
        idle_14d: 0,
        hibernated: 0,
        cloud_synced: 0,
        no_lockfile: 0,
        excluded: 0,
    };
    for r in rows {
        match r.status_badge.as_str() {
            "Active" => o.active += 1,
            "14d Idle" => o.idle_14d += 1,
            "Hibernated" => o.hibernated += 1,
            "Cloud-Synced" => o.cloud_synced += 1,
            "No Lockfile" => o.no_lockfile += 1,
            "Excluded" => o.excluded += 1,
            _ => o.active += 1,
        }
    }
    o
}

fn spawn_progress_poller(app: AppHandle, paths: AppPaths, stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut last_ts = 0u64;
        while !stop.load(Ordering::Relaxed) {
            if let Ok(IpcResponse::Event { event }) = send_ipc_once(&paths, &IpcRequest::Subscribe)
            {
                if event.ts >= last_ts {
                    last_ts = event.ts;
                    let dto = GuiProgressEventDto {
                        phase: event.phase.unwrap_or(event.kind),
                        current: event.current.unwrap_or(0),
                        total: event.total.unwrap_or(0),
                        bytes: event.bytes.unwrap_or(0),
                        eta_secs: event.eta_secs,
                        message: event.message,
                    };
                    let _ = app.emit("progress", dto);
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
    });
}

fn action_from_ipc(resp: IpcResponse) -> Result<GuiActionResultDto, String> {
    match resp {
        IpcResponse::ActionOk {
            kind,
            summary,
            undo_token,
            ..
        } => Ok(GuiActionResultDto {
            ok: true,
            kind,
            summary,
            undo_token,
            warnings: Vec::new(),
        }),
        IpcResponse::JobAccepted { kind, .. } => Ok(GuiActionResultDto {
            ok: true,
            kind,
            summary: "Job accepted by daemon; streaming progress".to_string(),
            undo_token: None,
            warnings: Vec::new(),
        }),
        IpcResponse::Error { message, .. } => Err(message),
        other => Err(format!("unexpected daemon IPC response: {other:?}")),
    }
}

// ============================================================================
// Tauri Commands (Read DTOs + Validated Daemon-Routed Mutations)
// ============================================================================

#[tauri::command]
async fn get_overview() -> Result<GuiOverviewDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let loaded = Config::load_from_path(&paths.config_file);
        let store_root = loaded.config.resolve_store_root(&paths);
        let excluded_roots = vec![
            paths.data_dir.clone(),
            paths.config_dir.clone(),
            store_root.clone(),
        ];
        let (rows, index_initialized, scan_count, mut warnings) = load_projects_via_cli(&paths);
        if let Some(w) = loaded.warning {
            warnings.push(w);
        }

        let mut ecosystems: BTreeMap<String, usize> = BTreeMap::new();
        let mut nm_acc = SpaceAccumulator::new();
        let mut venv_acc = SpaceAccumulator::new();
        let mut pm_pairs = Vec::with_capacity(rows.len());
        let mut tracked_git_roots = Vec::new();
        let mut untracked_candidates = Vec::new();
        let mut dup_candidates = Vec::new();
        let mut last_scan_ts: Option<u64> = None;
        let now = unix_now_secs();
        let mut prune_rows = Vec::with_capacity(rows.len());
        let mut unresolved_preconditions = 0usize;

        for row in &rows {
            *ecosystems
                .entry(row.ecosystem.clone().unwrap_or_else(|| "unknown".to_string()))
                .or_insert(0) += 1;
            if row.last_scanned > 0 {
                last_scan_ts = Some(last_scan_ts.map_or(row.last_scanned, |v| v.max(row.last_scanned)));
            }
            let nm = row.root_path.join("node_modules");
            if nm.is_dir() {
                metrics::measure_tree_into(&nm, &mut nm_acc);
            }
            for vn in [".venv", "venv"] {
                let vd = row.root_path.join(vn);
                if vd.is_dir() {
                    metrics::measure_tree_into(&vd, &mut venv_acc);
                }
            }
            pm_pairs.push((row.root_path.clone(), row.package_manager.clone()));
            if row.is_git {
                tracked_git_roots.push(row.root_path.clone());
            } else {
                untracked_candidates.push(row.root_path.clone());
            }
            if row.has_patches || row.is_excluded {
                unresolved_preconditions += 1;
            }
            dup_candidates.push(DuplicateCandidate {
                root_path: row.root_path.clone(),
                is_git: row.is_git,
                package_manager: row.package_manager.clone(),
                remote_url_sanitized: None,
            });
            prune_rows.push(compute_prune_row(row, now));
        }

        let (reclaimable, npm_shared, store_backed) = estimate_reclaimable_npm_allocated(&pm_pairs);
        let untracked = score_untracked_batch(&untracked_candidates, &excluded_roots, &tracked_git_roots);
        let dup_report = detect_duplicates(&dup_candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
        let (store_allocated_bytes, store_exists) = measure_store_allocated(&store_root);
        let daemon = query_daemon_status(&paths);

        // Real system health checks.
        let mut health_checks = Vec::new();
        let fs_info = fs_identity::inspect_path(&paths.data_dir).ok();
        let hardlink_ok = fs_info.as_ref().map(|f| f.supports_hardlinks).unwrap_or(false);
        health_checks.push(GuiHealthCheckDto {
            id: "hardlink_probe".to_string(),
            label: "Hardlink Probe".to_string(),
            passed: hardlink_ok,
            detail: fs_info
                .as_ref()
                .map(|f| format!("{} ({})", f.fs_kind, if f.supports_hardlinks { "supported" } else { "unsupported" }))
                .unwrap_or_else(|| "probe failed".to_string()),
        });
        health_checks.push(GuiHealthCheckDto {
            id: "sqlite_index".to_string(),
            label: "Index Database".to_string(),
            passed: index_initialized,
            detail: if index_initialized {
                paths.db_file.display().to_string()
            } else {
                "not initialized — run a scan".to_string()
            },
        });
        let daemon_ok = daemon.is_some();
        health_checks.push(GuiHealthCheckDto {
            id: "daemon_ipc".to_string(),
            label: "Daemon IPC".to_string(),
            passed: daemon_ok,
            detail: if let Some(ref d) = daemon {
                format!("PID {} connected", d.pid)
            } else {
                "idle (starts automatically on write)".to_string()
            },
        });
        let space_ok = fs_info
            .as_ref()
            .map(|f| f.available_bytes >= 100 * 1024 * 1024)
            .unwrap_or(false);
        health_checks.push(GuiHealthCheckDto {
            id: "free_space".to_string(),
            label: "Headroom >= 100 MiB".to_string(),
            passed: space_ok,
            detail: fs_info
                .as_ref()
                .map(|f| format!("{} bytes free", f.available_bytes))
                .unwrap_or_else(|| "unavailable".to_string()),
        });
        let health_checks_passed = health_checks.iter().filter(|c| c.passed).count();
        let health_checks_total = health_checks.len();

        let mut space_by_project: Vec<GuiProjectBarDto> = rows
            .iter()
            .map(|r| GuiProjectBarDto {
                name: r
                    .root_path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| r.root_path.display().to_string()),
                root_path: r.root_path.display().to_string(),
                ecosystem: r.ecosystem.clone().unwrap_or_else(|| "unknown".to_string()),
                allocated_bytes: r.allocated_bytes,
                apparent_bytes: r.apparent_bytes,
                unique_inode_bytes: r.unique_inode_bytes,
            })
            .collect();
        space_by_project.sort_by(|a, b| b.allocated_bytes.cmp(&a.allocated_bytes));
        space_by_project.truncate(12);

        Ok(GuiOverviewDto {
            index_initialized,
            scan_count,
            project_count: rows.len(),
            ecosystems,
            node_modules_space: nm_acc.totals(),
            venv_space: venv_acc.totals(),
            reclaimable_allocated_bytes: reclaimable,
            already_shared_paths: npm_shared.saturating_add(dup_report.already_shared_paths),
            store_backed_projects: store_backed,
            store_allocated_bytes,
            store_exists,
            untracked_count: untracked.len(),
            duplicate_count: dup_report.duplicate_count(),
            unresolved_preconditions,
            health_checks_passed,
            health_checks_total,
            health_checks,
            space_by_project,
            prune_outcomes: tally_outcomes(&prune_rows),
            daemon_running: daemon_ok,
            daemon_pid: daemon.as_ref().map(|d| d.pid),
            daemon_active_job: daemon.and_then(|d| d.active_job),
            store_root: store_root.display().to_string(),
            last_scan_ts,
            warnings,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_dedupe_preview(
    search: Option<String>,
    offset: usize,
    limit: usize,
) -> Result<GuiDedupePreviewDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let clamped_limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let q = search.unwrap_or_default().trim().to_ascii_lowercase();
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let (rows, _, _, _) = load_projects_via_cli(&paths);

        let mut built = Vec::with_capacity(rows.len());
        let mut skip_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_reclaimable = 0u64;
        let mut total_files = 0u64;

        for row in &rows {
            let nm = row.root_path.join("node_modules");
            let name = row
                .root_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| row.root_path.display().to_string());
            if !q.is_empty()
                && !name.to_ascii_lowercase().contains(&q)
                && !row.root_path.to_string_lossy().to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            let pm_backed = detect_store_backed_project(&row.root_path, row.package_manager.as_deref());
            let mut acc = SpaceAccumulator::new();
            if nm.is_dir() {
                metrics::measure_tree_into(&nm, &mut acc);
            }
            let totals = acc.totals();
            let file_count = acc.file_count();
            let (status, skip_reason, reclaim) = if row.is_excluded {
                ("skipped".to_string(), Some("project excluded".to_string()), 0u64)
            } else if !nm.is_dir() {
                ("skipped".to_string(), Some("no node_modules directory".to_string()), 0u64)
            } else if let Some(info) = pm_backed {
                ("store-backed".to_string(), Some(info.reason), 0u64)
            } else if row.has_patches {
                ("skipped".to_string(), Some("contains patches/ — protected".to_string()), 0u64)
            } else {
                ("ready".to_string(), None, totals.allocated_bytes)
            };

            if let Some(ref r) = skip_reason {
                *skip_counts.entry(r.clone()).or_insert(0) += 1;
            } else {
                total_reclaimable = total_reclaimable.saturating_add(reclaim);
                total_files = total_files.saturating_add(file_count);
            }

            built.push(GuiDedupeRowDto {
                project_root: row.root_path.display().to_string(),
                project_name: name,
                package_manager: row.package_manager.clone(),
                files_candidate: file_count,
                reclaimable_allocated_bytes: reclaim,
                status,
                skip_reason,
                requires_yes_confirmation: true,
                apply_run_number: 1,
                strategy: "hardlink (probed)".to_string(),
            });
        }

        let total_rows = built.len();
        let page: Vec<GuiDedupeRowDto> = built.into_iter().skip(offset).take(clamped_limit).collect();
        let skip_groups: Vec<GuiSkipGroupDto> = skip_counts
            .into_iter()
            .map(|(reason, count)| GuiSkipGroupDto { reason, count })
            .collect();

        Ok(GuiDedupePreviewDto {
            total_rows,
            offset,
            limit: clamped_limit,
            rows: page,
            skip_groups,
            total_reclaimable_allocated_bytes: total_reclaimable,
            total_candidate_files: total_files,
            last_undo_token: None,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_prune_page(
    search: Option<String>,
    offset: usize,
    limit: usize,
) -> Result<GuiPrunePageDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let clamped_limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let q = search.unwrap_or_default().trim().to_ascii_lowercase();
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let loaded = Config::load_from_path(&paths.config_file);
        let (rows, _, _, _) = load_projects_via_cli(&paths);
        let now = unix_now_secs();

        let all_prune: Vec<GuiPruneRowDto> = rows.iter().map(|r| compute_prune_row(r, now)).collect();
        let outcomes = tally_outcomes(&all_prune);
        let filtered: Vec<GuiPruneRowDto> = all_prune
            .into_iter()
            .filter(|r| {
                q.is_empty()
                    || r.project_name.to_ascii_lowercase().contains(&q)
                    || r.project_root.to_ascii_lowercase().contains(&q)
                    || r.status_badge.to_ascii_lowercase().contains(&q)
            })
            .collect();
        let total_rows = filtered.len();
        let page = filtered.into_iter().skip(offset).take(clamped_limit).collect();

        Ok(GuiPrunePageDto {
            total_rows,
            offset,
            limit: clamped_limit,
            rows: page,
            outcomes,
            auto_prune_enabled: loaded.config.prune.enable_auto,
            last_undo_token: None,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_caches() -> Result<CacheSweepReportDto, String> {
    tauri::async_runtime::spawn_blocking(|| {
        sweep_caches(None, false, &|_| false).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_github_report() -> Result<GuiGitHubReportDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let loaded = Config::load_from_path(&paths.config_file);
        let store_root = loaded.config.resolve_store_root(&paths);
        let excluded_roots = vec![paths.data_dir.clone(), paths.config_dir.clone(), store_root];
        let (rows, _, _, _) = load_projects_via_cli(&paths);

        let mut account_map: BTreeMap<(String, String), Vec<ai_cleaner_core::repos::RepoEntry>> =
            BTreeMap::new();
        let mut tracked_git_roots = Vec::new();
        let mut untracked_candidates = Vec::new();

        for row in &rows {
            if row.is_git {
                tracked_git_roots.push(row.root_path.clone());
                if let Some(repo) =
                    inspect_git_repo(&row.root_path, row.is_worktree, row.package_manager.clone())
                {
                    let (host, owner) = repo
                        .remotes
                        .first()
                        .map(|r| {
                            (
                                r.host.clone().unwrap_or_else(|| "local".to_string()),
                                r.owner.clone().unwrap_or_else(|| "no-remote".to_string()),
                            )
                        })
                        .unwrap_or_else(|| ("local".to_string(), "no-remote".to_string()));
                    account_map.entry((host, owner)).or_default().push(repo);
                }
            } else {
                untracked_candidates.push(row.root_path.clone());
            }
        }

        let mut total_repos = 0usize;
        let accounts: Vec<GuiGithubAccountGroupDto> = account_map
            .into_iter()
            .map(|((host, owner), repos)| {
                total_repos += repos.len();
                GuiGithubAccountGroupDto {
                    account_label: owner,
                    host,
                    repos,
                }
            })
            .collect();

        let untracked =
            score_untracked_batch(&untracked_candidates, &excluded_roots, &tracked_git_roots);
        let total_untracked = untracked.len();

        Ok(GuiGitHubReportDto {
            accounts,
            untracked,
            total_repos,
            total_untracked,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn preview_track_push(
    dir: String,
    account: String,
    repo_name: String,
    visibility: String,
    branch: String,
) -> Result<GuiTrackPushPreviewDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let valid_dir = verify_indexed_project_path(&paths, &dir)?;
        let valid_account = validate_non_empty_no_nul(&account, "account", 100)?;
        let valid_repo = validate_non_empty_no_nul(&repo_name, "repo_name", 100)?;
        let valid_branch = validate_non_empty_no_nul(&branch, "branch", 120)?;
        let vis = match visibility.trim().to_ascii_lowercase().as_str() {
            "private" => RepoVisibility::Private,
            "public" => RepoVisibility::Public,
            _ => return Err("visibility must be 'private' or 'public'".to_string()),
        };
        let p = prepare_track_push_preview(
            Path::new(&valid_dir),
            &valid_account,
            &valid_repo,
            vis,
            &valid_branch,
        )
        .map_err(|e| e.to_string())?;

        let mut critical = 0usize;
        let mut high = 0usize;
        let mut low = 0usize;
        let mut summaries = Vec::new();
        for f in &p.secret_report.findings {
            let sev = format!("{:?}", f.severity);
            match sev.as_str() {
                "Critical" => critical += 1,
                "High" => high += 1,
                _ => low += 1,
            }
            summaries.push(format!("[{sev}] {} — {}:{}", f.rule_id, f.path, f.line));
        }

        Ok(GuiTrackPushPreviewDto {
            dir: p.dir.display().to_string(),
            account: p.account,
            repo_name: p.repo_name,
            visibility: p.visibility.to_string(),
            branch: p.branch,
            is_existing_git: p.is_existing_git,
            existing_remote: p.existing_remote,
            nested_inside_repo: p.nested_inside_repo.map(|x| x.display().to_string()),
            tracked_by_different_account: p.tracked_by_different_account,
            files_preview: p.files_preview,
            diffstat: p.diffstat,
            secret_findings_count: p.secret_report.findings.len(),
            critical_count: critical,
            high_count: high,
            low_count: low,
            finding_summaries: summaries,
            confirmation_prompt: p.confirmation_prompt,
            blockers: p.blockers,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_ports() -> Result<PortsReportDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let (rows, _, _, _) = load_projects_via_cli(&paths);
        let roots: Vec<PathBuf> = rows.into_iter().map(|r| r.root_path).collect();
        Ok(inspect_ports(&roots))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn get_settings() -> Result<GuiSettingsDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let loaded = Config::load_from_path(&paths.config_file);
        let store_root = loaded.config.resolve_store_root(&paths);
        let (store_allocated_bytes, _) = measure_store_allocated(&store_root);

        let profile = resolve_user_shell_profile();
        let (env_setup_applied, env_diff_preview, env_target_path) = if let Some(prof) = profile {
            let kvs = managed_cache_env_vars(&store_root);
            match plan_shell_profile_edit(&prof, &kvs, cfg!(target_os = "windows")) {
                Ok(plan) => (
                    plan.already_applied,
                    plan.diff_preview,
                    Some(plan.target_path.display().to_string()),
                ),
                Err(e) => (false, format!("unable to inspect profile: {e}"), Some(prof.display().to_string())),
            }
        } else {
            (false, String::new(), None)
        };

        Ok(GuiSettingsDto {
            config_path: paths.config_file.display().to_string(),
            data_dir: paths.data_dir.display().to_string(),
            store_root: store_root.display().to_string(),
            store_size_cap_gb: loaded.config.store.size_cap_gb,
            store_allocated_bytes,
            gc_after_days: loaded.config.store.gc_after_days,
            quiet_start: loaded.config.prune.quiet_hours.start,
            quiet_end: loaded.config.prune.quiet_hours.end,
            auto_prune_enabled: loaded.config.prune.enable_auto,
            notify_after_days: loaded.config.prune.notify_after_days,
            prune_after_days: loaded.config.prune.prune_after_days,
            env_setup_applied,
            env_diff_preview,
            env_target_path,
            warning: loaded.warning,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

// ============================================================================
// Mutating Commands (STRICTLY routed to ai-cleaner-daemon over loopback IPC)
// ============================================================================

#[tauri::command]
async fn start_scan(app: AppHandle, path: Option<String>) -> Result<GuiActionResultDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let scan_path = match path {
            Some(p) if !p.trim().is_empty() => {
                let clean = validate_non_empty_no_nul(&p, "scan path", 4096)?;
                let pb = PathBuf::from(&clean);
                if !pb.is_dir() {
                    return Err("scan path must be an existing directory".to_string());
                }
                Some(clean)
            }
            _ => std::env::current_dir().ok().map(|p| p.display().to_string()),
        };
        let stop = Arc::new(AtomicBool::new(false));
        spawn_progress_poller(app, paths.clone(), Arc::clone(&stop));
        let res = ensure_daemon_and_send(
            &paths,
            &IpcRequest::StartJob {
                kind: "scan".to_string(),
                path: scan_path,
            },
        )
        .and_then(action_from_ipc);
        thread::sleep(Duration::from_millis(300));
        stop.store(true, Ordering::Relaxed);
        res
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn apply_dedupe(
    app: AppHandle,
    project_root: String,
    confirmed_yes: bool,
) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before applying dedupe".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let verified = verify_indexed_project_path(&paths, &project_root)?;
        let stop = Arc::new(AtomicBool::new(false));
        spawn_progress_poller(app, paths.clone(), Arc::clone(&stop));
        let res = ensure_daemon_and_send(
            &paths,
            &IpcRequest::ApplyDedupe {
                project_root: verified,
                confirmed_yes: true,
            },
        )
        .and_then(action_from_ipc);
        stop.store(true, Ordering::Relaxed);
        res
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn apply_prune(
    app: AppHandle,
    project_root: String,
    confirmed_yes: bool,
) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before pruning".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let verified = verify_indexed_project_path(&paths, &project_root)?;
        let stop = Arc::new(AtomicBool::new(false));
        spawn_progress_poller(app, paths.clone(), Arc::clone(&stop));
        let res = ensure_daemon_and_send(
            &paths,
            &IpcRequest::ApplyPrune {
                project_root: verified,
                confirmed_yes: true,
            },
        )
        .and_then(action_from_ipc);
        stop.store(true, Ordering::Relaxed);
        res
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wake_project(project_root: String) -> Result<GuiActionResultDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        let verified = verify_indexed_project_path(&paths, &project_root)?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::WakeProject {
                project_root: verified,
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn undo_batch(batch_id: Option<String>) -> Result<GuiActionResultDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let clean = match batch_id {
            Some(b) if !b.trim().is_empty() => Some(validate_non_empty_no_nul(&b, "batch_id", 128)?),
            _ => None,
        };
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(&paths, &IpcRequest::UndoBatch { batch_id: clean })
            .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sweep_cache_categories(
    categories: Vec<String>,
    confirmed_yes: bool,
) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before sweeping caches".to_string());
    }
    if categories.is_empty() {
        return Err("select at least one cache category".to_string());
    }
    for cat in &categories {
        if !ALLOWED_CACHE_CATEGORIES.contains(&cat.as_str()) {
            return Err(format!("invalid cache category: {cat}"));
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::SweepCaches {
                categories,
                confirmed_yes: true,
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn apply_env_setup(confirmed_yes: bool) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before editing shell profile".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::ApplyEnvSetup {
                include_agents: false,
                confirmed_yes: true,
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn revert_env_setup(confirmed_yes: bool) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before reverting shell profile".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(&paths, &IpcRequest::RevertEnvSetup { confirmed_yes: true })
            .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn save_settings(
    store_size_cap_gb: u64,
    quiet_start: String,
    quiet_end: String,
    auto_prune_enabled: bool,
) -> Result<GuiActionResultDto, String> {
    if store_size_cap_gb == 0 || store_size_cap_gb > 100_000 {
        return Err("store size cap must be between 1 and 100000 GiB".to_string());
    }
    let qs = validate_hhmm(&quiet_start, "quiet_start")?;
    let qe = validate_hhmm(&quiet_end, "quiet_end")?;
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::UpdateConfig {
                update: ConfigUpdateDto {
                    store_size_cap_gb,
                    quiet_start: qs,
                    quiet_end: qe,
                    auto_prune_enabled,
                },
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn stop_port_process(
    port: u16,
    expected_pid: u32,
    expected_start_time: Option<u64>,
    expected_cmdline: String,
    confirmed_yes: bool,
) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before stopping a process".to_string());
    }
    if port == 0 || expected_pid <= 4 {
        return Err("invalid port or protected system PID".to_string());
    }
    let cmdline = if expected_cmdline.len() > 4096 || expected_cmdline.contains('\0') {
        return Err("invalid process cmdline snapshot".to_string());
    } else {
        expected_cmdline
    };
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::KillPort {
                port,
                expected_pid,
                expected_start_time,
                expected_cmdline: cmdline,
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn uninstall_purge(
    purge_store: bool,
    confirmed_yes: bool,
) -> Result<GuiActionResultDto, String> {
    if !confirmed_yes {
        return Err("explicit confirmation required before uninstall/purge".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths = AppPaths::resolve().map_err(|e| e.to_string())?;
        ensure_daemon_and_send(
            &paths,
            &IpcRequest::UninstallPurge {
                purge_store,
                confirmed_yes: true,
            },
        )
        .and_then(action_from_ipc)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_overview,
            get_dedupe_preview,
            get_prune_page,
            get_caches,
            get_github_report,
            preview_track_push,
            get_ports,
            get_settings,
            start_scan,
            apply_dedupe,
            apply_prune,
            wake_project,
            undo_batch,
            sweep_cache_categories,
            apply_env_setup,
            revert_env_setup,
            save_settings,
            stop_port_process,
            uninstall_purge,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AI-Cleaner desktop application");
}
