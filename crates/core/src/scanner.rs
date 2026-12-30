//! Phase 0 read-only two-pass project scanner and incremental change tracker.
//!
//! Safety Constitution S1/S9:
//! - Pure safe Rust (`#![forbid(unsafe_code)]`).
//! - Never creates, modifies, moves, or deletes any file in any scanned path.
//! - Uses `long_path::to_extended_path` for all OS calls on Windows and strips
//!   `\\?\` for user-facing display and database storage.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use file_id::FileId;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::config::{AppPaths, Config};
use crate::error::{CleanerError, Result};
use crate::exclusions::{
    active_excluded_paths, build_default_exclusion_rules, is_excluded_entry_name,
    is_whole_drive_root, preview_drive_scan_exclusions, ScanExclusionRule,
};
use crate::fs_identity::{
    self, is_cloud_placeholder, is_path_in_canonical_exclusions, is_reparse_or_symlink,
    precompute_canonical_exclusions, FilesystemInfo,
};
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path, validate_windows_path};
use crate::metrics::{InodeKey, SpaceAccumulator};
use crate::sys::{self, IncrementalCursor, JournalQueryOutcome};

/// Default depth bound for Pass A manifest discovery when caller does not override it.
pub const DEFAULT_DISCOVERY_MAX_DEPTH: usize = 16;

/// Directories skipped during Pass A discovery (never descended into when finding roots).
const PASS_A_SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "target",
    "__pycache__",
    ".git",
    ".next",
    ".turbo",
    ".nuxt",
    ".svelte-kit",
    "PackageCache",
];

/// Scan execution mode requested by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Full,
    Incremental,
}

/// Real-time progress snapshot emitted during Pass B measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub projects_done: usize,
    pub projects_total: usize,
    pub files_processed: u64,
    pub apparent_bytes: u64,
    pub files_per_sec: f64,
    pub eta_seconds: Option<f64>,
}

/// Structured partial-failure or degradation warning recorded during a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIssue {
    pub path: PathBuf,
    pub kind: ScanIssueKind,
    pub message: String,
}

/// Classification of non-fatal per-path issues encountered during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanIssueKind {
    PermissionDenied,
    Vanished,
    PathTooLong,
    InvalidPathName,
    SymlinkEscape,
    SymlinkCycle,
    IoError,
}

/// Ghost `.venv` diagnostic recorded for a project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostVenvInfo {
    pub venv_path: PathBuf,
    pub reasons: Vec<String>,
}

/// Measured metadata and three-metric byte accounting for one discovered project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRecord {
    pub root_path: PathBuf,
    pub device_hex: String,
    pub ecosystem: String,
    pub package_manager: Option<String>,
    pub lockfile_kind: Option<String>,
    pub is_git: bool,
    pub is_worktree: bool,
    pub git_remote_host: Option<String>,
    pub git_remote_owner: Option<String>,
    pub git_remote_repo: Option<String>,
    pub has_patches: bool,
    pub is_excluded: bool,
    pub is_cloud_synced: bool,
    pub nested_projects: usize,
    pub ghost_venvs: Vec<GhostVenvInfo>,
    pub last_modified: u64,
    pub last_scanned: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_inode_bytes: u64,
    pub file_count: u64,
    pub symlinks_seen: u64,
    pub symlinks_escaped: u64,
}

/// Complete output of a Phase 0 read-only scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_root: PathBuf,
    pub requested_mode: ScanMode,
    pub effective_mode: ScanMode,
    pub fallback_reason: Option<String>,
    pub started_at: u64,
    pub finished_at: u64,
    pub duration_ms: u64,
    pub files_per_sec: f64,
    pub filesystems: Vec<FilesystemInfo>,
    pub projects: Vec<ProjectRecord>,
    pub total_apparent_bytes: u64,
    pub total_allocated_bytes: u64,
    pub total_unique_inode_bytes: u64,
    pub total_files_seen: u64,
    pub skipped_permission_denied: u64,
    pub skipped_vanished: u64,
    pub skipped_too_long: u64,
    pub skipped_invalid_name: u64,
    pub skipped_cycles: u64,
    pub skipped_cloud_placeholders: u64,
    pub excluded_paths_applied: usize,
    pub is_whole_drive_scan: bool,
    pub symlinks_seen: u64,
    pub symlinks_escaped: u64,
    pub issues: Vec<ScanIssue>,
    pub warnings: Vec<String>,
    pub next_cursor: Option<IncrementalCursor>,
    pub cancelled: bool,
}

/// Resumable checkpoint state for multi-drive or single-drive deep scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCheckpoint {
    pub scan_id: String,
    pub requested_roots: Vec<PathBuf>,
    pub completed_roots: Vec<PathBuf>,
    pub remaining_roots: Vec<PathBuf>,
    pub started_at: u64,
    pub updated_at: u64,
}

/// Aggregated report for a multi-drive / multi-root scan session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRootScanReport {
    pub checkpoint: ScanCheckpoint,
    pub reports: Vec<ScanReport>,
    pub total_projects: usize,
    pub total_apparent_bytes: u64,
    pub total_allocated_bytes: u64,
    pub total_unique_inode_bytes: u64,
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// `true` when at least one path could not be fully read (triggers exit code 3).
    pub fn has_partial_failures(&self) -> bool {
        !self.issues.is_empty()
            || self.skipped_permission_denied > 0
            || self.skipped_vanished > 0
            || self.skipped_too_long > 0
            || self.skipped_invalid_name > 0
    }
}

/// Parameters controlling a Phase 0 scan.
pub struct ScanRequest<'a> {
    pub scan_root: PathBuf,
    pub mode: ScanMode,
    pub max_depth: usize,
    pub config: &'a Config,
    pub excluded_roots: Vec<PathBuf>,
    pub previous_cursor: Option<IncrementalCursor>,
    pub known_project_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct DiscoveredRoot {
    path: PathBuf,
    ecosystem: String,
    package_manager: Option<String>,
    lockfile_kind: Option<String>,
    is_git: bool,
    is_worktree: bool,
    has_own_dot_git: bool,
    is_workspace_root: bool,
    git_remote_host: Option<String>,
    git_remote_owner: Option<String>,
    git_remote_repo: Option<String>,
    has_patches: bool,
    nested_projects: usize,
}

/// Execute a read-only Phase 0 scan over `req.scan_root`, invoking `on_progress`
/// with live throughput and ETA metrics.
pub fn run_scan<F>(
    req: &ScanRequest<'_>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<ScanReport>
where
    F: FnMut(&ScanProgress),
{
    let started_at = unix_now_secs();
    let timer = Instant::now();

    let ext_root = to_extended_path(&req.scan_root);
    if !ext_root.exists() {
        return Err(CleanerError::io(
            &req.scan_root,
            std::io::Error::new(ErrorKind::NotFound, "scan root does not exist"),
        ));
    }

    let canon_root = fs::canonicalize(&ext_root)
        .map(|p| strip_extended_prefix(&p))
        .unwrap_or_else(|_| strip_extended_prefix(&req.scan_root));

    let app_paths = AppPaths::resolve().ok();
    let rules = build_default_exclusion_rules(req.config, app_paths.as_ref());
    let preflight = preview_drive_scan_exclusions(&canon_root, &rules);

    let mut excluded = req.excluded_roots.clone();
    excluded.extend(req.config.scan.skip_paths.iter().cloned());
    excluded.extend(active_excluded_paths(&rules));

    let mut warnings = Vec::new();
    if let Some(ref w) = preflight.warning {
        warnings.push(w.clone());
    }
    let mut issues = Vec::new();
    let mut skipped_permission_denied = 0u64;
    let mut skipped_vanished = 0u64;
    let mut skipped_too_long = 0u64;
    let mut skipped_invalid_name = 0u64;
    let mut skipped_cycles = 0u64;
    let mut skipped_cloud_placeholders = 0u64;

    // Decide full vs incremental execution honestly.
    let mut effective_mode = req.mode;
    let mut fallback_reason = None;
    let mut dirty_roots: Option<Vec<PathBuf>> = None;
    let mut next_cursor: Option<IncrementalCursor> = None;

    if req.mode == ScanMode::Incremental {
        if req.known_project_roots.is_empty() {
            effective_mode = ScanMode::Full;
            let msg = "no previously indexed project roots for this directory; running full walk";
            fallback_reason = Some(msg.to_string());
            warnings.push(msg.to_string());
        } else {
            match sys::read_incremental_journal(&canon_root, req.previous_cursor.as_ref()) {
                JournalQueryOutcome::Changes {
                    changed_paths,
                    next_cursor: nc,
                    overflowed,
                } => {
                    next_cursor = Some(nc);
                    if overflowed {
                        effective_mode = ScanMode::Full;
                        let msg = "incremental journal overflowed; falling back to full walk";
                        fallback_reason = Some(msg.to_string());
                        warnings.push(msg.to_string());
                    } else {
                        let affected: Vec<PathBuf> = req
                            .known_project_roots
                            .iter()
                            .filter(|root| changed_paths.iter().any(|p| p.starts_with(root)))
                            .cloned()
                            .collect();
                        dirty_roots = Some(affected);
                    }
                }
                JournalQueryOutcome::Unavailable { reason } => {
                    effective_mode = ScanMode::Full;
                    fallback_reason = Some(reason.clone());
                    warnings.push(reason);
                }
            }
        }
    }

    // Pass A: discover project roots (or reuse incremental subset).
    let discovered = if let Some(subset) = dirty_roots {
        let mut out = Vec::new();
        for p in subset {
            if let Some(root) = classify_project_dir(&p, &canon_root) {
                out.push(root);
            }
        }
        out
    } else {
        discover_roots_pass_a(
            &canon_root,
            req.max_depth,
            req.config.scan.max_threads,
            &excluded,
            &rules,
            cancel,
            &timer,
            &mut on_progress,
            &mut issues,
            &mut skipped_permission_denied,
            &mut skipped_vanished,
            &mut skipped_too_long,
            &mut skipped_invalid_name,
        )
    };

    if next_cursor.is_none() {
        next_cursor = sys::snapshot_baseline_cursor(&canon_root);
    }

    // Pass B: measure every discovered project root without following symlinks.
    // `global_space` tracks distinct `(fs_id, inode)` across ALL projects so
    // `total_unique_inode_bytes` never double-counts cross-project hard links.
    let mut projects = Vec::with_capacity(discovered.len());
    let mut fs_map: BTreeMap<String, FilesystemInfo> = BTreeMap::new();
    let mut global_space = SpaceAccumulator::new();
    let mut total_files_seen = 0u64;
    let mut total_symlinks_seen = 0u64;
    let mut total_symlinks_escaped = 0u64;
    let mut cancelled = cancel.load(Ordering::Relaxed);

    let total_projects = discovered.len();
    for (idx, root) in discovered.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        let fs_info = match fs_identity::inspect_path(&root.path) {
            Ok(info) => {
                fs_map.insert(info.device_hex.clone(), info.clone());
                Some(info)
            }
            Err(err) => {
                warnings.push(format!(
                    "filesystem probe note for {}: {err}",
                    root.path.display()
                ));
                None
            }
        };

        let measured = measure_project_pass_b(
            &root,
            &canon_root,
            fs_info.as_ref(),
            &mut global_space,
            cancel,
            &mut issues,
            &mut skipped_permission_denied,
            &mut skipped_vanished,
            &mut skipped_too_long,
            &mut skipped_invalid_name,
            &mut skipped_cycles,
            &mut skipped_cloud_placeholders,
        );

        total_files_seen = total_files_seen.saturating_add(measured.file_count);
        total_symlinks_seen = total_symlinks_seen.saturating_add(measured.symlinks_seen);
        total_symlinks_escaped = total_symlinks_escaped.saturating_add(measured.symlinks_escaped);

        projects.push(measured);

        let totals = global_space.totals();
        let elapsed_secs = timer.elapsed().as_secs_f64().max(0.000_001);
        let files_per_sec = total_files_seen as f64 / elapsed_secs;
        let done = idx + 1;
        let eta_seconds = if done > 0 && done < total_projects {
            let secs_per_proj = elapsed_secs / (done as f64);
            Some(secs_per_proj * ((total_projects - done) as f64))
        } else {
            Some(0.0)
        };

        on_progress(&ScanProgress {
            phase: "measure".to_string(),
            projects_done: done,
            projects_total: total_projects,
            files_processed: total_files_seen,
            apparent_bytes: totals.apparent_bytes,
            files_per_sec,
            eta_seconds,
        });
    }

    let totals = global_space.totals();
    let total_apparent_bytes = totals.apparent_bytes;
    let total_allocated_bytes = totals.allocated_bytes;
    let total_unique_inode_bytes = totals.unique_inode_bytes;

    let duration_ms = timer.elapsed().as_millis() as u64;
    let elapsed_secs = timer.elapsed().as_secs_f64().max(0.000_001);
    let files_per_sec = total_files_seen as f64 / elapsed_secs;

    let is_whole_drive_scan = is_whole_drive_root(&canon_root);

    Ok(ScanReport {
        scan_root: canon_root,
        requested_mode: req.mode,
        effective_mode,
        fallback_reason,
        started_at,
        finished_at: unix_now_secs(),
        duration_ms,
        files_per_sec,
        filesystems: fs_map.into_values().collect(),
        projects,
        total_apparent_bytes,
        total_allocated_bytes,
        total_unique_inode_bytes,
        total_files_seen,
        skipped_permission_denied,
        skipped_vanished,
        skipped_too_long,
        skipped_invalid_name,
        skipped_cycles,
        skipped_cloud_placeholders,
        excluded_paths_applied: preflight.excluded_path_count,
        is_whole_drive_scan,
        symlinks_seen: total_symlinks_seen,
        symlinks_escaped: total_symlinks_escaped,
        issues,
        warnings,
        next_cursor,
        cancelled,
    })
}

/// Run an interruptible, resumable scan across one or more drives/roots.
///
/// If `resume_checkpoint` is provided, already-completed roots are skipped and
/// only `remaining_roots` are scanned.
#[allow(clippy::too_many_arguments)]
pub fn run_multi_root_scan<F>(
    roots: &[PathBuf],
    mode: ScanMode,
    max_depth: usize,
    config: &Config,
    excluded_roots: &[PathBuf],
    resume_checkpoint: Option<ScanCheckpoint>,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<MultiRootScanReport>
where
    F: FnMut(&Path, &ScanProgress),
{
    let mut checkpoint = match resume_checkpoint {
        Some(cp) => cp,
        None => ScanCheckpoint {
            scan_id: uuid::Uuid::new_v4().to_string(),
            requested_roots: roots.to_vec(),
            completed_roots: Vec::new(),
            remaining_roots: roots.to_vec(),
            started_at: unix_now_secs(),
            updated_at: unix_now_secs(),
        },
    };

    let mut reports = Vec::new();
    let mut warnings = Vec::new();
    let mut cancelled = false;

    let pending = checkpoint.remaining_roots.clone();
    for root in pending {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let req = ScanRequest {
            scan_root: root.clone(),
            mode,
            max_depth,
            config,
            excluded_roots: excluded_roots.to_vec(),
            previous_cursor: None,
            known_project_roots: Vec::new(),
        };
        let report = run_scan(&req, cancel, |prog| on_progress(&root, prog))?;
        let was_cancelled = report.cancelled;
        warnings.extend(report.warnings.iter().cloned());
        reports.push(report);
        checkpoint.updated_at = unix_now_secs();
        if was_cancelled {
            cancelled = true;
            break;
        }
        checkpoint.completed_roots.push(root.clone());
        checkpoint.remaining_roots.retain(|r| r != &root);
    }

    let total_projects = reports.iter().map(|r| r.projects.len()).sum();
    let total_apparent_bytes = reports.iter().map(|r| r.total_apparent_bytes).sum();
    let total_allocated_bytes = reports.iter().map(|r| r.total_allocated_bytes).sum();
    let total_unique_inode_bytes = reports.iter().map(|r| r.total_unique_inode_bytes).sum();

    Ok(MultiRootScanReport {
        checkpoint,
        reports,
        total_projects,
        total_apparent_bytes,
        total_allocated_bytes,
        total_unique_inode_bytes,
        cancelled,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn discover_roots_pass_a<F>(
    scan_root: &Path,
    max_depth: usize,
    max_threads: usize,
    excluded: &[PathBuf],
    rules: &[ScanExclusionRule],
    cancel: &AtomicBool,
    timer: &Instant,
    on_progress: &mut F,
    issues: &mut Vec<ScanIssue>,
    skipped_perm: &mut u64,
    skipped_vanished: &mut u64,
    skipped_long: &mut u64,
    skipped_invalid: &mut u64,
) -> Vec<DiscoveredRoot>
where
    F: FnMut(&ScanProgress),
{
    let ext_scan_root = to_extended_path(scan_root);
    // Canonicalize excluded roots ONCE before walking (eliminates 15-20 OS syscalls per dir).
    let canon_excluded = precompute_canonical_exclusions(excluded);
    let excluded_owned = canon_excluded.clone();
    let rules_owned = rules.to_vec();

    // Emit initial discover heartbeat immediately so the UI shows activity right away.
    on_progress(&ScanProgress {
        phase: "discover".to_string(),
        projects_done: 0,
        projects_total: 0,
        files_processed: 0,
        apparent_bytes: 0,
        files_per_sec: 0.0,
        eta_seconds: None,
    });

    let parallelism = if max_threads == 0 {
        jwalk::Parallelism::RayonDefaultPool {
            busy_timeout: std::time::Duration::from_secs(1),
        }
    } else {
        jwalk::Parallelism::RayonNewPool(max_threads)
    };

    let walker = jwalk::WalkDir::new(&ext_scan_root)
        .max_depth(max_depth)
        .follow_links(false)
        .skip_hidden(false)
        .parallelism(parallelism)
        .process_read_dir(move |_depth, parent_path, _read_dir_state, children| {
            let parent_is_unity = parent_path.join("ProjectSettings").is_dir();
            children.retain(|res| match res {
                Ok(entry) => {
                    if !entry.file_type().is_dir() || entry.file_type().is_symlink() {
                        return false;
                    }
                    let name = entry.file_name().to_string_lossy();
                    if parent_is_unity && name.eq_ignore_ascii_case("Library") {
                        return false;
                    }
                    if PASS_A_SKIP_DIRS
                        .iter()
                        .any(|skip| name.eq_ignore_ascii_case(skip))
                    {
                        return false;
                    }
                    if is_excluded_entry_name(&name, &rules_owned) {
                        return false;
                    }
                    let clean_path = strip_extended_prefix(&entry.path());
                    if is_path_in_canonical_exclusions(&clean_path, &excluded_owned) {
                        return false;
                    }
                    // Never descend into Windows NTFS junctions / reparse points.
                    if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                        if is_reparse_or_symlink(&meta) {
                            return false;
                        }
                    }
                    true
                }
                Err(_) => true,
            });
        });

    let mut raw_roots: Vec<DiscoveredRoot> = Vec::new();
    let mut visited_dirs: HashSet<(String, u64)> = HashSet::new();
    let mut dirs_seen: u64 = 0;
    let mut last_emit = Instant::now();

    for item in walker {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match item {
            Ok(e) => e,
            Err(err) => {
                record_jwalk_error(&err, issues, skipped_perm, skipped_vanished, skipped_long);
                continue;
            }
        };

        dirs_seen += 1;
        if last_emit.elapsed().as_millis() >= 200 || dirs_seen.is_multiple_of(500) {
            let elapsed_secs = timer.elapsed().as_secs_f64().max(0.000_001);
            on_progress(&ScanProgress {
                phase: "discover".to_string(),
                projects_done: raw_roots.len(),
                projects_total: 0,
                files_processed: dirs_seen,
                apparent_bytes: 0,
                files_per_sec: dirs_seen as f64 / elapsed_secs,
                eta_seconds: None,
            });
            last_emit = Instant::now();
        }

        let clean_path = strip_extended_prefix(&entry.path());
        if let Err(issue) = validate_windows_path(&clean_path) {
            *skipped_invalid += 1;
            issues.push(ScanIssue {
                path: clean_path,
                kind: ScanIssueKind::InvalidPathName,
                message: issue.to_string(),
            });
            continue;
        }

        // Fast zero-syscall check (already filtered in process_read_dir, kept for root itself).
        if is_path_in_canonical_exclusions(&clean_path, &canon_excluded) {
            continue;
        }

        // Cycle protection during Pass A.
        if let Ok(fid) = file_id::get_file_id(entry.path()) {
            let key = file_id_to_key(&fid);
            if !visited_dirs.insert(key) {
                continue;
            }
        }

        if let Some(root) = classify_project_dir(&clean_path, scan_root) {
            raw_roots.push(root);
        }
    }

    collapse_nested_roots(raw_roots)
}

/// Collapse nested manifest directories contained inside an enclosing Git repo
/// root OR non-Git workspace root (`Cargo.toml` `[workspace]`, `package.json`
/// `"workspaces"`, `pnpm-workspace.yaml`) so monorepo subpackages are counted
/// under the parent rather than reported as separate projects.
/// Never collapses a child directory that has its own `.git` repository.
fn collapse_nested_roots(mut roots: Vec<DiscoveredRoot>) -> Vec<DiscoveredRoot> {
    roots.sort_by_key(|r| r.path.components().count());

    let mut parent_roots: Vec<usize> = Vec::new();
    let mut keep = vec![true; roots.len()];

    for i in 0..roots.len() {
        let mut enclosed_by_parent = None;
        for &parent_idx in &parent_roots {
            if roots[i].path != roots[parent_idx].path
                && roots[i].path.starts_with(&roots[parent_idx].path)
            {
                // Keep nested Git repositories/worktrees with their own `.git` entry;
                // collapse monorepo/workspace subpackages into the enclosing root.
                if !roots[i].has_own_dot_git {
                    enclosed_by_parent = Some(parent_idx);
                    break;
                }
            }
        }
        if let Some(parent_idx) = enclosed_by_parent {
            keep[i] = false;
            roots[parent_idx].nested_projects += 1;
        } else if roots[i].is_git || roots[i].is_workspace_root {
            parent_roots.push(i);
        }
    }

    roots
        .into_iter()
        .enumerate()
        .filter_map(|(idx, r)| if keep[idx] { Some(r) } else { None })
        .collect()
}

fn is_workspace_manifest_dir(ext_dir: &Path, names: &[String]) -> (bool, bool) {
    let has_file = |target: &str| names.iter().any(|n| n.eq_ignore_ascii_case(target));

    let cargo_ws = if has_file("Cargo.toml") {
        fs::read_to_string(ext_dir.join("Cargo.toml"))
            .ok()
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
            .and_then(|val| val.get("workspace").and_then(|w| w.as_table()).cloned())
            .is_some()
    } else {
        false
    };

    let npm_ws = if has_file("package.json") {
        fs::read_to_string(ext_dir.join("package.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .map(|val| match val.get("workspaces") {
                Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
                Some(serde_json::Value::Object(obj)) => obj
                    .get("packages")
                    .and_then(|p| p.as_array())
                    .map(|a| !a.is_empty())
                    .unwrap_or(!obj.is_empty()),
                _ => false,
            })
            .unwrap_or(false)
    } else {
        false
    };

    let pnpm_ws = if has_file("pnpm-workspace.yaml") {
        fs::read_to_string(ext_dir.join("pnpm-workspace.yaml"))
            .ok()
            .and_then(|raw| yaml_serde::from_str::<yaml_serde::Value>(&raw).ok())
            .and_then(|val| {
                val.as_mapping()
                    .and_then(|map| {
                        map.get(yaml_serde::Value::String("packages".to_string()))
                            .and_then(|p| p.as_sequence())
                    })
                    .cloned()
            })
            .is_some()
    } else {
        false
    };

    (cargo_ws || npm_ws || pnpm_ws, pnpm_ws)
}

fn classify_project_dir(dir: &Path, scan_root: &Path) -> Option<DiscoveredRoot> {
    let ext_dir = to_extended_path(dir);
    let entries = match fs::read_dir(&ext_dir) {
        Ok(rd) => rd,
        Err(_) => return None,
    };

    let mut names = Vec::new();
    for entry in entries.flatten() {
        names.push(entry.file_name().to_string_lossy().to_string());
    }

    let has_file = |target: &str| names.iter().any(|n| n.eq_ignore_ascii_case(target));
    let has_csproj = names
        .iter()
        .any(|n| n.to_ascii_lowercase().ends_with(".csproj"));
    let (is_workspace_root, is_pnpm_workspace) = is_workspace_manifest_dir(&ext_dir, &names);

    let mut ecosystem: Option<&str> = None;
    if has_file("package.json") || is_pnpm_workspace {
        ecosystem = Some("node");
    } else if has_file("Cargo.toml") {
        ecosystem = Some("rust");
    } else if has_file("pyproject.toml") || has_file("requirements.txt") {
        ecosystem = Some("python");
    } else if has_file("go.mod") {
        ecosystem = Some("go");
    } else if has_csproj {
        ecosystem = Some("dotnet");
    } else if has_file("composer.json") {
        ecosystem = Some("php");
    } else if has_file("Gemfile") {
        ecosystem = Some("ruby");
    } else if ext_dir
        .join("ProjectSettings")
        .join("ProjectVersion.txt")
        .is_file()
        && has_file("Assets")
    {
        ecosystem = Some("unity");
    }

    // Also surface standalone ghost/orphan python venvs inside a folder.
    let has_venv_dir = has_file(".venv") || has_file("venv");
    if ecosystem.is_none() && has_venv_dir {
        ecosystem = Some("python");
    }

    let ecosystem = ecosystem?.to_string();

    let (package_manager, lockfile_kind) = detect_package_manager(&names);
    let (is_git, is_worktree, has_own_dot_git, git_dir_resolved) =
        detect_git_status(dir, scan_root);
    let (git_remote_host, git_remote_owner, git_remote_repo) = git_dir_resolved
        .as_deref()
        .map(parse_git_remote_origin)
        .unwrap_or((None, None, None));

    let patches_dir = ext_dir.join("patches");
    let has_patches = patches_dir.is_dir()
        && fs::read_dir(&patches_dir)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false);

    Some(DiscoveredRoot {
        path: dir.to_path_buf(),
        ecosystem,
        package_manager,
        lockfile_kind,
        is_git,
        is_worktree,
        has_own_dot_git,
        is_workspace_root,
        git_remote_host,
        git_remote_owner,
        git_remote_repo,
        has_patches,
        nested_projects: 0,
    })
}

fn detect_package_manager(names: &[String]) -> (Option<String>, Option<String>) {
    const LOCKFILES: &[(&str, &str)] = &[
        ("pnpm-lock.yaml", "pnpm"),
        ("package-lock.json", "npm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
        ("uv.lock", "uv"),
        ("poetry.lock", "poetry"),
        ("Cargo.lock", "cargo"),
        ("composer.lock", "composer"),
        ("Gemfile.lock", "bundler"),
        ("go.sum", "go"),
    ];

    for &(lockfile, pm) in LOCKFILES {
        if names.iter().any(|n| n.eq_ignore_ascii_case(lockfile)) {
            return (Some(pm.to_string()), Some(lockfile.to_string()));
        }
    }
    (None, None)
}

/// Detect `.git` as BOTH a directory (normal repository) and a file (worktree/submodule),
/// plus walk ancestors up to `scan_root` so nested packages inside a Git repo are
/// never misclassified as untracked.
fn detect_git_status(dir: &Path, scan_root: &Path) -> (bool, bool, bool, Option<PathBuf>) {
    let ext_dir = to_extended_path(dir);
    let dot_git = ext_dir.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.is_dir() {
            return (true, false, true, Some(strip_extended_prefix(&dot_git)));
        }
        if meta.is_file() {
            let resolved = resolve_gitdir_file(&dot_git);
            return (true, true, true, resolved);
        }
    }

    // Check enclosing ancestors inside `scan_root`.
    for ancestor in dir.ancestors().skip(1) {
        if !ancestor.starts_with(scan_root) {
            break;
        }
        let anc_git = to_extended_path(ancestor).join(".git");
        if let Ok(meta) = fs::symlink_metadata(&anc_git) {
            if meta.is_dir() {
                return (true, false, false, Some(strip_extended_prefix(&anc_git)));
            }
            if meta.is_file() {
                return (true, true, false, resolve_gitdir_file(&anc_git));
            }
        }
    }

    (false, false, false, None)
}

fn resolve_gitdir_file(dot_git_file: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(dot_git_file).ok()?;
    let line = text
        .lines()
        .find(|l| l.trim_start().to_ascii_lowercase().starts_with("gitdir:"))?;
    let target = line.split_once(':')?.1.trim();
    let target_path = Path::new(target);
    let resolved = if target_path.is_absolute() {
        target_path.to_path_buf()
    } else {
        dot_git_file.parent()?.join(target_path)
    };
    Some(strip_extended_prefix(&resolved))
}

fn parse_git_remote_origin(git_dir: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let ext_git = to_extended_path(git_dir);
    let mut cfg_path = ext_git.join("config");
    if !cfg_path.is_file() {
        // Worktrees store shared config via `commondir`.
        if let Ok(commondir) = fs::read_to_string(ext_git.join("commondir")) {
            let rel = commondir.trim();
            let candidate = ext_git.join(rel).join("config");
            if candidate.is_file() {
                cfg_path = candidate;
            }
        }
    }
    let Ok(text) = fs::read_to_string(&cfg_path) else {
        return (None, None, None);
    };

    let mut in_origin = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line.eq_ignore_ascii_case(r#"[remote "origin"]"#);
            continue;
        }
        if in_origin && line.to_ascii_lowercase().starts_with("url") {
            if let Some((_, val)) = line.split_once('=') {
                return parse_remote_url(val.trim());
            }
        }
    }
    (None, None, None)
}

fn parse_remote_url(raw_url: &str) -> (Option<String>, Option<String>, Option<String>) {
    // Strip optional userinfo (`git@` or `https://token@`) — never retain credentials (S3).
    let cleaned = if let Some(rest) = raw_url
        .strip_prefix("https://")
        .or_else(|| raw_url.strip_prefix("http://"))
        .or_else(|| raw_url.strip_prefix("ssh://"))
    {
        let without_auth = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
        let mut parts = without_auth.splitn(2, '/');
        let host = parts.next().unwrap_or("").split(':').next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        return split_host_owner_repo(host, path);
    } else if let Some((left, path)) = raw_url.split_once(':') {
        let host = left.rsplit_once('@').map(|(_, h)| h).unwrap_or(left);
        return split_host_owner_repo(host, path);
    } else {
        raw_url
    };
    let _ = cleaned;
    (None, None, None)
}

fn split_host_owner_repo(
    host: &str,
    path: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = path.trim_matches('/').trim_end_matches(".git");
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if host.is_empty() || segs.len() < 2 {
        return (
            if host.is_empty() {
                None
            } else {
                Some(host.to_string())
            },
            None,
            None,
        );
    }
    let repo = segs[segs.len() - 1].to_string();
    let owner = segs[..segs.len() - 1].join("/");
    (Some(host.to_string()), Some(owner), Some(repo))
}

#[allow(clippy::too_many_arguments)]
fn measure_project_pass_b(
    root: &DiscoveredRoot,
    scan_root: &Path,
    fs_info: Option<&FilesystemInfo>,
    global_space: &mut SpaceAccumulator,
    cancel: &AtomicBool,
    issues: &mut Vec<ScanIssue>,
    skipped_perm: &mut u64,
    skipped_vanished: &mut u64,
    skipped_long: &mut u64,
    skipped_invalid: &mut u64,
    skipped_cycles: &mut u64,
    skipped_cloud_placeholders: &mut u64,
) -> ProjectRecord {
    let ext_root = to_extended_path(&root.path);
    let mut project_space = SpaceAccumulator::new();
    let mut file_count = 0u64;
    let mut symlinks_seen = 0u64;
    let mut symlinks_escaped = 0u64;
    let mut last_modified = 0u64;

    let mut seen_dir_inodes: HashSet<(String, u64)> = HashSet::new();

    let mut walker = WalkDir::new(&ext_root).follow_links(false).into_iter();
    while let Some(next) = walker.next() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match next {
            Ok(e) => e,
            Err(err) => {
                record_walkdir_error(&err, issues, skipped_perm, skipped_vanished, skipped_long);
                continue;
            }
        };

        let entry_ext_path = entry.path();
        let display_path = strip_extended_prefix(entry_ext_path);

        if let Err(v_err) = validate_windows_path(&display_path) {
            *skipped_invalid += 1;
            issues.push(ScanIssue {
                path: display_path,
                kind: ScanIssueKind::InvalidPathName,
                message: v_err.to_string(),
            });
            if entry.file_type().is_dir() {
                walker.skip_current_dir();
            }
            continue;
        }

        let meta = match fs::symlink_metadata(entry_ext_path) {
            Ok(m) => m,
            Err(err) => {
                classify_io_issue(
                    &display_path,
                    &err,
                    issues,
                    skipped_perm,
                    skipped_vanished,
                    skipped_long,
                );
                continue;
            }
        };

        // Symlink & reparse-point policy: never follow junctions or symlinks while sizing.
        if is_reparse_or_symlink(&meta) {
            symlinks_seen += 1;
            if meta.is_dir() {
                walker.skip_current_dir();
            }
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(entry_ext_path) {
                    let resolved = if target.is_absolute() {
                        strip_extended_prefix(&target)
                    } else {
                        display_path
                            .parent()
                            .map(|p| p.join(&target))
                            .unwrap_or(target)
                    };
                    if let Ok(canon_target) = fs::canonicalize(to_extended_path(&resolved)) {
                        let clean_target = strip_extended_prefix(&canon_target);
                        if !clean_target.starts_with(scan_root) {
                            symlinks_escaped += 1;
                            issues.push(ScanIssue {
                                path: display_path,
                                kind: ScanIssueKind::SymlinkEscape,
                                message: format!(
                                    "symlink target escapes scan root: {}",
                                    clean_target.display()
                                ),
                            });
                        }
                    }
                }
            }
            continue;
        }

        // Never open, read, or hydrate cloud placeholder files (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS).
        if is_cloud_placeholder(&meta) {
            *skipped_cloud_placeholders += 1;
            continue;
        }

        if let Ok(modified) = meta.modified() {
            if let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) {
                last_modified = last_modified.max(dur.as_secs());
            }
        }

        if meta.is_dir() {
            if let Ok(fid) = file_id::get_file_id(entry_ext_path) {
                let key = file_id_to_key(&fid);
                if !seen_dir_inodes.insert(key) {
                    *skipped_cycles += 1;
                    issues.push(ScanIssue {
                        path: display_path,
                        kind: ScanIssueKind::SymlinkCycle,
                        message: "directory inode already visited (cycle/loop skipped)".to_string(),
                    });
                    walker.skip_current_dir();
                }
            }
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        file_count += 1;
        let len = meta.len();
        let alloc = sys::query_allocated_bytes(entry_ext_path).unwrap_or(len);
        let inode_key = file_id::get_file_id(entry_ext_path)
            .ok()
            .map(|fid| InodeKey::from_file_id(&fid));

        // Both per-project and global unique_inode_bytes sum `allocated_bytes`
        // over DISTINCT `(fs_id, inode)` — never apparent size, never double-counted.
        project_space.record(len, alloc, inode_key.clone());
        global_space.record(len, alloc, inode_key);
    }

    let proj_totals = project_space.totals();
    let apparent_bytes = proj_totals.apparent_bytes;
    let allocated_bytes = proj_totals.allocated_bytes;
    let unique_inode_bytes = proj_totals.unique_inode_bytes;

    let ghost_venvs = detect_ghost_venvs(&root.path);

    ProjectRecord {
        root_path: root.path.clone(),
        device_hex: fs_info
            .map(|i| i.device_hex.clone())
            .unwrap_or_else(|| "unknown".to_string()),
        ecosystem: root.ecosystem.clone(),
        package_manager: root.package_manager.clone(),
        lockfile_kind: root.lockfile_kind.clone(),
        is_git: root.is_git,
        is_worktree: root.is_worktree,
        git_remote_host: root.git_remote_host.clone(),
        git_remote_owner: root.git_remote_owner.clone(),
        git_remote_repo: root.git_remote_repo.clone(),
        has_patches: root.has_patches,
        is_excluded: false,
        is_cloud_synced: fs_info.map(|i| i.is_cloud_synced).unwrap_or(false),
        nested_projects: root.nested_projects,
        ghost_venvs,
        last_modified,
        last_scanned: unix_now_secs(),
        apparent_bytes,
        allocated_bytes,
        unique_inode_bytes,
        file_count,
        symlinks_seen,
        symlinks_escaped,
    }
}

/// Detect broken Python virtual environments under `project_root` (`.venv` / `venv`):
/// - Missing `pyvenv.cfg`
/// - `pyvenv.cfg` `home = <dir>` pointing to a directory that no longer exists
/// - Broken `bin/python` / `bin/python3` / `Scripts/python.exe` symlink
pub fn detect_ghost_venvs(project_root: &Path) -> Vec<GhostVenvInfo> {
    let mut found = Vec::new();
    for venv_name in [".venv", "venv"] {
        let venv_path = project_root.join(venv_name);
        let ext_venv = to_extended_path(&venv_path);
        if !ext_venv.is_dir() {
            continue;
        }

        let mut reasons = Vec::new();
        let cfg_path = ext_venv.join("pyvenv.cfg");
        if !cfg_path.is_file() {
            reasons.push("missing pyvenv.cfg".to_string());
        } else if let Ok(cfg_text) = fs::read_to_string(&cfg_path) {
            for line in cfg_text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("home") {
                        let home_dir = PathBuf::from(v.trim());
                        if !to_extended_path(&home_dir).is_dir() {
                            reasons.push(format!(
                                "pyvenv.cfg home directory does not exist: {}",
                                home_dir.display()
                            ));
                        }
                    }
                }
            }
        }

        for py_rel in ["bin/python", "bin/python3", "Scripts/python.exe"] {
            let py_path = ext_venv.join(py_rel);
            if let Ok(sym_meta) = fs::symlink_metadata(&py_path) {
                if sym_meta.file_type().is_symlink() && fs::metadata(&py_path).is_err() {
                    reasons.push(format!("broken python symlink at {py_rel}"));
                }
            }
        }

        if !reasons.is_empty() {
            found.push(GhostVenvInfo { venv_path, reasons });
        }
    }
    found
}

fn file_id_to_key(fid: &FileId) -> (String, u64) {
    match *fid {
        FileId::Inode {
            device_id,
            inode_number,
        } => (format!("{device_id:x}"), inode_number),
        FileId::LowRes {
            volume_serial_number,
            file_index,
        } => (format!("{volume_serial_number:x}"), file_index),
        FileId::HighRes {
            volume_serial_number,
            file_id,
        } => {
            let folded = (file_id as u64) ^ ((file_id >> 64) as u64);
            (format!("{volume_serial_number:x}"), folded)
        }
    }
}

fn record_jwalk_error(
    err: &jwalk::Error,
    issues: &mut Vec<ScanIssue>,
    skipped_perm: &mut u64,
    skipped_vanished: &mut u64,
    skipped_long: &mut u64,
) {
    let path = err
        .path()
        .map(strip_extended_prefix)
        .unwrap_or_else(|| PathBuf::from("<unknown>"));
    if let Some(io_err) = err.io_error() {
        classify_io_issue(
            &path,
            io_err,
            issues,
            skipped_perm,
            skipped_vanished,
            skipped_long,
        );
    } else {
        issues.push(ScanIssue {
            path,
            kind: ScanIssueKind::IoError,
            message: err.to_string(),
        });
    }
}

fn record_walkdir_error(
    err: &walkdir::Error,
    issues: &mut Vec<ScanIssue>,
    skipped_perm: &mut u64,
    skipped_vanished: &mut u64,
    skipped_long: &mut u64,
) {
    let path = err
        .path()
        .map(strip_extended_prefix)
        .unwrap_or_else(|| PathBuf::from("<unknown>"));
    if let Some(io_err) = err.io_error() {
        classify_io_issue(
            &path,
            io_err,
            issues,
            skipped_perm,
            skipped_vanished,
            skipped_long,
        );
    } else {
        issues.push(ScanIssue {
            path,
            kind: ScanIssueKind::IoError,
            message: err.to_string(),
        });
    }
}

fn classify_io_issue(
    path: &Path,
    io_err: &std::io::Error,
    issues: &mut Vec<ScanIssue>,
    skipped_perm: &mut u64,
    skipped_vanished: &mut u64,
    skipped_long: &mut u64,
) {
    let kind = match io_err.kind() {
        ErrorKind::PermissionDenied => {
            *skipped_perm += 1;
            ScanIssueKind::PermissionDenied
        }
        ErrorKind::NotFound => {
            *skipped_vanished += 1;
            ScanIssueKind::Vanished
        }
        _ => {
            // Windows ERROR_FILENAME_EXCED_RANGE (206) or Unix ENAMETOOLONG
            #[cfg(target_os = "windows")]
            if io_err.raw_os_error() == Some(206) {
                *skipped_long += 1;
                issues.push(ScanIssue {
                    path: path.to_path_buf(),
                    kind: ScanIssueKind::PathTooLong,
                    message: io_err.to_string(),
                });
                return;
            }
            #[cfg(unix)]
            if io_err.raw_os_error() == Some(libc::ENAMETOOLONG) {
                *skipped_long += 1;
                issues.push(ScanIssue {
                    path: path.to_path_buf(),
                    kind: ScanIssueKind::PathTooLong,
                    message: io_err.to_string(),
                });
                return;
            }
            ScanIssueKind::IoError
        }
    };

    issues.push(ScanIssue {
        path: path.to_path_buf(),
        kind,
        message: io_err.to_string(),
    });
}
