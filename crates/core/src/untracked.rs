//! Real-signal risk scoring for untracked (non-Git) projects.
//!
//! Signals and exact weights:
//! - source-file count          (`0.35`)
//! - recency of newest edit     (`0.30`)
//! - presence of a real `.env`  (`0.20`)
//! - presence of a real lockfile (`0.15`)
//!
//! A candidate is surfaced ONLY when at least 2 signals are present.
//! Never surfaces `node_modules`, caches, the CAS store itself, or any path
//! contained inside another tracked Git project (including `.git` worktree files).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::fs_identity::is_self_excluded;
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics;

/// Weight for source-file count signal.
pub const WEIGHT_SOURCE_FILES: f64 = 0.35;
/// Weight for recency of newest edit signal.
pub const WEIGHT_RECENCY: f64 = 0.30;
/// Weight for real `.env` file presence signal.
pub const WEIGHT_ENV_FILE: f64 = 0.20;
/// Weight for real lockfile presence signal.
pub const WEIGHT_LOCKFILE: f64 = 0.15;

/// Minimum number of active signals required before surfacing an untracked project.
pub const MIN_REQUIRED_SIGNALS: usize = 2;

/// Number of source files that saturates the source-file signal weight.
const SOURCE_FILE_SATURATION: f64 = 20.0;
/// Maximum edit age (in days) within which the recency signal is active.
const RECENCY_WINDOW_DAYS: f64 = 365.0;
/// Seconds per day (physical time unit).
const SECS_PER_DAY: f64 = 86_400.0;

/// Directory names excluded from untracked project surfacing and internal walks.
const EXCLUDED_DIR_NAMES: &[&str] = &[
    "node_modules",
    ".git",
    ".cache",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    ".next",
    ".turbo",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    "dist",
    "build",
    "caches",
];

/// File extensions recognized as real authored source code.
const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "kt", "c", "h", "cpp",
    "hpp", "cs", "rb", "php", "swift", "scala", "sql", "sh", "ps1", "svelte", "vue", "astro",
    "html", "css", "scss",
];

/// Real dependency lockfiles.
const LOCKFILES: &[&str] = &[
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
    "Gemfile.lock",
    "go.sum",
];

/// Detailed breakdown of the four real risk signals for one untracked project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UntrackedSignals {
    pub source_file_count: u64,
    pub source_score: f64,
    pub newest_edit_unix: u64,
    pub newest_edit_age_days: Option<f64>,
    pub recency_score: f64,
    pub env_files: Vec<String>,
    pub env_score: f64,
    pub lockfile: Option<String>,
    pub lockfile_score: f64,
    pub signals_present: usize,
}

/// Risk-scored untracked project entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UntrackedProjectEntry {
    pub root_path: PathBuf,
    pub risk_score: f64,
    pub allocated_bytes: u64,
    pub signals: UntrackedSignals,
}

/// Evaluate whether `candidate` should be excluded as `node_modules`, a cache,
/// inside the store/excluded roots, or inside another tracked Git project.
pub fn should_exclude_untracked(
    candidate: &Path,
    excluded_roots: &[PathBuf],
    tracked_git_roots: &[PathBuf],
) -> bool {
    let clean = strip_extended_prefix(candidate);

    if is_self_excluded(&clean, excluded_roots) {
        return true;
    }

    // Reject if any path component is node_modules or a known cache/build directory.
    for comp in clean.components() {
        let name = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if EXCLUDED_DIR_NAMES.iter().any(|ex| name == *ex) {
            return true;
        }
    }

    // Reject if this directory itself has `.git` (dir or worktree file) or lies inside any tracked project.
    if has_git_marker_on_self_or_ancestor(&clean) {
        return true;
    }
    if is_self_excluded(&clean, tracked_git_roots) {
        return true;
    }

    false
}

/// Score a single candidate untracked project directory using ONLY real filesystem signals.
/// Returns `None` if excluded or if fewer than `MIN_REQUIRED_SIGNALS` (2) signals are present.
pub fn score_untracked_project(
    root_path: &Path,
    excluded_roots: &[PathBuf],
    tracked_git_roots: &[PathBuf],
) -> Option<UntrackedProjectEntry> {
    if should_exclude_untracked(root_path, excluded_roots, tracked_git_roots) {
        return None;
    }

    let ext_root = to_extended_path(root_path);
    if !ext_root.is_dir() {
        return None;
    }

    let mut source_file_count: u64 = 0;
    let mut newest_edit_unix: u64 = 0;
    let mut env_files: Vec<String> = Vec::new();
    let mut lockfile: Option<String> = None;

    // Check top-level entries for real lockfile and `.env*` files.
    if let Ok(rd) = fs::read_dir(&ext_root) {
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if is_real_env_file(&name) {
                env_files.push(name.clone());
            }
            if lockfile.is_none()
                && LOCKFILES
                    .iter()
                    .any(|lf| name.eq_ignore_ascii_case(lf))
            {
                lockfile = Some(name);
            }
        }
    }
    env_files.sort();

    let mut allocated_bytes: u64 = 0;
    let walker = WalkDir::new(&ext_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                if EXCLUDED_DIR_NAMES.iter().any(|ex| name == *ex) {
                    return false;
                }
            }
            true
        });

    for entry in walker.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        if let Some((_app, alloc, _inode)) = metrics::measure_file_space(p) {
            allocated_bytes = allocated_bytes.saturating_add(alloc);
        }

        if let Ok(modified) = meta.modified() {
            if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
                newest_edit_unix = newest_edit_unix.max(dur.as_secs());
            }
        }

        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if SOURCE_EXTENSIONS.iter().any(|s| *s == lower) {
                source_file_count = source_file_count.saturating_add(1);
            }
        }
    }

    let now = unix_now_secs();
    let newest_edit_age_days = if newest_edit_unix > 0 {
        let secs = now.saturating_sub(newest_edit_unix) as f64;
        Some(secs / SECS_PER_DAY)
    } else {
        None
    };

    let mut signals_present: usize = 0;

    let source_score = if source_file_count > 0 {
        signals_present += 1;
        WEIGHT_SOURCE_FILES * ((source_file_count as f64) / SOURCE_FILE_SATURATION).min(1.0)
    } else {
        0.0
    };

    let recency_score = match newest_edit_age_days {
        Some(age_days) if age_days <= RECENCY_WINDOW_DAYS => {
            signals_present += 1;
            WEIGHT_RECENCY * (1.0 - (age_days / RECENCY_WINDOW_DAYS)).clamp(0.0, 1.0)
        }
        _ => 0.0,
    };

    let env_score = if !env_files.is_empty() {
        signals_present += 1;
        WEIGHT_ENV_FILE
    } else {
        0.0
    };

    let lockfile_score = if lockfile.is_some() {
        signals_present += 1;
        WEIGHT_LOCKFILE
    } else {
        0.0
    };

    if signals_present < MIN_REQUIRED_SIGNALS {
        return None;
    }

    let total_score = ((source_score + recency_score + env_score + lockfile_score) * 1000.0)
        .round()
        / 1000.0;

    Some(UntrackedProjectEntry {
        root_path: strip_extended_prefix(root_path),
        risk_score: total_score.clamp(0.0, 1.0),
        allocated_bytes,
        signals: UntrackedSignals {
            source_file_count,
            source_score: round3(source_score),
            newest_edit_unix,
            newest_edit_age_days: newest_edit_age_days.map(round3),
            recency_score: round3(recency_score),
            env_files,
            env_score: round3(env_score),
            lockfile,
            lockfile_score: round3(lockfile_score),
            signals_present,
        },
    })
}

/// Score a batch of candidate project roots and sort highest-risk first.
pub fn score_untracked_batch(
    candidates: &[PathBuf],
    excluded_roots: &[PathBuf],
    tracked_git_roots: &[PathBuf],
) -> Vec<UntrackedProjectEntry> {
    let mut results: Vec<UntrackedProjectEntry> = candidates
        .iter()
        .filter_map(|p| score_untracked_project(p, excluded_roots, tracked_git_roots))
        .collect();

    results.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.root_path.cmp(&b.root_path))
    });
    results
}

fn has_git_marker_on_self_or_ancestor(path: &Path) -> bool {
    for anc in path.ancestors() {
        let dot_git = to_extended_path(anc).join(".git");
        if fs::symlink_metadata(&dot_git).is_ok() {
            return true;
        }
    }
    false
}

/// Match real `.env` files while ignoring templates (`.env.example`, `.env.sample`, `.env.template`).
fn is_real_env_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !(lower.ends_with(".example")
            || lower.ends_with(".sample")
            || lower.ends_with(".template")
            || lower.ends_with(".dist"));
    }
    false
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}
