//! Safety-gated, transactional whole-project deletion & quarantine management.
//!
//! Deleting an entire project destroys source code and therefore enforces the
//! strictest safety gates in AI-Cleaner:
//! - Hard blocks:
//!   1. `UncommittedOnlyCopy`: Git repo with uncommitted/untracked changes or unpushed
//!      commits and no other local duplicate copy.
//!   2. `LastCopyOfDuplicate`: Target is the last surviving copy in a duplicate group.
//!   3. `ParentOfProject`: Directory encloses another discovered/indexed project.
//!   4. `WorktreeSuperproject`: Git repo has active linked worktrees or submodules.
//!   5. `AppOwnPath`: Target overlaps AI-Cleaner's own store, quarantine, data, or config dirs.
//!   6. `PathEscape`: Symlink/reparse-point target or drive/filesystem root.
//! - Transactional execution:
//!   Write journal `BEGIN` + manifest -> filesystem move (`quarantine` by default,
//!   or OS Recycle Bin / typed-confirmed `permanent`) -> SQLite `BEGIN IMMEDIATE`
//!   transaction (`project_links` deletion + `blobs.refcount` decrement + quarantine row)
//!   -> journal `DONE`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{AppPaths, Config};
use crate::db::IndexDb;
use crate::duplicates::DuplicateReport;
use crate::error::{CleanerError, Result};
use crate::exclusions::is_whole_drive_root;
use crate::fs_identity::{self, is_reparse_or_symlink, is_self_excluded};
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics;
use crate::prune::DEFAULT_QUARANTINE_DAYS;
use crate::store::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use crate::store::{ContentStore, StoreMetaDb};
use crate::sys;

const SECS_PER_DAY: u64 = 86_400;

/// Deletion mode for a whole project directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProjectDeleteMode {
    #[default]
    Quarantine,
    Trash,
    Permanent,
}

/// Hard safety block preventing project deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeleteBlockReason {
    UncommittedOnlyCopy { detail: String },
    LastCopyOfDuplicate { detail: String },
    ParentOfProject { child_roots: Vec<PathBuf> },
    WorktreeSuperproject { detail: String },
    AppOwnPath { detail: String },
    PathEscape { detail: String },
}

impl DeleteBlockReason {
    pub fn message(&self) -> String {
        match self {
            Self::UncommittedOnlyCopy { detail } => detail.clone(),
            Self::LastCopyOfDuplicate { detail } => detail.clone(),
            Self::ParentOfProject { child_roots } => format!(
                "directory contains {} nested project(s) (e.g. {})",
                child_roots.len(),
                child_roots
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            Self::WorktreeSuperproject { detail } => detail.clone(),
            Self::AppOwnPath { detail } => detail.clone(),
            Self::PathEscape { detail } => detail.clone(),
        }
    }
}

/// Pre-deletion safety inspection returned before any mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteProjectPreview {
    pub project_root: PathBuf,
    pub folder_name: String,
    pub allocated_bytes: u64,
    pub is_git: bool,
    pub has_uncommitted_changes: bool,
    pub has_unpushed_commits: bool,
    pub linked_blob_count: usize,
    pub hard_blocks: Vec<DeleteBlockReason>,
    pub warnings: Vec<String>,
    pub can_delete: bool,
}

/// Durable manifest written BEFORE moving a project to quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteProjectManifest {
    pub batch_id: String,
    pub project_root: PathBuf,
    pub quarantine_path: PathBuf,
    pub allocated_bytes: u64,
    pub created_at: u64,
    pub linked_blobs: Vec<(String, u64)>,
}

/// Outcome of a transactional project deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteProjectReport {
    pub batch_id: String,
    pub project_root: PathBuf,
    pub mode: ProjectDeleteMode,
    pub quarantine_path: Option<PathBuf>,
    pub allocated_bytes_reclaimed: u64,
    pub project_links_removed: usize,
    pub blobs_decremented: Vec<(String, u64)>,
}

/// Crash-injection test hooks for verifying mid-delete atomicity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteCrashPoint {
    AfterJournalBeginBeforeMove,
    AfterMoveBeforeDbTx,
    AfterDbTxBeforeJournalDone,
}

/// Evaluate all hard safety blocks and warnings for deleting `project_root`.
pub fn preview_delete_project(
    project_root: &Path,
    all_known_projects: &[PathBuf],
    duplicate_report: Option<&DuplicateReport>,
    paths: Option<&AppPaths>,
    config: &Config,
    db: Option<&IndexDb>,
) -> Result<DeleteProjectPreview> {
    let clean = strip_extended_prefix(project_root);
    let ext = to_extended_path(&clean);
    let mut hard_blocks = Vec::new();
    let mut warnings = Vec::new();

    if !ext.exists() || !ext.is_dir() {
        return Err(CleanerError::io(
            &clean,
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "target project directory does not exist: {}",
                    clean.display()
                ),
            ),
        ));
    }

    // 1. PathEscape: reject drive roots, symlinks, and NTFS junctions.
    if is_whole_drive_root(&clean) {
        hard_blocks.push(DeleteBlockReason::PathEscape {
            detail: format!("refusing to delete drive/mount root {}", clean.display()),
        });
    }
    if let Ok(meta) = fs::symlink_metadata(&ext) {
        if is_reparse_or_symlink(&meta) {
            hard_blocks.push(DeleteBlockReason::PathEscape {
                detail: format!(
                    "target {} is a symlink or NTFS junction; refusing whole-project deletion",
                    clean.display()
                ),
            });
        }
    }

    let canon_proj = fs::canonicalize(&ext)
        .map(|p| strip_extended_prefix(&p))
        .unwrap_or_else(|_| clean.clone());

    // 2. AppOwnPath: never touch store, quarantine, data_dir, or config_dir.
    if let Some(app_paths) = paths {
        let mut protected = vec![
            app_paths.data_dir.clone(),
            app_paths.config_dir.clone(),
            app_paths.default_store_root.clone(),
            config.resolve_store_root(app_paths),
        ];
        if let Ok(fs_info) = fs_identity::inspect_path(&canon_proj) {
            if let Ok(st) = ContentStore::resolve_same_filesystem(
                &config.resolve_store_root(app_paths),
                &fs_info,
            ) {
                protected.push(st.root().to_path_buf());
                protected.push(st.quarantine_dir().to_path_buf());
            }
        }
        let overlaps_app = is_self_excluded(&canon_proj, &protected)
            || protected
                .iter()
                .any(|p| is_self_excluded(p, std::slice::from_ref(&canon_proj)));
        if overlaps_app {
            hard_blocks.push(DeleteBlockReason::AppOwnPath {
                detail: format!(
                    "target {} overlaps AI-Cleaner's own store, quarantine, or config directory",
                    canon_proj.display()
                ),
            });
        }
    }

    // 3. ParentOfProject: block deleting a folder that encloses other discovered projects.
    let child_roots: Vec<PathBuf> = all_known_projects
        .iter()
        .filter_map(|p| {
            let c = strip_extended_prefix(p);
            if c != canon_proj && is_self_excluded(&c, std::slice::from_ref(&canon_proj)) {
                Some(c)
            } else {
                None
            }
        })
        .collect();
    if !child_roots.is_empty() {
        hard_blocks.push(DeleteBlockReason::ParentOfProject { child_roots });
    }

    // 4. WorktreeSuperproject: block if `.git/worktrees` or `.gitmodules` has linked children.
    let dot_git = ext.join(".git");
    let is_git = fs::symlink_metadata(&dot_git).is_ok();
    if is_git && is_worktree_superproject(&ext) {
        hard_blocks.push(DeleteBlockReason::WorktreeSuperproject {
            detail: format!(
                "{} is a Git superproject with active linked worktrees or submodules",
                canon_proj.display()
            ),
        });
    }

    // 5 & 6. Duplicate & Uncommitted/Unpushed-only-copy checks.
    let mut has_other_existing_duplicate = false;
    let mut in_duplicate_group = false;
    if let Some(dup) = duplicate_report {
        for g in &dup.exact_git_clones {
            if g.paths.iter().any(|p| paths_equal(p, &canon_proj)) {
                in_duplicate_group = true;
                let others_exist = g
                    .paths
                    .iter()
                    .any(|p| !paths_equal(p, &canon_proj) && to_extended_path(p).is_dir());
                if others_exist {
                    has_other_existing_duplicate = true;
                }
            }
        }
        for f in &dup.fuzzy_duplicates {
            let matches_a = paths_equal(&f.path_a, &canon_proj);
            let matches_b = paths_equal(&f.path_b, &canon_proj);
            if matches_a || matches_b {
                in_duplicate_group = true;
                let other = if matches_a { &f.path_b } else { &f.path_a };
                if to_extended_path(other).is_dir() {
                    has_other_existing_duplicate = true;
                }
            }
        }
    }

    if in_duplicate_group && !has_other_existing_duplicate {
        hard_blocks.push(DeleteBlockReason::LastCopyOfDuplicate {
            detail: format!(
                "{} is the last remaining copy in its duplicate group",
                canon_proj.display()
            ),
        });
    }

    let (has_uncommitted_changes, has_unpushed_commits) = if is_git {
        inspect_git_dirty_and_unpushed(&canon_proj)
    } else {
        (false, false)
    };

    if (has_uncommitted_changes || has_unpushed_commits) && !has_other_existing_duplicate {
        let mut reasons = Vec::new();
        if has_uncommitted_changes {
            reasons.push("uncommitted/untracked changes");
        }
        if has_unpushed_commits {
            reasons.push("unpushed commits");
        }
        hard_blocks.push(DeleteBlockReason::UncommittedOnlyCopy {
            detail: format!(
                "{} has {} and no other local duplicate copy",
                canon_proj.display(),
                reasons.join(" and ")
            ),
        });
    } else if has_uncommitted_changes || has_unpushed_commits {
        warnings.push(
            "This copy has uncommitted or unpushed changes (another duplicate copy exists)."
                .to_string(),
        );
    }

    let (space, _) = metrics::measure_tree_space(&canon_proj);
    let linked_blob_count = db
        .and_then(|d| {
            d.load_project_links(Some(&canon_proj.to_string_lossy()))
                .ok()
        })
        .map(|v| v.len())
        .unwrap_or(0);

    if linked_blob_count > 0 {
        warnings.push(format!(
            "{linked_blob_count} deduplicated file links will be decremented in the shared store."
        ));
    }

    let folder_name = canon_proj
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "project".to_string());
    let can_delete = hard_blocks.is_empty();

    Ok(DeleteProjectPreview {
        project_root: canon_proj,
        folder_name,
        allocated_bytes: space.allocated_bytes,
        is_git,
        has_uncommitted_changes,
        has_unpushed_commits,
        linked_blob_count,
        hard_blocks,
        warnings,
        can_delete,
    })
}

/// Execute a transactional project deletion with full hard-block gating.
#[allow(clippy::too_many_arguments)]
pub fn delete_project_transactional(
    project_root: &Path,
    mode: ProjectDeleteMode,
    typed_confirm: Option<&str>,
    all_known_projects: &[PathBuf],
    duplicate_report: Option<&DuplicateReport>,
    store_base: &Path,
    paths: Option<&AppPaths>,
    config: &Config,
    db: &mut IndexDb,
) -> Result<DeleteProjectReport> {
    delete_project_with_crash_hook(
        project_root,
        mode,
        typed_confirm,
        all_known_projects,
        duplicate_report,
        store_base,
        paths,
        config,
        db,
        None,
    )
}

/// Internal crash-injectable entry point used to verify atomicity under simulated failures.
#[allow(clippy::too_many_arguments)]
pub fn delete_project_with_crash_hook(
    project_root: &Path,
    mode: ProjectDeleteMode,
    typed_confirm: Option<&str>,
    all_known_projects: &[PathBuf],
    duplicate_report: Option<&DuplicateReport>,
    store_base: &Path,
    paths: Option<&AppPaths>,
    config: &Config,
    db: &mut IndexDb,
    crash_at: Option<DeleteCrashPoint>,
) -> Result<DeleteProjectReport> {
    let preview = preview_delete_project(
        project_root,
        all_known_projects,
        duplicate_report,
        paths,
        config,
        Some(db),
    )?;

    if !preview.can_delete {
        let joined = preview
            .hard_blocks
            .iter()
            .map(DeleteBlockReason::message)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CleanerError::Aborted {
            op_id: "delete-preflight".to_string(),
            completed: 0,
            failed: 1,
            reason: format!("deletion blocked by safety gate: {joined}"),
        });
    }

    if mode == ProjectDeleteMode::Permanent {
        let expected_a = preview.folder_name.as_str();
        let provided = typed_confirm.map(str::trim).unwrap_or("");
        if provided != expected_a && provided != "DELETE" {
            return Err(CleanerError::Aborted {
                op_id: "delete-confirm".to_string(),
                completed: 0,
                failed: 1,
                reason: format!(
                    "permanent deletion requires typed confirmation ('{expected_a}' or 'DELETE')"
                ),
            });
        }
    }

    let canon_proj = preview.project_root.clone();
    let fs_info = fs_identity::inspect_path(&canon_proj)?;
    let store = ContentStore::resolve_same_filesystem(store_base, &fs_info)?;
    store.ensure_layout()?;

    let batch_id = Uuid::new_v4().to_string();
    let now = unix_now_secs();
    let expires_at = now.saturating_add(u64::from(DEFAULT_QUARANTINE_DAYS) * SECS_PER_DAY);

    let proj_str = canon_proj.to_string_lossy().to_string();
    let existing_links = db.load_project_links(Some(&proj_str)).unwrap_or_default();
    let project_links_removed = existing_links.len();
    let mut blob_counts: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for link in &existing_links {
        *blob_counts.entry(link.blob_id.clone()).or_insert(0) += 1;
    }
    let linked_blobs: Vec<(String, u64)> = blob_counts.into_iter().collect();

    let quarantine_target = if mode == ProjectDeleteMode::Quarantine {
        let q_parent = store.quarantine_dir().join("projects").join(&batch_id);
        fs::create_dir_all(to_extended_path(&q_parent))
            .map_err(|e| CleanerError::io(&q_parent, e))?;
        Some(q_parent.join(&preview.folder_name))
    } else {
        None
    };

    let manifest_dir = store.quarantine_dir().join("projects").join(&batch_id);
    fs::create_dir_all(to_extended_path(&manifest_dir))
        .map_err(|e| CleanerError::io(&manifest_dir, e))?;
    let manifest_path = manifest_dir.join("delete-manifest.json");
    let manifest = DeleteProjectManifest {
        batch_id: batch_id.clone(),
        project_root: canon_proj.clone(),
        quarantine_path: quarantine_target
            .clone()
            .unwrap_or_else(|| canon_proj.clone()),
        allocated_bytes: preview.allocated_bytes,
        created_at: now,
        linked_blobs: linked_blobs.clone(),
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| CleanerError::Config(format!("failed serializing delete manifest: {e}")))?;
    fs::write(to_extended_path(&manifest_path), &manifest_json)
        .map_err(|e| CleanerError::io(&manifest_path, e))?;

    let mut journal = WriteAheadJournal::open(store.journal_path())?;
    journal.enqueue(JournalEntry::with_batch(
        &batch_id,
        &batch_id,
        canon_proj.clone(),
        quarantine_target
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| format!("mode:{mode:?}")),
        JournalPhase::Begin,
    ))?;
    journal.commit()?;

    if crash_at == Some(DeleteCrashPoint::AfterJournalBeginBeforeMove) {
        return Err(CleanerError::Aborted {
            op_id: batch_id,
            completed: 0,
            failed: 1,
            reason: "simulated crash after journal BEGIN before filesystem move".to_string(),
        });
    }

    // Step 2: Execute filesystem move/trash/remove.
    match mode {
        ProjectDeleteMode::Quarantine => {
            let dst = quarantine_target.as_ref().expect("quarantine path present");
            fs::rename(to_extended_path(&canon_proj), to_extended_path(dst))
                .map_err(|e| CleanerError::io(&canon_proj, e))?;
        }
        ProjectDeleteMode::Trash => {
            sys::move_to_os_trash(&canon_proj).map_err(|e| CleanerError::io(&canon_proj, e))?;
        }
        ProjectDeleteMode::Permanent => {
            fs::remove_dir_all(to_extended_path(&canon_proj))
                .map_err(|e| CleanerError::io(&canon_proj, e))?;
        }
    }

    if crash_at == Some(DeleteCrashPoint::AfterMoveBeforeDbTx) {
        return Err(CleanerError::Aborted {
            op_id: batch_id,
            completed: 1,
            failed: 1,
            reason: "simulated crash after move before SQLite project_links decrement".to_string(),
        });
    }

    // Step 3: Commit SQLite transaction (`project_links` decrement + quarantine/project update).
    let decremented = db.apply_project_delete_tx(
        &canon_proj,
        quarantine_target.as_deref(),
        preview.allocated_bytes,
        now,
        expires_at,
        Some(&manifest_json),
    )?;

    if let Ok(meta_db) = StoreMetaDb::open(store.meta_db_path()) {
        for (sha, count) in &decremented {
            let _ = meta_db.increment_refcount(sha, -(*count as i64));
        }
    }

    if crash_at == Some(DeleteCrashPoint::AfterDbTxBeforeJournalDone) {
        return Err(CleanerError::Aborted {
            op_id: batch_id,
            completed: 2,
            failed: 1,
            reason: "simulated crash after SQLite tx before journal DONE".to_string(),
        });
    }

    journal.enqueue(JournalEntry::with_batch(
        &batch_id,
        &batch_id,
        canon_proj.clone(),
        quarantine_target
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| format!("mode:{mode:?}")),
        JournalPhase::Done,
    ))?;
    journal.commit()?;

    Ok(DeleteProjectReport {
        batch_id,
        project_root: canon_proj,
        mode,
        quarantine_path: quarantine_target,
        allocated_bytes_reclaimed: preview.allocated_bytes,
        project_links_removed,
        blobs_decremented: decremented,
    })
}

/// Recover any interrupted project deletion in `store` so the project is either
/// fully present (rolled back before DB commit) or cleanly finished in quarantine.
pub fn recover_incomplete_project_deletes(store: &ContentStore, db: &mut IndexDb) -> Result<usize> {
    let projects_q_dir = store.quarantine_dir().join("projects");
    if !to_extended_path(&projects_q_dir).is_dir() {
        return Ok(0);
    }

    let entries = WriteAheadJournal::read_all(store.journal_path())?;
    let mut last_phase: std::collections::BTreeMap<String, JournalEntry> =
        std::collections::BTreeMap::new();
    for entry in entries {
        last_phase.insert(entry.batch_id.clone(), entry);
    }

    let mut recovered = 0usize;
    for (batch_id, last) in last_phase {
        if !last.phase.is_incomplete() {
            continue;
        }
        let manifest_path = projects_q_dir.join(&batch_id).join("delete-manifest.json");
        if !to_extended_path(&manifest_path).is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(to_extended_path(&manifest_path)) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<DeleteProjectManifest>(&raw) else {
            continue;
        };

        let src_exists = to_extended_path(&manifest.project_root).exists();
        let q_exists = manifest.quarantine_path != manifest.project_root
            && to_extended_path(&manifest.quarantine_path).exists();

        let mut journal = WriteAheadJournal::open(store.journal_path())?;
        if !src_exists && q_exists {
            // Quarantine move completed before crash: complete DB refcount decrement & mark DONE.
            let now = unix_now_secs();
            let expires_at = now.saturating_add(u64::from(DEFAULT_QUARANTINE_DAYS) * SECS_PER_DAY);
            let decremented = db.apply_project_delete_tx(
                &manifest.project_root,
                Some(&manifest.quarantine_path),
                manifest.allocated_bytes,
                now,
                expires_at,
                Some(&raw),
            )?;
            if let Ok(meta_db) = StoreMetaDb::open(store.meta_db_path()) {
                for (sha, count) in &decremented {
                    let _ = meta_db.increment_refcount(sha, -(*count as i64));
                }
            }
            journal.enqueue(JournalEntry::with_batch(
                &batch_id,
                &batch_id,
                manifest.project_root,
                manifest.quarantine_path.display().to_string(),
                JournalPhase::Done,
            ))?;
            journal.commit()?;
            recovered += 1;
        } else if src_exists && !q_exists {
            // Crashed before filesystem move: roll back cleanly; project remains intact.
            journal.enqueue(JournalEntry::with_batch(
                &batch_id,
                &batch_id,
                manifest.project_root,
                manifest.quarantine_path.display().to_string(),
                JournalPhase::RolledBack,
            ))?;
            journal.commit()?;
            recovered += 1;
        }
    }

    Ok(recovered)
}

/// Permanently empty quarantined projects, requiring explicit typed confirmation (`DELETE`).
pub fn empty_project_quarantine(
    store_base: &Path,
    typed_confirm: &str,
    db: &mut IndexDb,
) -> Result<(usize, u64)> {
    if typed_confirm.trim() != "DELETE" {
        return Err(CleanerError::Aborted {
            op_id: "empty-quarantine".to_string(),
            completed: 0,
            failed: 1,
            reason: "emptying project quarantine requires typing 'DELETE'".to_string(),
        });
    }

    let rows = db.list_active_quarantine_rows()?;
    let now = unix_now_secs();
    let mut purged_count = 0usize;
    let mut purged_bytes = 0u64;

    for row in rows {
        let q_ext = to_extended_path(&row.quarantine_path);
        if q_ext.exists() {
            fs::remove_dir_all(&q_ext).map_err(|e| CleanerError::io(&row.quarantine_path, e))?;
        }
        db.mark_quarantine_row_purged(row.id, now)?;
        purged_count += 1;
        purged_bytes = purged_bytes.saturating_add(row.bytes);
    }

    let _ = store_base;
    Ok((purged_count, purged_bytes))
}

fn is_worktree_superproject(ext_root: &Path) -> bool {
    let worktrees_dir = ext_root.join(".git").join("worktrees");
    if worktrees_dir.is_dir()
        && fs::read_dir(&worktrees_dir)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    {
        return true;
    }
    ext_root.join(".gitmodules").is_file()
}

fn inspect_git_dirty_and_unpushed(project_root: &Path) -> (bool, bool) {
    let ext = to_extended_path(project_root);
    let dirty = Command::new("git")
        .arg("-C")
        .arg(&ext)
        .args(["status", "--porcelain"])
        .output()
        .map(|out| out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty())
        .unwrap_or(false);

    let unpushed = match Command::new("git")
        .arg("-C")
        .arg(&ext)
        .args(["rev-list", "--count", "@{u}..HEAD"])
        .output()
    {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .map(|c| c > 0)
            .unwrap_or(false),
        Ok(_) => {
            // No upstream configured: treat repo with at least one commit as unpushed.
            Command::new("git")
                .arg("-C")
                .arg(&ext)
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        }
        Err(_) => false,
    };

    (dirty, unpushed)
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    let sa = strip_extended_prefix(a)
        .to_string_lossy()
        .replace('\\', "/");
    let sb = strip_extended_prefix(b)
        .to_string_lossy()
        .replace('\\', "/");
    if cfg!(target_os = "windows") {
        sa.eq_ignore_ascii_case(&sb)
    } else {
        sa == sb
    }
}
