//! Tiered prune gating, atomic quarantine transaction, quarantine GC, and `wake`.
//!
//! Safety Constitution S1/S8 / Prompt 5:
//! - Class A (always safe, no lockfile needed): `__pycache__`, `.next`, `.nuxt`,
//!   `.turbo`, `.astro`, `.svelte-kit`, `.parcel-cache`, `.mypy_cache`,
//!   `.pytest_cache`, `.ruff_cache`.
//! - Class B (requires real lockfile on disk):
//!   - `node_modules` (`package-lock.json` | `yarn.lock` | `pnpm-lock.yaml` | `bun.lock` | `bun.lockb`)
//!   - `.venv` (`uv.lock` | `poetry.lock` | `requirements.txt` with >= 95% `==` pins)
//! - Class C (NEVER pruned): `dist/`, `build/`, `vendor/`, `Pods/`, `DerivedData`,
//!   `src/`, any manifest, and anything referenced by a real Dockerfile /
//!   docker-compose / CI config.
//! - Manifest (`<project>/.ai-cleaner/prune-manifest.json` + DB row) is ALWAYS
//!   written FIRST before any rename. Every rename is atomic on the same
//!   filesystem into `<store>/quarantine/<project_id>/<ts>/<name>`. Never `rm`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::db::IndexDb;
use crate::error::{CleanerError, PreconditionReason, Result};
use crate::fs_identity;
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics;
use crate::store::blobs::{hash_file_blake3, restore_private_copy, verify_file_blake3};
use crate::store::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use crate::store::{ContentStore, StoreMetaDb};
use crate::sys;

/// Default quarantine retention window before real deletion (days).
pub const DEFAULT_QUARANTINE_DAYS: u32 = 30;

/// Seconds per day (physical time unit).
const SECS_PER_DAY: u64 = 86_400;

/// Minimum pinned dependency percentage (`==`) required for `requirements.txt`.
pub const MIN_PINNED_REQUIREMENTS_RATIO: f64 = 0.95;

/// Class A directories — always safe to prune, no lockfile required.
pub const CLASS_A_DIRS: &[&str] = &[
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".astro",
    ".svelte-kit",
    ".parcel-cache",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
];

/// Class B directories — require a real lockfile on disk.
pub const CLASS_B_DIRS: &[&str] = &["node_modules", ".venv"];

/// Class C directories — NEVER pruned under any circumstance.
pub const CLASS_C_DIRS: &[&str] = &["dist", "build", "vendor", "Pods", "DerivedData", "src"];

/// Reason strings emitted honestly during gating.
pub const REASON_NOT_REPRODUCIBLE: &str = "not reproducible — add a lockfile";

/// Prune safety class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneClass {
    ClassA,
    ClassB,
    ClassC,
}

/// Decision for a single candidate directory inside a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneCandidateDecision {
    pub name: String,
    pub path: PathBuf,
    pub class: PruneClass,
    pub eligible: bool,
    pub skip_reason: Option<String>,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
}

/// Per-file entry stored inside `<project>/.ai-cleaner/prune-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub rel_path: String,
    pub size: u64,
    pub blake3: String,
    pub mtime_ns: i128,
    pub mode: u32,
}

/// Mapping from pruned directory name to its same-filesystem quarantine path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedDirRecord {
    pub name: String,
    pub original_rel_path: String,
    pub quarantine_path: PathBuf,
    pub allocated_bytes: u64,
    pub is_empty_cache: bool,
}

/// Complete manifest written to `<project>/.ai-cleaner/prune-manifest.json` BEFORE any rename.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneManifest {
    pub manifest_id: String,
    pub project_root: PathBuf,
    pub project_id: i64,
    pub store_root: PathBuf,
    pub device_hex: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub quarantined_dirs: Vec<QuarantinedDirRecord>,
    pub entries: Vec<ManifestFileEntry>,
    pub has_npm_lockfile: bool,
    pub has_uv_lockfile: bool,
}

/// Result of planning or executing `prune` on a single project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneRunReport {
    pub dry_run: bool,
    pub applied: bool,
    pub project_root: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub store_root: PathBuf,
    pub candidates: Vec<PruneCandidateDecision>,
    pub quarantined_dirs: Vec<QuarantinedDirRecord>,
    pub total_quarantined_allocated_bytes: u64,
    pub total_skipped_count: usize,
    pub hibernated: bool,
}

/// Result of `ai-cleaner wake <project>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeReport {
    pub project_root: PathBuf,
    pub method: String,
    pub dirs_restored_by_rename: usize,
    pub files_relinked_from_store: usize,
    pub empty_caches_recreated: usize,
    pub files_missing_from_store: usize,
    pub total_manifest_files: usize,
    pub network_restore_message: Option<String>,
    pub network_restore_command: Option<String>,
    pub network_restore_ok: Option<bool>,
    pub network_restore_output: Option<String>,
}

/// Result of running quarantine GC for entries older than `quarantine_days`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineGcReport {
    pub entries_deleted: u64,
    pub bytes_reclaimed_allocated: u64,
    pub skipped_pending_manifest: u64,
}

/// Evaluate all top-level candidate directories in `project_root` against
/// Class A / Class B / Class C gating rules and real Dockerfile/compose/CI references.
pub fn evaluate_prune_candidates(project_root: &Path) -> Vec<PruneCandidateDecision> {
    let ext_root = to_extended_path(project_root);
    let ci_text = read_ci_and_container_configs(&ext_root);
    let has_npm_lock = has_node_lockfile(&ext_root);
    let has_py_lock = has_python_lockfile(&ext_root);

    let mut decisions = Vec::new();
    let Ok(rd) = fs::read_dir(&ext_root) else {
        return decisions;
    };

    let mut names: Vec<(String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == ".ai-cleaner" {
            continue;
        }
        names.push((name, strip_extended_prefix(&p)));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in names {
        let is_class_a = CLASS_A_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d));
        let is_class_b = CLASS_B_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d));
        let is_class_c = CLASS_C_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d));

        let class = if is_class_c {
            PruneClass::ClassC
        } else if is_class_a {
            PruneClass::ClassA
        } else if is_class_b {
            PruneClass::ClassB
        } else {
            // Unknown directories default to Class C (never pruned).
            continue;
        };

        let (space, _) = metrics::measure_tree_space(&path);
        let referenced_in_ci = is_referenced_by_ci_or_docker(&ci_text, &name);

        let (eligible, skip_reason) = if class == PruneClass::ClassC {
            (false, Some("Class C directory — never pruned".to_string()))
        } else if referenced_in_ci {
            (
                false,
                Some("referenced by Dockerfile / docker-compose / CI config".to_string()),
            )
        } else if class == PruneClass::ClassA {
            (true, None)
        } else if name.eq_ignore_ascii_case("node_modules") {
            if has_npm_lock {
                (true, None)
            } else {
                (false, Some(REASON_NOT_REPRODUCIBLE.to_string()))
            }
        } else if name.eq_ignore_ascii_case(".venv") {
            if has_py_lock {
                (true, None)
            } else {
                (false, Some(REASON_NOT_REPRODUCIBLE.to_string()))
            }
        } else {
            (false, Some(REASON_NOT_REPRODUCIBLE.to_string()))
        };

        decisions.push(PruneCandidateDecision {
            name,
            path,
            class,
            eligible,
            skip_reason,
            allocated_bytes: space.unique_inode_bytes,
            apparent_bytes: space.apparent_bytes,
        });
    }

    decisions
}

/// Execute dry-run planning or atomic quarantine pruning on `project_root`.
pub fn prune_project(
    project_root: &Path,
    store_base: &Path,
    db: &mut IndexDb,
    quarantine_days: u32,
    apply: bool,
) -> Result<PruneRunReport> {
    prune_project_with_classes(
        project_root,
        store_base,
        db,
        quarantine_days,
        apply,
        true,
        true,
    )
}

/// Execute dry-run planning or atomic quarantine pruning filtered by safety class.
///
/// Setting `include_class_b = false` quarantines ONLY Class A build/dev caches
/// (`.next`, `__pycache__`, `.turbo`, etc.) while keeping `node_modules` / `.venv` intact.
pub fn prune_project_with_classes(
    project_root: &Path,
    store_base: &Path,
    db: &mut IndexDb,
    quarantine_days: u32,
    apply: bool,
    include_class_a: bool,
    include_class_b: bool,
) -> Result<PruneRunReport> {
    let canon_proj = strip_extended_prefix(project_root);
    let proj_fs = fs_identity::inspect_path(&canon_proj)?;
    let store = ContentStore::resolve_same_filesystem(store_base, &proj_fs)?;

    // Verify store and project share the exact same filesystem + btrfs subvolume.
    let store_fs = if store.root().exists() {
        fs_identity::inspect_path(store.root())?
    } else if let Some(anc) = store.root().ancestors().find(|a| a.exists()) {
        fs_identity::inspect_path(anc)?
    } else {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::CrossVolume,
        });
    };

    if proj_fs.device_hex != store_fs.device_hex
        || proj_fs.btrfs_subvol_id != store_fs.btrfs_subvol_id
    {
        return Err(CleanerError::Aborted {
            op_id: Uuid::new_v4().to_string(),
            completed: 0,
            failed: 1,
            reason: format!(
                "no same-filesystem quarantine path available for {} (project fs={}, store fs={})",
                canon_proj.display(),
                proj_fs.device_hex,
                store_fs.device_hex
            ),
        });
    }

    let candidates = evaluate_prune_candidates(&canon_proj);
    let eligible: Vec<&PruneCandidateDecision> = candidates
        .iter()
        .filter(|c| {
            c.eligible
                && match c.class {
                    PruneClass::ClassA => include_class_a,
                    PruneClass::ClassB => include_class_b,
                    PruneClass::ClassC => false,
                }
        })
        .collect();
    let total_skipped_count = candidates.len().saturating_sub(eligible.len());

    if !apply || eligible.is_empty() {
        let total_alloc: u64 = eligible
            .iter()
            .map(|c| c.allocated_bytes)
            .fold(0u64, u64::saturating_add);
        return Ok(PruneRunReport {
            dry_run: !apply,
            applied: false,
            project_root: canon_proj,
            manifest_path: None,
            store_root: store.root().to_path_buf(),
            candidates,
            quarantined_dirs: Vec::new(),
            total_quarantined_allocated_bytes: total_alloc,
            total_skipped_count,
            hibernated: false,
        });
    }

    // Refuse to prune if any running process holds open handles inside the project.
    let open_pids = sys::find_open_handles_in_dir(&canon_proj);
    if !open_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::OpenHandles(open_pids),
        });
    }

    let project_id = db.ensure_project_id(&canon_proj, &proj_fs)?;
    store.ensure_layout()?;

    let now = unix_now_secs();
    let expires_at = now.saturating_add((quarantine_days as u64).saturating_mul(SECS_PER_DAY));
    let manifest_id = Uuid::new_v4().to_string();
    let q_batch_dir = store.project_quarantine_dir(&project_id.to_string(), now);

    // Step 1: Build complete manifest BEFORE renaming anything!
    let mut entries = Vec::new();
    let mut q_records = Vec::new();
    let mut total_bytes: u64 = 0;

    for cand in &eligible {
        let is_pycache = cand.name.eq_ignore_ascii_case("__pycache__");
        let q_path = q_batch_dir.join(&cand.name);
        q_records.push(QuarantinedDirRecord {
            name: cand.name.clone(),
            original_rel_path: cand.name.clone(),
            quarantine_path: q_path,
            allocated_bytes: cand.allocated_bytes,
            is_empty_cache: is_pycache,
        });
        total_bytes = total_bytes.saturating_add(cand.allocated_bytes);

        if is_pycache {
            continue;
        }

        for entry in WalkDir::new(to_extended_path(&cand.path))
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let clean_p = strip_extended_prefix(p);
            let Ok(rel) = clean_p.strip_prefix(&canon_proj) else {
                continue;
            };
            let rel_norm = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            let Ok((blake3, size)) = hash_file_blake3(p) else {
                continue;
            };
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0);
            let mode = file_mode(&meta);
            entries.push(ManifestFileEntry {
                rel_path: rel_norm,
                size,
                blake3,
                mtime_ns,
                mode,
            });
        }
    }

    let ext_root = to_extended_path(&canon_proj);
    let manifest = PruneManifest {
        manifest_id: manifest_id.clone(),
        project_root: canon_proj.clone(),
        project_id,
        store_root: store.root().to_path_buf(),
        device_hex: proj_fs.device_hex.clone(),
        created_at: now,
        expires_at,
        quarantined_dirs: q_records.clone(),
        entries,
        has_npm_lockfile: has_node_lockfile(&ext_root),
        has_uv_lockfile: ext_root.join("uv.lock").is_file(),
    };

    // Write `<project>/.ai-cleaner/prune-manifest.json` FIRST and fsync it.
    let manifest_dir = canon_proj.join(".ai-cleaner");
    fs::create_dir_all(to_extended_path(&manifest_dir))
        .map_err(|e| CleanerError::io(&manifest_dir, e))?;
    let manifest_path = manifest_dir.join("prune-manifest.json");
    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| CleanerError::Serialization(e.to_string()))?;
    {
        use std::io::Write;
        let mut f = fs::File::create(to_extended_path(&manifest_path))
            .map_err(|e| CleanerError::io(&manifest_path, e))?;
        f.write_all(manifest_json.as_bytes())
            .map_err(|e| CleanerError::io(&manifest_path, e))?;
        f.sync_all()
            .map_err(|e| CleanerError::io(&manifest_path, e))?;
    }

    // Persist manifest row in BOTH `index.db` and `meta.db` BEFORE renaming anything.
    db.insert_prune_manifest(project_id, now, &manifest_json)?;
    let meta_db = StoreMetaDb::open(store.meta_db_path())?;
    meta_db.insert_prune_manifest(&project_id.to_string(), &manifest_json)?;

    // Step 2: Atomic same-filesystem quarantine rename (NEVER `rm`).
    fs::create_dir_all(to_extended_path(&q_batch_dir))
        .map_err(|e| CleanerError::io(&q_batch_dir, e))?;
    let mut journal = WriteAheadJournal::open(store.journal_path())?;

    for rec in &q_records {
        let src = ensure_safe_rel_under_root(&canon_proj, &rec.original_rel_path)?;
        if let Ok(meta) = fs::symlink_metadata(to_extended_path(&src)) {
            if is_symlink_or_reparse(&meta) {
                return Err(CleanerError::Config(format!(
                    "refusing to quarantine symlink or reparse point: {}",
                    src.display()
                )));
            }
        }
        let op_id = Uuid::new_v4().to_string();

        journal.enqueue(JournalEntry::with_batch(
            &op_id,
            &manifest_id,
            src.clone(),
            "quarantine",
            JournalPhase::Begin,
        ))?;
        journal.flush_and_sync()?;

        fs::rename(
            to_extended_path(&src),
            to_extended_path(&rec.quarantine_path),
        )
        .map_err(|e| CleanerError::io(&src, e))?;

        journal.enqueue(JournalEntry::with_batch(
            &op_id,
            &manifest_id,
            src.clone(),
            "quarantine",
            JournalPhase::Done,
        ))?;

        db.insert_quarantine_row(
            project_id,
            &src,
            &rec.quarantine_path,
            rec.allocated_bytes,
            now,
            expires_at,
        )?;
        meta_db.insert_quarantine_entry(
            &project_id.to_string(),
            &src,
            &rec.quarantine_path,
            rec.allocated_bytes,
            expires_at,
        )?;
    }

    journal.commit()?;
    meta_db.mark_batch_verified(&manifest_id)?;
    db.mark_project_hibernated(project_id, now, &manifest_id)?;

    journal.commit()?;

    Ok(PruneRunReport {
        dry_run: false,
        applied: true,
        project_root: canon_proj,
        manifest_path: Some(manifest_path),
        store_root: store.root().to_path_buf(),
        candidates,
        quarantined_dirs: q_records,
        total_quarantined_allocated_bytes: total_bytes,
        total_skipped_count,
        hibernated: true,
    })
}

/// Restore a hibernated project:
/// - Fast path: if quarantine directory still exists, atomically rename it back.
/// - Manifest replay: relink/copy verified blobs from store; recreate `__pycache__` empty.
/// - Missing blob fallback: report exact `"N of M files need a network restore"`,
///   then run `npm ci` / `uv sync` and report the real outcome.
pub fn wake_project(project_root: &Path, store_base: &Path, db: &IndexDb) -> Result<WakeReport> {
    let canon_proj = strip_extended_prefix(project_root);
    let manifest_path = canon_proj.join(".ai-cleaner").join("prune-manifest.json");
    let manifest: PruneManifest = if to_extended_path(&manifest_path).is_file() {
        let raw = fs::read_to_string(to_extended_path(&manifest_path))
            .map_err(|e| CleanerError::io(&manifest_path, e))?;
        serde_json::from_str(&raw).map_err(|e| CleanerError::Serialization(e.to_string()))?
    } else if let Some(raw) = db.load_latest_unrestored_manifest(&canon_proj)? {
        serde_json::from_str(&raw).map_err(|e| CleanerError::Serialization(e.to_string()))?
    } else {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::NoLockfile,
        });
    };

    let proj_fs = fs_identity::inspect_path(&canon_proj)?;
    let store = ContentStore::resolve_same_filesystem(store_base, &proj_fs)?;

    let mut dirs_restored_by_rename = 0usize;
    let mut empty_caches_recreated = 0usize;
    let mut files_relinked_from_store = 0usize;
    let mut files_missing_from_store = 0usize;
    let mut missing_dirs_needing_replay: BTreeSet<String> = BTreeSet::new();

    // Fast path: rename back any quarantined directories that still exist.
    for q in &manifest.quarantined_dirs {
        let dest = ensure_safe_rel_under_root(&canon_proj, &q.original_rel_path)?;
        if let Ok(meta) = fs::symlink_metadata(to_extended_path(&dest)) {
            if is_symlink_or_reparse(&meta) {
                return Err(CleanerError::Config(format!(
                    "refusing to restore over symlink or reparse point: {}",
                    dest.display()
                )));
            }
        }
        if to_extended_path(&q.quarantine_path).exists() && !to_extended_path(&dest).exists() {
            fs::rename(
                to_extended_path(&q.quarantine_path),
                to_extended_path(&dest),
            )
            .map_err(|e| CleanerError::io(&dest, e))?;
            dirs_restored_by_rename += 1;
        } else if q.is_empty_cache {
            fs::create_dir_all(to_extended_path(&dest)).map_err(|e| CleanerError::io(&dest, e))?;
            empty_caches_recreated += 1;
        } else if !to_extended_path(&dest).exists() {
            missing_dirs_needing_replay.insert(q.original_rel_path.clone());
        }
    }

    // Slow path: replay manifest entries for directories whose quarantine folder is gone.
    let total_manifest_files = manifest.entries.len();
    if !missing_dirs_needing_replay.is_empty() {
        for entry in &manifest.entries {
            let belongs = missing_dirs_needing_replay
                .iter()
                .any(|d| entry.rel_path.starts_with(d));
            if !belongs {
                continue;
            }
            let target = ensure_safe_rel_under_root(&canon_proj, &entry.rel_path)?;
            if let Ok(blob_path) = store.blob_path(&entry.blake3) {
                if blob_path.exists()
                    && verify_file_blake3(&blob_path, &entry.blake3).is_ok()
                    && restore_private_copy(&blob_path, &entry.blake3, &target).is_ok()
                {
                    apply_file_mode(&target, entry.mode);
                    files_relinked_from_store += 1;
                    continue;
                }
            }
            files_missing_from_store += 1;
        }
    }

    let mut network_restore_message = None;
    let mut network_restore_command = None;
    let mut network_restore_ok = None;
    let mut network_restore_output = None;

    if files_missing_from_store > 0 {
        let msg = format!(
            "{files_missing_from_store} of {total_manifest_files} files need a network restore"
        );
        network_restore_message = Some(msg);

        let cmd_pair = if manifest.has_npm_lockfile {
            Some((
                if cfg!(target_os = "windows") {
                    "npm.cmd"
                } else {
                    "npm"
                },
                vec!["ci"],
            ))
        } else if manifest.has_uv_lockfile {
            Some(("uv", vec!["sync"]))
        } else {
            None
        };

        if let Some((prog, args)) = cmd_pair {
            network_restore_command = Some(format!("{prog} {}", args.join(" ")));
            match Command::new(prog)
                .args(&args)
                .current_dir(&canon_proj)
                .output()
            {
                Ok(out) => {
                    let ok = out.status.success();
                    let combined = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    )
                    .trim()
                    .to_string();
                    network_restore_ok = Some(ok);
                    network_restore_output = Some(combined);
                }
                Err(err) => {
                    network_restore_ok = Some(false);
                    network_restore_output = Some(format!("failed running {prog}: {err}"));
                }
            }
        }
    }

    let now = unix_now_secs();
    db.mark_manifest_restored(manifest.project_id, now)?;
    db.clear_project_hibernation(manifest.project_id)?;

    let method = if !missing_dirs_needing_replay.is_empty() && dirs_restored_by_rename == 0 {
        "manifest_replay".to_string()
    } else if !missing_dirs_needing_replay.is_empty() {
        "hybrid_rename_and_replay".to_string()
    } else {
        "quarantine_rename".to_string()
    };

    Ok(WakeReport {
        project_root: canon_proj,
        method,
        dirs_restored_by_rename,
        files_relinked_from_store,
        empty_caches_recreated,
        files_missing_from_store,
        total_manifest_files,
        network_restore_message,
        network_restore_command,
        network_restore_ok,
        network_restore_output,
    })
}

/// Delete expired quarantine directories (older than `quarantine_days`), ONLY
/// when their manifest is NOT pending restore. Reports real reclaimed allocated bytes.
pub fn gc_quarantine(db: &IndexDb, now_secs: u64) -> Result<QuarantineGcReport> {
    let expired = db.list_expired_quarantine_rows(now_secs)?;
    let mut report = QuarantineGcReport::default();

    for row in expired {
        if db.project_has_pending_manifest(row.project_id)? {
            report.skipped_pending_manifest += 1;
            continue;
        }
        let qpath = to_extended_path(&row.quarantine_path);
        let mut freed = 0u64;
        if qpath.exists() {
            let (space, _) = metrics::measure_tree_space(&row.quarantine_path);
            freed = space.unique_inode_bytes;
            if qpath.is_dir() {
                fs::remove_dir_all(&qpath)
                    .map_err(|e| CleanerError::io(&row.quarantine_path, e))?;
            } else {
                fs::remove_file(&qpath).map_err(|e| CleanerError::io(&row.quarantine_path, e))?;
            }
        }
        db.mark_quarantine_row_purged(row.id, now_secs)?;
        report.entries_deleted += 1;
        report.bytes_reclaimed_allocated = report.bytes_reclaimed_allocated.saturating_add(freed);
    }

    Ok(report)
}

fn has_node_lockfile(ext_root: &Path) -> bool {
    [
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
    ]
    .iter()
    .any(|lf| ext_root.join(lf).is_file())
}

fn has_python_lockfile(ext_root: &Path) -> bool {
    if ext_root.join("uv.lock").is_file() || ext_root.join("poetry.lock").is_file() {
        return true;
    }
    let req = ext_root.join("requirements.txt");
    if let Ok(text) = fs::read_to_string(&req) {
        return requirements_pin_ratio(&text) >= MIN_PINNED_REQUIREMENTS_RATIO;
    }
    false
}

/// Compute the fraction of non-comment, non-blank lines in `requirements.txt` pinned with `==`.
pub fn requirements_pin_ratio(contents: &str) -> f64 {
    let mut total = 0usize;
    let mut pinned = 0usize;
    for raw in contents.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        total += 1;
        if line.contains("==") {
            pinned += 1;
        }
    }
    if total == 0 {
        0.0
    } else {
        (pinned as f64) / (total as f64)
    }
}

fn read_ci_and_container_configs(ext_root: &Path) -> String {
    let mut buf = String::new();
    for name in [
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".gitlab-ci.yml",
    ] {
        let p = ext_root.join(name);
        if let Ok(t) = fs::read_to_string(&p) {
            buf.push_str(&t);
            buf.push('\n');
        }
    }
    let wf_dir = ext_root.join(".github").join("workflows");
    if let Ok(rd) = fs::read_dir(&wf_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(t) = fs::read_to_string(&p) {
                    buf.push_str(&t);
                    buf.push('\n');
                }
            }
        }
    }
    buf
}

fn is_referenced_by_ci_or_docker(ci_text: &str, dir_name: &str) -> bool {
    if ci_text.is_empty() {
        return false;
    }
    let lower_text = ci_text.to_ascii_lowercase();
    let lower_name = dir_name.to_ascii_lowercase();
    lower_text.contains(&format!("/{lower_name}"))
        || lower_text.contains(&format!(" {lower_name}/"))
        || lower_text.contains(&format!(" {lower_name} "))
        || lower_text.contains(&format!("./{lower_name}"))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Reject absolute paths, drive prefixes, `..` traversal, `.`, and any existing
/// symlink/reparse point along the resolved relative path under `project_root`.
pub fn ensure_safe_rel_under_root(project_root: &Path, rel_str: &str) -> Result<PathBuf> {
    use std::path::Component;
    let rel = Path::new(rel_str);
    if rel_str.is_empty() || rel.is_absolute() {
        return Err(CleanerError::Config(format!(
            "rejected invalid relative path '{rel_str}': must be non-empty and relative"
        )));
    }
    let mut cur = strip_extended_prefix(project_root);
    let mut saw_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                saw_normal = true;
                cur.push(part);
                if let Ok(meta) = fs::symlink_metadata(to_extended_path(&cur)) {
                    if is_symlink_or_reparse(&meta) {
                        return Err(CleanerError::Config(format!(
                            "rejected symlink/reparse escape in path '{rel_str}' at {}",
                            cur.display()
                        )));
                    }
                }
            }
            Component::ParentDir
            | Component::CurDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(CleanerError::Config(format!(
                    "rejected path traversal or root component in '{rel_str}'"
                )));
            }
        }
    }
    if !saw_normal {
        return Err(CleanerError::Config(format!(
            "rejected empty relative path '{rel_str}'"
        )));
    }
    Ok(cur)
}

fn file_mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn apply_file_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// Result of inspecting or cleaning a Unity project's regenerable `Library/` cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityLibraryCleanReport {
    pub project_root: PathBuf,
    pub library_path: PathBuf,
    pub allocated_bytes: u64,
    pub applied: bool,
    pub purged_immediately: bool,
}

/// Real-time file-deletion progress snapshot emitted when purging caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionProgress {
    pub phase: String,
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_freed: u64,
    pub current_path: String,
}

struct CollectedDeleteTree {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    estimated_allocated_bytes: u64,
}

fn collect_tree_fast<F>(
    ext_dir: &Path,
    phase: &str,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(CollectedDeleteTree, bool)>
where
    F: FnMut(&DeletionProgress),
{
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut est_alloc = 0u64;
    let mut seen_count = 0u64;

    for entry in WalkDir::new(ext_dir).follow_links(false) {
        if cancel.load(Ordering::Relaxed) {
            return Ok((
                CollectedDeleteTree {
                    files,
                    dirs,
                    estimated_allocated_bytes: est_alloc,
                },
                true,
            ));
        }
        let entry = entry.map_err(|e| CleanerError::io(ext_dir, std::io::Error::other(e)))?;
        let ft = entry.file_type();
        let path = entry.path().to_path_buf();
        if ft.is_dir() && !ft.is_symlink() {
            dirs.push(path);
        } else {
            if let Ok(meta) = entry.metadata() {
                let len = meta.len();
                let alloc = if len == 0 { 0 } else { (len + 4095) & !4095 };
                est_alloc = est_alloc.saturating_add(alloc);
            }
            files.push(path);
            seen_count += 1;
            if seen_count.is_multiple_of(1000) {
                on_progress(&DeletionProgress {
                    phase: phase.to_string(),
                    files_done: 0,
                    files_total: seen_count,
                    bytes_freed: 0,
                    current_path: format!("Scanning {seen_count} files..."),
                });
            }
        }
    }
    Ok((
        CollectedDeleteTree {
            files,
            dirs,
            estimated_allocated_bytes: est_alloc,
        },
        false,
    ))
}

fn remove_single_file_fast(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) => {
            #[cfg(windows)]
            #[allow(clippy::permissions_set_readonly_false)]
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                if let Ok(meta) = fs::symlink_metadata(path) {
                    if meta.is_dir() {
                        return fs::remove_dir(path).map_err(|err| CleanerError::io(path, err));
                    }
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(path, perms);
                    }
                }
                return fs::remove_file(path).map_err(|err| CleanerError::io(path, err));
            }
            Err(CleanerError::io(path, e))
        }
    }
}

fn parallel_delete_collected<F>(
    mut tree: CollectedDeleteTree,
    phase: &str,
    files_done_offset: &mut u64,
    files_total_overall: u64,
    bytes_freed_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<bool>
where
    F: FnMut(&DeletionProgress),
{
    let total_files_in_tree = tree.files.len() as u64;
    let tree_allocated_bytes = tree.estimated_allocated_bytes;
    let total_denom = files_total_overall.max(1);
    let tree_denom = total_files_in_tree.max(1);

    if !tree.files.is_empty() {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        let next_idx = AtomicUsize::new(0);
        let done_in_tree = AtomicU64::new(0);
        let base_done = *files_done_offset;
        let first_err: Mutex<Option<CleanerError>> = Mutex::new(None);
        let (tx, rx) = std::sync::mpsc::channel::<DeletionProgress>();

        std::thread::scope(|s| {
            for _ in 0..workers {
                let worker_tx = tx.clone();
                let worker_files = &tree.files;
                let worker_first_err = &first_err;
                let worker_next_idx = &next_idx;
                let worker_done = &done_in_tree;
                s.spawn(move || loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    if worker_first_err.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let idx = worker_next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = worker_files.get(idx) else {
                        break;
                    };
                    if let Err(err) = remove_single_file_fast(path) {
                        if let Ok(mut g) = worker_first_err.lock() {
                            if g.is_none() {
                                *g = Some(err);
                            }
                        }
                        break;
                    }
                    let cur_tree_done = worker_done.fetch_add(1, Ordering::Relaxed) + 1;
                    if cur_tree_done.is_multiple_of(200) || cur_tree_done >= total_files_in_tree {
                        let overall_done = base_done.saturating_add(cur_tree_done).min(total_denom);
                        let tree_freed = tree_allocated_bytes
                            .saturating_mul(cur_tree_done.min(tree_denom))
                            / tree_denom;
                        let current_path = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_string();
                        let _ = worker_tx.send(DeletionProgress {
                            phase: phase.to_string(),
                            files_done: overall_done,
                            files_total: total_denom,
                            bytes_freed: bytes_freed_offset.saturating_add(tree_freed),
                            current_path,
                        });
                    }
                });
            }
            drop(tx);
            while let Ok(ev) = rx.recv() {
                on_progress(&ev);
            }
        });

        if let Ok(mut g) = first_err.into_inner() {
            if let Some(err) = g.take() {
                return Err(err);
            }
        }
        *files_done_offset = (*files_done_offset).saturating_add(total_files_in_tree);
    }

    if cancel.load(Ordering::Relaxed) {
        return Ok(true);
    }

    // Delete directories bottom-up so every parent becomes empty before removal.
    tree.dirs
        .sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for d in &tree.dirs {
        if cancel.load(Ordering::Relaxed) {
            return Ok(true);
        }
        if let Err(e) = fs::remove_dir(d) {
            // Only fail if directory still exists and isn't already gone.
            if d.exists() {
                return Err(CleanerError::io(d, e));
            }
        }
    }
    Ok(false)
}

/// Safely purge ONLY eligible Class A build caches (`.next`, `__pycache__`, `.turbo`, etc.)
/// directly from `project_root` when the user explicitly opts to immediately reclaim space.
/// Never touches Class B (`node_modules`/`.venv`) or Class C (`src/`, `dist/`, `build/`).
pub fn purge_class_a_caches_safely(project_root: &Path) -> Result<u64> {
    purge_class_a_caches_with_progress(project_root, &AtomicBool::new(false), |_| {})
}

/// Same as [`purge_class_a_caches_safely`] with real-time per-file deletion progress & cancellation.
pub fn purge_class_a_caches_with_progress<F>(
    project_root: &Path,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<u64>
where
    F: FnMut(&DeletionProgress),
{
    let canon_proj = strip_extended_prefix(project_root);
    let candidates = evaluate_prune_candidates(&canon_proj);
    let eligible: Vec<PruneCandidateDecision> = candidates
        .into_iter()
        .filter(|c| c.eligible && c.class == PruneClass::ClassA)
        .collect();
    if eligible.is_empty() {
        return Ok(0);
    }
    let open_pids = sys::find_open_handles_in_dir(&canon_proj);
    if !open_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::OpenHandles(open_pids),
        });
    }

    let mut collected = Vec::with_capacity(eligible.len());
    let mut total_files = 0u64;
    for cand in eligible {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let safe_target = ensure_safe_rel_under_root(&canon_proj, &cand.name)?;
        let ext_target = to_extended_path(&safe_target);
        if let Ok(meta) = fs::symlink_metadata(&ext_target) {
            if is_symlink_or_reparse(&meta) {
                return Err(CleanerError::Config(format!(
                    "refusing to delete symlink or reparse point: {}",
                    safe_target.display()
                )));
            }
            if meta.is_dir() {
                let (tree, was_cancelled) =
                    collect_tree_fast(&ext_target, "prune_caches", cancel, &mut on_progress)?;
                total_files = total_files.saturating_add(tree.files.len() as u64);
                collected.push((cand.name, cand.allocated_bytes, tree));
                if was_cancelled {
                    break;
                }
            }
        }
    }

    if collected.is_empty() {
        return Ok(0);
    }

    let mut reclaimed = 0u64;
    let mut files_done = 0u64;
    let total_denom = total_files.max(1);
    for (dir_name, alloc, mut tree) in collected {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        tree.estimated_allocated_bytes = alloc;
        on_progress(&DeletionProgress {
            phase: "prune_caches".to_string(),
            files_done,
            files_total: total_denom,
            bytes_freed: reclaimed,
            current_path: dir_name,
        });
        let was_cancelled = parallel_delete_collected(
            tree,
            "prune_caches",
            &mut files_done,
            total_denom,
            reclaimed,
            cancel,
            &mut on_progress,
        )?;
        reclaimed = reclaimed.saturating_add(alloc);
        if was_cancelled {
            break;
        }
    }
    Ok(reclaimed)
}

/// Inspect, quarantine, or purge a Unity project's regenerable `Library/` folder.
///
/// Requires both `ProjectSettings/ProjectVersion.txt` and `Packages/manifest.json`
/// so Unity can always regenerate `Library/` cleanly on next open.
pub fn clean_unity_library_cache(
    project_root: &Path,
    store_base: &Path,
    apply: bool,
    purge_immediately: bool,
) -> Result<UnityLibraryCleanReport> {
    clean_unity_library_cache_with_progress(
        project_root,
        store_base,
        apply,
        purge_immediately,
        &AtomicBool::new(false),
        |_| {},
    )
}

/// Same as [`clean_unity_library_cache`] with real-time per-file deletion progress & cancellation.
pub fn clean_unity_library_cache_with_progress<F>(
    project_root: &Path,
    store_base: &Path,
    apply: bool,
    purge_immediately: bool,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<UnityLibraryCleanReport>
where
    F: FnMut(&DeletionProgress),
{
    let canon_proj = strip_extended_prefix(project_root);
    let ext_root = to_extended_path(&canon_proj);
    if !ext_root
        .join("ProjectSettings")
        .join("ProjectVersion.txt")
        .is_file()
        || !ext_root.join("Packages").join("manifest.json").is_file()
    {
        return Err(CleanerError::Config(format!(
            "refusing Unity Library cleanup on {}: missing ProjectSettings/ProjectVersion.txt or Packages/manifest.json",
            canon_proj.display()
        )));
    }
    let lib_dir = ensure_safe_rel_under_root(&canon_proj, "Library")?;
    let ext_lib = to_extended_path(&lib_dir);
    let meta = fs::symlink_metadata(&ext_lib).map_err(|e| CleanerError::io(&lib_dir, e))?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(CleanerError::Config(format!(
            "refusing Unity Library cleanup: {} is not a regular directory",
            lib_dir.display()
        )));
    }
    if !apply {
        let (space, _) = metrics::measure_tree_space(&lib_dir);
        return Ok(UnityLibraryCleanReport {
            project_root: canon_proj,
            library_path: lib_dir,
            allocated_bytes: space.allocated_bytes,
            applied: false,
            purged_immediately: purge_immediately,
        });
    }
    let open_pids = sys::find_open_handles_in_dir(&lib_dir);
    if !open_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::OpenHandles(open_pids),
        });
    }

    on_progress(&DeletionProgress {
        phase: "unity_library".to_string(),
        files_done: 0,
        files_total: 1,
        bytes_freed: 0,
        current_path: "Scanning Library/ files...".to_string(),
    });
    let (tree, was_cancelled) =
        collect_tree_fast(&ext_lib, "unity_library", cancel, &mut on_progress)?;
    let allocated_bytes = tree.estimated_allocated_bytes;
    let total_files = (tree.files.len() as u64).max(1);

    if was_cancelled {
        return Ok(UnityLibraryCleanReport {
            project_root: canon_proj,
            library_path: lib_dir,
            allocated_bytes: 0,
            applied: false,
            purged_immediately: purge_immediately,
        });
    }

    if purge_immediately {
        let mut files_done = 0u64;
        on_progress(&DeletionProgress {
            phase: "unity_library".to_string(),
            files_done: 0,
            files_total: total_files,
            bytes_freed: 0,
            current_path: "Library/".to_string(),
        });
        let _ = parallel_delete_collected(
            tree,
            "unity_library",
            &mut files_done,
            total_files,
            0,
            cancel,
            &mut on_progress,
        )?;
        on_progress(&DeletionProgress {
            phase: "unity_library".to_string(),
            files_done: total_files,
            files_total: total_files,
            bytes_freed: allocated_bytes,
            current_path: "Library/ complete".to_string(),
        });
    } else {
        on_progress(&DeletionProgress {
            phase: "unity_library".to_string(),
            files_done: 0,
            files_total: 1,
            bytes_freed: 0,
            current_path: "Moving Library/ to quarantine...".to_string(),
        });
        let proj_fs = fs_identity::inspect_path(&canon_proj)?;
        let store = ContentStore::resolve_same_filesystem(store_base, &proj_fs)?;
        store.ensure_layout()?;
        let q_dest = store
            .quarantine_dir()
            .join(format!("unity-library-{}", unix_now_secs()));
        fs::create_dir_all(to_extended_path(&q_dest)).map_err(|e| CleanerError::io(&q_dest, e))?;
        let target_dest = q_dest.join("Library");
        fs::rename(&ext_lib, to_extended_path(&target_dest))
            .map_err(|e| CleanerError::io(&lib_dir, e))?;
        on_progress(&DeletionProgress {
            phase: "unity_library".to_string(),
            files_done: 1,
            files_total: 1,
            bytes_freed: allocated_bytes,
            current_path: "Quarantined Library/".to_string(),
        });
    }
    Ok(UnityLibraryCleanReport {
        project_root: canon_proj,
        library_path: lib_dir,
        allocated_bytes,
        applied: true,
        purged_immediately: purge_immediately,
    })
}
