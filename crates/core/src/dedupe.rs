//! Atomic `node_modules` deduplication, drift verification/repair, and undo.
//!
//! Covers Prompt 4:
//! - Scope: `node_modules` only; skips `pnpm`, Yarn Berry, and `bun` (`already store-backed`).
//! - Dry-run by default; `--apply` prints an explicit banner and requires `--yes`
//!   for the first 3 apply runs per project.
//! - Atomic execution per file:
//!     1. Stream-copy absent blob -> `blobs/.tmp/<uuid>` -> `sync_all` -> verify BLAKE3 -> rename.
//!     2. Create link at temp path in the SAME directory as target.
//!     3. Atomic `fs::rename(temp, target)` (MoveFileExW REPLACE_EXISTING on Windows).
//!     4. Journal `BEGIN -> STORED -> LINKED -> DONE` with group commit BEFORE first rename.
//! - Never sets read-only bits on blobs (Prompt 3 §2).
//! - Never follows, hashes, or replaces symlinks, FIFOs, sockets, `.bin`, or `.pnpm`.
//! - Link strategy chosen from PROBED filesystem capabilities (`Hardlink | Reflink | Clonefile | Copy`).
//! - Records `blob_origins` provenance from real `package.json` for `verify --repair`.
//! - `undo --last [--batch <id>]` replays journal in reverse, verifying every blob before restoring.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{Config, LinkStrategy};
use crate::db::{BlobOriginRow, IndexDb, ProjectLinkRow};
use crate::duplicates::detect_store_backed_project;
use crate::error::{CleanerError, Result};
use crate::fs_identity::{
    self, is_cloud_placeholder, is_reparse_or_symlink, probe_hardlink, probe_reflink,
    FilesystemInfo, LinkProbeOutcome, ReflinkProbeOutcome,
};
use crate::hasher::HashCache;
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics::{self, SpaceAccounting, SpaceAccumulator};
use crate::store::blobs::{
    self, hash_file_blake3, restore_private_copy, shard_threshold_for_fs, verify_file_blake3,
};
use crate::store::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use crate::store::planner::{build_dedupe_plan_with_progress, DedupePlan, PlannedFileAction};
use crate::store::{ContentStore, StoreMetaDb};
use crate::sys;

/// Number of initial `--apply` runs per project requiring explicit `--yes` confirmation.
pub const INITIAL_CONFIRM_RUNS: u64 = 3;

/// Active link mechanism selected from probed OS filesystem capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveLinkStrategy {
    Hardlink,
    Reflink,
    Clonefile,
    Copy,
}

impl EffectiveLinkStrategy {
    pub fn saves_space(self) -> bool {
        !matches!(self, Self::Copy)
    }
}

/// Real-time progress snapshot emitted during `dedupe` execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupeProgress {
    pub phase: String,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_processed: u64,
    #[serde(default)]
    pub current_item: Option<String>,
}

/// Result of planning or applying `dedupe` on a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupeRunReport {
    pub dry_run: bool,
    pub applied: bool,
    pub undo_token: Option<String>,
    pub project_root: PathBuf,
    pub store_root: PathBuf,
    pub strategy: EffectiveLinkStrategy,
    pub already_store_backed_reason: Option<String>,
    pub requires_yes_confirmation: bool,
    pub apply_run_number: u64,
    pub files_examined: u64,
    pub files_linked: u64,
    pub blobs_stored: u64,
    pub shards_created: u64,
    pub already_linked_noop: u64,
    pub symlinks_skipped: u64,
    pub before_space: SpaceAccounting,
    pub after_space: SpaceAccounting,
    pub reclaimed_allocated_bytes: u64,
    pub cancelled: bool,
    pub plan: DedupePlan,
}

/// One file verification entry emitted by `ai-cleaner verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyDriftItem {
    pub project_root: PathBuf,
    pub rel_path: String,
    pub full_path: PathBuf,
    pub expected_blob: String,
    pub actual_digest: Option<String>,
    pub status: VerifyItemStatus,
    pub repair_outcome: Option<String>,
}

/// Status of a verified `project_links` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyItemStatus {
    Ok,
    Drifted,
    MissingFile,
    MissingBlob,
}

/// Complete verification / repair report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub links_checked: u64,
    pub ok_count: u64,
    pub drifted_count: u64,
    pub missing_count: u64,
    pub repaired_count: u64,
    pub unrepairable_count: u64,
    pub items: Vec<VerifyDriftItem>,
}

/// Result of `ai-cleaner undo`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoReport {
    pub batch_id: String,
    pub files_restored: u64,
    pub bytes_restored: u64,
    pub skipped_already_private: u64,
    pub warnings: Vec<String>,
}

/// Determine the effective link strategy strictly from **probed** filesystem
/// capabilities and user config preference — never from FS name guesses alone.
pub fn choose_link_strategy(
    config: &Config,
    store_dir: &Path,
    target_dir: &Path,
    fs_info: &FilesystemInfo,
) -> Result<EffectiveLinkStrategy> {
    let reflink_probed_ok = if fs_info.supports_reflinks {
        matches!(
            probe_reflink(store_dir, target_dir),
            ReflinkProbeOutcome::Supported { .. }
        )
    } else {
        false
    };
    let probe = probe_hardlink(store_dir, target_dir);
    let probed_hardlink_ok = matches!(
        probe,
        LinkProbeOutcome::Supported {
            same_inode_verified: true
        }
    );

    match config.links.strategy {
        LinkStrategy::Reflink => {
            if reflink_probed_ok {
                if fs_info.fs_kind.to_ascii_lowercase().contains("apfs") {
                    Ok(EffectiveLinkStrategy::Clonefile)
                } else {
                    Ok(EffectiveLinkStrategy::Reflink)
                }
            } else {
                Err(CleanerError::UnsupportedFilesystem {
                    path: target_dir.to_path_buf(),
                    fs_type: fs_info.fs_kind.clone(),
                    reason: "configured for reflink-only, but runtime reflink probe failed on this mount"
                        .to_string(),
                })
            }
        }
        LinkStrategy::Hardlink => {
            if probed_hardlink_ok {
                Ok(EffectiveLinkStrategy::Hardlink)
            } else {
                Err(CleanerError::UnsupportedFilesystem {
                    path: target_dir.to_path_buf(),
                    fs_type: fs_info.fs_kind.clone(),
                    reason: format!("hard-link probe did not verify same-inode linking: {probe:?}"),
                })
            }
        }
        LinkStrategy::Auto => {
            if reflink_probed_ok {
                if fs_info.fs_kind.to_ascii_lowercase().contains("apfs") {
                    return Ok(EffectiveLinkStrategy::Clonefile);
                }
                return Ok(EffectiveLinkStrategy::Reflink);
            }
            if probed_hardlink_ok && fs_info.supports_hardlinks {
                Ok(EffectiveLinkStrategy::Hardlink)
            } else {
                Ok(EffectiveLinkStrategy::Copy)
            }
        }
    }
}

/// Execute dry-run simulation or atomic `--apply` deduplication on `project_root/node_modules`.
#[allow(clippy::too_many_arguments)]
pub fn run_dedupe_project<F>(
    project_root: &Path,
    store_base: &Path,
    excluded_roots: &[PathBuf],
    config: &Config,
    db: &mut IndexDb,
    apply: bool,
    yes: bool,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<DedupeRunReport>
where
    F: FnMut(&DedupeProgress),
{
    let canon_proj = strip_extended_prefix(project_root);
    if let Some(sb) = detect_store_backed_project(&canon_proj, None) {
        let proj_fs = fs_identity::inspect_path(&canon_proj)?;
        let empty_plan = DedupePlan {
            batch_id: Uuid::new_v4().to_string(),
            project_root: canon_proj.clone(),
            store_root: store_base.to_path_buf(),
            device_hex: proj_fs.device_hex.clone(),
            btrfs_subvol_id: proj_fs.btrfs_subvol_id,
            fs_kind: proj_fs.fs_kind.clone(),
            is_copy_only_fallback: false,
            ops: Vec::new(),
            skipped_reasons: vec![crate::store::planner::ProjectSkipInfo {
                project_root: canon_proj.clone(),
                reason: sb.reason.clone(),
            }],
            total_files_examined: 0,
            total_allocated_bytes: 0,
            new_blobs_allocated_bytes: 0,
            estimated_savings_allocated_bytes: 0,
            estimated_duration_ms: 0,
            required_free_bytes: 0,
            available_free_bytes: proj_fs.available_bytes,
        };
        return Ok(DedupeRunReport {
            dry_run: !apply,
            applied: false,
            undo_token: None,
            project_root: canon_proj,
            store_root: store_base.to_path_buf(),
            strategy: EffectiveLinkStrategy::Hardlink,
            already_store_backed_reason: Some(sb.reason),
            requires_yes_confirmation: false,
            apply_run_number: 0,
            files_examined: 0,
            files_linked: 0,
            blobs_stored: 0,
            shards_created: 0,
            already_linked_noop: 0,
            symlinks_skipped: 0,
            before_space: SpaceAccounting::default(),
            after_space: SpaceAccounting::default(),
            reclaimed_allocated_bytes: 0,
            cancelled: false,
            plan: empty_plan,
        });
    }

    let proj_fs = fs_identity::inspect_path(&canon_proj)?;
    let store = ContentStore::resolve_same_filesystem(store_base, &proj_fs)?;
    let mut all_excluded = excluded_roots.to_vec();
    all_excluded.push(store.root().to_path_buf());

    let nm_dir = canon_proj.join("node_modules");
    on_progress(&DedupeProgress {
        phase: "hash".to_string(),
        files_done: 0,
        files_total: 1,
        bytes_processed: 0,
        current_item: Some("Counting node_modules files...".to_string()),
    });
    let (before_space, total_nm_files) = if nm_dir.is_dir() {
        metrics::measure_tree_space(&nm_dir)
    } else {
        (SpaceAccounting::default(), 0)
    };

    // If the store doesn't exist yet in dry-run mode, inspect its nearest existing parent for FS parity.
    let store_fs = if store.root().exists() {
        fs_identity::inspect_path(store.root())?
    } else if let Some(parent) = store.root().ancestors().find(|a| a.exists()) {
        fs_identity::inspect_path(parent)?
    } else {
        proj_fs.clone()
    };

    let mut hash_cache = HashCache::new();
    let plan_total = total_nm_files.max(1) as usize;
    let plan = build_dedupe_plan_with_progress(
        &canon_proj,
        store.root(),
        &all_excluded,
        &proj_fs,
        &store_fs,
        None,
        &mut hash_cache,
        cancel,
        |examined, cur_path| {
            let item = cur_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string());
            on_progress(&DedupeProgress {
                phase: "hash".to_string(),
                files_done: (examined as usize).min(plan_total),
                files_total: plan_total,
                bytes_processed: 0,
                current_item: item,
            });
        },
    )?;

    let project_id = db.ensure_project_id(&canon_proj, &proj_fs)?;
    let prior_apply_count = db.get_apply_count(project_id)?;
    let requires_yes_confirmation = prior_apply_count < INITIAL_CONFIRM_RUNS;

    let symlinks_skipped = plan
        .ops
        .iter()
        .filter(|o| o.action == PlannedFileAction::SkipNonRegular)
        .count() as u64;
    let already_linked_noop = plan
        .ops
        .iter()
        .filter(|o| o.action == PlannedFileAction::AlreadyLinkedNoOp)
        .count() as u64;

    if !apply {
        // Dry-run: probe on store dir ONLY if store already exists; otherwise infer from proj_fs.
        let strategy = if store.blobs_dir().exists() && nm_dir.exists() {
            choose_link_strategy(config, store.blobs_dir(), &nm_dir, &proj_fs)
                .unwrap_or(EffectiveLinkStrategy::Hardlink)
        } else if proj_fs.supports_reflinks {
            EffectiveLinkStrategy::Reflink
        } else if proj_fs.supports_hardlinks {
            EffectiveLinkStrategy::Hardlink
        } else {
            EffectiveLinkStrategy::Copy
        };

        return Ok(DedupeRunReport {
            dry_run: true,
            applied: false,
            undo_token: None,
            project_root: canon_proj,
            store_root: store.root().to_path_buf(),
            strategy,
            already_store_backed_reason: None,
            requires_yes_confirmation,
            apply_run_number: prior_apply_count,
            files_examined: plan.total_files_examined,
            files_linked: plan.actionable_count() as u64,
            blobs_stored: 0,
            shards_created: 0,
            already_linked_noop,
            symlinks_skipped,
            before_space,
            after_space: before_space,
            reclaimed_allocated_bytes: if strategy.saves_space() {
                plan.estimated_savings_allocated_bytes
            } else {
                0
            },
            cancelled: false,
            plan,
        });
    }

    if requires_yes_confirmation && !yes {
        return Err(CleanerError::Aborted {
            op_id: plan.batch_id,
            completed: 0,
            failed: 0,
            reason: format!(
                "this will modify files in {} (apply run {} of first {INITIAL_CONFIRM_RUNS} runs requires --yes)",
                canon_proj.display(),
                prior_apply_count + 1
            ),
        });
    }

    if plan.actionable_count() == 0 {
        return Ok(DedupeRunReport {
            dry_run: false,
            applied: false,
            undo_token: None,
            project_root: canon_proj,
            store_root: store.root().to_path_buf(),
            strategy: EffectiveLinkStrategy::Hardlink,
            already_store_backed_reason: None,
            requires_yes_confirmation,
            apply_run_number: prior_apply_count,
            files_examined: plan.total_files_examined,
            files_linked: 0,
            blobs_stored: 0,
            shards_created: 0,
            already_linked_noop,
            symlinks_skipped,
            before_space,
            after_space: before_space,
            reclaimed_allocated_bytes: 0,
            cancelled: false,
            plan,
        });
    }

    // Prepare store layout and probe link capability right before mutating.
    store.ensure_layout()?;
    let strategy = choose_link_strategy(config, store.blobs_dir(), &nm_dir, &proj_fs)?;
    let mut actual_strategy = strategy;
    let shard_threshold = shard_threshold_for_fs(&proj_fs.fs_kind);

    let started_at = unix_now_secs();
    db.record_operation(&plan.batch_id, "dedupe", "running", started_at, None, "{}")?;

    let mut journal = WriteAheadJournal::open(store.journal_path())?;
    let meta_db = StoreMetaDb::open(store.meta_db_path())?;

    let total_actionable = plan.actionable_count();
    let mut done_count: usize = 0;
    let mut bytes_processed: u64 = 0;
    let mut files_linked: u64 = 0;
    let mut blobs_stored: u64 = 0;
    let mut shards_created: u64 = 0;
    let mut new_blobs_alloc: u64 = 0;
    let mut linked_target_alloc: u64 = 0;
    let mut cancelled = false;
    let mut shard_cache: HashMap<String, (PathBuf, u64)> = HashMap::new();
    let mut touched_blob_refcounts: HashMap<String, u64> = HashMap::new();

    // Batch all SQLite inserts/updates inside periodic transactions so we don't
    // pay a full fsync per file (cuts 300k commits down to ~600 commits).
    const DB_TX_BATCH_SIZE: usize = 500;
    db.connection().execute_batch("BEGIN IMMEDIATE;")?;
    meta_db.connection().execute_batch("BEGIN IMMEDIATE;")?;
    let mut tx_ops: usize = 0;

    let loop_res: Result<()> = (|| {
        for op in &plan.ops {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            if !matches!(
                op.action,
                PlannedFileAction::StoreAndLink
                    | PlannedFileAction::LinkExisting
                    | PlannedFileAction::CreateShardAndLink
            ) {
                continue;
            }

            let op_id = Uuid::new_v4().to_string();

            // Journal BEGIN (group commit).
            journal.enqueue(JournalEntry::with_batch(
                &op_id,
                &plan.batch_id,
                op.target_path.clone(),
                &op.blob_id,
                JournalPhase::Begin,
            ))?;

            // Step 1: ensure primary blob exists in store (ordinary writable file, sync'd, BLAKE3 verified).
            let primary_path = store.blob_path(&op.blob_id)?;
            if !primary_path.exists() {
                let (_hex, stored_size) = blobs::ingest_copy_verified(
                    &op.target_path,
                    store.blobs_dir(),
                    &primary_path,
                    Some(&op.blob_id),
                )?;
                let alloc = sys::query_allocated_bytes(&primary_path).unwrap_or(stored_size);
                meta_db.upsert_blob(&op.blob_id, stored_size, alloc)?;
                blobs_stored += 1;
                new_blobs_alloc = new_blobs_alloc.saturating_add(alloc);
                shard_cache.insert(op.blob_id.clone(), (primary_path.clone(), 1));
            }

            journal.enqueue(JournalEntry::with_batch(
                &op_id,
                &plan.batch_id,
                op.target_path.clone(),
                &op.blob_id,
                JournalPhase::Stored,
            ))?;

            // Step 2: select shard using in-memory link-count cache (refreshes from OS only at rollover).
            let shard_path = match shard_cache.get_mut(&op.blob_id) {
                Some((cached_path, cached_links))
                    if shard_threshold.is_none_or(|lim| *cached_links + 1 < lim) =>
                {
                    *cached_links += 1;
                    cached_path.clone()
                }
                _ => {
                    let shard = store.acquire_link_target(&op.blob_id, shard_threshold)?;
                    if shard.newly_created_shard {
                        shards_created += 1;
                        new_blobs_alloc = new_blobs_alloc.saturating_add(op.allocated_bytes);
                    }
                    let cur = shard.real_link_count.saturating_add(1);
                    shard_cache.insert(op.blob_id.clone(), (shard.path.clone(), cur));
                    shard.path
                }
            };

            // Step 3: create link at temp path in the SAME directory as target.
            let ext_target = to_extended_path(&op.target_path);
            let parent_dir = ext_target.parent().ok_or_else(|| {
                CleanerError::io(
                    &op.target_path,
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent"),
                )
            })?;
            let tmp_link = parent_dir.join(format!(".ai-cleaner-link-{}", Uuid::new_v4()));

            let link_res = match strategy {
                EffectiveLinkStrategy::Hardlink => {
                    fs::hard_link(to_extended_path(&shard_path), &tmp_link)
                }
                EffectiveLinkStrategy::Reflink | EffectiveLinkStrategy::Clonefile => {
                    match sys::reflink_file(&shard_path, &tmp_link) {
                        Ok(()) => Ok(()),
                        Err(e) if sys::is_cross_device_error(&e) => Err(e),
                        Err(e)
                            if config.links.strategy == LinkStrategy::Auto
                                && sys::is_reflink_unsupported_error(&e) =>
                        {
                            actual_strategy = EffectiveLinkStrategy::Hardlink;
                            fs::hard_link(to_extended_path(&shard_path), &tmp_link)
                        }
                        Err(e) => Err(e),
                    }
                }
                EffectiveLinkStrategy::Copy => {
                    fs::copy(to_extended_path(&shard_path), &tmp_link).map(|_| ())
                }
            };

            if let Err(err) = link_res {
                let _ = fs::remove_file(&tmp_link);
                journal.append(&JournalEntry::with_batch(
                    &op_id,
                    &plan.batch_id,
                    op.target_path.clone(),
                    &op.blob_id,
                    JournalPhase::Failed,
                ))?;
                return Err(CleanerError::io(&op.target_path, err));
            }

            journal.enqueue(JournalEntry::with_batch(
                &op_id,
                &plan.batch_id,
                op.target_path.clone(),
                &op.blob_id,
                JournalPhase::Linked,
            ))?;
            if done_count == 0 {
                // Flush before the very first rename in the batch; subsequent ops use group commit.
                journal.flush_and_sync()?;
            }

            // Step 4: atomic rename over target.
            if let Err(err) = fs::rename(&tmp_link, &ext_target) {
                let _ = fs::remove_file(&tmp_link);
                journal.append(&JournalEntry::with_batch(
                    &op_id,
                    &plan.batch_id,
                    op.target_path.clone(),
                    &op.blob_id,
                    JournalPhase::Failed,
                ))?;
                return Err(CleanerError::io(&op.target_path, err));
            }

            // Step 5: journal DONE and update refcounts / project_links / provenance.
            journal.enqueue(JournalEntry::with_batch(
                &op_id,
                &plan.batch_id,
                op.target_path.clone(),
                &op.blob_id,
                JournalPhase::Done,
            ))?;

            let new_refcount = shard_cache
                .get(&op.blob_id)
                .map(|(_, c)| c.saturating_sub(1).max(1))
                .unwrap_or(1);
            touched_blob_refcounts.insert(op.blob_id.clone(), new_refcount);

            let rel_path = op
                .target_path
                .strip_prefix(&canon_proj)
                .unwrap_or(&op.target_path)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            let prov = op.provenance.as_ref().map(|p| {
                (
                    p.ecosystem.as_str(),
                    p.package_name.as_str(),
                    p.version.as_str(),
                    p.inner_path.as_str(),
                )
            });
            db.record_dedupe_link(
                project_id,
                &rel_path,
                &op.blob_id,
                &proj_fs.device_hex,
                op.apparent_bytes,
                new_refcount,
                prov,
            )?;

            files_linked += 1;
            done_count += 1;
            bytes_processed = bytes_processed.saturating_add(op.allocated_bytes);
            linked_target_alloc = linked_target_alloc.saturating_add(op.allocated_bytes);
            tx_ops += 1;

            if tx_ops >= DB_TX_BATCH_SIZE {
                db.connection().execute_batch("COMMIT; BEGIN IMMEDIATE;")?;
                meta_db
                    .connection()
                    .execute_batch("COMMIT; BEGIN IMMEDIATE;")?;
                tx_ops = 0;
            }

            if done_count.is_multiple_of(200) || done_count == total_actionable {
                let item = op
                    .target_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string());
                on_progress(&DedupeProgress {
                    phase: "dedupe".to_string(),
                    files_done: done_count,
                    files_total: total_actionable,
                    bytes_processed,
                    current_item: item,
                });
            }
        }

        for (blob_id, refcount) in &touched_blob_refcounts {
            meta_db.set_blob_refcount(blob_id, *refcount)?;
        }
        Ok(())
    })();

    if loop_res.is_err() {
        let _ = db.connection().execute_batch("ROLLBACK;");
        let _ = meta_db.connection().execute_batch("ROLLBACK;");
        loop_res?;
    }
    db.connection().execute_batch("COMMIT;")?;
    meta_db.connection().execute_batch("COMMIT;")?;

    journal.commit()?;
    if !cancelled {
        meta_db.mark_batch_verified(&plan.batch_id)?;
    }

    let apply_run_number = db.increment_apply_count(project_id)?;

    let mut after_acc = SpaceAccumulator::new();
    if nm_dir.is_dir() {
        metrics::measure_tree_into(&nm_dir, &mut after_acc);
    }
    let after_space = after_acc.totals();

    let reclaimed_allocated_bytes = if actual_strategy.saves_space() {
        linked_target_alloc.saturating_sub(new_blobs_alloc)
    } else {
        0
    };

    let stats_json = serde_json::json!({
        "files_linked": files_linked,
        "blobs_stored": blobs_stored,
        "shards_created": shards_created,
        "strategy": actual_strategy,
        "reclaimed_allocated_bytes": reclaimed_allocated_bytes,
        "cancelled": cancelled,
    })
    .to_string();
    db.record_operation(
        &plan.batch_id,
        "dedupe",
        if cancelled { "cancelled" } else { "done" },
        started_at,
        Some(unix_now_secs()),
        &stats_json,
    )?;

    journal.commit()?;

    Ok(DedupeRunReport {
        dry_run: false,
        applied: true,
        undo_token: Some(plan.batch_id.clone()),
        project_root: canon_proj,
        store_root: store.root().to_path_buf(),
        strategy: actual_strategy,
        already_store_backed_reason: None,
        requires_yes_confirmation,
        apply_run_number,
        files_examined: plan.total_files_examined,
        files_linked,
        blobs_stored,
        shards_created,
        already_linked_noop,
        symlinks_skipped,
        before_space,
        after_space,
        reclaimed_allocated_bytes,
        cancelled,
        plan,
    })
}

/// Re-walk `project_links`, recompute BLAKE3 hashes, flag real drift, and
/// optionally `--repair` drifted files from `blob_origins` provenance via
/// local npm cache or upstream npm registry.
pub fn verify_and_repair_links(
    db: &IndexDb,
    store_base: &Path,
    project_filter: Option<&str>,
    repair: bool,
) -> Result<VerifyReport> {
    let links = db.load_project_links(project_filter)?;
    let mut report = VerifyReport::default();

    for link in links {
        report.links_checked += 1;
        let full_path = link.project_root.join(&link.rel_path);
        let proj_fs = fs_identity::inspect_path(&link.project_root);
        let store = match proj_fs {
            Ok(ref info) => ContentStore::resolve_same_filesystem(store_base, info).ok(),
            Err(_) => None,
        };

        if !to_extended_path(&full_path).exists() {
            report.missing_count += 1;
            let mut item = VerifyDriftItem {
                project_root: link.project_root.clone(),
                rel_path: link.rel_path.clone(),
                full_path: full_path.clone(),
                expected_blob: link.blob_id.clone(),
                actual_digest: None,
                status: VerifyItemStatus::MissingFile,
                repair_outcome: None,
            };
            if repair {
                if let Some(ref st) = store {
                    match repair_single_link(db, st, &link, &full_path) {
                        Ok(msg) => {
                            report.repaired_count += 1;
                            item.repair_outcome = Some(msg);
                        }
                        Err(msg) => {
                            report.unrepairable_count += 1;
                            item.repair_outcome = Some(msg);
                        }
                    }
                }
            }
            report.items.push(item);
            continue;
        }

        let Ok((actual, _)) = hash_file_blake3(&full_path) else {
            report.missing_count += 1;
            continue;
        };

        if actual.eq_ignore_ascii_case(&link.blob_id) {
            // Also ensure store blob wasn't corrupted separately.
            if let Some(ref st) = store {
                if st.verify_blob(&link.blob_id).is_err() {
                    report.drifted_count += 1;
                    let mut item = VerifyDriftItem {
                        project_root: link.project_root.clone(),
                        rel_path: link.rel_path.clone(),
                        full_path: full_path.clone(),
                        expected_blob: link.blob_id.clone(),
                        actual_digest: Some(actual),
                        status: VerifyItemStatus::MissingBlob,
                        repair_outcome: None,
                    };
                    if repair {
                        match repair_single_link(db, st, &link, &full_path) {
                            Ok(msg) => {
                                report.repaired_count += 1;
                                item.repair_outcome = Some(msg);
                            }
                            Err(msg) => {
                                report.unrepairable_count += 1;
                                item.repair_outcome = Some(msg);
                            }
                        }
                    }
                    report.items.push(item);
                    continue;
                }
            }

            report.ok_count += 1;
            continue;
        }

        // Real drift detected!
        report.drifted_count += 1;
        let mut item = VerifyDriftItem {
            project_root: link.project_root.clone(),
            rel_path: link.rel_path.clone(),
            full_path: full_path.clone(),
            expected_blob: link.blob_id.clone(),
            actual_digest: Some(actual),
            status: VerifyItemStatus::Drifted,
            repair_outcome: None,
        };

        if repair {
            if let Some(ref st) = store {
                match repair_single_link(db, st, &link, &full_path) {
                    Ok(msg) => {
                        report.repaired_count += 1;
                        item.repair_outcome = Some(msg);
                    }
                    Err(msg) => {
                        report.unrepairable_count += 1;
                        item.repair_outcome = Some(msg);
                    }
                }
            } else {
                report.unrepairable_count += 1;
                item.repair_outcome = Some(
                    "missing provenance or store unavailable; re-run `npm install`".to_string(),
                );
            }
        }
        report.items.push(item);
    }

    Ok(report)
}

fn repair_single_link(
    db: &IndexDb,
    store: &ContentStore,
    link: &ProjectLinkRow,
    full_path: &Path,
) -> std::result::Result<String, String> {
    let origins = db
        .load_blob_origins(&link.blob_id)
        .map_err(|e| format!("failed reading provenance: {e}"))?;
    if origins.is_empty() {
        return Err(format!(
            "missing provenance in blob_origins for {}; cannot derive repair source — re-run `npm install`",
            full_path.display()
        ));
    }

    for origin in &origins {
        if let Ok(repaired_dir) = fetch_origin_file_from_npm(origin, &link.blob_id) {
            store
                .ensure_layout()
                .map_err(|e| format!("failed preparing store: {e}"))?;
            let blob_dest = store
                .blob_path(&link.blob_id)
                .map_err(|e| format!("invalid blob path: {e}"))?;
            // Replace drifted store blob cleanly if needed.
            if blob_dest.exists() && verify_file_blake3(&blob_dest, &link.blob_id).is_err() {
                let _ = fs::remove_file(&blob_dest);
            }
            blobs::ingest_copy_verified(
                &repaired_dir.file_path,
                store.blobs_dir(),
                &blob_dest,
                Some(&link.blob_id),
            )
            .map_err(|e| format!("failed staging repaired blob: {e}"))?;

            let ext_target = to_extended_path(full_path);
            let parent = ext_target
                .parent()
                .ok_or_else(|| "target has no parent dir".to_string())?;
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
            let tmp_link = parent.join(format!(".ai-cleaner-repair-{}", Uuid::new_v4()));
            fs::hard_link(to_extended_path(&blob_dest), &tmp_link)
                .map_err(|e| format!("hard_link repair failed: {e}"))?;
            fs::rename(&tmp_link, &ext_target).map_err(|e| {
                let _ = fs::remove_file(&tmp_link);
                format!("rename repair failed: {e}")
            })?;

            return Ok(format!(
                "repaired from {}@{} ({})",
                origin.package_name, origin.version, origin.inner_path
            ));
        }
    }

    Err(format!(
        "could not retrieve matching verified file for {} from npm cache/registry; re-run `npm install`",
        full_path.display()
    ))
}

struct EphemeralRepairFile {
    dir: PathBuf,
    file_path: PathBuf,
}

impl Drop for EphemeralRepairFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn fetch_origin_file_from_npm(
    origin: &BlobOriginRow,
    expected_blake3: &str,
) -> std::result::Result<EphemeralRepairFile, String> {
    if origin.ecosystem != "npm" {
        return Err(format!(
            "unsupported repair ecosystem '{}'",
            origin.ecosystem
        ));
    }

    let tmp_dir = std::env::temp_dir().join(format!("ai-cleaner-repair-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("tempdir error: {e}"))?;
    let spec = format!("{}@{}", origin.package_name, origin.version);
    let npm_cmd = if cfg!(target_os = "windows") {
        "npm.cmd"
    } else {
        "npm"
    };

    // Use `npm pack <pkg>@<ver> --pack-destination <tmp>` (checks local npm cache first,
    // fetches from registry when needed).
    let pack = Command::new(npm_cmd)
        .args(["pack", &spec, "--pack-destination"])
        .arg(&tmp_dir)
        .output()
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("failed spawning {npm_cmd} pack: {e}")
        })?;
    if !pack.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "npm pack {spec} failed: {}",
            String::from_utf8_lossy(&pack.stderr).trim()
        ));
    }

    let tgz_path = fs::read_dir(&tmp_dir)
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("readdir error: {e}")
        })?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tgz"))
        .ok_or_else(|| {
            let _ = fs::remove_dir_all(&tmp_dir);
            "npm pack produced no .tgz archive".to_string()
        })?;

    let extract_dir = tmp_dir.join("extracted");
    if let Err(e) = fs::create_dir_all(&extract_dir) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("mkdir error: {e}"));
    }

    let extract = Command::new("tar")
        .args(["-xzf"])
        .arg(&tgz_path)
        .args(["-C"])
        .arg(&extract_dir)
        .output()
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("failed running tar: {e}")
        })?;
    if !extract.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&extract.stderr).trim()
        ));
    }

    // npm tarballs always unpack under `package/<inner_path>`.
    let candidate = extract_dir.join("package").join(&origin.inner_path);
    if !candidate.is_file() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "extracted tarball missing package/{}",
            origin.inner_path
        ));
    }

    if let Err(e) = verify_file_blake3(&candidate, expected_blake3) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("extracted file hash mismatch: {e}"));
    }

    Ok(EphemeralRepairFile {
        dir: tmp_dir,
        file_path: candidate,
    })
}

/// Replay the latest `DONE` batch (or explicit `batch_id`) in reverse order:
/// verify each store blob's BLAKE3 hash first, then replace the hard link with
/// a private writable copy of that content.
pub fn undo_batch(
    db: &IndexDb,
    store_base: &Path,
    batch_filter: Option<&str>,
) -> Result<UndoReport> {
    let stores = crate::store::discover_stores(store_base);
    // Also check any drive/volume stores recorded in `index.db` projects.
    let mut candidate_stores: Vec<ContentStore> = stores;
    if let Ok(projects) = db.load_indexed_projects() {
        for proj in projects {
            if let Ok(info) = fs_identity::inspect_path(&proj.root_path) {
                if let Ok(st) = ContentStore::resolve_same_filesystem(store_base, &info) {
                    if !candidate_stores.iter().any(|c| c.root() == st.root()) {
                        candidate_stores.push(st);
                    }
                }
            }
        }
    }

    let mut target_store: Option<ContentStore> = None;
    let mut target_entries: Vec<JournalEntry> = Vec::new();
    let mut chosen_batch_id: Option<String> = None;
    let mut newest_ts: u64 = 0;

    for st in candidate_stores {
        let entries = WriteAheadJournal::read_all(st.journal_path())?;
        if entries.is_empty() {
            continue;
        }
        // Group latest phase per op_id.
        let mut latest_per_op: std::collections::BTreeMap<(String, PathBuf), JournalEntry> =
            std::collections::BTreeMap::new();
        for e in &entries {
            latest_per_op.insert((e.op_id.clone(), e.path.clone()), e.clone());
        }

        // Find matching DONE entries.
        let mut batches_done: std::collections::BTreeMap<String, Vec<JournalEntry>> =
            std::collections::BTreeMap::new();
        for e in latest_per_op.into_values() {
            if e.phase == JournalPhase::Done {
                batches_done.entry(e.batch_id.clone()).or_default().push(e);
            }
        }

        if let Some(wanted) = batch_filter {
            if let Some(list) = batches_done.remove(wanted) {
                target_store = Some(st);
                target_entries = list;
                chosen_batch_id = Some(wanted.to_string());
                break;
            }
        } else {
            for (bid, list) in batches_done {
                let max_ts = list.iter().map(|e| e.ts).max().unwrap_or(0);
                if max_ts >= newest_ts {
                    newest_ts = max_ts;
                    chosen_batch_id = Some(bid);
                    target_entries = list;
                    target_store = Some(st.clone());
                }
            }
        }
    }

    let (Some(store), Some(batch_id)) = (target_store, chosen_batch_id) else {
        return Err(CleanerError::PreconditionFailed {
            project: store_base.to_path_buf(),
            reason: crate::error::PreconditionReason::NoLockfile,
        });
    };

    // Replay in reverse chronological order.
    target_entries.reverse();
    let mut journal = WriteAheadJournal::open(store.journal_path())?;
    let meta_db = StoreMetaDb::open(store.meta_db_path())?;
    let mut report = UndoReport {
        batch_id: batch_id.clone(),
        ..Default::default()
    };

    let all_known_links = db.load_project_links(None).unwrap_or_default();

    for entry in &target_entries {
        let blob_path = store.blob_path(&entry.blob_id)?;
        if !blob_path.exists() {
            return Err(CleanerError::StoreIntegrity {
                blob: entry.blob_id.clone(),
                expected: "present verified store blob for undo".to_string(),
                actual: "missing".to_string(),
            });
        }

        // Verify store blob BLAKE3 BEFORE restoring — never restore an unverified blob.
        let verified_bytes = verify_file_blake3(&blob_path, &entry.blob_id)?;

        // Check if target already has a distinct private inode.
        if !to_extended_path(&entry.path).exists() {
            report.warnings.push(format!(
                "target missing during undo (recreated from verified blob): {}",
                entry.path.display()
            ));
        }

        let restored_len = restore_private_copy(&blob_path, &entry.blob_id, &entry.path)?;
        let _ = verified_bytes;
        report.files_restored += 1;
        report.bytes_restored = report.bytes_restored.saturating_add(restored_len);

        journal.enqueue(JournalEntry::with_batch(
            &entry.op_id,
            &batch_id,
            entry.path.clone(),
            &entry.blob_id,
            JournalPhase::RolledBack,
        ))?;

        let _ = meta_db.increment_refcount(&entry.blob_id, -1);

        // Clean up matching `project_links` row if indexed.
        for link in &all_known_links {
            if link.project_root.join(&link.rel_path) == entry.path {
                let _ = db.remove_project_link_and_decrement(
                    &link.project_root,
                    &link.rel_path,
                    &link.blob_id,
                );
            }
        }
    }

    journal.commit()?;
    Ok(report)
}

/// Discover candidate project roots that have a `node_modules` directory from `index.db`
/// or an explicit `--project` argument.
pub fn resolve_dedupe_targets(db: &IndexDb, project_arg: Option<&str>) -> Result<Vec<PathBuf>> {
    if let Some(arg) = project_arg {
        // Support numeric project_id from `projects` table OR direct filesystem path.
        if let Ok(pid) = arg.parse::<i64>() {
            let mut stmt = db
                .connection()
                .prepare("SELECT root_path FROM projects WHERE id = ?1;")?;
            let found: Option<String> = stmt.query_row([pid], |r| r.get(0)).ok();
            if let Some(p) = found {
                return Ok(vec![PathBuf::from(p)]);
            }
        }
        return Ok(vec![PathBuf::from(arg)]);
    }

    let rows = db.load_indexed_projects()?;
    let mut targets: BTreeSet<PathBuf> = BTreeSet::new();
    for r in rows {
        if r.root_path.join("node_modules").is_dir() {
            targets.insert(r.root_path);
        }
    }
    Ok(targets.into_iter().collect())
}

/// Share status for one top-level `node_modules` package (Level 2 expanded view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageShareStatus {
    Shared,
    Unique,
    AlreadyLinked,
}

/// Per-package library breakdown (`node_modules` only; never per-file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageLibraryEntry {
    pub package_name: String,
    pub version: Option<String>,
    pub allocated_bytes: u64,
    pub shared_bytes: u64,
    pub unique_bytes: u64,
    pub already_linked_bytes: u64,
    pub status: PackageShareStatus,
}

/// How non-`node_modules` libraries/caches (`.venv`, `target/`, `.next`, etc.) are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonHardlinkLibraryHandling {
    ReportAndPrune,
    ReflinkEligible,
}

/// Summary of a non-`node_modules` library/build directory inside a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonHardlinkLibraryInfo {
    pub dir_name: String,
    pub allocated_bytes: u64,
    pub handling: NonHardlinkLibraryHandling,
    pub reason: String,
}

/// Level 1 (default) per-project library summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLibrarySummary {
    pub project_root: PathBuf,
    pub device_hex: String,
    pub fs_kind: String,
    pub node_modules_total_bytes: u64,
    pub shared_with_other_projects_bytes: u64,
    pub unique_bytes: u64,
    pub already_linked_bytes: u64,
    pub shared_package_count: usize,
    pub total_package_count: usize,
    pub other_libraries: Vec<NonHardlinkLibraryInfo>,
}

/// Outcome of attempting CoW reflink deduplication on `.venv` or `target/`.
///
/// Strictly gated on a live runtime reflink probe (`clonefile`/`FICLONE`):
/// never falls back to hard links because pip/uv/cargo rewrite metadata in place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowReflinkReport {
    pub target_dir: PathBuf,
    pub probed_supported: bool,
    pub applied: bool,
    pub files_reflinked: u64,
    pub reclaimed_allocated_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
struct RawPkgInfo {
    package_name: String,
    version: Option<String>,
    allocated_bytes: u64,
    already_linked_bytes: u64,
}

/// Summarize Level 1 library metrics for all `project_roots` (never per-file).
pub fn summarize_project_libraries(
    project_roots: &[PathBuf],
    store_base: Option<&Path>,
    db: Option<&IndexDb>,
) -> Vec<ProjectLibrarySummary> {
    let mut pkg_map: BTreeMap<PathBuf, Vec<RawPkgInfo>> = BTreeMap::new();
    let mut fs_cache: BTreeMap<PathBuf, FilesystemInfo> = BTreeMap::new();
    let mut pkg_project_owners: HashMap<(String, String, Option<String>), HashSet<PathBuf>> =
        HashMap::new();

    // Collect top-level package stats per project and index `(device_hex, name, version) -> projects`.
    for root in project_roots {
        let clean_root = strip_extended_prefix(root);
        let Ok(fs_info) = fs_identity::inspect_path(&clean_root) else {
            continue;
        };
        let dev = fs_info.device_hex.clone();
        fs_cache.insert(clean_root.clone(), fs_info);

        let pkgs = scan_top_level_node_packages(&clean_root, db);
        for p in &pkgs {
            pkg_project_owners
                .entry((dev.clone(), p.package_name.clone(), p.version.clone()))
                .or_default()
                .insert(clean_root.clone());
        }
        pkg_map.insert(clean_root, pkgs);
    }

    let mut summaries = Vec::new();
    for root in project_roots {
        let clean_root = strip_extended_prefix(root);
        let Some(fs_info) = fs_cache.get(&clean_root) else {
            continue;
        };
        let pkgs = pkg_map.get(&clean_root).map(Vec::as_slice).unwrap_or(&[]);

        let mut node_modules_total_bytes = 0u64;
        let mut shared_with_other_projects_bytes = 0u64;
        let mut unique_bytes = 0u64;
        let mut already_linked_bytes = 0u64;
        let mut shared_package_count = 0usize;

        for p in pkgs {
            node_modules_total_bytes = node_modules_total_bytes.saturating_add(p.allocated_bytes);
            already_linked_bytes = already_linked_bytes.saturating_add(p.already_linked_bytes);
            let owners = pkg_project_owners
                .get(&(
                    fs_info.device_hex.clone(),
                    p.package_name.clone(),
                    p.version.clone(),
                ))
                .map(|s| s.len())
                .unwrap_or(1);
            let is_shared_across_projects = owners > 1 || p.already_linked_bytes > 0;
            if is_shared_across_projects {
                shared_package_count += 1;
                shared_with_other_projects_bytes =
                    shared_with_other_projects_bytes.saturating_add(p.allocated_bytes);
            } else {
                unique_bytes = unique_bytes.saturating_add(p.allocated_bytes);
            }
        }

        let other_libraries = inspect_non_hardlink_libraries(&clean_root, fs_info, store_base);

        summaries.push(ProjectLibrarySummary {
            project_root: clean_root,
            device_hex: fs_info.device_hex.clone(),
            fs_kind: fs_info.fs_kind.clone(),
            node_modules_total_bytes,
            shared_with_other_projects_bytes,
            unique_bytes,
            already_linked_bytes,
            shared_package_count,
            total_package_count: pkgs.len(),
            other_libraries,
        });
    }

    summaries
}

/// Inspect Level 2 per-package `node_modules` breakdown for `project_root` (on-demand).
pub fn inspect_project_packages(
    project_root: &Path,
    all_project_roots: &[PathBuf],
    db: Option<&IndexDb>,
) -> Result<Vec<PackageLibraryEntry>> {
    let clean_root = strip_extended_prefix(project_root);
    let fs_info = fs_identity::inspect_path(&clean_root)?;
    let target_pkgs = scan_top_level_node_packages(&clean_root, db);

    let mut other_pkg_keys: HashSet<(String, Option<String>)> = HashSet::new();
    for other in all_project_roots {
        let clean_other = strip_extended_prefix(other);
        if clean_other == clean_root {
            continue;
        }
        let Ok(other_fs) = fs_identity::inspect_path(&clean_other) else {
            continue;
        };
        if other_fs.device_hex != fs_info.device_hex {
            continue;
        }
        for p in scan_top_level_node_packages(&clean_other, None) {
            other_pkg_keys.insert((p.package_name, p.version));
        }
    }

    let mut out: Vec<PackageLibraryEntry> = target_pkgs
        .into_iter()
        .map(|p| {
            let has_peer = other_pkg_keys.contains(&(p.package_name.clone(), p.version.clone()));
            let status =
                if p.already_linked_bytes > 0 && p.already_linked_bytes >= p.allocated_bytes {
                    PackageShareStatus::AlreadyLinked
                } else if has_peer || p.already_linked_bytes > 0 {
                    PackageShareStatus::Shared
                } else {
                    PackageShareStatus::Unique
                };
            let (shared_bytes, unique_bytes) = match status {
                PackageShareStatus::Shared | PackageShareStatus::AlreadyLinked => {
                    (p.allocated_bytes, 0)
                }
                PackageShareStatus::Unique => (0, p.allocated_bytes),
            };
            PackageLibraryEntry {
                package_name: p.package_name,
                version: p.version,
                allocated_bytes: p.allocated_bytes,
                shared_bytes,
                unique_bytes,
                already_linked_bytes: p.already_linked_bytes,
                status,
            }
        })
        .collect();

    out.sort_by_key(|a| std::cmp::Reverse(a.allocated_bytes));
    Ok(out)
}

/// Gate `.venv` / `target/` CoW reflink deduplication strictly on a live runtime probe.
///
/// On NTFS, ext4, or any volume where `probe_reflink` does not return `Supported`,
/// this returns report-only (`applied: false`) and NEVER falls back to hard links.
pub fn run_cow_reflink_dedupe_dir(
    target_dir: &Path,
    store_base: &Path,
    dry_run: bool,
) -> Result<CowReflinkReport> {
    let clean_target = strip_extended_prefix(target_dir);
    let fs_info = fs_identity::inspect_path(&clean_target)?;
    let store = ContentStore::resolve_same_filesystem(store_base, &fs_info)?;

    if !fs_info.supports_reflinks {
        return Ok(CowReflinkReport {
            target_dir: clean_target,
            probed_supported: false,
            applied: false,
            files_reflinked: 0,
            reclaimed_allocated_bytes: 0,
            reason: format!(
                "{} does not support CoW reflinks; .venv/target/ are strictly report + lockfile-gated prune (hard links corrupt in-place writes)",
                fs_info.fs_kind
            ),
        });
    }

    store.ensure_layout()?;
    match probe_reflink(store.blobs_dir(), &clean_target) {
        ReflinkProbeOutcome::Supported { reason } => {
            if dry_run {
                let (space, _) = metrics::measure_tree_space(&clean_target);
                return Ok(CowReflinkReport {
                    target_dir: clean_target,
                    probed_supported: true,
                    applied: false,
                    files_reflinked: 0,
                    reclaimed_allocated_bytes: space.allocated_bytes,
                    reason: format!("{reason} (dry-run ready)"),
                });
            }
            // Reflink eligible files into CAS blobs and clone back atomically.
            let mut files_reflinked = 0u64;
            let mut reclaimed = 0u64;
            for entry in walkdir::WalkDir::new(to_extended_path(&clean_target))
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if is_reparse_or_symlink(&meta) || is_cloud_placeholder(&meta) || !meta.is_file() {
                    continue;
                }
                let Ok((digest, _)) = hash_file_blake3(entry.path()) else {
                    continue;
                };
                let blob_path = store.blob_path(&digest)?;
                if !blob_path.exists() {
                    if let Some(parent) = blob_path.parent() {
                        let _ = fs::create_dir_all(to_extended_path(parent));
                    }
                    let _ = fs::copy(entry.path(), to_extended_path(&blob_path));
                }
                let tmp = entry.path().with_extension("ai-cleaner-reflink.tmp");
                if sys::try_reflink_file(&to_extended_path(&blob_path), &tmp).unwrap_or(false)
                    && sys::rename_durable(&tmp, entry.path()).is_ok()
                {
                    files_reflinked += 1;
                    reclaimed = reclaimed.saturating_add(
                        sys::query_allocated_bytes(entry.path()).unwrap_or(meta.len()),
                    );
                } else {
                    let _ = fs::remove_file(&tmp);
                }
            }
            Ok(CowReflinkReport {
                target_dir: clean_target,
                probed_supported: true,
                applied: true,
                files_reflinked,
                reclaimed_allocated_bytes: reclaimed,
                reason,
            })
        }
        ReflinkProbeOutcome::Unsupported { reason }
        | ReflinkProbeOutcome::CrossDevice { reason }
        | ReflinkProbeOutcome::NotProbed { reason } => Ok(CowReflinkReport {
            target_dir: clean_target,
            probed_supported: false,
            applied: false,
            files_reflinked: 0,
            reclaimed_allocated_bytes: 0,
            reason,
        }),
    }
}

fn scan_top_level_node_packages(project_root: &Path, db: Option<&IndexDb>) -> Vec<RawPkgInfo> {
    let nm_dir = project_root.join("node_modules");
    let ext_nm = to_extended_path(&nm_dir);
    if !ext_nm.is_dir() {
        return Vec::new();
    }

    let project_str = project_root.to_string_lossy();
    let linked_rels: HashSet<String> = db
        .and_then(|d| d.load_project_links(Some(&project_str)).ok())
        .map(|rows| {
            rows.into_iter()
                .map(|r| r.rel_path.replace('\\', "/"))
                .collect()
        })
        .unwrap_or_default();

    let mut pkg_dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&ext_nm) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                continue;
            }
            if name.starts_with('@') {
                if let Ok(scoped_rd) = fs::read_dir(entry.path()) {
                    for sub in scoped_rd.flatten() {
                        let sub_name = sub.file_name().to_string_lossy().to_string();
                        if sub_name.starts_with('.') {
                            continue;
                        }
                        if let Ok(sub_meta) = fs::symlink_metadata(sub.path()) {
                            if !is_reparse_or_symlink(&sub_meta) && sub_meta.is_dir() {
                                pkg_dirs.push((
                                    format!("{name}/{sub_name}"),
                                    strip_extended_prefix(&sub.path()),
                                ));
                            }
                        }
                    }
                }
            } else {
                pkg_dirs.push((name, strip_extended_prefix(&entry.path())));
            }
        }
    }

    let mut out = Vec::with_capacity(pkg_dirs.len());
    for (pkg_name, pkg_path) in pkg_dirs {
        let version = read_package_version(&pkg_path);
        let mut allocated_bytes = 0u64;
        let mut already_linked_bytes = 0u64;

        for entry in walkdir::WalkDir::new(to_extended_path(&pkg_path))
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if is_reparse_or_symlink(&meta) || is_cloud_placeholder(&meta) || !meta.is_file() {
                continue;
            }
            let alloc = sys::query_allocated_bytes(entry.path()).unwrap_or(meta.len());
            allocated_bytes = allocated_bytes.saturating_add(alloc);

            let rel_from_proj = strip_extended_prefix(entry.path())
                .strip_prefix(project_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let is_hardlinked_nlink = sys::query_link_count(entry.path()).unwrap_or(1) > 1;
            if is_hardlinked_nlink || linked_rels.contains(&rel_from_proj) {
                already_linked_bytes = already_linked_bytes.saturating_add(alloc);
            }
        }

        out.push(RawPkgInfo {
            package_name: pkg_name,
            version,
            allocated_bytes,
            already_linked_bytes,
        });
    }
    out
}

fn read_package_version(pkg_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(to_extended_path(&pkg_dir.join("package.json"))).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn inspect_non_hardlink_libraries(
    project_root: &Path,
    fs_info: &FilesystemInfo,
    store_base: Option<&Path>,
) -> Vec<NonHardlinkLibraryInfo> {
    const DIRS: &[&str] = &[
        ".venv",
        "venv",
        "target",
        ".next",
        ".turbo",
        ".nuxt",
        ".astro",
        ".svelte-kit",
    ];
    let mut out = Vec::new();
    for dir_name in DIRS {
        let dir_path = project_root.join(dir_name);
        if !to_extended_path(&dir_path).is_dir() {
            continue;
        }
        let (space, _) = metrics::measure_tree_space(&dir_path);
        let is_venv_or_target = matches!(*dir_name, ".venv" | "venv" | "target");

        let (handling, reason) = if is_venv_or_target && fs_info.supports_reflinks {
            let probe_ok = store_base
                .and_then(|sb| ContentStore::resolve_same_filesystem(sb, fs_info).ok())
                .map(|st| {
                    matches!(
                        probe_reflink(st.blobs_dir(), &dir_path),
                        ReflinkProbeOutcome::Supported { .. }
                    )
                })
                .unwrap_or(false);
            if probe_ok {
                (
                    NonHardlinkLibraryHandling::ReflinkEligible,
                    "CoW reflink probe succeeded; eligible for isolated reflink deduplication"
                        .to_string(),
                )
            } else {
                (
                    NonHardlinkLibraryHandling::ReportAndPrune,
                    "CoW reflink probe failed or unverified; report + lockfile-gated prune only"
                        .to_string(),
                )
            }
        } else {
            (
                NonHardlinkLibraryHandling::ReportAndPrune,
                format!(
                    "{} uses report + prune only (hard links propagate in-place writes in {})",
                    dir_name, fs_info.fs_kind
                ),
            )
        };

        out.push(NonHardlinkLibraryInfo {
            dir_name: (*dir_name).to_string(),
            allocated_bytes: space.allocated_bytes,
            handling,
            reason,
        });
    }
    out
}
