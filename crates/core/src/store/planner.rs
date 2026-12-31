//! Simulation-before-mutation plan builder and precondition validator.
//!
//! Safety Constitution S8 / Prompt 3 §5:
//! Every candidate operation is modeled in memory as a `DedupePlan` and
//! validated against ALL live preconditions before touching a single byte on
//! disk. Any failure aborts the WHOLE batch with zero mutations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::duplicates::detect_store_backed_project;
use crate::error::{CleanerError, Pid, PreconditionReason, Result};
use crate::fs_identity::{self, is_self_excluded, FilesystemInfo};
use crate::hasher::HashCache;
use crate::long_path::{strip_extended_prefix, to_extended_path, validate_windows_path};
use crate::metrics::{self, InodeKey};
use crate::store::blobs::{self, shard_threshold_for_fs};
use crate::sys;

/// Windows legacy `MAX_PATH` character limit used when checking non-verbatim paths.
pub const WINDOWS_LEGACY_MAX_PATH: usize = 260;

/// Safety margin (100 MiB) required on top of new blobs that must be stored.
pub const MIN_FREE_SPACE_MARGIN_BYTES: u64 = 100 * 1024 * 1024;

/// Conservative sequential/random read+link throughput estimate baseline when
/// no measured bytes/sec is yet available for the current run (derived solely
/// for non-binding ETA display).
const DEFAULT_ESTIMATED_MB_PER_SEC: f64 = 250.0;

/// Single planned filesystem operation within a simulated batch (legacy foundation shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedOp {
    pub source_path: PathBuf,
    pub target_blob: String,
    pub size_bytes: u64,
    pub target_device_hex: String,
    pub current_link_count: u64,
}

/// Complete mutation plan validated before any disk write executes (legacy foundation shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationPlan {
    pub project_root: PathBuf,
    pub device_hex: String,
    pub has_patches: bool,
    pub has_lockfile: bool,
    pub open_handle_pids: Vec<Pid>,
    pub requires_lockfile: bool,
    pub required_free_bytes: u64,
    pub ops: Vec<PlannedOp>,
}

/// Result of validating a `SimulationPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationSummary {
    pub project_root: PathBuf,
    pub op_count: usize,
    pub total_bytes: u64,
    pub max_link_limit: u64,
}

/// Per-file action decided during simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedFileAction {
    /// Store missing blob copy in CAS, then atomically replace target with link.
    StoreAndLink,
    /// Link target to existing CAS blob/shard.
    LinkExisting,
    /// Existing shard reached link-count threshold; create new shard copy then link.
    CreateShardAndLink,
    /// Target already shares the exact inode with the CAS blob (fast no-op).
    AlreadyLinkedNoOp,
    /// Non-regular file (symlink, FIFO, socket, `.pnpm` virtual farm) skipped safely.
    SkipNonRegular,
}

/// Detailed provenance extracted from the enclosing `node_modules` package `package.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageProvenance {
    pub ecosystem: String,
    pub package_name: String,
    pub version: String,
    pub inner_path: String,
}

/// One planned candidate inside a `DedupePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupeFileOp {
    pub target_path: PathBuf,
    pub blob_id: String,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub action: PlannedFileAction,
    pub target_shard_index: u32,
    pub current_blob_link_count: u64,
    pub provenance: Option<PackageProvenance>,
}

/// Reason a whole project was skipped during planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSkipInfo {
    pub project_root: PathBuf,
    pub reason: String,
}

/// Complete, validated simulation plan for one project `node_modules` tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupePlan {
    pub batch_id: String,
    pub project_root: PathBuf,
    pub store_root: PathBuf,
    pub device_hex: String,
    pub btrfs_subvol_id: Option<u64>,
    pub fs_kind: String,
    pub is_copy_only_fallback: bool,
    pub ops: Vec<DedupeFileOp>,
    pub skipped_reasons: Vec<ProjectSkipInfo>,
    pub total_files_examined: u64,
    pub total_allocated_bytes: u64,
    pub new_blobs_allocated_bytes: u64,
    pub estimated_savings_allocated_bytes: u64,
    pub estimated_duration_ms: u64,
    pub required_free_bytes: u64,
    pub available_free_bytes: u64,
}

impl DedupePlan {
    /// Number of actionable link/store operations in this plan.
    pub fn actionable_count(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| {
                matches!(
                    op.action,
                    PlannedFileAction::StoreAndLink
                        | PlannedFileAction::LinkExisting
                        | PlannedFileAction::CreateShardAndLink
                )
            })
            .count()
    }
}

/// Validate every safety precondition for `plan` against the live `FilesystemInfo`.
///
/// Fails loudly with a structured `PreconditionFailed` error on the very first
/// violation so partial mutations can never begin.
pub fn validate_plan(plan: &SimulationPlan, fs_info: &FilesystemInfo) -> Result<ValidationSummary> {
    if fs_info.is_readonly {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::ReadOnlyMount,
        });
    }

    if fs_info.is_cloud_synced {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::CloudSynced,
        });
    }

    if !fs_info.supports_hardlinks && !fs_info.supports_reflinks {
        return Err(CleanerError::UnsupportedFilesystem {
            path: plan.project_root.clone(),
            fs_type: fs_info.fs_kind.clone(),
            reason: fs_info
                .reason
                .clone()
                .unwrap_or_else(|| "filesystem does not support safe linking".to_string()),
        });
    }

    if plan.has_patches {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::HasPatches,
        });
    }

    if !plan.open_handle_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::OpenHandles(plan.open_handle_pids.clone()),
        });
    }

    if plan.requires_lockfile && !plan.has_lockfile {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::NoLockfile,
        });
    }

    if plan.device_hex != fs_info.device_hex {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::CrossVolume,
        });
    }

    if fs_info.available_bytes < plan.required_free_bytes {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::InsufficientSpace {
                need: plan.required_free_bytes,
                have: fs_info.available_bytes,
            },
        });
    }

    let max_links = fs_info.max_hardlinks();
    let mut total_bytes: u64 = 0;

    for op in &plan.ops {
        if op.target_device_hex != plan.device_hex {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::CrossVolume,
            });
        }
        if op.current_link_count >= max_links {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::LinkLimitReached,
            });
        }
        if cfg!(target_os = "windows")
            && op.source_path.to_string_lossy().len() >= WINDOWS_LEGACY_MAX_PATH
            && !op.source_path.to_string_lossy().starts_with(r"\\?\")
        {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::PathTooLong,
            });
        }
        if let Err(v_err) = validate_windows_path(&op.source_path) {
            return Err(CleanerError::Aborted {
                op_id: "plan".to_string(),
                completed: 0,
                failed: 1,
                reason: format!("invalid path name {}: {v_err}", op.source_path.display()),
            });
        }
        total_bytes = total_bytes.saturating_add(op.size_bytes);
    }

    Ok(ValidationSummary {
        project_root: plan.project_root.clone(),
        op_count: plan.ops.len(),
        total_bytes,
        max_link_limit: max_links,
    })
}

/// Detect whether a project contains `patches/`, `pnpm.patchedDependencies` in
/// `package.json`, or `.yarn/patches/`.
pub fn has_project_patches(project_root: &Path) -> bool {
    let ext = to_extended_path(project_root);
    let patches = ext.join("patches");
    if patches.is_dir()
        && fs::read_dir(&patches)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    {
        return true;
    }

    let yarn_patches = ext.join(".yarn").join("patches");
    if yarn_patches.is_dir()
        && fs::read_dir(&yarn_patches)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    {
        return true;
    }

    let pkg_json = ext.join("package.json");
    if let Ok(raw) = fs::read_to_string(&pkg_json) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if let Some(pnpm) = val.get("pnpm") {
                if let Some(patched) = pnpm.get("patchedDependencies").and_then(|v| v.as_object()) {
                    if !patched.is_empty() {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Compute the minimum required free bytes before storing `new_blobs_bytes`:
/// `sum(blobs that must be stored) + 100 MiB`.
pub fn required_free_bytes_for_blobs(new_blobs_bytes: u64) -> u64 {
    new_blobs_bytes.saturating_add(MIN_FREE_SPACE_MARGIN_BYTES)
}

/// Build and validate a complete in-memory `DedupePlan` for `project_root/node_modules`.
///
/// Aborts the WHOLE batch with `CleanerError::Aborted` / `PreconditionFailed`
/// on any precondition failure — never partially mutates.
#[allow(clippy::too_many_arguments)]
pub fn build_dedupe_plan(
    project_root: &Path,
    store_root: &Path,
    excluded_roots: &[PathBuf],
    proj_fs: &FilesystemInfo,
    store_fs: &FilesystemInfo,
    known_pm: Option<&str>,
    hash_cache: &mut HashCache,
) -> Result<DedupePlan> {
    build_dedupe_plan_with_progress(
        project_root,
        store_root,
        excluded_roots,
        proj_fs,
        store_fs,
        known_pm,
        hash_cache,
        &AtomicBool::new(false),
        |_, _| {},
    )
}

/// Same as [`build_dedupe_plan`] with real-time per-file hashing progress & cancellation.
#[allow(clippy::too_many_arguments)]
pub fn build_dedupe_plan_with_progress<F>(
    project_root: &Path,
    store_root: &Path,
    excluded_roots: &[PathBuf],
    proj_fs: &FilesystemInfo,
    store_fs: &FilesystemInfo,
    known_pm: Option<&str>,
    hash_cache: &mut HashCache,
    cancel: &AtomicBool,
    mut on_hash_progress: F,
) -> Result<DedupePlan>
where
    F: FnMut(u64, &Path),
{
    let batch_id = Uuid::new_v4().to_string();
    let canon_proj = strip_extended_prefix(project_root);

    // 1. Store-backed package managers (pnpm / Yarn Berry / bun) must not be touched.
    if let Some(sb) = detect_store_backed_project(&canon_proj, known_pm) {
        return Ok(DedupePlan {
            batch_id,
            project_root: canon_proj.clone(),
            store_root: store_root.to_path_buf(),
            device_hex: proj_fs.device_hex.clone(),
            btrfs_subvol_id: proj_fs.btrfs_subvol_id,
            fs_kind: proj_fs.fs_kind.clone(),
            is_copy_only_fallback: !proj_fs.supports_hardlinks && !proj_fs.supports_reflinks,
            ops: Vec::new(),
            skipped_reasons: vec![ProjectSkipInfo {
                project_root: canon_proj,
                reason: sb.reason,
            }],
            total_files_examined: 0,
            total_allocated_bytes: 0,
            new_blobs_allocated_bytes: 0,
            estimated_savings_allocated_bytes: 0,
            estimated_duration_ms: 0,
            required_free_bytes: MIN_FREE_SPACE_MARGIN_BYTES,
            available_free_bytes: proj_fs.available_bytes,
        });
    }

    // 2. Self-exclusion, read-only, cloud-sync, patches, same filesystem + btrfs subvolume.
    if is_self_excluded(&canon_proj, excluded_roots) {
        return Err(CleanerError::Aborted {
            op_id: batch_id,
            completed: 0,
            failed: 1,
            reason: format!(
                "project {} is inside an excluded/store path",
                canon_proj.display()
            ),
        });
    }

    if proj_fs.is_readonly {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::ReadOnlyMount,
        });
    }

    if proj_fs.is_cloud_synced {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::CloudSynced,
        });
    }

    if proj_fs.device_hex != store_fs.device_hex
        || proj_fs.btrfs_subvol_id != store_fs.btrfs_subvol_id
    {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::CrossVolume,
        });
    }

    if has_project_patches(&canon_proj) {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::HasPatches,
        });
    }

    let nm_dir = to_extended_path(&canon_proj.join("node_modules"));
    if !nm_dir.is_dir() {
        return Ok(DedupePlan {
            batch_id,
            project_root: canon_proj.clone(),
            store_root: store_root.to_path_buf(),
            device_hex: proj_fs.device_hex.clone(),
            btrfs_subvol_id: proj_fs.btrfs_subvol_id,
            fs_kind: proj_fs.fs_kind.clone(),
            is_copy_only_fallback: !proj_fs.supports_hardlinks && !proj_fs.supports_reflinks,
            ops: Vec::new(),
            skipped_reasons: vec![ProjectSkipInfo {
                project_root: canon_proj,
                reason: "no node_modules directory present".to_string(),
            }],
            total_files_examined: 0,
            total_allocated_bytes: 0,
            new_blobs_allocated_bytes: 0,
            estimated_savings_allocated_bytes: 0,
            estimated_duration_ms: 0,
            required_free_bytes: MIN_FREE_SPACE_MARGIN_BYTES,
            available_free_bytes: proj_fs.available_bytes,
        });
    }

    // 3. Open handle check across the project (`RmStartSession` on Windows, `/proc` on Linux, `lsof` on macOS).
    let open_pids = sys::find_open_handles_in_dir(&canon_proj);
    if !open_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::OpenHandles(open_pids),
        });
    }

    // 4. Walk `node_modules` strictly without following symlinks and skipping `.pnpm` virtual farms.
    let blobs_dir = store_root.join("blobs");
    let shard_threshold = shard_threshold_for_fs(&proj_fs.fs_kind);
    let max_links = proj_fs.max_hardlinks();
    let is_copy_only = !proj_fs.supports_hardlinks && !proj_fs.supports_reflinks;

    let mut ops = Vec::new();
    let mut total_files_examined: u64 = 0;
    let mut total_allocated_bytes: u64 = 0;
    let mut new_blobs_map: BTreeMap<String, u64> = BTreeMap::new();
    let mut planned_shard_counts: BTreeMap<(String, u32), u64> = BTreeMap::new();
    let mut distinct_inodes_in_plan: HashSet<InodeKey> = HashSet::new();
    let mut estimated_savings: u64 = 0;
    let expected_fs_id = InodeKey::from_path(&nm_dir).map(|k| k.fs_id);

    let walker = WalkDir::new(&nm_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_symlink() {
                return true; // inspect and record SkipNonRegular without descending
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if name == ".pnpm" || name == ".bin" {
                    return false;
                }
            }
            true
        });

    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            return Err(CleanerError::Aborted {
                op_id: batch_id,
                completed: total_files_examined,
                failed: 0,
                reason: "cancelled during dedupe planning".to_string(),
            });
        }
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                return Err(CleanerError::Aborted {
                    op_id: batch_id,
                    completed: 0,
                    failed: 1,
                    reason: format!("failed reading candidate tree: {err}"),
                });
            }
        };

        let raw_path = entry.path();
        let display_path = strip_extended_prefix(raw_path);

        if let Err(v_err) = validate_windows_path(&display_path) {
            return Err(CleanerError::Aborted {
                op_id: batch_id,
                completed: 0,
                failed: 1,
                reason: format!(
                    "invalid path name during simulation ({}): {v_err}",
                    display_path.display()
                ),
            });
        }

        let meta = match fs::symlink_metadata(raw_path) {
            Ok(m) => m,
            Err(err) => {
                return Err(CleanerError::io(&display_path, err));
            }
        };

        if meta.is_dir() {
            if proj_fs.btrfs_subvol_id.is_some() {
                if let Ok(os_id) = sys::query_os_fs_identity(raw_path) {
                    if os_id.device_hex != proj_fs.device_hex
                        || os_id.btrfs_subvol_id != proj_fs.btrfs_subvol_id
                    {
                        return Err(CleanerError::PreconditionFailed {
                            project: canon_proj,
                            reason: PreconditionReason::CrossVolume,
                        });
                    }
                }
            }
            continue;
        }

        total_files_examined += 1;
        if total_files_examined.is_multiple_of(200) {
            on_hash_progress(total_files_examined, &display_path);
        }

        // Symlinks, FIFOs, sockets, and device nodes are NEVER followed or replaced.
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            ops.push(DedupeFileOp {
                target_path: display_path,
                blob_id: String::new(),
                apparent_bytes: 0,
                allocated_bytes: 0,
                action: PlannedFileAction::SkipNonRegular,
                target_shard_index: 0,
                current_blob_link_count: 0,
                provenance: None,
            });
            continue;
        }

        let (apparent, allocated, target_inode) =
            metrics::measure_file_space(raw_path).unwrap_or((meta.len(), meta.len(), None));

        // Fast same-filesystem check via OS `fs_id` (`volume_serial_number` / `st_dev`);
        // only fall back to full `inspect_path` if `fs_id` is absent or differs.
        let fs_id_matches = expected_fs_id
            .as_ref()
            .zip(target_inode.as_ref())
            .is_some_and(|(exp, tin)| exp == &tin.fs_id);
        if !fs_id_matches {
            let cand_fs = fs_identity::inspect_path(&display_path)?;
            if cand_fs.device_hex != proj_fs.device_hex
                || cand_fs.btrfs_subvol_id != proj_fs.btrfs_subvol_id
            {
                return Err(CleanerError::PreconditionFailed {
                    project: canon_proj,
                    reason: PreconditionReason::CrossVolume,
                });
            }
        }

        total_allocated_bytes = total_allocated_bytes.saturating_add(allocated);

        // Stream-hash (or cache hit) to obtain real BLAKE3 digest.
        let digest = if let Ok(key) = crate::hasher::HashCacheKey::from_path(raw_path) {
            if let Some(cached) = hash_cache.get(&key) {
                cached.to_string()
            } else {
                let (h, _) = blobs::hash_file_blake3(raw_path)?;
                hash_cache.insert(key, h.clone());
                h
            }
        } else {
            let (h, _) = blobs::hash_file_blake3(raw_path)?;
            h
        };

        let primary_blob = blobs::shard_blob_path(&blobs_dir, &digest, 0)?;
        let provenance = extract_npm_provenance(&canon_proj, &display_path);

        if primary_blob.exists() {
            // Check if already hard-linked to the primary or any shard blob (idempotency).
            if let Some(ref t_inode) = target_inode {
                if let Some(b_inode) = InodeKey::from_path(&primary_blob) {
                    if *t_inode == b_inode {
                        ops.push(DedupeFileOp {
                            target_path: display_path,
                            blob_id: digest,
                            apparent_bytes: apparent,
                            allocated_bytes: allocated,
                            action: PlannedFileAction::AlreadyLinkedNoOp,
                            target_shard_index: 0,
                            current_blob_link_count: sys::query_link_count(&primary_blob)
                                .unwrap_or(1),
                            provenance,
                        });
                        continue;
                    }
                }
            }

            // Pick an eligible shard or plan creating a new shard copy if >= threshold.
            let (shard_idx, cur_links, action, already_linked_to_shard) = simulate_shard_selection(
                &blobs_dir,
                &digest,
                shard_threshold,
                max_links,
                target_inode.as_ref(),
                &mut planned_shard_counts,
                &mut new_blobs_map,
                allocated,
            )?;

            if already_linked_to_shard {
                ops.push(DedupeFileOp {
                    target_path: display_path,
                    blob_id: digest,
                    apparent_bytes: apparent,
                    allocated_bytes: allocated,
                    action: PlannedFileAction::AlreadyLinkedNoOp,
                    target_shard_index: shard_idx,
                    current_blob_link_count: cur_links,
                    provenance,
                });
                continue;
            }

            if !is_copy_only
                && target_inode
                    .as_ref()
                    .map(|k| distinct_inodes_in_plan.insert(k.clone()))
                    .unwrap_or(true)
            {
                estimated_savings = estimated_savings.saturating_add(allocated);
            }

            ops.push(DedupeFileOp {
                target_path: display_path,
                blob_id: digest,
                apparent_bytes: apparent,
                allocated_bytes: allocated,
                action,
                target_shard_index: shard_idx,
                current_blob_link_count: cur_links,
                provenance,
            });
        } else {
            // Blob does not exist yet on disk — roll over across shard indices
            // if a single project contains more than `shard_threshold` copies.
            let limit = shard_threshold.unwrap_or(max_links);
            let mut shard_idx: u32 = 0;
            let cur_links;
            let first_for_shard;
            loop {
                let key = (digest.clone(), shard_idx);
                let count = planned_shard_counts.entry(key).or_insert(1);
                if *count < limit {
                    first_for_shard = *count == 1;
                    cur_links = *count;
                    *count += 1;
                    break;
                }
                shard_idx =
                    shard_idx
                        .checked_add(1)
                        .ok_or_else(|| CleanerError::PreconditionFailed {
                            project: canon_proj.clone(),
                            reason: PreconditionReason::LinkLimitReached,
                        })?;
            }

            let (action, is_new_blob) = if shard_idx == 0 {
                let is_first = !new_blobs_map.contains_key(&digest);
                new_blobs_map.entry(digest.clone()).or_insert(allocated);
                (PlannedFileAction::StoreAndLink, is_first)
            } else {
                let s_key = format!("{digest}.{shard_idx}");
                let is_first = !new_blobs_map.contains_key(&s_key);
                new_blobs_map.entry(s_key).or_insert(allocated);
                (
                    if first_for_shard {
                        PlannedFileAction::CreateShardAndLink
                    } else {
                        PlannedFileAction::LinkExisting
                    },
                    is_first,
                )
            };

            if !is_new_blob
                && !is_copy_only
                && target_inode
                    .as_ref()
                    .map(|k| distinct_inodes_in_plan.insert(k.clone()))
                    .unwrap_or(true)
            {
                estimated_savings = estimated_savings.saturating_add(allocated);
            }

            ops.push(DedupeFileOp {
                target_path: display_path,
                blob_id: digest,
                apparent_bytes: apparent,
                allocated_bytes: allocated,
                action,
                target_shard_index: shard_idx,
                current_blob_link_count: cur_links,
                provenance,
            });
        }
    }

    let new_blobs_allocated_bytes: u64 = new_blobs_map
        .values()
        .copied()
        .fold(0u64, u64::saturating_add);
    let required_free_bytes = required_free_bytes_for_blobs(new_blobs_allocated_bytes);

    if proj_fs.available_bytes < required_free_bytes {
        return Err(CleanerError::PreconditionFailed {
            project: canon_proj,
            reason: PreconditionReason::InsufficientSpace {
                need: required_free_bytes,
                have: proj_fs.available_bytes,
            },
        });
    }

    let est_secs =
        (total_allocated_bytes as f64) / (DEFAULT_ESTIMATED_MB_PER_SEC * 1024.0 * 1024.0);
    let estimated_duration_ms = if total_allocated_bytes == 0 {
        0
    } else {
        (est_secs * 1000.0).ceil().max(1.0) as u64
    };

    Ok(DedupePlan {
        batch_id,
        project_root: canon_proj,
        store_root: store_root.to_path_buf(),
        device_hex: proj_fs.device_hex.clone(),
        btrfs_subvol_id: proj_fs.btrfs_subvol_id,
        fs_kind: proj_fs.fs_kind.clone(),
        is_copy_only_fallback: is_copy_only,
        ops,
        skipped_reasons: Vec::new(),
        total_files_examined,
        total_allocated_bytes,
        new_blobs_allocated_bytes,
        estimated_savings_allocated_bytes: if is_copy_only { 0 } else { estimated_savings },
        estimated_duration_ms,
        required_free_bytes,
        available_free_bytes: proj_fs.available_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
fn simulate_shard_selection(
    blobs_dir: &Path,
    digest: &str,
    shard_threshold: Option<u64>,
    max_links: u64,
    target_inode: Option<&InodeKey>,
    planned_shard_counts: &mut BTreeMap<(String, u32), u64>,
    new_blobs_map: &mut BTreeMap<String, u64>,
    allocated: u64,
) -> Result<(u32, u64, PlannedFileAction, bool)> {
    let mut shard_idx: u32 = 0;
    loop {
        let candidate = blobs::shard_blob_path(blobs_dir, digest, shard_idx)?;
        if !candidate.exists() {
            // Need a brand-new shard copy (distinct inode).
            new_blobs_map
                .entry(format!("{digest}.{shard_idx}"))
                .or_insert(allocated);
            let key = (digest.to_string(), shard_idx);
            let count = planned_shard_counts.entry(key).or_insert(1);
            *count += 1;
            return Ok((shard_idx, 1, PlannedFileAction::CreateShardAndLink, false));
        }

        if let Some(t_inode) = target_inode {
            if let Some(b_inode) = InodeKey::from_path(&candidate) {
                if *t_inode == b_inode {
                    let cur = sys::query_link_count(&candidate).unwrap_or(1);
                    return Ok((shard_idx, cur, PlannedFileAction::AlreadyLinkedNoOp, true));
                }
            }
        }

        let real_links = sys::query_link_count(&candidate).unwrap_or(1);
        let key = (digest.to_string(), shard_idx);
        let simulated_links = *planned_shard_counts
            .entry(key.clone())
            .or_insert(real_links);

        let limit = shard_threshold.unwrap_or(max_links);
        if simulated_links < limit {
            *planned_shard_counts.get_mut(&key).unwrap() = simulated_links + 1;
            return Ok((
                shard_idx,
                simulated_links,
                PlannedFileAction::LinkExisting,
                false,
            ));
        }

        shard_idx = shard_idx
            .checked_add(1)
            .ok_or_else(|| CleanerError::Config("blob shard index overflowed u32".to_string()))?;
    }
}

/// Read the real enclosing package's `package.json` (`name`, `version`) and
/// compute `inner_path` relative to that package directory so drift repair can
/// locate and verify the exact upstream npm tarball file.
pub fn extract_npm_provenance(
    project_root: &Path,
    target_file: &Path,
) -> Option<PackageProvenance> {
    let nm_root = project_root.join("node_modules");
    let rel_from_nm = target_file.strip_prefix(&nm_root).ok()?;

    // Walk up from `target_file.parent()` until reaching `nm_root` to find the
    // nearest directory containing `package.json`.
    let mut cur = target_file.parent()?;
    while cur.starts_with(&nm_root) && cur != nm_root {
        let pkg_json = to_extended_path(&cur.join("package.json"));
        if pkg_json.is_file() {
            if let Ok(raw) = fs::read_to_string(&pkg_json) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let name = val.get("name").and_then(|v| v.as_str()).map(str::trim);
                    let version = val.get("version").and_then(|v| v.as_str()).map(str::trim);
                    if let (Some(pkg_name), Some(pkg_ver)) = (name, version) {
                        if !pkg_name.is_empty() && !pkg_ver.is_empty() {
                            let inner = target_file
                                .strip_prefix(cur)
                                .ok()?
                                .components()
                                .map(|c| c.as_os_str().to_string_lossy().to_string())
                                .collect::<Vec<_>>()
                                .join("/");
                            return Some(PackageProvenance {
                                ecosystem: "npm".to_string(),
                                package_name: pkg_name.to_string(),
                                version: pkg_ver.to_string(),
                                inner_path: inner,
                            });
                        }
                    }
                }
            }
        }
        cur = cur.parent()?;
    }

    let _ = rel_from_nm;
    None
}
