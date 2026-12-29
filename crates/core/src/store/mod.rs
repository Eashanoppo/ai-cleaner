//! Per-filesystem Content-Addressable Store (`store/`), `meta.db` lifecycle,
//! store placement, verification, GC, and vacuum.
//!
//! Store placement (Prompt 3 §1):
//! - Keyed by the real OS filesystem identity (`device_hex`, including btrfs subvolume ID),
//!   on the SAME filesystem as the projects it serves.
//! - Windows: `%ProgramData%\AI-Cleaner\store\<fs_id>\` (or `<mount>\ProgramData\AI-Cleaner\store\<fs_id>\`
//!   when serving a project on a different volume).
//! - Linux:   `$XDG_DATA_HOME/ai-cleaner/store/<fs_id>/` (or `<mount>/.local/share/ai-cleaner/store/<fs_id>/`)
//! - macOS:   `~/Library/Application Support/AI-Cleaner/store/<fs_id>/`
//! - Never at a drive/filesystem root; always self-excluded from scans.
//!
//! Blobs are ALWAYS ordinary writable files — see `store/README.md`.

#![forbid(unsafe_code)]

pub mod blobs;
pub mod journal;
pub mod planner;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{CleanerError, Result};
use crate::fs_identity::{self, FilesystemInfo};
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics;
use crate::store::blobs::{
    hash_file_blake3, ingest_copy_verified, select_or_create_shard, shard_blob_path,
    verify_file_blake3, ShardTarget,
};
use crate::store::journal::WriteAheadJournal;
use crate::sys;

/// Subdirectory holding ordinary-writable content-addressed blobs.
const BLOBS_DIR_NAME: &str = "blobs";

/// Subdirectory holding same-filesystem quarantined deletions.
const QUARANTINE_DIR_NAME: &str = "quarantine";

/// Write-ahead journal filename.
const JOURNAL_FILE_NAME: &str = "journal.log";

/// Per-store SQLite metadata filename.
const META_DB_FILE_NAME: &str = "meta.db";

/// SQLite busy timeout (milliseconds).
const META_DB_BUSY_MS: u64 = 5_000;

/// Seconds per day (physical time unit).
const SECS_PER_DAY: u64 = 86_400;

/// GiB multiplier in bytes.
const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;

/// Real measured status of one per-filesystem store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStatus {
    pub store_root: PathBuf,
    pub device_hex: String,
    pub fs_kind: String,
    pub btrfs_subvol_id: Option<u64>,
    pub exists: bool,
    pub blob_count: u64,
    pub shard_count: u64,
    pub allocated_bytes: u64,
    pub unique_inode_bytes: u64,
    pub refcount_histogram: BTreeMap<u64, u64>,
    pub quarantine_allocated_bytes: u64,
    pub journal_bytes: u64,
    pub journal_entries: usize,
}

/// Real drift/missing blob discrepancy discovered by `verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobDiscrepancy {
    pub digest_hex: String,
    pub shard_index: u32,
    pub path: PathBuf,
    pub kind: BlobIssueKind,
    pub actual_digest: Option<String>,
}

/// Kind of store blob verification failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobIssueKind {
    Drift,
    Missing,
    UntrackedOnDisk,
}

/// Result of verifying all blobs in the store against their recorded BLAKE3 digests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreVerifyReport {
    pub store_root: PathBuf,
    pub blobs_verified: u64,
    pub shards_verified: u64,
    pub issues: Vec<BlobDiscrepancy>,
}

/// Result of garbage-collecting refcount-0 blobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreGcReport {
    pub store_root: PathBuf,
    pub blobs_evicted: u64,
    pub bytes_freed_allocated: u64,
    pub skipped_protected_by_manifest: u64,
    pub remaining_allocated_bytes: u64,
}

/// Result of compacting journal, purging expired quarantine, and checkpointing WAL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreVacuumReport {
    pub store_root: PathBuf,
    pub journal_compacted: bool,
    pub journal_entries_pruned: usize,
    pub quarantine_entries_purged: u64,
    pub quarantine_bytes_freed: u64,
    pub wal_checkpoint_ok: bool,
}

/// Recorded blob shard row in `meta.db::store_shards`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardRecord {
    pub digest_hex: String,
    pub shard_index: u32,
    pub shard_path: PathBuf,
    pub created_at: u64,
}

/// Per-filesystem content-addressed store handle.
#[derive(Debug, Clone)]
pub struct ContentStore {
    root: PathBuf,
    device_hex: String,
    blobs_dir: PathBuf,
    quarantine_dir: PathBuf,
    journal_path: PathBuf,
    meta_db_path: PathBuf,
}

/// Store base for a project whose filesystem does not hold the user's data
/// directory. A hard link cannot cross a filesystem, so the store must live on
/// the project's own filesystem. Use the platform's standard per-user
/// application-data location beneath the mount point rather than inventing a
/// bespoke dot-directory at the top of the volume.
pub fn fallback_store_base(mount_point: &Path) -> PathBuf {
    let mount = strip_extended_prefix(mount_point);
    if cfg!(target_os = "windows") {
        mount.join("ProgramData").join("AI-Cleaner").join("store")
    } else {
        mount
            .join(".local")
            .join("share")
            .join("ai-cleaner")
            .join("store")
    }
}

/// Refuse to use a store location we cannot actually write to, or that another
/// user owns. Failing here is far better than failing mid-dedupe.
pub fn ensure_writable_store_base(base: &Path) -> Result<()> {
    fs::create_dir_all(base).map_err(|e| CleanerError::io(base, e))?;
    let probe = base.join(format!(".write-probe-{}", std::process::id()));
    fs::write(&probe, b"probe").map_err(|e| CleanerError::io(&probe, e))?;
    let st = fs::metadata(&probe).map_err(|e| CleanerError::io(&probe, e))?;
    let _ = fs::remove_file(&probe);
    // Ownership: on Unix, refuse a store owned by a different uid, because the
    // daemon later has to write blobs and quarantine directories there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = sys::current_uid() {
            if st.uid() != uid {
                return Err(CleanerError::Config(format!(
                    "store directory is owned by uid {} but this process runs as uid {}; \
                     refusing to use a store we do not own",
                    st.uid(),
                    uid
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = st;
    Ok(())
}

impl ContentStore {
    /// Construct a store rooted at `<store_base>/<device_hex>`.
    /// Never places a store directly at a drive or filesystem root.
    pub fn for_filesystem(store_base: &Path, device_hex: &str) -> Self {
        let clean_base = strip_extended_prefix(store_base);
        let root = clean_base.join(device_hex);
        let blobs_dir = root.join(BLOBS_DIR_NAME);
        let quarantine_dir = root.join(QUARANTINE_DIR_NAME);
        let journal_path = root.join(JOURNAL_FILE_NAME);
        let meta_db_path = root.join(META_DB_FILE_NAME);
        Self {
            root,
            device_hex: device_hex.to_string(),
            blobs_dir,
            quarantine_dir,
            journal_path,
            meta_db_path,
        }
    }

    /// Resolve a store root guaranteed to reside on the **same filesystem** (and
    /// btrfs subvolume) as `project_fs` and never at a drive/filesystem root.
    pub fn resolve_same_filesystem(store_base: &Path, project_fs: &FilesystemInfo) -> Result<Self> {
        let base_fs = inspect_nearest_existing(store_base);
        let chosen_base = match base_fs {
            Some(ref info)
                if info.device_hex == project_fs.device_hex
                    && info.btrfs_subvol_id == project_fs.btrfs_subvol_id =>
            {
                strip_extended_prefix(store_base)
            }
            _ => fallback_store_base(&project_fs.mount_point),
        };

        let candidate = Self::for_filesystem(&chosen_base, &project_fs.device_hex);
        if is_filesystem_root(&candidate.root) {
            return Err(CleanerError::Config(format!(
                "refusing to place store at filesystem root: {}",
                candidate.root.display()
            )));
        }
        ensure_writable_store_base(&chosen_base)?;
        Ok(candidate)
    }

    /// Ensure store directories and `meta.db` schema exist on disk.
    pub fn ensure_layout(&self) -> Result<()> {
        fs::create_dir_all(&self.blobs_dir).map_err(|e| CleanerError::io(&self.blobs_dir, e))?;
        fs::create_dir_all(self.blobs_dir.join(".tmp"))
            .map_err(|e| CleanerError::io(self.blobs_dir.join(".tmp"), e))?;
        fs::create_dir_all(&self.quarantine_dir)
            .map_err(|e| CleanerError::io(&self.quarantine_dir, e))?;
        let _meta = StoreMetaDb::open(&self.meta_db_path)?;
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn device_hex(&self) -> &str {
        &self.device_hex
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    pub fn quarantine_dir(&self) -> &Path {
        &self.quarantine_dir
    }

    /// Construct a per-project quarantine directory `<quarantine>/<project_id>/<ts>/`.
    pub fn project_quarantine_dir(&self, project_id: &str, ts: u64) -> PathBuf {
        self.quarantine_dir.join(project_id).join(ts.to_string())
    }

    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    pub fn meta_db_path(&self) -> &Path {
        &self.meta_db_path
    }

    pub fn blob_path(&self, digest_hex: &str) -> Result<PathBuf> {
        shard_blob_path(&self.blobs_dir, digest_hex, 0)
    }

    pub fn shard_path(&self, digest_hex: &str, shard_index: u32) -> Result<PathBuf> {
        shard_blob_path(&self.blobs_dir, digest_hex, shard_index)
    }

    /// Return `true` if `candidate` lies inside this store root (self-exclusion).
    pub fn contains_path(&self, candidate: &Path) -> bool {
        fs_identity::is_self_excluded(candidate, std::slice::from_ref(&self.root))
    }

    /// Ingest a source file into the CAS atomically (ordinary writable file,
    /// `sync_all`, BLAKE3 verify, rename), and record it in `meta.db`.
    /// Returns `(blake3_hex, size_bytes)`.
    pub fn put_file(&self, source: &Path, expected_digest: Option<&str>) -> Result<(String, u64)> {
        self.ensure_layout()?;

        // First compute hash/target via staging into `blobs/.tmp` inside `ingest_copy_verified`.
        let (digest, size) = {
            let mut reader_hash = blobs::hash_file_blake3(source)?;
            if let Some(exp) = expected_digest {
                if !reader_hash.0.eq_ignore_ascii_case(exp) {
                    return Err(CleanerError::StoreIntegrity {
                        blob: source.display().to_string(),
                        expected: exp.to_ascii_lowercase(),
                        actual: reader_hash.0,
                    });
                }
            }
            reader_hash.0 = reader_hash.0.to_ascii_lowercase();
            let dest = self.blob_path(&reader_hash.0)?;
            ingest_copy_verified(source, &self.blobs_dir, &dest, Some(&reader_hash.0))?
        };

        let target = self.blob_path(&digest)?;
        let alloc = sys::query_allocated_bytes(&target).unwrap_or(size);
        let meta = StoreMetaDb::open(&self.meta_db_path)?;
        meta.upsert_blob(&digest, size, alloc)?;

        Ok((digest, size))
    }

    /// Select an existing shard or create a fresh master COPY when real OS link
    /// count reaches `threshold` (1000 on NTFS; no-op on ext4/XFS/APFS), and
    /// record any new shard in `meta.db::store_shards`.
    pub fn acquire_link_target(
        &self,
        digest_hex: &str,
        threshold: Option<u64>,
    ) -> Result<ShardTarget> {
        self.ensure_layout()?;
        let target = select_or_create_shard(&self.blobs_dir, digest_hex, threshold)?;
        if target.shard_index > 0 {
            let meta = StoreMetaDb::open(&self.meta_db_path)?;
            meta.record_shard(&target.digest_hex, target.shard_index, &target.path)?;
        }
        Ok(target)
    }

    /// Re-read and verify a stored blob's BLAKE3 digest from disk.
    pub fn verify_blob(&self, digest_hex: &str) -> Result<u64> {
        let path = self.blob_path(digest_hex)?;
        verify_file_blake3(&path, digest_hex)
    }

    /// Collect live measured status for this store (zero mutations when store does not exist).
    pub fn status(&self) -> Result<StoreStatus> {
        let fs_info = inspect_nearest_existing(&self.root);
        let fs_kind = fs_info
            .as_ref()
            .map(|i| i.fs_kind.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let btrfs_subvol_id = fs_info.as_ref().and_then(|i| i.btrfs_subvol_id);

        if !self.root.exists() {
            return Ok(StoreStatus {
                store_root: self.root.clone(),
                device_hex: self.device_hex.clone(),
                fs_kind,
                btrfs_subvol_id,
                exists: false,
                blob_count: 0,
                shard_count: 0,
                allocated_bytes: 0,
                unique_inode_bytes: 0,
                refcount_histogram: BTreeMap::new(),
                quarantine_allocated_bytes: 0,
                journal_bytes: 0,
                journal_entries: 0,
            });
        }

        let (blob_space, _) = metrics::measure_tree_space(&self.blobs_dir);
        let (quar_space, _) = metrics::measure_tree_space(&self.quarantine_dir);
        let journal_bytes = fs::metadata(&self.journal_path)
            .map(|m| m.len())
            .unwrap_or(0);
        let journal_entries = WriteAheadJournal::read_all(&self.journal_path)
            .map(|v| v.len())
            .unwrap_or(0);

        let (blob_count, shard_count, refcount_histogram) = if self.meta_db_path.exists() {
            let meta = StoreMetaDb::open(&self.meta_db_path)?;
            (
                meta.blob_count()?,
                meta.shard_count()?,
                meta.refcount_histogram()?,
            )
        } else {
            let disk_blobs = enumerate_disk_blobs(&self.blobs_dir);
            let mut primary = 0u64;
            let mut shards = 0u64;
            for (_, idx, _) in disk_blobs {
                if idx == 0 {
                    primary += 1;
                } else {
                    shards += 1;
                }
            }
            (primary, shards, BTreeMap::new())
        };

        Ok(StoreStatus {
            store_root: self.root.clone(),
            device_hex: self.device_hex.clone(),
            fs_kind,
            btrfs_subvol_id,
            exists: true,
            blob_count,
            shard_count,
            allocated_bytes: blob_space.allocated_bytes,
            unique_inode_bytes: blob_space.unique_inode_bytes,
            refcount_histogram,
            quarantine_allocated_bytes: quar_space.unique_inode_bytes,
            journal_bytes,
            journal_entries,
        })
    }

    /// Re-hash every blob and shard against its recorded BLAKE3 digest and report drift or missing files.
    pub fn verify_all(&self) -> Result<StoreVerifyReport> {
        let mut report = StoreVerifyReport {
            store_root: self.root.clone(),
            ..Default::default()
        };
        if !self.root.exists() {
            return Ok(report);
        }

        let mut recorded_blobs: BTreeSet<String> = BTreeSet::new();
        let mut recorded_shards: BTreeSet<(String, u32)> = BTreeSet::new();

        if self.meta_db_path.exists() {
            let meta = StoreMetaDb::open(&self.meta_db_path)?;
            for digest in meta.list_blob_digests()? {
                recorded_blobs.insert(digest.clone());
                let p = self.blob_path(&digest)?;
                if !p.exists() {
                    report.issues.push(BlobDiscrepancy {
                        digest_hex: digest,
                        shard_index: 0,
                        path: p,
                        kind: BlobIssueKind::Missing,
                        actual_digest: None,
                    });
                } else {
                    match hash_file_blake3(&p) {
                        Ok((actual, _)) if actual.eq_ignore_ascii_case(&digest) => {
                            report.blobs_verified += 1;
                        }
                        Ok((actual, _)) => {
                            report.issues.push(BlobDiscrepancy {
                                digest_hex: digest,
                                shard_index: 0,
                                path: p,
                                kind: BlobIssueKind::Drift,
                                actual_digest: Some(actual),
                            });
                        }
                        Err(_) => {
                            report.issues.push(BlobDiscrepancy {
                                digest_hex: digest,
                                shard_index: 0,
                                path: p,
                                kind: BlobIssueKind::Missing,
                                actual_digest: None,
                            });
                        }
                    }
                }
            }

            for shard in meta.list_shards()? {
                recorded_shards.insert((shard.digest_hex.clone(), shard.shard_index));
                if !shard.shard_path.exists() {
                    report.issues.push(BlobDiscrepancy {
                        digest_hex: shard.digest_hex,
                        shard_index: shard.shard_index,
                        path: shard.shard_path,
                        kind: BlobIssueKind::Missing,
                        actual_digest: None,
                    });
                } else {
                    match hash_file_blake3(&shard.shard_path) {
                        Ok((actual, _)) if actual.eq_ignore_ascii_case(&shard.digest_hex) => {
                            report.shards_verified += 1;
                        }
                        Ok((actual, _)) => {
                            report.issues.push(BlobDiscrepancy {
                                digest_hex: shard.digest_hex,
                                shard_index: shard.shard_index,
                                path: shard.shard_path,
                                kind: BlobIssueKind::Drift,
                                actual_digest: Some(actual),
                            });
                        }
                        Err(_) => {
                            report.issues.push(BlobDiscrepancy {
                                digest_hex: shard.digest_hex,
                                shard_index: shard.shard_index,
                                path: shard.shard_path,
                                kind: BlobIssueKind::Missing,
                                actual_digest: None,
                            });
                        }
                    }
                }
            }
        }

        // Also scan disk blobs not in `meta.db` to detect drift or untracked files.
        for (digest, shard_idx, path) in enumerate_disk_blobs(&self.blobs_dir) {
            if shard_idx == 0 && recorded_blobs.contains(&digest) {
                continue;
            }
            if shard_idx > 0 && recorded_shards.contains(&(digest.clone(), shard_idx)) {
                continue;
            }
            match hash_file_blake3(&path) {
                Ok((actual, _)) if actual.eq_ignore_ascii_case(&digest) => {
                    if shard_idx == 0 {
                        report.blobs_verified += 1;
                    } else {
                        report.shards_verified += 1;
                    }
                    if self.meta_db_path.exists() {
                        report.issues.push(BlobDiscrepancy {
                            digest_hex: digest,
                            shard_index: shard_idx,
                            path,
                            kind: BlobIssueKind::UntrackedOnDisk,
                            actual_digest: Some(actual),
                        });
                    }
                }
                Ok((actual, _)) => {
                    report.issues.push(BlobDiscrepancy {
                        digest_hex: digest,
                        shard_index: shard_idx,
                        path,
                        kind: BlobIssueKind::Drift,
                        actual_digest: Some(actual),
                    });
                }
                Err(_) => {}
            }
        }

        Ok(report)
    }

    /// Evict refcount-0 blobs older than `gc_after_days`, and if total store
    /// allocated bytes exceed `size_cap_gb`, evict additional refcount-0 blobs
    /// in LRU order. NEVER evicts any blob referenced by an un-restored prune manifest.
    pub fn gc(&self, gc_after_days: u32, size_cap_gb: u64, now_secs: u64) -> Result<StoreGcReport> {
        let mut report = StoreGcReport {
            store_root: self.root.clone(),
            ..Default::default()
        };
        if !self.meta_db_path.exists() {
            return Ok(report);
        }

        let meta = StoreMetaDb::open(&self.meta_db_path)?;
        let protected = meta.blobs_protected_by_unrestored_manifests()?;
        let age_cutoff =
            now_secs.saturating_sub((gc_after_days as u64).saturating_mul(SECS_PER_DAY));
        let cap_bytes = size_cap_gb.saturating_mul(BYTES_PER_GIB);

        let candidates = meta.list_zero_refcount_blobs_lru()?;
        let mut total_alloc: u64 = meta.total_allocated_bytes()?;
        let mut evicted_digests: HashSet<String> = HashSet::new();

        // Pass 1: evict expired refcount-0 blobs older than `gc_after_days`.
        for row in &candidates {
            if row.last_unlinked_at > age_cutoff {
                continue;
            }
            if protected.contains(&row.blake3) {
                report.skipped_protected_by_manifest += 1;
                continue;
            }
            let freed = self.delete_blob_and_shards(&meta, &row.blake3)?;
            report.blobs_evicted += 1;
            report.bytes_freed_allocated = report.bytes_freed_allocated.saturating_add(freed);
            total_alloc = total_alloc.saturating_sub(freed);
            evicted_digests.insert(row.blake3.clone());
        }

        // Pass 2: if still above `size_cap_gb`, evict remaining refcount-0 blobs LRU.
        if cap_bytes > 0 && total_alloc > cap_bytes {
            for row in &candidates {
                if total_alloc <= cap_bytes {
                    break;
                }
                if evicted_digests.contains(&row.blake3) {
                    continue;
                }
                if protected.contains(&row.blake3) {
                    report.skipped_protected_by_manifest += 1;
                    continue;
                }
                let freed = self.delete_blob_and_shards(&meta, &row.blake3)?;
                report.blobs_evicted += 1;
                report.bytes_freed_allocated = report.bytes_freed_allocated.saturating_add(freed);
                total_alloc = total_alloc.saturating_sub(freed);
            }
        }

        report.remaining_allocated_bytes = total_alloc;
        Ok(report)
    }

    fn delete_blob_and_shards(&self, meta: &StoreMetaDb, digest_hex: &str) -> Result<u64> {
        let mut freed: u64 = 0;
        let primary = self.blob_path(digest_hex)?;
        if primary.exists() {
            let alloc = sys::query_allocated_bytes(&primary).unwrap_or(0);
            fs::remove_file(&primary).map_err(|e| CleanerError::io(&primary, e))?;
            freed = freed.saturating_add(alloc);
        }
        for shard in meta.list_shards_for_blob(digest_hex)? {
            if shard.shard_path.exists() {
                let alloc = sys::query_allocated_bytes(&shard.shard_path).unwrap_or(0);
                fs::remove_file(&shard.shard_path)
                    .map_err(|e| CleanerError::io(&shard.shard_path, e))?;
                freed = freed.saturating_add(alloc);
            }
        }
        meta.delete_blob(digest_hex)?;
        Ok(freed)
    }

    /// Compact `journal.log` (completed/verified batches only), purge expired
    /// quarantine entries, and run `PRAGMA wal_checkpoint(TRUNCATE);`.
    pub fn vacuum(&self, now_secs: u64) -> Result<StoreVacuumReport> {
        let mut report = StoreVacuumReport {
            store_root: self.root.clone(),
            ..Default::default()
        };
        if !self.root.exists() {
            return Ok(report);
        }

        let meta = StoreMetaDb::open(&self.meta_db_path)?;
        let verified_batches = meta.list_verified_batches()?;
        let compact =
            WriteAheadJournal::compact_if_needed(&self.journal_path, &verified_batches, true)?;
        report.journal_compacted = compact.compacted;
        report.journal_entries_pruned =
            compact.entries_before.saturating_sub(compact.entries_after);

        // Purge expired quarantine entries.
        let expired = meta.list_expired_quarantine(now_secs)?;
        for (id, qpath) in expired {
            if qpath.exists() {
                let (space, _) = metrics::measure_tree_space(&qpath);
                let ext_q = to_extended_path(&qpath);
                if ext_q.is_dir() {
                    fs::remove_dir_all(&ext_q).map_err(|e| CleanerError::io(&qpath, e))?;
                } else {
                    fs::remove_file(&ext_q).map_err(|e| CleanerError::io(&qpath, e))?;
                }
                report.quarantine_bytes_freed = report
                    .quarantine_bytes_freed
                    .saturating_add(space.unique_inode_bytes);
            }
            meta.mark_quarantine_purged(id, now_secs)?;
            report.quarantine_entries_purged += 1;
        }

        report.wal_checkpoint_ok = meta.wal_checkpoint_truncate()?;
        Ok(report)
    }
}

/// Manager discovering existing per-filesystem stores under `store_base`.
pub fn discover_stores(store_base: &Path) -> Vec<ContentStore> {
    let clean_base = strip_extended_prefix(store_base);
    let mut stores = Vec::new();
    if let Ok(rd) = fs::read_dir(&clean_base) {
        for entry in rd.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = entry.file_name().to_string_lossy().to_string();
                stores.push(ContentStore::for_filesystem(&clean_base, &name));
            }
        }
    }
    stores.sort_by(|a, b| a.device_hex.cmp(&b.device_hex));
    stores
}

#[derive(Debug, Clone)]
struct ZeroRefBlobRow {
    blake3: String,
    last_unlinked_at: u64,
}

/// Per-store SQLite metadata database (`<store>/<fs_id>/meta.db`).
pub struct StoreMetaDb {
    conn: Connection,
}

impl StoreMetaDb {
    /// Open or initialize `meta.db` in WAL mode with foreign keys enabled.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_millis(META_DB_BUSY_MS))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS blobs (
                 blake3 TEXT PRIMARY KEY,
                 size INTEGER NOT NULL,
                 allocated_bytes INTEGER NOT NULL DEFAULT 0,
                 refcount INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 last_accessed_at INTEGER NOT NULL,
                 last_unlinked_at INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS store_shards (
                 blake3 TEXT NOT NULL,
                 shard_index INTEGER NOT NULL,
                 shard_path TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (blake3, shard_index),
                 FOREIGN KEY (blake3) REFERENCES blobs(blake3) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS prune_manifests (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 project_id TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 restored_at INTEGER NULL,
                 manifest_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS quarantine (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 project_id TEXT NOT NULL,
                 original_path TEXT NOT NULL,
                 quarantine_path TEXT NOT NULL,
                 bytes INTEGER NOT NULL,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 purged_at INTEGER NULL
             );
             CREATE TABLE IF NOT EXISTS verified_batches (
                 batch_id TEXT PRIMARY KEY,
                 verified_at INTEGER NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn upsert_blob(&self, blake3_hex: &str, size: u64, allocated_bytes: u64) -> Result<()> {
        let now = unix_now_secs() as i64;
        let lower = blake3_hex.to_ascii_lowercase();
        self.conn.execute(
            "INSERT INTO blobs (blake3, size, allocated_bytes, refcount, created_at, last_accessed_at, last_unlinked_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?4, ?4)
             ON CONFLICT(blake3) DO UPDATE SET
                 size = excluded.size,
                 allocated_bytes = excluded.allocated_bytes,
                 last_accessed_at = excluded.last_accessed_at;",
            rusqlite::params![lower, size as i64, allocated_bytes as i64, now],
        )?;
        Ok(())
    }

    pub fn set_blob_refcount(&self, blake3_hex: &str, refcount: u64) -> Result<()> {
        let now = unix_now_secs() as i64;
        let lower = blake3_hex.to_ascii_lowercase();
        self.conn.execute(
            "UPDATE blobs
             SET refcount = ?2,
                 last_accessed_at = ?3,
                 last_unlinked_at = CASE WHEN ?2 = 0 THEN ?3 ELSE last_unlinked_at END
             WHERE blake3 = ?1;",
            rusqlite::params![lower, refcount as i64, now],
        )?;
        Ok(())
    }

    pub fn increment_refcount(&self, blake3_hex: &str, delta: i64) -> Result<()> {
        let now = unix_now_secs() as i64;
        let lower = blake3_hex.to_ascii_lowercase();
        self.conn.execute(
            "UPDATE blobs
             SET refcount = MAX(0, refcount + ?2),
                 last_accessed_at = ?3,
                 last_unlinked_at = CASE WHEN MAX(0, refcount + ?2) = 0 THEN ?3 ELSE last_unlinked_at END
             WHERE blake3 = ?1;",
            rusqlite::params![lower, delta, now],
        )?;
        Ok(())
    }

    pub fn record_shard(
        &self,
        blake3_hex: &str,
        shard_index: u32,
        shard_path: &Path,
    ) -> Result<()> {
        let now = unix_now_secs() as i64;
        let lower = blake3_hex.to_ascii_lowercase();
        self.conn.execute(
            "INSERT INTO store_shards (blake3, shard_index, shard_path, created_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(blake3, shard_index) DO UPDATE SET shard_path = excluded.shard_path;",
            rusqlite::params![
                lower,
                shard_index as i64,
                shard_path.to_string_lossy().to_string(),
                now
            ],
        )?;
        Ok(())
    }

    pub fn mark_batch_verified(&self, batch_id: &str) -> Result<()> {
        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT OR REPLACE INTO verified_batches (batch_id, verified_at) VALUES (?1, ?2);",
            rusqlite::params![batch_id, now],
        )?;
        Ok(())
    }

    pub fn list_verified_batches(&self) -> Result<BTreeSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT batch_id FROM verified_batches;")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut set = BTreeSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    pub fn insert_prune_manifest(&self, project_id: &str, manifest_json: &str) -> Result<()> {
        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT INTO prune_manifests (project_id, created_at, restored_at, manifest_json)
             VALUES (?1, ?2, NULL, ?3);",
            rusqlite::params![project_id, now, manifest_json],
        )?;
        Ok(())
    }

    pub fn insert_quarantine_entry(
        &self,
        project_id: &str,
        original_path: &Path,
        quarantine_path: &Path,
        bytes: u64,
        expires_at: u64,
    ) -> Result<()> {
        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT INTO quarantine (project_id, original_path, quarantine_path, bytes, created_at, expires_at, purged_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL);",
            rusqlite::params![
                project_id,
                original_path.to_string_lossy().to_string(),
                quarantine_path.to_string_lossy().to_string(),
                bytes as i64,
                now,
                expires_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn blob_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blobs;", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    pub fn shard_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM store_shards;", [], |r| r.get(0))?;
        Ok(count.max(0) as u64)
    }

    pub fn refcount_histogram(&self) -> Result<BTreeMap<u64, u64>> {
        let mut stmt = self.conn.prepare(
            "SELECT refcount, COUNT(*) FROM blobs GROUP BY refcount ORDER BY refcount ASC;",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        let mut hist = BTreeMap::new();
        for r in rows {
            let (rc, cnt) = r?;
            hist.insert(rc.max(0) as u64, cnt.max(0) as u64);
        }
        Ok(hist)
    }

    pub fn list_blob_digests(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT blake3 FROM blobs ORDER BY blake3 ASC;")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_shards(&self) -> Result<Vec<ShardRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT blake3, shard_index, shard_path, created_at FROM store_shards ORDER BY blake3, shard_index;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ShardRecord {
                digest_hex: r.get(0)?,
                shard_index: r.get::<_, i64>(1)?.max(0) as u32,
                shard_path: PathBuf::from(r.get::<_, String>(2)?),
                created_at: r.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_shards_for_blob(&self, digest_hex: &str) -> Result<Vec<ShardRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT blake3, shard_index, shard_path, created_at FROM store_shards WHERE blake3 = ?1 ORDER BY shard_index;",
        )?;
        let rows = stmt.query_map([digest_hex.to_ascii_lowercase()], |r| {
            Ok(ShardRecord {
                digest_hex: r.get(0)?,
                shard_index: r.get::<_, i64>(1)?.max(0) as u32,
                shard_path: PathBuf::from(r.get::<_, String>(2)?),
                created_at: r.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn total_allocated_bytes(&self) -> Result<u64> {
        let sum: Option<i64> = self
            .conn
            .query_row("SELECT SUM(allocated_bytes) FROM blobs;", [], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(sum.unwrap_or(0).max(0) as u64)
    }

    fn list_zero_refcount_blobs_lru(&self) -> Result<Vec<ZeroRefBlobRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT blake3, last_unlinked_at
             FROM blobs
             WHERE refcount = 0
             ORDER BY last_accessed_at ASC, created_at ASC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ZeroRefBlobRow {
                blake3: r.get(0)?,
                last_unlinked_at: r.get::<_, i64>(1)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn blobs_protected_by_unrestored_manifests(&self) -> Result<HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT manifest_json FROM prune_manifests WHERE restored_at IS NULL;")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut protected = HashSet::new();
        for r in rows {
            let raw = r?;
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                collect_blake3_strings(&val, &mut protected);
            }
        }
        Ok(protected)
    }

    fn delete_blob(&self, digest_hex: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM blobs WHERE blake3 = ?1;",
            [digest_hex.to_ascii_lowercase()],
        )?;
        Ok(())
    }

    fn list_expired_quarantine(&self, now_secs: u64) -> Result<Vec<(i64, PathBuf)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, quarantine_path FROM quarantine WHERE purged_at IS NULL AND expires_at <= ?1;",
        )?;
        let rows = stmt.query_map([now_secs as i64], |r| {
            Ok((r.get::<_, i64>(0)?, PathBuf::from(r.get::<_, String>(1)?)))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn mark_quarantine_purged(&self, id: i64, now_secs: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE quarantine SET purged_at = ?2 WHERE id = ?1;",
            rusqlite::params![id, now_secs as i64],
        )?;
        Ok(())
    }

    pub fn wal_checkpoint_truncate(&self) -> Result<bool> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| r.get(0))?;
        Ok(busy == 0)
    }
}

fn collect_blake3_strings(val: &serde_json::Value, out: &mut HashSet<String>) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if (k == "blake3" || k == "blob_id" || k == "store_blob_id") && v.is_string() {
                    if let Some(s) = v.as_str() {
                        out.insert(s.to_ascii_lowercase());
                    }
                } else {
                    collect_blake3_strings(v, out);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_blake3_strings(item, out);
            }
        }
        _ => {}
    }
}

fn enumerate_disk_blobs(blobs_dir: &Path) -> Vec<(String, u32, PathBuf)> {
    let mut out = Vec::new();
    if !blobs_dir.is_dir() {
        return out;
    }
    for entry in WalkDir::new(blobs_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if p.components().any(|c| c.as_os_str() == ".tmp") {
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some((hash_part, idx_part)) = name.split_once('.') {
            if hash_part.len() >= 16 && hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(idx) = idx_part.parse::<u32>() {
                    out.push((hash_part.to_ascii_lowercase(), idx, p.to_path_buf()));
                }
            }
        } else if name.len() >= 16 && name.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push((name.to_ascii_lowercase(), 0, p.to_path_buf()));
        }
    }
    out
}

fn inspect_nearest_existing(path: &Path) -> Option<FilesystemInfo> {
    let clean = strip_extended_prefix(path);
    for anc in clean.ancestors() {
        if anc.exists() {
            if let Ok(info) = fs_identity::inspect_path(anc) {
                return Some(info);
            }
        }
    }
    None
}

fn is_filesystem_root(path: &Path) -> bool {
    let clean = strip_extended_prefix(path);
    clean.parent().is_none()
}
