//! Append-only JSON-lines write-ahead journal with group commit, compaction,
//! and idempotent startup crash recovery.
//!
//! Format: `{op_id, batch_id, path, blob_id, phase, ts}`
//! Phases: `BEGIN -> STORED -> LINKED -> DONE` (or `ROLLED_BACK` / `FAILED`).
//!
//! Group commit (Prompt 3 §4):
//! - Buffers buffered writes and `fsync`s at most once per batch (`DEFAULT_GROUP_OPS = 500`
//!   or `DEFAULT_GROUP_WINDOW = 50 ms`) and ALWAYS before the first rename.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CleanerError, Result};
use crate::lock::unix_now_secs;

/// Default group-commit batch size (500 ops).
pub const DEFAULT_GROUP_COMMIT_OPS: usize = 500;

/// Default group-commit flush window (50 ms).
pub const DEFAULT_GROUP_COMMIT_MS: u64 = 50;

/// Auto-compaction byte threshold (10 MiB).
pub const COMPACT_THRESHOLD_BYTES: u64 = 10 * 1024 * 1024;

/// Auto-compaction entry count threshold (50,000 entries).
pub const COMPACT_THRESHOLD_ENTRIES: usize = 50_000;

/// Lifecycle phase of a journaled mutation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalPhase {
    #[serde(rename = "BEGIN", alias = "begin")]
    Begin,
    #[serde(rename = "STORED", alias = "stored")]
    Stored,
    #[serde(rename = "LINKED", alias = "linked")]
    Linked,
    #[serde(rename = "DONE", alias = "done")]
    Done,
    #[serde(rename = "ROLLED_BACK", alias = "rolled_back")]
    RolledBack,
    #[serde(rename = "FAILED", alias = "failed")]
    Failed,
}

impl JournalPhase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::RolledBack | Self::Failed)
    }

    pub fn is_incomplete(self) -> bool {
        matches!(self, Self::Begin | Self::Stored | Self::Linked)
    }
}

/// One append-only JSON line persisted in `journal.log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub op_id: String,
    #[serde(default)]
    pub batch_id: String,
    pub path: PathBuf,
    pub blob_id: String,
    pub phase: JournalPhase,
    #[serde(alias = "timestamp")]
    pub ts: u64,
}

impl JournalEntry {
    /// Create a timestamped journal entry with an explicit `batch_id`.
    pub fn with_batch(
        op_id: impl Into<String>,
        batch_id: impl Into<String>,
        path: PathBuf,
        blob_id: impl Into<String>,
        phase: JournalPhase,
    ) -> Self {
        Self {
            op_id: op_id.into(),
            batch_id: batch_id.into(),
            path,
            blob_id: blob_id.into(),
            phase,
            ts: unix_now_secs(),
        }
    }

    /// Compatibility constructor defaulting `batch_id` to `"default"`.
    pub fn new(
        op_id: impl Into<String>,
        path: PathBuf,
        blob_id: impl Into<String>,
        phase: JournalPhase,
    ) -> Self {
        Self::with_batch(op_id, "default", path, blob_id, phase)
    }
}

/// Outcome of replaying/recovering an interrupted journal on startup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub incomplete_found: usize,
    pub replayed_forward: usize,
    pub rolled_back: usize,
    pub batches_affected: Vec<String>,
}

/// Outcome of journal compaction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    pub compacted: bool,
    pub entries_before: usize,
    pub entries_after: usize,
    pub batches_pruned: usize,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

/// Durable append-only JSON-lines journal supporting both immediate appends and
/// group-committed batching (`500 ops` / `50 ms`, always synced before rename).
pub struct WriteAheadJournal {
    path: PathBuf,
    file: File,
    pending: Vec<JournalEntry>,
    last_flush: Instant,
    max_group_ops: usize,
    max_group_window: Duration,
    fsync_count: u64,
}

impl WriteAheadJournal {
    /// Open or create the write-ahead journal at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_group_policy(
            path,
            DEFAULT_GROUP_COMMIT_OPS,
            Duration::from_millis(DEFAULT_GROUP_COMMIT_MS),
        )
    }

    /// Open with custom group-commit limits (useful in deterministic tests).
    pub fn open_with_group_policy(
        path: &Path,
        max_group_ops: usize,
        max_group_window: Duration,
    ) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(path)
            .map_err(|e| CleanerError::io(path, e))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            pending: Vec::new(),
            last_flush: Instant::now(),
            max_group_ops: max_group_ops.max(1),
            max_group_window,
            fsync_count: 0,
        })
    }

    /// Queue an entry under group commit; automatically flushes and `fsync`s when
    /// `pending.len() >= max_group_ops` or `last_flush.elapsed() >= max_group_window`.
    pub fn enqueue(&mut self, entry: JournalEntry) -> Result<bool> {
        self.pending.push(entry);
        if self.pending.len() >= self.max_group_ops
            || self.last_flush.elapsed() >= self.max_group_window
        {
            self.flush_and_sync()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Flush every buffered entry and fsync the journal.
    ///
    /// Call at every batch boundary — after the last `enqueue` of a batch and
    /// before returning a report that claims the batch completed. `flush_and_sync`
    /// returns 0 when nothing is pending, so calling this twice is harmless.
    pub fn commit(&mut self) -> Result<usize> {
        self.flush_and_sync()
    }

    /// Flush all buffered entries and perform a single `sync_all()` (`fsync`).
    /// Must be called before the first atomic rename in a commit boundary.
    pub fn flush_and_sync(&mut self) -> Result<usize> {
        if self.pending.is_empty() {
            return Ok(0);
        }
        let mut buf = Vec::with_capacity(self.pending.len() * 160);
        let count = self.pending.len();
        for entry in &self.pending {
            let line = serde_json::to_vec(entry)
                .map_err(|e| CleanerError::Serialization(e.to_string()))?;
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
        self.file
            .write_all(&buf)
            .map_err(|e| CleanerError::io(&self.path, e))?;
        self.file
            .sync_all()
            .map_err(|e| CleanerError::io(&self.path, e))?;
        self.pending.clear();
        self.last_flush = Instant::now();
        self.fsync_count = self.fsync_count.saturating_add(1);
        Ok(count)
    }

    /// Immediately append and `fsync` a single entry (flushes any queued entries first).
    pub fn append(&mut self, entry: &JournalEntry) -> Result<()> {
        self.pending.push(entry.clone());
        self.flush_and_sync()?;
        Ok(())
    }

    /// Total number of real `sync_all()` calls performed by this handle.
    pub fn fsync_count(&self) -> u64 {
        self.fsync_count
    }

    /// Number of entries currently buffered awaiting group commit.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Read all persisted entries from `path`.
    pub fn read_all(path: &Path) -> Result<Vec<JournalEntry>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(path).map_err(|e| CleanerError::io(path, e))?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line = line.map_err(|e| CleanerError::io(path, e))?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: JournalEntry = serde_json::from_str(trimmed).map_err(|e| {
                CleanerError::Serialization(format!(
                    "corrupt journal line {} in {}: {e}",
                    idx + 1,
                    path.display()
                ))
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Return entries whose final recorded phase is incomplete (`Begin`, `Stored`, or `Linked`).
    pub fn find_incomplete(path: &Path) -> Result<Vec<JournalEntry>> {
        let entries = Self::read_all(path)?;
        let mut latest: BTreeMap<(String, PathBuf), JournalEntry> = BTreeMap::new();
        for entry in entries {
            latest.insert((entry.op_id.clone(), entry.path.clone()), entry);
        }
        Ok(latest
            .into_values()
            .filter(|e| e.phase.is_incomplete())
            .collect())
    }

    /// Recover any incomplete ops in `path` on startup:
    /// - If `replay_forward(&entry)` succeeds (blob exists, verifies, and link completes),
    ///   appends `DONE`.
    /// - Otherwise runs `rollback(&entry)` and appends `ROLLED_BACK`.
    ///
    /// Fully idempotent and safe to re-run after a crash during recovery itself.
    pub fn recover_startup<F, R>(
        path: &Path,
        mut replay_forward: F,
        mut rollback: R,
    ) -> Result<RecoveryReport>
    where
        F: FnMut(&JournalEntry) -> Result<bool>,
        R: FnMut(&JournalEntry) -> Result<()>,
    {
        let incomplete = Self::find_incomplete(path)?;
        if incomplete.is_empty() {
            return Ok(RecoveryReport::default());
        }

        let mut journal = Self::open(path)?;
        let mut report = RecoveryReport {
            incomplete_found: incomplete.len(),
            ..Default::default()
        };
        let mut batches = BTreeSet::new();

        for entry in incomplete {
            batches.insert(entry.batch_id.clone());
            let can_replay = replay_forward(&entry).unwrap_or(false);
            if can_replay {
                journal.enqueue(JournalEntry::with_batch(
                    entry.op_id.clone(),
                    entry.batch_id.clone(),
                    entry.path.clone(),
                    entry.blob_id.clone(),
                    JournalPhase::Done,
                ))?;
                report.replayed_forward += 1;
            } else {
                rollback(&entry)?;
                journal.enqueue(JournalEntry::with_batch(
                    entry.op_id.clone(),
                    entry.batch_id.clone(),
                    entry.path.clone(),
                    entry.blob_id.clone(),
                    JournalPhase::RolledBack,
                ))?;
                report.rolled_back += 1;
            }
        }
        journal.commit()?;
        report.batches_affected = batches.into_iter().collect();
        Ok(report)
    }

    /// Atomically compact `journal.log` when `force` is true or when size exceeds
    /// `COMPACT_THRESHOLD_BYTES` (10 MiB) or entry count exceeds `COMPACT_THRESHOLD_ENTRIES` (50k).
    ///
    /// A batch's entries are removed ONLY when:
    /// 1. Every operation in that `batch_id` is in a terminal phase (`Done` / `RolledBack`), AND
    /// 2. The batch is included in `verified_batches`.
    ///
    /// Batches with ANY incomplete op are ALWAYS preserved intact.
    pub fn compact_if_needed(
        path: &Path,
        verified_batches: &BTreeSet<String>,
        force: bool,
    ) -> Result<CompactionReport> {
        if !path.exists() {
            return Ok(CompactionReport::default());
        }
        let bytes_before = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let entries = Self::read_all(path)?;
        let entries_before = entries.len();

        if !force
            && bytes_before <= COMPACT_THRESHOLD_BYTES
            && entries_before <= COMPACT_THRESHOLD_ENTRIES
        {
            return Ok(CompactionReport {
                compacted: false,
                entries_before,
                entries_after: entries_before,
                batches_pruned: 0,
                bytes_before,
                bytes_after: bytes_before,
            });
        }

        // Determine per-op latest phase and per-batch completeness.
        let mut op_latest: BTreeMap<(String, PathBuf), JournalEntry> = BTreeMap::new();
        for entry in &entries {
            op_latest.insert((entry.op_id.clone(), entry.path.clone()), entry.clone());
        }

        let mut incomplete_batches: BTreeSet<String> = BTreeSet::new();
        for entry in op_latest.values() {
            if entry.phase.is_incomplete() || entry.phase == JournalPhase::Failed {
                incomplete_batches.insert(entry.batch_id.clone());
            }
        }

        let mut pruned_batches: BTreeSet<String> = BTreeSet::new();
        let mut retained = Vec::new();
        for entry in entries {
            let can_prune = verified_batches.contains(&entry.batch_id)
                && !incomplete_batches.contains(&entry.batch_id);
            if can_prune {
                pruned_batches.insert(entry.batch_id);
            } else {
                retained.push(entry);
            }
        }

        let entries_after = retained.len();
        if entries_after == entries_before {
            return Ok(CompactionReport {
                compacted: false,
                entries_before,
                entries_after,
                batches_pruned: 0,
                bytes_before,
                bytes_after: bytes_before,
            });
        }

        let parent = path.parent().ok_or_else(|| {
            CleanerError::io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "journal path has no parent",
                ),
            )
        })?;
        let tmp_path = parent.join(format!(".journal-compact-{}.tmp", Uuid::new_v4()));
        {
            let mut tmp_file =
                File::create(&tmp_path).map_err(|e| CleanerError::io(&tmp_path, e))?;
            let mut buf = Vec::with_capacity(retained.len() * 160);
            for entry in &retained {
                let line = serde_json::to_vec(entry)
                    .map_err(|e| CleanerError::Serialization(e.to_string()))?;
                buf.extend_from_slice(&line);
                buf.push(b'\n');
            }
            tmp_file
                .write_all(&buf)
                .map_err(|e| CleanerError::io(&tmp_path, e))?;
            tmp_file
                .sync_all()
                .map_err(|e| CleanerError::io(&tmp_path, e))?;
        }

        crate::sys::rename_durable(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CleanerError::io(path, e)
        })?;

        let bytes_after = fs::metadata(path).map(|m| m.len()).unwrap_or(0);

        Ok(CompactionReport {
            compacted: true,
            entries_before,
            entries_after,
            batches_pruned: pruned_batches.len(),
            bytes_before,
            bytes_after,
        })
    }

    /// Path of the underlying journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WriteAheadJournal {
    fn drop(&mut self) {
        // A journal whose buffered entries were never committed would report a
        // batch as done while its records are absent from disk. Dropping the
        // handle flushes whatever remains; a failure is logged because Drop
        // cannot return an error, and the caller's `commit` result is the
        // authoritative one.
        if !self.pending.is_empty() {
            if let Err(e) = self.flush_and_sync() {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %e,
                    "journal flush failed during drop"
                );
            }
        }
    }
}
