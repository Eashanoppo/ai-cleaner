//! Append-only, fsync'd write-ahead journal for filesystem mutations.
//!
//! Safety Constitution S8: Every mutation records `Begin` before touching disk,
//! and `Done` or `Failed` once finished. Incomplete entries found on startup
//! can be inspected and replayed/rolled back reliably.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CleanerError, Result};
use crate::lock::unix_now_secs;

/// Lifecycle phase of a journaled mutation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalPhase {
    Begin,
    Done,
    Failed,
    RolledBack,
}

/// One append-only line persisted in `journal.log`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub op_id: String,
    pub path: PathBuf,
    pub blob_id: String,
    pub phase: JournalPhase,
    pub timestamp: u64,
}

impl JournalEntry {
    /// Create a timestamped journal entry for the current moment.
    pub fn new(op_id: impl Into<String>, path: PathBuf, blob_id: impl Into<String>, phase: JournalPhase) -> Self {
        Self {
            op_id: op_id.into(),
            path,
            blob_id: blob_id.into(),
            phase,
            timestamp: unix_now_secs(),
        }
    }
}

/// Durable append-only JSON-lines journal backed by `fsync` on every write.
pub struct WriteAheadJournal {
    path: PathBuf,
    file: File,
}

impl WriteAheadJournal {
    /// Open or create the write-ahead journal at `path`.
    pub fn open(path: &Path) -> Result<Self> {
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
        })
    }

    /// Append one entry and fsync before returning to guarantee crash durability.
    pub fn append(&mut self, entry: &JournalEntry) -> Result<()> {
        let mut line = serde_json::to_vec(entry)
            .map_err(|e| CleanerError::Serialization(e.to_string()))?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .map_err(|e| CleanerError::io(&self.path, e))?;
        self.file
            .sync_all()
            .map_err(|e| CleanerError::io(&self.path, e))?;
        Ok(())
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

    /// Return entries whose final recorded phase is still `Begin` (interrupted by crash).
    pub fn find_incomplete(path: &Path) -> Result<Vec<JournalEntry>> {
        let entries = Self::read_all(path)?;
        let mut latest: BTreeMap<(String, PathBuf), JournalEntry> = BTreeMap::new();
        for entry in entries {
            latest.insert((entry.op_id.clone(), entry.path.clone()), entry);
        }
        Ok(latest
            .into_values()
            .filter(|e| e.phase == JournalPhase::Begin)
            .collect())
    }

    /// Path of the underlying journal file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}
