//! Content-Addressable Store (CAS) storage primitives.
//!
//! Blobs are sharded under `<store_root>/<device_hex>/blobs/<hex[0..2]>/<hex>`,
//! written atomically via temp file + `sync_all` + hash verification + rename,
//! and marked read-only so accidental in-place writes fail loudly instead of
//! silently corrupting shared inodes (PRD review P0-1).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::{CleanerError, Result};
use crate::hasher::HASH_STREAM_BUFFER_BYTES;

/// Subdirectory holding immutable content-addressed blobs.
const BLOBS_DIR_NAME: &str = "blobs";

/// Subdirectory holding same-filesystem quarantined deletions.
const QUARANTINE_DIR_NAME: &str = "quarantine";

/// Write-ahead journal filename.
const JOURNAL_FILE_NAME: &str = "journal.log";

/// Per-filesystem content-addressed store handle.
#[derive(Debug, Clone)]
pub struct ContentStore {
    root: PathBuf,
    blobs_dir: PathBuf,
    quarantine_dir: PathBuf,
    journal_path: PathBuf,
}

impl ContentStore {
    /// Construct a store rooted at `<store_base>/<device_hex>`.
    pub fn for_filesystem(store_base: &Path, device_hex: &str) -> Self {
        let root = store_base.join(device_hex);
        let blobs_dir = root.join(BLOBS_DIR_NAME);
        let quarantine_dir = root.join(QUARANTINE_DIR_NAME);
        let journal_path = root.join(JOURNAL_FILE_NAME);
        Self {
            root,
            blobs_dir,
            quarantine_dir,
            journal_path,
        }
    }

    /// Ensure store directories exist on disk.
    pub fn ensure_layout(&self) -> Result<()> {
        fs::create_dir_all(&self.blobs_dir).map_err(|e| CleanerError::io(&self.blobs_dir, e))?;
        fs::create_dir_all(&self.quarantine_dir)
            .map_err(|e| CleanerError::io(&self.quarantine_dir, e))?;
        Ok(())
    }

    /// Root directory of this per-filesystem store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Quarantine directory path on the same filesystem.
    pub fn quarantine_dir(&self) -> &Path {
        &self.quarantine_dir
    }

    /// Path to the write-ahead journal log for this store.
    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// Compute the canonical blob path for a hex BLAKE3 digest.
    pub fn blob_path(&self, digest_hex: &str) -> Result<PathBuf> {
        if digest_hex.len() < 4 || !digest_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(CleanerError::Serialization(format!(
                "invalid blob digest '{digest_hex}'"
            )));
        }
        let lower = digest_hex.to_ascii_lowercase();
        Ok(self.blobs_dir.join(&lower[..2]).join(&lower))
    }

    /// Return `true` if `candidate` lies inside this store root (self-exclusion).
    pub fn contains_path(&self, candidate: &Path) -> bool {
        let canon_root = fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone());
        let canon_cand = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
        canon_cand.starts_with(&canon_root)
    }

    /// Ingest a source file into the CAS atomically, verify its digest, and mark
    /// the stored blob read-only. Returns the verified BLAKE3 hex digest and size.
    pub fn put_file(&self, source: &Path, expected_digest: Option<&str>) -> Result<(String, u64)> {
        self.ensure_layout()?;

        let mut reader = File::open(source).map_err(|e| CleanerError::io(source, e))?;
        let tmp_path = self
            .blobs_dir
            .join(format!(".tmp-{}", Uuid::new_v4()));
        let mut writer = File::create(&tmp_path).map_err(|e| CleanerError::io(&tmp_path, e))?;

        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
        let mut total_bytes: u64 = 0;

        loop {
            let n = match reader.read(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(CleanerError::io(source, e));
                }
            };
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            if let Err(e) = writer.write_all(&buf[..n]) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CleanerError::io(&tmp_path, e));
            }
            total_bytes += n as u64;
        }

        if let Err(e) = writer.sync_all() {
            let _ = fs::remove_file(&tmp_path);
            return Err(CleanerError::io(&tmp_path, e));
        }
        drop(writer);

        let actual_hex = hasher.finalize().to_hex().to_string();
        if let Some(expected) = expected_digest {
            if !actual_hex.eq_ignore_ascii_case(expected) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CleanerError::StoreIntegrity {
                    blob: source.display().to_string(),
                    expected: expected.to_ascii_lowercase(),
                    actual: actual_hex,
                });
            }
        }

        let target = self.blob_path(&actual_hex)?;
        if target.exists() {
            let _ = fs::remove_file(&tmp_path);
            self.verify_blob(&actual_hex)?;
            return Ok((actual_hex, total_bytes));
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                CleanerError::io(parent, e)
            })?;
        }

        set_readonly(&tmp_path)?;
        fs::rename(&tmp_path, &target).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CleanerError::io(&target, e)
        })?;

        Ok((actual_hex, total_bytes))
    }

    /// Re-read and verify a stored blob's BLAKE3 digest from disk.
    pub fn verify_blob(&self, digest_hex: &str) -> Result<u64> {
        let path = self.blob_path(digest_hex)?;
        let mut file = File::open(&path).map_err(|e| CleanerError::io(&path, e))?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
        let mut bytes: u64 = 0;

        loop {
            let n = file.read(&mut buf).map_err(|e| CleanerError::io(&path, e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            bytes += n as u64;
        }

        let actual = hasher.finalize().to_hex().to_string();
        if !actual.eq_ignore_ascii_case(digest_hex) {
            return Err(CleanerError::StoreIntegrity {
                blob: digest_hex.to_ascii_lowercase(),
                expected: digest_hex.to_ascii_lowercase(),
                actual,
            });
        }
        Ok(bytes)
    }
}

/// Mark a blob file read-only so accidental in-place writes fail loudly.
fn set_readonly(path: &Path) -> Result<()> {
    let mut perms = fs::metadata(path)
        .map_err(|e| CleanerError::io(path, e))?
        .permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).map_err(|e| CleanerError::io(path, e))
}
