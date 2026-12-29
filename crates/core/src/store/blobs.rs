//! Blob storage, ordinary-writable invariant, and NTFS link-count sharding.
//!
//! Safety & EPERM rule (Prompt 3 §2):
//! - Blobs MUST remain ordinary writable files (NO `0444`, NO `FILE_ATTRIBUTE_READONLY`).
//!   Because every hard link shares the same inode, setting read-only on a blob
//!   causes `npm ci`, `rimraf`, `patch-package`, and `npm rebuild` to fail with `EPERM`.
//! - Immutability is enforced by BLAKE3 verification & registry repair, never permissions.
//!
//! NTFS link-count sharding (Prompt 3 §3):
//! - NTFS caps hard links per file at 1024. Once a blob's real OS link count
//!   reaches `NTFS_SHARD_LINK_THRESHOLD` (1000), a fresh master COPY (distinct inode,
//!   never a hard link) is created at `blobs/<blake3>.<shard_index>` and recorded
//!   in `store_shards`. On ext4/XFS/APFS, `shard_threshold_for_fs` returns `None`
//!   so this code path is an explicit no-op.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CleanerError, Result};
use crate::hasher::HASH_STREAM_BUFFER_BYTES;
use crate::long_path::to_extended_path;
use crate::sys;

/// NTFS physical hard-link limit is 1024 links per file; shard at 1000 to keep
/// safety headroom for atomic temp-link swaps.
pub const NTFS_SHARD_LINK_THRESHOLD: u64 = 1000;

/// Metadata describing an active blob or overflow shard on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardTarget {
    pub digest_hex: String,
    pub shard_index: u32,
    pub path: PathBuf,
    pub real_link_count: u64,
    pub newly_created_shard: bool,
}

/// Return the link-count sharding threshold for `fs_kind`.
///
/// - NTFS: `Some(1000)`
/// - ext4 / XFS / APFS / btrfs / ZFS: `None` (no practical limit; sharding is a no-op)
pub fn shard_threshold_for_fs(fs_kind: &str) -> Option<u64> {
    if fs_kind.to_ascii_lowercase().contains("ntfs") {
        Some(NTFS_SHARD_LINK_THRESHOLD)
    } else {
        None
    }
}

/// Validate a lowercase/uppercase hex BLAKE3 digest.
pub fn validate_digest_hex(digest_hex: &str) -> Result<String> {
    if digest_hex.len() < 4 || !digest_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CleanerError::Serialization(format!(
            "invalid blob digest '{digest_hex}'"
        )));
    }
    Ok(digest_hex.to_ascii_lowercase())
}

/// Compute the canonical blob path for shard `shard_index`:
/// - `shard_index == 0`: `<blobs_dir>/<blake3[0..2]>/<blake3>`
/// - `shard_index >= 1`: `<blobs_dir>/<blake3>.<shard_index>`
pub fn shard_blob_path(blobs_dir: &Path, digest_hex: &str, shard_index: u32) -> Result<PathBuf> {
    let lower = validate_digest_hex(digest_hex)?;
    if shard_index == 0 {
        Ok(blobs_dir.join(&lower[..2]).join(&lower))
    } else {
        Ok(blobs_dir.join(format!("{lower}.{shard_index}")))
    }
}

/// Stream-copy `source` into `<blobs_dir>/.tmp/<uuid>`, `sync_all`, verify BLAKE3,
/// and atomically rename into `dest` — keeping ordinary writable permissions.
pub fn ingest_copy_verified(
    source: &Path,
    blobs_dir: &Path,
    dest: &Path,
    expected_digest: Option<&str>,
) -> Result<(String, u64)> {
    let tmp_dir = blobs_dir.join(".tmp");
    fs::create_dir_all(&tmp_dir).map_err(|e| CleanerError::io(&tmp_dir, e))?;

    let ext_source = to_extended_path(source);
    let mut reader = File::open(&ext_source).map_err(|e| CleanerError::io(source, e))?;

    let tmp_path = tmp_dir.join(Uuid::new_v4().to_string());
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

    // Re-read the written temp file to confirm disk persistence matches `actual_hex`.
    if let Err(err) = verify_file_blake3(&tmp_path, &actual_hex) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if dest.exists() {
        let _ = fs::remove_file(&tmp_path);
        verify_file_blake3(dest, &actual_hex)?;
        return Ok((actual_hex, total_bytes));
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            CleanerError::io(parent, e)
        })?;
    }

    // IMPORTANT: Do NOT set read-only bits on `tmp_path` or `dest` (Prompt 3 §2).
    sys::rename_durable(&tmp_path, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        CleanerError::io(dest, e)
    })?;

    Ok((actual_hex, total_bytes))
}

/// Stream-hash `path` and verify it matches `expected_digest_hex`, returning byte size.
pub fn verify_file_blake3(path: &Path, expected_digest_hex: &str) -> Result<u64> {
    let ext = to_extended_path(path);
    let mut file = File::open(&ext).map_err(|e| CleanerError::io(path, e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
    let mut bytes: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|e| CleanerError::io(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        bytes += n as u64;
    }

    let actual = hasher.finalize().to_hex().to_string();
    if !actual.eq_ignore_ascii_case(expected_digest_hex) {
        return Err(CleanerError::StoreIntegrity {
            blob: path.display().to_string(),
            expected: expected_digest_hex.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(bytes)
}

/// Stream-hash `path` and return `(blake3_hex, byte_len)`.
pub fn hash_file_blake3(path: &Path) -> Result<(String, u64)> {
    let ext = to_extended_path(path);
    let mut file = File::open(&ext).map_err(|e| CleanerError::io(path, e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
    let mut bytes: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|e| CleanerError::io(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        bytes += n as u64;
    }

    Ok((hasher.finalize().to_hex().to_string(), bytes))
}

/// Select an existing master blob/shard whose real OS `st_nlink` / `NumberOfLinks`
/// is strictly below `threshold`, or create a fresh master COPY (new inode) at
/// `blobs/<blake3>.<shard_index>` once the threshold is reached.
///
/// When `threshold` is `None` (e.g., ext4/XFS/APFS), returns shard 0 immediately
/// as a no-op on sharding.
pub fn select_or_create_shard(
    blobs_dir: &Path,
    digest_hex: &str,
    threshold: Option<u64>,
) -> Result<ShardTarget> {
    let lower = validate_digest_hex(digest_hex)?;
    let primary = shard_blob_path(blobs_dir, &lower, 0)?;
    if !primary.exists() {
        return Err(CleanerError::StoreIntegrity {
            blob: lower,
            expected: "present primary blob".to_string(),
            actual: "missing".to_string(),
        });
    }

    let primary_links = sys::query_link_count(&primary).unwrap_or(1);
    let Some(limit) = threshold else {
        return Ok(ShardTarget {
            digest_hex: lower,
            shard_index: 0,
            path: primary,
            real_link_count: primary_links,
            newly_created_shard: false,
        });
    };

    if primary_links < limit {
        return Ok(ShardTarget {
            digest_hex: lower,
            shard_index: 0,
            path: primary,
            real_link_count: primary_links,
            newly_created_shard: false,
        });
    }

    // Check existing numbered shards `1..` using real OS link counts.
    let mut shard_idx: u32 = 1;
    loop {
        let candidate = shard_blob_path(blobs_dir, &lower, shard_idx)?;
        if !candidate.exists() {
            // Create a fresh master COPY with a brand-new inode (NEVER hard_link!).
            verify_file_blake3(&primary, &lower)?;
            let (_hex, _bytes) =
                ingest_copy_verified(&primary, blobs_dir, &candidate, Some(&lower))?;
            let new_links = sys::query_link_count(&candidate).unwrap_or(1);
            return Ok(ShardTarget {
                digest_hex: lower,
                shard_index: shard_idx,
                path: candidate,
                real_link_count: new_links,
                newly_created_shard: true,
            });
        }
        let links = sys::query_link_count(&candidate).unwrap_or(1);
        if links < limit {
            return Ok(ShardTarget {
                digest_hex: lower,
                shard_index: shard_idx,
                path: candidate,
                real_link_count: links,
                newly_created_shard: false,
            });
        }
        shard_idx = shard_idx
            .checked_add(1)
            .ok_or_else(|| CleanerError::Config("blob shard index overflowed u32".to_string()))?;
    }
}

/// Replace `target` with a private writable copy of verified store blob `blob_path`.
/// Stages in the same directory as `target` and atomically renames over `target`.
pub fn restore_private_copy(blob_path: &Path, digest_hex: &str, target: &Path) -> Result<u64> {
    let expected_bytes = verify_file_blake3(blob_path, digest_hex)?;
    let ext_target = to_extended_path(target);
    let parent = ext_target.parent().ok_or_else(|| {
        CleanerError::io(
            target,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent"),
        )
    })?;
    fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;

    let tmp_target = parent.join(format!(".ai-cleaner-undo-{}", Uuid::new_v4()));
    let mut reader =
        File::open(to_extended_path(blob_path)).map_err(|e| CleanerError::io(blob_path, e))?;
    let mut writer = File::create(&tmp_target).map_err(|e| CleanerError::io(&tmp_target, e))?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&tmp_target);
                return Err(CleanerError::io(blob_path, e));
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Err(e) = writer.write_all(&buf[..n]) {
            let _ = fs::remove_file(&tmp_target);
            return Err(CleanerError::io(&tmp_target, e));
        }
    }

    if let Err(e) = writer.sync_all() {
        let _ = fs::remove_file(&tmp_target);
        return Err(CleanerError::io(&tmp_target, e));
    }
    drop(writer);

    let actual = hasher.finalize().to_hex().to_string();
    if !actual.eq_ignore_ascii_case(digest_hex) {
        let _ = fs::remove_file(&tmp_target);
        return Err(CleanerError::StoreIntegrity {
            blob: digest_hex.to_string(),
            expected: digest_hex.to_ascii_lowercase(),
            actual,
        });
    }

    // Atomic durable replacement on the same filesystem.
    sys::rename_durable(&tmp_target, &ext_target).map_err(|e| {
        let _ = fs::remove_file(&tmp_target);
        CleanerError::io(target, e)
    })?;

    Ok(expected_bytes)
}
