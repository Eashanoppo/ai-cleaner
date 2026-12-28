//! Streaming BLAKE3 hasher with stat-keyed caching, prefiltering, and cancellation.
//!
//! # Cache invalidation on hard-link swap
//!
//! Each cache entry is keyed by `(fs_id, inode, size, mtime_ns, ctime_ns)`.
//! During an atomic hard-link swap (`link(tmp)` + `rename(tmp, original)`), the
//! directory entry is replaced with a **new inode** referencing the CAS blob.
//! Because `inode` is part of the cache key, the old entry is guaranteed not to
//! match after the swap — invalidation is automatic without manual purging.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use file_id::FileId;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::config::{IoPriority, DEFAULT_HASH_MAX_MB};
use crate::error::{CleanerError, Result};

/// Physical binary KiB/MiB multipliers.
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Streaming read buffer size: 1 MiB (Task 6). Never slurps whole files into RAM.
pub const HASH_STREAM_BUFFER_BYTES: usize = 1024 * 1024;

/// Small cooperative yield sleep between files under `IoPriority::Low`.
const LOW_PRIORITY_YIELD_MS: u64 = 1;

/// Windows FILETIME epoch (1601-01-01) to Unix epoch (1970-01-01) offset in
/// 100-nanosecond intervals (Windows NTFS specification constant).
#[cfg(target_os = "windows")]
const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

/// Lowercase hex-encoded BLAKE3 digest.
pub type HashHex = String;

/// Stat-based cache key invalidating automatically on inode swap or metadata change.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HashCacheKey {
    /// Filesystem/volume identifier as lowercase hex.
    pub fs_id: String,
    /// OS inode (Unix) or file index (Windows). Changes on atomic link swap.
    pub inode: u64,
    /// File length in bytes.
    pub size: u64,
    /// Last modification timestamp in nanoseconds since Unix epoch.
    pub mtime_ns: i128,
    /// Metadata change / creation timestamp in nanoseconds since Unix epoch.
    pub ctime_ns: i128,
}

impl HashCacheKey {
    /// Measure a live file's `(fs_id, inode, size, mtime_ns, ctime_ns)` from the OS.
    pub fn from_path(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).map_err(|e| CleanerError::io(path, e))?;
        let fid = file_id::get_file_id(path).map_err(|e| CleanerError::io(path, e))?;
        let (fs_id, inode) = extract_fs_and_inode(&fid);
        let (mtime_ns, ctime_ns) = extract_timestamps_ns(&meta);

        Ok(Self {
            fs_id,
            inode,
            size: meta.len(),
            mtime_ns,
            ctime_ns,
        })
    }
}

/// Options controlling a hashing pass.
#[derive(Debug, Clone)]
pub struct HashOptions {
    /// Skip files strictly larger than `hash_max_mb * 1 MiB` unless `thorough`.
    pub hash_max_mb: u64,
    /// When `true`, hash files even if larger than `hash_max_mb`.
    pub thorough: bool,
    /// I/O scheduling priority hint.
    pub io_priority: IoPriority,
}

impl Default for HashOptions {
    fn default() -> Self {
        Self {
            hash_max_mb: DEFAULT_HASH_MAX_MB,
            thorough: false,
            io_priority: IoPriority::Low,
        }
    }
}

/// Per-file outcome reported honestly (never hiding skipped files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileHashOutcome {
    Hashed { digest: HashHex, cache_hit: bool },
    NotHashedTooLarge { size_bytes: u64, limit_bytes: u64 },
    NotHashedUniqueCandidate,
}

/// One file's measured hash result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashRecord {
    pub path: PathBuf,
    pub size: u64,
    pub key: Option<HashCacheKey>,
    pub outcome: FileHashOutcome,
}

/// Aggregated summary of a hashing pass over a directory tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashSummary {
    pub files_seen: u64,
    pub candidates_prefiltered: u64,
    pub files_hashed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub bytes_hashed: u64,
    pub skipped_too_large: u64,
    pub skipped_unique: u64,
    pub duplicate_groups: u64,
    pub cancelled: bool,
    pub records: Vec<FileHashRecord>,
}

/// In-memory stat-keyed BLAKE3 cache with hit/miss counters.
#[derive(Debug, Default)]
pub struct HashCache {
    entries: HashMap<HashCacheKey, HashHex>,
    pub hits: u64,
    pub misses: u64,
}

impl HashCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up a digest by full stat key, updating hit/miss counters.
    pub fn get(&mut self, key: &HashCacheKey) -> Option<&str> {
        if let Some(val) = self.entries.get(key) {
            self.hits += 1;
            Some(val.as_str())
        } else {
            self.misses += 1;
            None
        }
    }

    /// Insert or replace a digest for `key`.
    pub fn insert(&mut self, key: HashCacheKey, digest: HashHex) {
        self.entries.insert(key, digest);
    }
}

/// Stream-hash a single file with a 1 MiB buffer, returning `(digest_hex, bytes_read)`.
pub fn hash_file_streaming(
    path: &Path,
    io_priority: IoPriority,
    cancel: &AtomicBool,
) -> Result<(HashHex, u64)> {
    let mut file = File::open(path).map_err(|e| CleanerError::io(path, e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_STREAM_BUFFER_BYTES];
    let mut total: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CleanerError::Cancelled);
        }
        let n = file.read(&mut buf).map_err(|e| CleanerError::io(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
        if io_priority == IoPriority::Low {
            thread::yield_now();
        }
    }

    Ok((hasher.finalize().to_hex().to_string(), total))
}

/// Hash a single file using the provided stat-keyed cache.
/// Returns `(digest_hex, bytes_read_from_disk, cache_hit)`.
pub fn hash_file_cached(
    path: &Path,
    cache: &mut HashCache,
    options: &HashOptions,
    cancel: &AtomicBool,
) -> Result<FileHashRecord> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CleanerError::Cancelled);
    }

    let key = HashCacheKey::from_path(path)?;
    let size = key.size;
    let max_bytes = options.hash_max_mb.saturating_mul(BYTES_PER_MIB);
    if !options.thorough && size > max_bytes {
        return Ok(FileHashRecord {
            path: path.to_path_buf(),
            size,
            key: Some(key),
            outcome: FileHashOutcome::NotHashedTooLarge {
                size_bytes: size,
                limit_bytes: max_bytes,
            },
        });
    }

    if let Some(existing) = cache.get(&key) {
        return Ok(FileHashRecord {
            path: path.to_path_buf(),
            size: key.size,
            key: Some(key),
            outcome: FileHashOutcome::Hashed {
                digest: existing.to_string(),
                cache_hit: true,
            },
        });
    }

    let (digest, _bytes) = hash_file_streaming(path, options.io_priority, cancel)?;
    cache.insert(key.clone(), digest.clone());

    Ok(FileHashRecord {
        path: path.to_path_buf(),
        size: key.size,
        key: Some(key),
        outcome: FileHashOutcome::Hashed {
            digest,
            cache_hit: false,
        },
    })
}

/// Walk `root`, apply `(size, basename)` prefiltering, and stream-hash only
/// candidate duplicate files. Cooperatively respects `cancel` between files.
pub fn scan_and_hash_tree(
    root: &Path,
    cache: &mut HashCache,
    options: &HashOptions,
    cancel: &AtomicBool,
) -> Result<HashSummary> {
    let mut summary = HashSummary::default();
    let max_bytes = options.hash_max_mb.saturating_mul(BYTES_PER_MIB);

    // Phase 1: collect metadata and group by (size, basename) prefilter.
    let mut buckets: BTreeMap<(u64, String), Vec<PathBuf>> = BTreeMap::new();
    for entry in WalkDir::new(root).follow_links(false) {
        if cancel.load(Ordering::Relaxed) {
            summary.cancelled = true;
            return Ok(summary);
        }
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let basename = entry.file_name().to_string_lossy().to_string();
        summary.files_seen += 1;
        buckets
            .entry((meta.len(), basename))
            .or_default()
            .push(entry.into_path());
    }

    // Phase 2: hash only buckets with >= 2 candidates sharing (size, basename).
    let mut digest_counts: HashMap<HashHex, u64> = HashMap::new();
    let hits_before = cache.hits;
    let misses_before = cache.misses;

    for ((size, _name), paths) in buckets {
        if paths.len() < 2 {
            summary.skipped_unique += paths.len() as u64;
            for p in paths {
                summary.records.push(FileHashRecord {
                    path: p,
                    size,
                    key: None,
                    outcome: FileHashOutcome::NotHashedUniqueCandidate,
                });
            }
            continue;
        }

        summary.candidates_prefiltered += paths.len() as u64;

        for path in paths {
            if cancel.load(Ordering::Relaxed) {
                summary.cancelled = true;
                summary.cache_hits = cache.hits - hits_before;
                summary.cache_misses = cache.misses - misses_before;
                return Ok(summary);
            }

            if !options.thorough && size > max_bytes {
                summary.skipped_too_large += 1;
                summary.records.push(FileHashRecord {
                    path,
                    size,
                    key: None,
                    outcome: FileHashOutcome::NotHashedTooLarge {
                        size_bytes: size,
                        limit_bytes: max_bytes,
                    },
                });
                continue;
            }

            let key = HashCacheKey::from_path(&path)?;
            if let Some(cached) = cache.get(&key) {
                let digest = cached.to_string();
                *digest_counts.entry(digest.clone()).or_default() += 1;
                summary.files_hashed += 1;
                summary.records.push(FileHashRecord {
                    path,
                    size,
                    key: Some(key),
                    outcome: FileHashOutcome::Hashed {
                        digest,
                        cache_hit: true,
                    },
                });
                continue;
            }

            let (digest, bytes_read) = match hash_file_streaming(&path, options.io_priority, cancel)
            {
                Ok(pair) => pair,
                Err(CleanerError::Cancelled) => {
                    summary.cancelled = true;
                    summary.cache_hits = cache.hits - hits_before;
                    summary.cache_misses = cache.misses - misses_before;
                    return Ok(summary);
                }
                Err(err) => return Err(err),
            };

            cache.insert(key.clone(), digest.clone());
            *digest_counts.entry(digest.clone()).or_default() += 1;
            summary.files_hashed += 1;
            summary.bytes_hashed += bytes_read;
            summary.records.push(FileHashRecord {
                path,
                size,
                key: Some(key),
                outcome: FileHashOutcome::Hashed {
                    digest,
                    cache_hit: false,
                },
            });

            if options.io_priority == IoPriority::Low {
                thread::sleep(Duration::from_millis(LOW_PRIORITY_YIELD_MS));
            }
        }
    }

    summary.cache_hits = cache.hits - hits_before;
    summary.cache_misses = cache.misses - misses_before;
    summary.duplicate_groups = digest_counts.values().filter(|&&c| c > 1).count() as u64;
    Ok(summary)
}

fn extract_fs_and_inode(fid: &FileId) -> (String, u64) {
    match *fid {
        FileId::Inode {
            device_id,
            inode_number,
        } => (format!("{device_id:x}"), inode_number),
        FileId::LowRes {
            volume_serial_number,
            file_index,
        } => (format!("{volume_serial_number:x}"), file_index),
        FileId::HighRes {
            volume_serial_number,
            file_id,
        } => {
            // Fold the 128-bit ReFS/NTFS file identifier deterministically into u64.
            let folded = (file_id as u64) ^ ((file_id >> 64) as u64);
            (format!("{volume_serial_number:x}"), folded)
        }
    }
}

fn extract_timestamps_ns(meta: &fs::Metadata) -> (i128, i128) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mtime_ns = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
        let ctime_ns = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
        (mtime_ns, ctime_ns)
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        let mtime_100ns = meta.last_write_time() as i128 - WINDOWS_TO_UNIX_EPOCH_100NS as i128;
        let ctime_100ns = meta.creation_time() as i128 - WINDOWS_TO_UNIX_EPOCH_100NS as i128;
        (mtime_100ns * 100, ctime_100ns * 100)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        (mtime_ns, ctime_ns)
    }
}
