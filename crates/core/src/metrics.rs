//! Three-metric space accounting built on real OS measurements.
//!
//! All savings and reclaimable-space calculations MUST use `allocated_bytes`
//! (never `apparent_bytes`), and MUST deduplicate by distinct `(fs_id, inode)`
//! so shared hard links are counted exactly once.
//!
//! - `apparent_bytes`     = `sum(st_size)`
//! - `allocated_bytes`    = `sum(st_blocks * 512)` (Unix) / `AllocationSize` (Windows)
//! - `unique_inode_bytes` = `sum` over distinct `(fs_id, inode)` of `allocated_bytes`
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use file_id::FileId;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::long_path::to_extended_path;
use crate::sys;

/// Canonical `(fs_id, inode)` key identifying a unique on-disk file object.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InodeKey {
    /// Filesystem/volume identifier as lowercase hex.
    pub fs_id: String,
    /// OS inode number (Unix) or folded NTFS/ReFS file identifier (Windows).
    pub inode: u64,
}

impl InodeKey {
    /// Convert a `file_id::FileId` into an `InodeKey`.
    pub fn from_file_id(fid: &FileId) -> Self {
        match *fid {
            FileId::Inode {
                device_id,
                inode_number,
            } => Self {
                fs_id: format!("{device_id:x}"),
                inode: inode_number,
            },
            FileId::LowRes {
                volume_serial_number,
                file_index,
            } => Self {
                fs_id: format!("{volume_serial_number:x}"),
                inode: file_index,
            },
            FileId::HighRes {
                volume_serial_number,
                file_id,
            } => {
                // Fold the 128-bit NTFS/ReFS file identifier deterministically into u64.
                let folded = (file_id as u64) ^ ((file_id >> 64) as u64);
                Self {
                    fs_id: format!("{volume_serial_number:x}"),
                    inode: folded,
                }
            }
        }
    }

    /// Read the OS `InodeKey` for a live path without following symlinks when possible.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = to_extended_path(path);
        let fid = file_id::get_file_id(&ext).ok()?;
        Some(Self::from_file_id(&fid))
    }
}

/// Three separately labelled byte measurements for a file, project, or scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceAccounting {
    /// Logical file lengths summed across all directory entries (`sum(st_size)`).
    pub apparent_bytes: u64,
    /// On-disk allocated bytes summed across all directory entries
    /// (`sum(st_blocks * 512)` on Unix, `AllocationSize` on Windows).
    pub allocated_bytes: u64,
    /// On-disk allocated bytes summed over DISTINCT `(fs_id, inode)` pairs.
    /// Hard-linked paths sharing an inode are counted exactly once.
    pub unique_inode_bytes: u64,
}

impl SpaceAccounting {
    /// Allocated bytes already deduplicated across hard-linked paths inside
    /// the measured scope (`allocated_bytes - unique_inode_bytes`).
    pub fn already_shared_allocated_bytes(&self) -> u64 {
        self.allocated_bytes.saturating_sub(self.unique_inode_bytes)
    }

    /// Ratio of allocated bytes to apparent bytes when apparent > 0.
    /// Values < 1.0 indicate sparse or compressed files on disk.
    pub fn allocation_ratio(&self) -> Option<f64> {
        if self.apparent_bytes == 0 {
            None
        } else {
            Some(self.allocated_bytes as f64 / self.apparent_bytes as f64)
        }
    }

    /// True when allocated storage differs from apparent length (e.g., sparse or
    /// compressed files).
    pub fn has_sparse_or_compressed_delta(&self) -> bool {
        self.apparent_bytes != self.allocated_bytes
    }
}

/// Tracks seen `(fs_id, inode)` pairs so every inode is counted at most once
/// across one or more trees (preventing `du`-style double-counting).
#[derive(Debug, Default)]
pub struct SpaceAccumulator {
    seen_inodes: HashSet<InodeKey>,
    apparent_bytes: u64,
    allocated_bytes: u64,
    unique_inode_bytes: u64,
    file_count: u64,
    shared_path_count: u64,
}

impl SpaceAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a single regular file entry. Returns `true` if this inode was
    /// seen for the first time (and thus contributed to `unique_inode_bytes`).
    pub fn record(&mut self, apparent: u64, allocated: u64, inode: Option<InodeKey>) -> bool {
        self.file_count = self.file_count.saturating_add(1);
        self.apparent_bytes = self.apparent_bytes.saturating_add(apparent);
        self.allocated_bytes = self.allocated_bytes.saturating_add(allocated);

        match inode {
            Some(key) => {
                if self.seen_inodes.insert(key) {
                    self.unique_inode_bytes = self.unique_inode_bytes.saturating_add(allocated);
                    true
                } else {
                    self.shared_path_count = self.shared_path_count.saturating_add(1);
                    false
                }
            }
            None => {
                // If the OS refused to expose a file ID, count conservatively rather than hiding bytes.
                self.unique_inode_bytes = self.unique_inode_bytes.saturating_add(allocated);
                true
            }
        }
    }

    /// Return the three-metric accounting accumulated so far.
    pub fn totals(&self) -> SpaceAccounting {
        SpaceAccounting {
            apparent_bytes: self.apparent_bytes,
            allocated_bytes: self.allocated_bytes,
            unique_inode_bytes: self.unique_inode_bytes,
        }
    }

    /// Number of regular file directory entries recorded.
    pub fn file_count(&self) -> u64 {
        self.file_count
    }

    /// Number of additional directory entries that pointed to an already-seen inode.
    pub fn shared_path_count(&self) -> u64 {
        self.shared_path_count
    }

    /// Number of distinct `(fs_id, inode)` objects observed.
    pub fn unique_inode_count(&self) -> usize {
        self.seen_inodes.len()
    }

    /// Check whether `key` has already been counted in this accumulator.
    pub fn contains_inode(&self, key: &InodeKey) -> bool {
        self.seen_inodes.contains(key)
    }
}

/// Measure a single regular file's `(apparent_bytes, allocated_bytes, inode_key)`
/// without following symlinks. Returns `None` for non-files or unreadable paths.
pub fn measure_file_space(path: &Path) -> Option<(u64, u64, Option<InodeKey>)> {
    let ext = to_extended_path(path);
    let meta = fs::symlink_metadata(&ext).ok()?;
    if !meta.is_file() {
        return None;
    }
    let apparent = meta.len();
    let allocated = sys::query_allocated_bytes(&ext).unwrap_or(apparent);
    let inode = file_id::get_file_id(&ext)
        .ok()
        .map(|fid| InodeKey::from_file_id(&fid));
    Some((apparent, allocated, inode))
}

/// Measure a directory tree's three-metric space accounting without following
/// symlinks. Shared inodes within `root` are counted once in `unique_inode_bytes`.
pub fn measure_tree_space(root: &Path) -> (SpaceAccounting, u64) {
    let mut acc = SpaceAccumulator::new();
    measure_tree_into(root, &mut acc);
    (acc.totals(), acc.file_count())
}

/// Measure a directory tree into an existing `SpaceAccumulator` so multiple
/// trees (for example, `node_modules` across all indexed projects) share a single
/// global inode set and never double-count hard-linked files.
pub fn measure_tree_into(root: &Path, acc: &mut SpaceAccumulator) {
    let ext_root = to_extended_path(root);
    if !ext_root.exists() {
        return;
    }
    for entry in WalkDir::new(&ext_root)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if let Some((apparent, allocated, inode)) = measure_file_space(p) {
            acc.record(apparent, allocated, inode);
        }
    }
}

/// Compute net reclaimable **allocated** bytes from a set of candidate copies
/// after deduplicating by `(fs_id, inode)`.
///
/// Each item is `(inode_key, allocated_bytes)`.
/// - Pairs sharing the same `(fs_id, inode)` are already shared on disk and
///   contribute `0` reclaimable bytes.
/// - Distinct inodes beyond the single retained copy contribute their
///   `allocated_bytes`.
pub fn compute_reclaimable_allocated(candidates: &[(Option<InodeKey>, u64)]) -> (u64, u64) {
    if candidates.len() <= 1 {
        return (0, 0);
    }

    let mut distinct_inodes: HashSet<InodeKey> = HashSet::new();
    let mut distinct_allocated: Vec<u64> = Vec::new();
    let mut already_shared_paths: u64 = 0;

    for (inode_opt, alloc) in candidates {
        match inode_opt {
            Some(key) => {
                if distinct_inodes.insert(key.clone()) {
                    distinct_allocated.push(*alloc);
                } else {
                    already_shared_paths = already_shared_paths.saturating_add(1);
                }
            }
            None => {
                distinct_allocated.push(*alloc);
            }
        }
    }

    if distinct_allocated.len() <= 1 {
        return (0, already_shared_paths);
    }

    // Keep the smallest allocated copy (or first canonical copy) and reclaim the rest.
    let total: u64 = distinct_allocated
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    let kept = distinct_allocated.iter().copied().min().unwrap_or(0);
    (total.saturating_sub(kept), already_shared_paths)
}

/// Format a byte count into a human-readable binary unit string (KiB/MiB/GiB).
/// Uses base-1024 binary units matching OS storage reporting.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
