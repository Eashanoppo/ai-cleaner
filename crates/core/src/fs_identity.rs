//! Runtime filesystem identity, hard-link probing, cloud-sync detection, and self-exclusion.
//!
//! Per Prompt 1 & PRD review P0-4:
//! - Never infer link support solely from filesystem name when probing is permitted;
//!   `probe_hardlink` performs a live throwaway `hard_link` + `file_id` inode check.
//! - Uses OS APIs (`GetVolumeInformationW` on Windows, `statfs` + btrfs subvolume
//!   ID on Unix) via `crate::sys`.
//! - Self-exclusion uses canonicalized path component comparison, never string prefix.

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sysinfo::Disks;
use uuid::Uuid;

use crate::error::{CleanerError, Result};
use crate::lock::unix_now_secs;
use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::sys;

/// NTFS hard-link physical limit is 1024 links per file; reserve 1 slot for
/// atomic temporary-link rename swaps.
pub const NTFS_MAX_HARDLINKS: u64 = 1023;

/// Linux ext4 `EXT4_LINK_MAX` physical hard-link limit per inode.
pub const EXT4_MAX_HARDLINKS: u64 = 65_000;

/// Windows OneDrive shell folder CLSID recorded in `desktop.ini`.
const ONEDRIVE_CLSID: &str = "{018D5C66-4533-4307-9B53-224DE2ED1FE6}";

/// Result of a live OS hard-link probe between a store directory and a target directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LinkProbeOutcome {
    /// Hard link succeeded AND both paths resolved to the exact same OS inode/file ID.
    Supported { same_inode_verified: bool },
    /// `EXDEV` / `ERROR_NOT_SAME_DEVICE`: store and target are on different filesystems/subvolumes.
    CrossDevice { reason: String },
    /// Hard linking failed or produced different inodes (e.g. FAT/exFAT/ReFS/9p/SMB).
    Unsupported { reason: String },
    /// Probe was intentionally skipped (e.g. Phase 0 read-only policy on external volumes).
    NotProbed { reason: String },
}

/// Live OS copy-on-write reflink probe outcome (`clonefile` on APFS, `FICLONE` on btrfs/XFS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReflinkProbeOutcome {
    Supported { reason: String },
    CrossDevice { reason: String },
    Unsupported { reason: String },
    NotProbed { reason: String },
}

/// Summary capability badge for a mounted drive or filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveCapabilityBadge {
    HardlinkReady,
    ReflinkCapable,
    ScanOnly,
    ReadOnly,
}

/// Drive-level descriptor exposed to CLI/GUI drive pickers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveDescriptor {
    pub device_hex: String,
    pub mount_point: PathBuf,
    pub name: String,
    pub fs_kind: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub is_readonly: bool,
    pub is_removable: bool,
    pub supports_hardlinks: bool,
    pub supports_reflinks: bool,
    pub reflink_probe: ReflinkProbeOutcome,
    pub capability_badge: DriveCapabilityBadge,
    pub capability_summary: String,
    pub dedupe_disabled_reason: Option<String>,
}

/// Real measured descriptor of a mounted filesystem or inspected path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemInfo {
    /// OS-derived filesystem identifier (`volume_serial` on Windows; `f_fsid` + subvol on Unix).
    pub device_hex: String,
    /// OS mount point root (clean display path).
    pub mount_point: PathBuf,
    /// Reported filesystem type name (e.g. `NTFS`, `ext4`, `apfs`, `btrfs`).
    pub fs_kind: String,
    /// Btrfs subvolume ID if applicable.
    pub btrfs_subvol_id: Option<u64>,
    /// Whether this filesystem supports safe hard links for deduplication.
    pub supports_hardlinks: bool,
    /// Whether this filesystem supports copy-on-write reflinks / clonefile.
    pub supports_reflinks: bool,
    /// Whether the mount is read-only.
    pub is_readonly: bool,
    /// Whether a target path lies inside a known cloud-sync directory.
    pub is_cloud_synced: bool,
    /// Live hard-link probe outcome when probed.
    pub link_probe: LinkProbeOutcome,
    /// Human-readable reason when deduplication is unavailable or restricted.
    pub reason: Option<String>,
    /// Total filesystem capacity in bytes, as reported by the OS.
    pub total_bytes: u64,
    /// Available free space in bytes, as reported by the OS.
    pub available_bytes: u64,
    /// Unix timestamp (seconds) when this probe ran.
    pub checked_at: u64,
}

impl FilesystemInfo {
    /// Maximum safe hard-link count for this filesystem kind.
    pub fn max_hardlinks(&self) -> u64 {
        let lower = self.fs_kind.to_ascii_lowercase();
        if lower.contains("ntfs") {
            NTFS_MAX_HARDLINKS
        } else {
            EXT4_MAX_HARDLINKS
        }
    }
}

/// Enumerate all filesystems currently mounted on the host OS using live OS APIs
/// (`GetVolumeInformationW` / `statfs`), without writing outside app data dirs.
pub fn list_filesystems() -> Vec<FilesystemInfo> {
    let disks = match Disks::new_with_refreshed_list() {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!("failed to enumerate mounted filesystems: {err}");
            return Vec::new();
        }
    };
    let now = unix_now_secs();
    disks
        .iter()
        .map(|disk| {
            let mount_point = strip_extended_prefix(disk.mount_point());
            let disk_fs_kind = disk.file_system().to_string_lossy().trim().to_string();
            let is_readonly = disk.is_read_only();

            let (device_hex, fs_kind, btrfs_subvol_id) =
                match sys::query_os_fs_identity(&mount_point) {
                    Ok(os_id) => (
                        os_id.device_hex,
                        if os_id.fs_kind.is_empty() {
                            disk_fs_kind.clone()
                        } else {
                            os_id.fs_kind
                        },
                        os_id.btrfs_subvol_id,
                    ),
                    Err(_) => (
                        fallback_device_hex(&mount_point, &disk_fs_kind, disk.total_space()),
                        disk_fs_kind.clone(),
                        None,
                    ),
                };

            let (supports_hardlinks, supports_reflinks, reason) =
                classify_fs(&fs_kind, &mount_point, is_readonly);

            FilesystemInfo {
                device_hex,
                mount_point,
                fs_kind,
                btrfs_subvol_id,
                supports_hardlinks,
                supports_reflinks,
                is_readonly,
                is_cloud_synced: false,
                link_probe: LinkProbeOutcome::NotProbed {
                    reason: "Phase 0 read-only enumeration does not write outside app data dir"
                        .to_string(),
                },
                reason,
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
                checked_at: now,
            }
        })
        .collect()
}

/// Inspect a specific `path` read-only using OS filesystem identity (`GetVolumeInformationW`
/// / `statfs`), mount space statistics, and cloud-sync marker detection.
pub fn inspect_path(path: &Path) -> Result<FilesystemInfo> {
    let ext = to_extended_path(path);
    let canonical = fs::canonicalize(&ext).map_err(|e| CleanerError::io(path, e))?;
    let display_canon = strip_extended_prefix(&canonical);

    let canonical_norm = normalize_for_mount_match(&display_canon);
    let mut best: Option<(usize, FilesystemInfo)> = None;

    for info in list_filesystems() {
        let mount_norm = normalize_for_mount_match(&info.mount_point);
        if starts_with_mount(&canonical_norm, &mount_norm) {
            let len = mount_norm.len();
            if best.as_ref().map(|(b, _)| len > *b).unwrap_or(true) {
                best = Some((len, info));
            }
        }
    }

    let mut matched = match best {
        Some((_, info)) => info,
        None => {
            // Query OS directly even if sysinfo didn't list a sub-mount (e.g. bind mount).
            let os_id = sys::query_os_fs_identity(&display_canon).map_err(|reason| {
                CleanerError::UnsupportedFilesystem {
                    path: display_canon.clone(),
                    fs_type: "unknown".to_string(),
                    reason,
                }
            })?;
            let (hl, rl, reason) = classify_fs(&os_id.fs_kind, &display_canon, false);
            FilesystemInfo {
                device_hex: os_id.device_hex,
                mount_point: display_canon.clone(),
                fs_kind: os_id.fs_kind,
                btrfs_subvol_id: os_id.btrfs_subvol_id,
                supports_hardlinks: hl,
                supports_reflinks: rl,
                is_readonly: false,
                is_cloud_synced: false,
                link_probe: LinkProbeOutcome::NotProbed {
                    reason: "read-only path inspection".to_string(),
                },
                reason,
                total_bytes: 0,
                available_bytes: 0,
                checked_at: unix_now_secs(),
            }
        }
    };

    // Always refresh subvolume/bind-mount identity directly on the inspected path.
    if let Ok(os_id) = sys::query_os_fs_identity(&display_canon) {
        matched.device_hex = os_id.device_hex;
        matched.btrfs_subvol_id = os_id.btrfs_subvol_id;
        if !os_id.fs_kind.is_empty() {
            matched.fs_kind = os_id.fs_kind;
        }
    }

    if detect_cloud_sync(&display_canon) {
        matched.is_cloud_synced = true;
        matched.reason = Some(
            "path is inside a cloud-synced directory; deduplication disabled to avoid sync amplification"
                .to_string(),
        );
    }

    Ok(matched)
}

/// Perform a real hard-link probe:
/// 1. Create a throwaway file in `store_dir`.
/// 2. Attempt `std::fs::hard_link` into `target_dir`.
/// 3. Verify both names resolve to the exact same OS `FileId` (inode).
/// 4. Clean up both throwaway files unconditionally.
pub fn probe_hardlink(store_dir: &Path, target_dir: &Path) -> LinkProbeOutcome {
    let ext_store = to_extended_path(store_dir);
    let ext_target = to_extended_path(target_dir);

    if let Err(err) = fs::create_dir_all(&ext_store) {
        return LinkProbeOutcome::NotProbed {
            reason: format!("cannot prepare store dir {}: {err}", store_dir.display()),
        };
    }
    if !ext_target.exists() {
        return LinkProbeOutcome::NotProbed {
            reason: format!("target directory does not exist: {}", target_dir.display()),
        };
    }

    let token = Uuid::new_v4();
    let src = ext_store.join(format!(".ai-cleaner-probe-{token}.tmp"));
    let dst = ext_target.join(format!(".ai-cleaner-probe-link-{token}.tmp"));

    struct CleanupGuard(PathBuf, PathBuf);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.1);
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = CleanupGuard(src.clone(), dst.clone());

    match File::create(&src) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(b"ai-cleaner-link-probe") {
                return LinkProbeOutcome::NotProbed {
                    reason: format!("failed writing probe file: {e}"),
                };
            }
            let _ = f.sync_all();
        }
        Err(e) => {
            return LinkProbeOutcome::NotProbed {
                reason: format!("cannot create probe file in {}: {e}", store_dir.display()),
            };
        }
    }

    if let Err(err) = fs::hard_link(&src, &dst) {
        if is_cross_device_error(&err) {
            return LinkProbeOutcome::CrossDevice {
                reason: format!("cross-filesystem link rejected (EXDEV / cross-device): {err}"),
            };
        }
        return LinkProbeOutcome::Unsupported {
            reason: format!("hard_link probe failed: {err}"),
        };
    }

    match (file_id::get_file_id(&src), file_id::get_file_id(&dst)) {
        (Ok(id_a), Ok(id_b)) if id_a == id_b => LinkProbeOutcome::Supported {
            same_inode_verified: true,
        },
        (Ok(id_a), Ok(id_b)) => LinkProbeOutcome::Unsupported {
            reason: format!(
                "hard_link returned Ok but paths have distinct file IDs ({id_a:?} != {id_b:?})"
            ),
        },
        (Err(e), _) | (_, Err(e)) => LinkProbeOutcome::Unsupported {
            reason: format!("failed verifying probe inode identity: {e}"),
        },
    }
}

/// Pre-canonicalize a list of excluded root paths ONCE before a large directory walk.
/// Pair with [`is_path_in_canonical_exclusions`] to avoid calling `fs::canonicalize`
/// on every directory on disk (which is orders of magnitude slower on Windows NTFS).
pub fn precompute_canonical_exclusions(excluded_roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(excluded_roots.len());
    for root in excluded_roots {
        let ext_root = to_extended_path(root);
        let canon = fs::canonicalize(&ext_root)
            .map(|p| strip_extended_prefix(&p))
            .unwrap_or_else(|_| strip_extended_prefix(root));
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

/// Fast zero-syscall check against pre-canonicalized exclusion roots.
/// Only safe when symlinks/reparse points are not followed during traversal.
pub fn is_path_in_canonical_exclusions(candidate: &Path, canon_excluded: &[PathBuf]) -> bool {
    let clean_cand = strip_extended_prefix(candidate);
    for root in canon_excluded {
        if paths_match_or_descendant(&clean_cand, root) {
            return true;
        }
    }
    false
}

/// Canonicalized path-component self-exclusion check (never raw string prefix).
pub fn is_self_excluded(candidate: &Path, excluded_roots: &[PathBuf]) -> bool {
    let ext_cand = to_extended_path(candidate);
    let canon_cand = fs::canonicalize(&ext_cand)
        .map(|p| strip_extended_prefix(&p))
        .unwrap_or_else(|_| strip_extended_prefix(candidate));

    for root in excluded_roots {
        let ext_root = to_extended_path(root);
        let canon_root = fs::canonicalize(&ext_root)
            .map(|p| strip_extended_prefix(&p))
            .unwrap_or_else(|_| strip_extended_prefix(root));

        if paths_match_or_descendant(&canon_cand, &canon_root) {
            return true;
        }
    }
    false
}

fn paths_match_or_descendant(candidate: &Path, root: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let mut c_comps = candidate.components();
        let mut r_comps = root.components();
        loop {
            match (r_comps.next(), c_comps.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(rc), Some(cc)) => {
                    if !rc
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&cc.as_os_str().to_string_lossy())
                    {
                        return false;
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        candidate.starts_with(root)
    }
}

/// Classify hard-link and reflink support from the reported OS filesystem name.
pub fn classify_fs(
    fs_kind: &str,
    mount_point: &Path,
    is_readonly: bool,
) -> (bool, bool, Option<String>) {
    if is_readonly {
        return (
            false,
            false,
            Some("filesystem is mounted read-only".to_string()),
        );
    }

    let lower = fs_kind.to_ascii_lowercase();
    let mount_lower = mount_point.to_string_lossy().to_ascii_lowercase();

    if lower.contains("9p") || lower.contains("drvfs") {
        return (
            false,
            false,
            Some("WSL2 9p/drvfs mount does not support safe hard linking".to_string()),
        );
    }
    if lower.contains("refs") {
        return (
            false,
            false,
            Some("ReFS does not support hard links for deduplication".to_string()),
        );
    }
    if lower.contains("exfat")
        || lower.contains("fat32")
        || lower.contains("vfat")
        || lower == "fat"
    {
        return (
            false,
            false,
            Some("FAT/exFAT filesystems do not support hard links".to_string()),
        );
    }
    if lower.contains("smb")
        || lower.contains("cifs")
        || lower.contains("nfs")
        || lower.contains("fuse")
        || lower.contains("sshfs")
    {
        return (
            false,
            false,
            Some("network or FUSE filesystem does not guarantee safe hard links".to_string()),
        );
    }
    if lower.contains("overlay") {
        return (
            false,
            false,
            Some("OverlayFS container layer is out of scope for deduplication".to_string()),
        );
    }
    if lower.contains("apfs") {
        return (true, true, None);
    }
    if lower.contains("btrfs") {
        return (
            true,
            true,
            Some("btrfs requires per-subvolume store isolation".to_string()),
        );
    }
    if lower.contains("zfs") {
        return (true, true, None);
    }
    if lower.contains("xfs") {
        return (true, cfg!(target_os = "linux"), None);
    }
    if lower.contains("ntfs") || lower.contains("ext4") {
        return (true, false, None);
    }

    let reason = if mount_lower.is_empty() {
        format!("unrecognized filesystem '{fs_kind}'; refusing safe linking by default")
    } else {
        format!(
            "unrecognized filesystem '{fs_kind}' at {}; refusing safe linking by default",
            mount_point.display()
        )
    };
    (false, false, Some(reason))
}

/// Detect known cloud-sync folders via path patterns AND real on-disk marker files
/// (`.dropbox.cache`, `.dropbox`, `.dropbox.attr`, `.icloud`, `.nextcloudsync.log`,
/// and `desktop.ini` containing the OneDrive CLSID).
pub fn detect_cloud_sync(path: &Path) -> bool {
    const CLOUD_MARKER_FILES: &[&str] = &[
        ".dropbox",
        ".dropbox.attr",
        ".dropbox.cache",
        ".nextcloudsync.log",
        ".icloud",
    ];
    const CLOUD_DIR_NAMES: &[&str] = &[
        "onedrive",
        "dropbox",
        "google drive",
        "icloud drive",
        "nextcloud",
        "pclouddrive",
    ];

    let ext = to_extended_path(path);
    for ancestor in ext.ancestors() {
        for marker in CLOUD_MARKER_FILES {
            if ancestor.join(marker).exists() {
                return true;
            }
        }

        // Check `desktop.ini` for OneDrive shell CLSID marker.
        let desktop_ini = ancestor.join("desktop.ini");
        if desktop_ini.is_file() {
            if let Ok(contents) = fs::read_to_string(&desktop_ini) {
                if contents
                    .to_ascii_uppercase()
                    .contains(&ONEDRIVE_CLSID.to_ascii_uppercase())
                {
                    return true;
                }
            }
        }

        if let Some(name) = ancestor.file_name().and_then(|n| n.to_str()) {
            let lower = name.to_ascii_lowercase();
            if CLOUD_DIR_NAMES
                .iter()
                .any(|pat| lower == *pat || lower.starts_with("onedrive -"))
            {
                return true;
            }
        }
    }
    false
}

/// Return `true` if `meta` represents a symlink or Windows NTFS reparse point / junction.
pub fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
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

/// Return `true` if `meta` marks a cloud placeholder file (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`,
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN`, or `FILE_ATTRIBUTE_OFFLINE`) that must never be opened/read.
pub fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        let attrs = meta.file_attributes();
        (attrs
            & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_OFFLINE))
            != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = meta;
        false
    }
}

/// Perform a runtime copy-on-write reflink capability probe (`clonefile` on APFS,
/// `FICLONE` on btrfs/XFS) between `store_dir` and `target_dir`.
///
/// Gated strictly on an actual OS syscall probe, never on platform name alone.
pub fn probe_reflink(store_dir: &Path, target_dir: &Path) -> ReflinkProbeOutcome {
    let ext_store = to_extended_path(store_dir);
    let ext_target = to_extended_path(target_dir);

    if let Err(err) = fs::create_dir_all(&ext_store) {
        return ReflinkProbeOutcome::NotProbed {
            reason: format!("cannot prepare store dir {}: {err}", store_dir.display()),
        };
    }
    if !ext_target.exists() {
        return ReflinkProbeOutcome::NotProbed {
            reason: format!("target directory does not exist: {}", target_dir.display()),
        };
    }

    let token = Uuid::new_v4();
    let src = ext_store.join(format!(".ai-cleaner-reflink-src-{token}.tmp"));
    let dst = ext_target.join(format!(".ai-cleaner-reflink-dst-{token}.tmp"));

    struct CleanupGuard(PathBuf, PathBuf);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.1);
            let _ = fs::remove_file(&self.0);
        }
    }
    let _cleanup = CleanupGuard(src.clone(), dst.clone());

    match File::create(&src) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(b"ai-cleaner-reflink-probe") {
                return ReflinkProbeOutcome::NotProbed {
                    reason: format!("failed writing reflink probe file: {e}"),
                };
            }
            let _ = f.sync_all();
        }
        Err(e) => {
            return ReflinkProbeOutcome::NotProbed {
                reason: format!(
                    "cannot create reflink probe file in {}: {e}",
                    store_dir.display()
                ),
            };
        }
    }

    match sys::try_reflink_file(&src, &dst) {
        Ok(true) => ReflinkProbeOutcome::Supported {
            reason: "runtime CoW reflink probe succeeded".to_string(),
        },
        Ok(false) => ReflinkProbeOutcome::Unsupported {
            reason: "OS/filesystem reported CoW reflink unsupported; .venv/target stay report + prune only".to_string(),
        },
        Err(e) if is_cross_device_error(&e) => ReflinkProbeOutcome::CrossDevice {
            reason: format!("reflink rejected across devices/subvolumes: {e}"),
        },
        Err(e) => ReflinkProbeOutcome::Unsupported {
            reason: format!("reflink probe failed: {e}"),
        },
    }
}

/// Enumerate all mounted disk drives with live space measurements and capability badges.
///
/// When `probe_dir_for_reflinks` is `Some(store_dir)` on a CoW-candidate mount, a live
/// `probe_reflink` is attempted inside `store_dir` only if `store_dir` lives on that mount;
/// otherwise external drives are never written to during read-only enumeration.
pub fn list_drives(probe_store_dir: Option<&Path>) -> Vec<DriveDescriptor> {
    let disks = match Disks::new_with_refreshed_list() {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!("failed to enumerate system drives: {err}");
            return Vec::new();
        }
    };
    let fs_entries = list_filesystems();
    let mut out = Vec::new();

    for disk in disks.iter() {
        let mount_point = strip_extended_prefix(disk.mount_point());
        let disk_name = disk.name().to_string_lossy().trim().to_string();
        let display_name = if disk_name.is_empty() {
            mount_point.display().to_string()
        } else {
            format!("{} ({})", disk_name, mount_point.display())
        };
        let is_removable = disk.is_removable();
        let matched = fs_entries.iter().find(|f| f.mount_point == mount_point);

        let (device_hex, fs_kind, supports_hardlinks, supports_reflinks, is_readonly, reason) =
            if let Some(info) = matched {
                (
                    info.device_hex.clone(),
                    info.fs_kind.clone(),
                    info.supports_hardlinks,
                    info.supports_reflinks,
                    info.is_readonly,
                    info.reason.clone(),
                )
            } else {
                let fk = disk.file_system().to_string_lossy().trim().to_string();
                let (hl, rl, rsn) = classify_fs(&fk, &mount_point, disk.is_read_only());
                (
                    fallback_device_hex(&mount_point, &fk, disk.total_space()),
                    fk,
                    hl,
                    rl,
                    disk.is_read_only(),
                    rsn,
                )
            };

        let total_bytes = disk.total_space();
        let available_bytes = disk.available_space();
        let used_bytes = total_bytes.saturating_sub(available_bytes);

        let reflink_probe = if !supports_reflinks {
            ReflinkProbeOutcome::Unsupported {
                reason: format!(
                    "{fs_kind} does not support CoW reflinks; .venv/target stay report + prune only"
                ),
            }
        } else if let Some(store_dir) = probe_store_dir {
            let store_norm = normalize_for_mount_match(store_dir);
            let mount_norm = normalize_for_mount_match(&mount_point);
            if starts_with_mount(&store_norm, &mount_norm) {
                probe_reflink(store_dir, store_dir)
            } else {
                ReflinkProbeOutcome::NotProbed {
                    reason: "CoW candidate; runtime reflink probe runs when targeting this drive"
                        .to_string(),
                }
            }
        } else {
            ReflinkProbeOutcome::NotProbed {
                reason: "runtime reflink probe pending".to_string(),
            }
        };

        let reflink_verified = matches!(reflink_probe, ReflinkProbeOutcome::Supported { .. });
        let capability_badge = if is_readonly {
            DriveCapabilityBadge::ReadOnly
        } else if reflink_verified {
            DriveCapabilityBadge::ReflinkCapable
        } else if supports_hardlinks {
            DriveCapabilityBadge::HardlinkReady
        } else {
            DriveCapabilityBadge::ScanOnly
        };

        let capability_summary = match capability_badge {
            DriveCapabilityBadge::ReadOnly => {
                "Read-only mount: scan-only, no mutations".to_string()
            }
            DriveCapabilityBadge::ReflinkCapable => {
                format!("{fs_kind}: CoW reflink verified (node_modules + .venv/target dedupe)")
            }
            DriveCapabilityBadge::HardlinkReady => {
                format!("{fs_kind}: hard-link dedupe for node_modules; .venv/target report + prune")
            }
            DriveCapabilityBadge::ScanOnly => reason
                .clone()
                .unwrap_or_else(|| format!("{fs_kind}: scan-only, hard-link dedupe disabled")),
        };

        let dedupe_disabled_reason = if !supports_hardlinks && !reflink_verified {
            reason.clone().or_else(|| Some(capability_summary.clone()))
        } else {
            None
        };

        out.push(DriveDescriptor {
            device_hex,
            mount_point,
            name: display_name,
            fs_kind,
            total_bytes,
            available_bytes,
            used_bytes,
            is_readonly,
            is_removable,
            supports_hardlinks,
            supports_reflinks: reflink_verified,
            reflink_probe,
            capability_badge,
            capability_summary,
            dedupe_disabled_reason,
        });
    }

    out
}

fn is_cross_device_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "windows")]
    {
        // ERROR_NOT_SAME_DEVICE (17)
        if err.raw_os_error() == Some(17) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        if err.raw_os_error() == Some(libc::EXDEV) {
            return true;
        }
    }
    false
}

fn fallback_device_hex(mount_point: &Path, fs_kind: &str, total_bytes: u64) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(mount_point.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(fs_kind.to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(&total_bytes.to_le_bytes());
    hasher.finalize().to_hex()[..16].to_string()
}

fn normalize_for_mount_match(path: &Path) -> String {
    let stripped = strip_extended_prefix(path);
    let s = stripped.to_string_lossy();
    if cfg!(target_os = "windows") {
        s.to_ascii_lowercase()
    } else {
        s.to_string()
    }
}

fn starts_with_mount(candidate: &str, mount: &str) -> bool {
    if mount.is_empty() {
        return false;
    }
    if candidate == mount {
        return true;
    }
    if mount.ends_with('/') || mount.ends_with('\\') {
        candidate.starts_with(mount)
    } else {
        let rest = match candidate.strip_prefix(mount) {
            Some(r) => r,
            None => return false,
        };
        rest.starts_with('/') || rest.starts_with('\\')
    }
}
