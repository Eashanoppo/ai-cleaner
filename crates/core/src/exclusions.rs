//! Default drive-scan exclusion rules, preflight warnings, and enforcement.
//!
//! Safety guarantees:
//! - Default exclusions are ON by default, visible with clear reasons, and
//!   user-editable (except mandatory safety guards such as the app's own state).
//! - Cloud placeholders (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) and reparse
//!   points (symlinks/junctions) are never traversed or hydrated.
//! - Selecting an entire drive computes a preflight summary listing how many
//!   paths will be excluded and why before scanning starts.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{AppPaths, Config};
use crate::fs_identity::{is_self_excluded, list_filesystems};
use crate::long_path::{strip_extended_prefix, to_extended_path};

/// High-level exclusion category shown in the Scan Settings panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionCategory {
    OsSystem,
    CloudSynced,
    CloudPlaceholder,
    AppState,
    OtherUserProfile,
    UnsupportedFilesystem,
    ReparsePoint,
    UserCustom,
}

/// One visible, toggleable exclusion rule with an explicit human-readable reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanExclusionRule {
    pub id: String,
    pub category: ExclusionCategory,
    pub label: String,
    pub pattern_or_path: String,
    pub reason: String,
    pub enabled: bool,
    pub editable: bool,
    #[serde(default)]
    pub path_targets: Vec<PathBuf>,
    #[serde(default)]
    pub name_targets: Vec<String>,
}

/// Summary returned before scanning a whole drive (e.g., `C:\` or `/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveScanPreflight {
    pub drive_root: PathBuf,
    pub is_whole_drive: bool,
    pub excluded_path_count: usize,
    pub excluded_preview: Vec<ExcludedPathReason>,
    pub active_rule_count: usize,
    pub warning: Option<String>,
}

/// One concrete path on the selected drive that will be skipped, paired with its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedPathReason {
    pub path: String,
    pub category: ExclusionCategory,
    pub reason: String,
}

/// Build the full list of default + user-configured scan exclusion rules.
///
/// Every default rule is `enabled: true` unless its `id` is listed in
/// `config.scan.disabled_default_exclusions`. `app_state` and safety-critical
/// traversal rules remain non-editable so the scanner can never corrupt its own
/// store or follow symlink loops.
pub fn build_default_exclusion_rules(
    config: &Config,
    paths: Option<&AppPaths>,
) -> Vec<ScanExclusionRule> {
    let disabled: BTreeSet<String> = config
        .scan
        .disabled_default_exclusions
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let is_enabled = |id: &str| !disabled.contains(&id.to_ascii_lowercase());

    let mut rules = Vec::new();

    // 1. OS system directories & virtual memory files
    #[cfg(target_os = "windows")]
    {
        let sys_drive = std::env::var_os("SystemDrive")
            .map(|s| PathBuf::from(format!("{}\\", s.to_string_lossy().trim_end_matches('\\'))))
            .unwrap_or_else(|| PathBuf::from(r"C:\"));
        let os_paths = vec![
            sys_drive.join("Windows"),
            sys_drive.join("Program Files"),
            sys_drive.join("Program Files (x86)"),
            sys_drive.join("ProgramData"),
        ];
        let os_names = vec![
            "WinSxS".to_string(),
            "$Recycle.Bin".to_string(),
            "System Volume Information".to_string(),
            "hiberfil.sys".to_string(),
            "pagefile.sys".to_string(),
            "swapfile.sys".to_string(),
        ];
        rules.push(ScanExclusionRule {
            id: "os_system".to_string(),
            category: ExclusionCategory::OsSystem,
            label: "OS System & Virtual Memory".to_string(),
            pattern_or_path: r"C:\Windows, Program Files, ProgramData, WinSxS, $Recycle.Bin, System Volume Information, pagefile/hiberfil/swapfile".to_string(),
            reason: "Not user projects; enormous; modifying or deleting OS files damages Windows".to_string(),
            enabled: is_enabled("os_system"),
            editable: true,
            path_targets: os_paths,
            name_targets: os_names,
        });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let os_paths = vec![
            PathBuf::from("/System"),
            PathBuf::from("/usr"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/proc"),
            PathBuf::from("/sys"),
            PathBuf::from("/dev"),
            PathBuf::from("/private/var/vm"),
        ];
        rules.push(ScanExclusionRule {
            id: "os_system".to_string(),
            category: ExclusionCategory::OsSystem,
            label: "OS System & Kernel Virtual Paths".to_string(),
            pattern_or_path: "/System, /usr, /bin, /sbin, /lib, /proc, /sys, /dev".to_string(),
            reason: "Not user projects; OS/kernel files must never be scanned or modified"
                .to_string(),
            enabled: is_enabled("os_system"),
            editable: true,
            path_targets: os_paths,
            name_targets: Vec::new(),
        });
    }

    // 2. Cloud-synced folder roots
    rules.push(ScanExclusionRule {
        id: "cloud_synced".to_string(),
        category: ExclusionCategory::CloudSynced,
        label: "Cloud-Synced Folders".to_string(),
        pattern_or_path: "OneDrive, Dropbox, Google Drive, iCloud Drive, pCloudDrive, Nextcloud"
            .to_string(),
        reason: "Placeholder files; reading them triggers full downloads and wastes bandwidth/disk"
            .to_string(),
        enabled: is_enabled("cloud_synced"),
        editable: true,
        path_targets: Vec::new(),
        name_targets: vec![
            "OneDrive".to_string(),
            "Dropbox".to_string(),
            "Google Drive".to_string(),
            "iCloud Drive".to_string(),
            "iCloudDrive".to_string(),
            "pCloudDrive".to_string(),
            "Nextcloud".to_string(),
        ],
    });

    // 3. Cloud placeholders (attribute-level enforcement)
    rules.push(ScanExclusionRule {
        id: "cloud_placeholders".to_string(),
        category: ExclusionCategory::CloudPlaceholder,
        label: "Cloud Placeholder Files".to_string(),
        pattern_or_path: "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS / RECALL_ON_OPEN / OFFLINE"
            .to_string(),
        reason: "Caught at file-attribute level before open/read so placeholders never hydrate"
            .to_string(),
        enabled: true,
        editable: false,
        path_targets: Vec::new(),
        name_targets: Vec::new(),
    });

    // 4. App's own state (canonical store, quarantine, data_dir, config_dir)
    let mut app_paths = Vec::new();
    if let Some(p) = paths {
        app_paths.push(p.data_dir.clone());
        app_paths.push(p.config_dir.clone());
        app_paths.push(p.default_store_root.clone());
        app_paths.push(config.resolve_store_root(p));
    }
    rules.push(ScanExclusionRule {
        id: "app_state".to_string(),
        category: ExclusionCategory::AppState,
        label: "AI-Cleaner Store, Quarantine & Index".to_string(),
        pattern_or_path: app_paths
            .first()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<app data & store directories>".to_string()),
        reason: "Never scan AI-Cleaner's own store, quarantine, or database as user projects"
            .to_string(),
        enabled: true,
        editable: false,
        path_targets: app_paths,
        name_targets: vec![".ai-cleaner".to_string()],
    });

    // 5. Other users' profile directories
    let other_profiles = discover_other_user_profiles();
    rules.push(ScanExclusionRule {
        id: "other_user_profiles".to_string(),
        category: ExclusionCategory::OtherUserProfile,
        label: "Other Users' Profiles".to_string(),
        pattern_or_path: if cfg!(target_os = "windows") {
            r"C:\Users\<other>".to_string()
        } else {
            "/home/<other>, /Users/<other>".to_string()
        },
        reason: "Avoids permission-denied errors and respects multi-user privacy boundaries"
            .to_string(),
        enabled: is_enabled("other_user_profiles"),
        editable: true,
        path_targets: other_profiles,
        name_targets: Vec::new(),
    });

    // 6. Unsupported filesystems (scan-only, dedupe disabled)
    let unsupported_mounts: Vec<PathBuf> = list_filesystems()
        .into_iter()
        .filter(|fs| !fs.supports_hardlinks && !fs.supports_reflinks)
        .map(|fs| fs.mount_point)
        .collect();
    rules.push(ScanExclusionRule {
        id: "unsupported_filesystems".to_string(),
        category: ExclusionCategory::UnsupportedFilesystem,
        label: "Unsupported Filesystems (Dedupe Disabled)".to_string(),
        pattern_or_path: "ReFS, exFAT, FAT32, SMB/CIFS, NFS, WSL2 9p/drvfs".to_string(),
        reason: "Cannot hard-link safely; drives remain scan-only with deduplication disabled"
            .to_string(),
        enabled: is_enabled("unsupported_filesystems"),
        editable: false,
        path_targets: unsupported_mounts,
        name_targets: Vec::new(),
    });

    // 7. Reparse points (symlinks and junctions)
    rules.push(ScanExclusionRule {
        id: "reparse_points".to_string(),
        category: ExclusionCategory::ReparsePoint,
        label: "Symlinks & Directory Junctions".to_string(),
        pattern_or_path: "Symlinks and NTFS reparse points".to_string(),
        reason: "Never followed during drive walks to prevent directory loops and root escapes"
            .to_string(),
        enabled: true,
        editable: false,
        path_targets: Vec::new(),
        name_targets: Vec::new(),
    });

    // 8. User custom skip_paths
    if !config.scan.skip_paths.is_empty() {
        rules.push(ScanExclusionRule {
            id: "user_custom".to_string(),
            category: ExclusionCategory::UserCustom,
            label: "Custom Excluded Paths".to_string(),
            pattern_or_path: config
                .scan
                .skip_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            reason: "User-configured exclusions from Scan Settings".to_string(),
            enabled: true,
            editable: true,
            path_targets: config.scan.skip_paths.clone(),
            name_targets: Vec::new(),
        });
    }

    rules
}

/// Collect concrete filesystem paths enforced by enabled rules (excluding `UnsupportedFilesystem`,
/// which permits read-only scanning while disabling deduplication).
pub fn active_excluded_paths(rules: &[ScanExclusionRule]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for r in rules {
        if !r.enabled || r.category == ExclusionCategory::UnsupportedFilesystem {
            continue;
        }
        out.extend(r.path_targets.iter().cloned());
    }
    out
}

/// Return `true` if `name` matches an enabled rule's directory/file name exclusion.
pub fn is_excluded_entry_name(name: &str, rules: &[ScanExclusionRule]) -> bool {
    let lower = name.to_ascii_lowercase();
    for r in rules {
        if !r.enabled {
            continue;
        }
        for target in &r.name_targets {
            let t_lower = target.to_ascii_lowercase();
            if lower == t_lower
                || (r.category == ExclusionCategory::CloudSynced
                    && t_lower == "onedrive"
                    && lower.starts_with("onedrive -"))
            {
                return true;
            }
        }
    }
    false
}

/// Return `true` when `path` is a drive/volume root (`C:\`, `/`, etc.).
pub fn is_whole_drive_root(path: &Path) -> bool {
    let clean = strip_extended_prefix(path);
    #[cfg(target_os = "windows")]
    {
        let comps: Vec<_> = clean.components().collect();
        comps.len() <= 2
            && matches!(comps.first(), Some(std::path::Component::Prefix(_)))
            && (comps.len() == 1 || matches!(comps.get(1), Some(std::path::Component::RootDir)))
    }
    #[cfg(not(target_os = "windows"))]
    {
        clean == Path::new("/")
            || list_filesystems()
                .into_iter()
                .any(|fs| fs.mount_point == clean)
    }
}

/// Compute a preflight warning & count of concrete paths that will be excluded on `drive_root`.
pub fn preview_drive_scan_exclusions(
    drive_root: &Path,
    rules: &[ScanExclusionRule],
) -> DriveScanPreflight {
    let clean_root = strip_extended_prefix(drive_root);
    let is_whole_drive = is_whole_drive_root(&clean_root);
    let mut preview: Vec<ExcludedPathReason> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    for rule in rules {
        if !rule.enabled || rule.category == ExclusionCategory::UnsupportedFilesystem {
            continue;
        }
        for p in &rule.path_targets {
            let p_clean = strip_extended_prefix(p);
            let p_key = p_clean.to_string_lossy().to_ascii_lowercase();
            if is_self_excluded(&p_clean, std::slice::from_ref(&clean_root))
                && to_extended_path(&p_clean).exists()
                && seen_paths.insert(p_key)
            {
                preview.push(ExcludedPathReason {
                    path: p_clean.display().to_string(),
                    category: rule.category,
                    reason: rule.reason.clone(),
                });
            }
        }
    }

    // Also inspect immediate top-level entries on the drive for name-matched exclusions (e.g. $Recycle.Bin).
    if let Ok(rd) = fs::read_dir(to_extended_path(&clean_root)) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            for rule in rules {
                if !rule.enabled || rule.category == ExclusionCategory::UnsupportedFilesystem {
                    continue;
                }
                if rule
                    .name_targets
                    .iter()
                    .any(|t| name.eq_ignore_ascii_case(t))
                {
                    let full = strip_extended_prefix(&entry.path());
                    let key = full.to_string_lossy().to_ascii_lowercase();
                    if seen_paths.insert(key) {
                        preview.push(ExcludedPathReason {
                            path: full.display().to_string(),
                            category: rule.category,
                            reason: rule.reason.clone(),
                        });
                    }
                    break;
                }
            }
        }
    }

    let active_rule_count = rules.iter().filter(|r| r.enabled).count();
    let excluded_path_count = preview.len();
    let warning = if is_whole_drive {
        Some(format!(
            "Whole-drive scan on {}: {} protected/system paths will be skipped automatically ({} exclusion rules active).",
            clean_root.display(),
            excluded_path_count,
            active_rule_count
        ))
    } else {
        None
    };

    DriveScanPreflight {
        drive_root: clean_root,
        is_whole_drive,
        excluded_path_count,
        excluded_preview: preview,
        active_rule_count,
        warning,
    }
}

fn discover_other_user_profiles() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let current_home = directories::BaseDirs::new().map(|b| strip_extended_prefix(b.home_dir()));

    #[cfg(target_os = "windows")]
    let users_parent = PathBuf::from(r"C:\Users");
    #[cfg(target_os = "macos")]
    let users_parent = PathBuf::from("/Users");
    #[cfg(all(unix, not(target_os = "macos")))]
    let users_parent = PathBuf::from("/home");

    let Ok(rd) = fs::read_dir(to_extended_path(&users_parent)) else {
        return out;
    };

    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "public" | "default" | "default user" | "all users" | "shared"
        ) {
            continue;
        }
        let candidate = strip_extended_prefix(&entry.path());
        if let Some(ref cur) = current_home {
            if candidate
                .to_string_lossy()
                .eq_ignore_ascii_case(&cur.to_string_lossy())
            {
                continue;
            }
        }
        out.push(candidate);
    }
    out
}
