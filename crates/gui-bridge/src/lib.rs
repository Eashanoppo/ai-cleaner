//! Shared serde DTOs for CLI `--json`, daemon IPC, and the Tauri GUI bridge.
//!
//! Every value serialized here is measured at runtime from the host machine.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::DbStatus;
use ai_cleaner_core::fs_identity::{FilesystemInfo, LinkProbeOutcome};
use ai_cleaner_core::hasher::HashSummary;
use ai_cleaner_core::lock::LockStatus;
use ai_cleaner_core::scanner::ScanReport;
use serde::{Deserialize, Serialize};

/// Schema version for the unified CLI `--json` envelope (Prompt 1 Item 6).
pub const CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Unified `--json` output envelope emitted by every CLI command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonEnvelope<T> {
    pub schema_version: u32,
    pub command: String,
    pub data: T,
    pub warnings: Vec<String>,
}

impl<T> JsonEnvelope<T> {
    pub fn new(command: impl Into<String>, data: T, warnings: Vec<String>) -> Self {
        Self {
            schema_version: CLI_JSON_SCHEMA_VERSION,
            command: command.into(),
            data,
            warnings,
        }
    }
}

/// Envelope describing a resolved configuration snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSnapshotDto {
    pub paths: AppPaths,
    pub config: Config,
    pub used_defaults: bool,
    pub warning: Option<String>,
    pub resolved_store_root: String,
}

/// Runtime status returned by `daemon` over local IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusDto {
    pub pid: u32,
    pub hostname: String,
    pub started_at: u64,
    pub heartbeat_at: u64,
    pub db: DbStatus,
    pub lock_path: String,
}

/// IPC request frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Shutdown,
}

/// IPC response frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { pid: u32 },
    Ok { daemon: DaemonStatusDto },
    ShuttingDown,
    Error { message: String },
}

/// Snapshot of database health and exact table row counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStatusDto {
    pub path: String,
    pub journal_mode: String,
    pub schema_version: i64,
    pub integrity_ok: bool,
    pub recovered_from_corrupt: bool,
    pub table_counts: BTreeMap<String, u64>,
}

impl From<DbStatus> for DbStatusDto {
    fn from(s: DbStatus) -> Self {
        Self {
            path: s.path.display().to_string(),
            journal_mode: s.journal_mode,
            schema_version: s.schema_version,
            integrity_ok: s.integrity_ok,
            recovered_from_corrupt: s.recovered_from_corrupt,
            table_counts: s.table_counts,
        }
    }
}

/// Filesystem capability report entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemDto {
    pub device_hex: String,
    pub mount_point: String,
    pub fs_kind: String,
    pub btrfs_subvol_id: Option<u64>,
    pub supports_hardlinks: bool,
    pub supports_reflinks: bool,
    pub is_readonly: bool,
    pub is_cloud_synced: bool,
    pub link_probe: LinkProbeOutcome,
    pub reason: Option<String>,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub checked_at: u64,
}

impl From<FilesystemInfo> for FilesystemDto {
    fn from(fs: FilesystemInfo) -> Self {
        Self {
            device_hex: fs.device_hex,
            mount_point: fs.mount_point.display().to_string(),
            fs_kind: fs.fs_kind,
            btrfs_subvol_id: fs.btrfs_subvol_id,
            supports_hardlinks: fs.supports_hardlinks,
            supports_reflinks: fs.supports_reflinks,
            is_readonly: fs.is_readonly,
            is_cloud_synced: fs.is_cloud_synced,
            link_probe: fs.link_probe,
            reason: fs.reason,
            total_bytes: fs.total_bytes,
            available_bytes: fs.available_bytes,
            checked_at: fs.checked_at,
        }
    }
}

/// Diagnostic payload emitted by `ai-cleaner doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReportDto {
    pub os_name: String,
    pub arch: String,
    pub is_elevated: bool,
    pub long_paths_enabled: Option<bool>,
    pub inotify_max_user_watches: Option<u64>,
    pub data_dir_probe: LinkProbeOutcome,
    pub data_dir_fs: Option<FilesystemDto>,
    pub lock: LockStatusDto,
    pub filesystems: Vec<FilesystemDto>,
}

/// Summary DTO for a real streaming BLAKE3 hashing pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashReportDto {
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
}

impl From<HashSummary> for HashReportDto {
    fn from(h: HashSummary) -> Self {
        Self {
            files_seen: h.files_seen,
            candidates_prefiltered: h.candidates_prefiltered,
            files_hashed: h.files_hashed,
            cache_hits: h.cache_hits,
            cache_misses: h.cache_misses,
            bytes_hashed: h.bytes_hashed,
            skipped_too_large: h.skipped_too_large,
            skipped_unique: h.skipped_unique,
            duplicate_groups: h.duplicate_groups,
            cancelled: h.cancelled,
        }
    }
}

/// Lock inspection DTO.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockStatusDto {
    pub path: String,
    pub state: String,
    pub pid: Option<u32>,
    pub start_time: Option<u64>,
    pub hostname: Option<String>,
    pub heartbeat_at: Option<u64>,
    pub is_stale: bool,
}

impl LockStatusDto {
    pub fn from_status(path: String, status: LockStatus) -> Self {
        match status {
            LockStatus::Unlocked => Self {
                path,
                state: "unlocked".to_string(),
                pid: None,
                start_time: None,
                hostname: None,
                heartbeat_at: None,
                is_stale: false,
            },
            LockStatus::Held { meta, is_stale } => Self {
                path,
                state: if is_stale {
                    "stale".to_string()
                } else {
                    "held".to_string()
                },
                pid: Some(meta.pid),
                start_time: Some(meta.start_time),
                hostname: Some(meta.hostname),
                heartbeat_at: Some(meta.heartbeat_at),
                is_stale,
            },
        }
    }
}

/// Re-exported Phase 0 scan report for JSON bridge serialization.
pub type ScanReportDto = ScanReport;

/// Structured error envelope for `--json` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDto {
    pub error: String,
    pub exit_code: i32,
}
