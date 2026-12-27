//! Shared serde DTOs for CLI `--json`, daemon IPC, and the Tauri GUI bridge.
//!
//! Every value serialized here is measured at runtime from the host machine.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ai_cleaner_core::cache::CacheSweepReport;
use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::DbStatus;
use ai_cleaner_core::dedupe::{DedupeRunReport, UndoReport, VerifyReport};
use ai_cleaner_core::duplicates::DuplicateReport;
use ai_cleaner_core::env_setup::EnvSetupReport;
use ai_cleaner_core::fs_identity::{FilesystemInfo, LinkProbeOutcome};
use ai_cleaner_core::hasher::HashSummary;
use ai_cleaner_core::lock::LockStatus;
use ai_cleaner_core::metrics::SpaceAccounting;
use ai_cleaner_core::ports::{KillReport, PortsReport};
use ai_cleaner_core::prune::{PruneRunReport, QuarantineGcReport, WakeReport};
use ai_cleaner_core::repos::RepoEntry;
use ai_cleaner_core::scanner::ScanReport;
use ai_cleaner_core::store::{StoreGcReport, StoreStatus, StoreVacuumReport, StoreVerifyReport};
use ai_cleaner_core::untracked::UntrackedProjectEntry;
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

/// IPC protocol version emitted on every daemon frame.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Runtime status returned by `daemon` over local IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusDto {
    pub pid: u32,
    pub hostname: String,
    pub started_at: u64,
    pub heartbeat_at: u64,
    pub active_job: Option<String>,
    pub paused_on_battery: bool,
    pub auto_prune_enabled: bool,
    pub watched_roots: usize,
    pub db: DbStatus,
    pub lock_path: String,
}

/// Event frame emitted by the daemon event stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonEventDto {
    pub protocol_version: u32,
    pub kind: String,
    pub message: String,
    pub ts: u64,
}

/// IPC request frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Subscribe,
    StartJob { kind: String, path: Option<String> },
    Shutdown,
}

/// IPC response frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong { pid: u32, protocol_version: u32 },
    Ok { daemon: DaemonStatusDto, protocol_version: u32 },
    JobAccepted { kind: String, protocol_version: u32 },
    Event { event: DaemonEventDto },
    ShuttingDown { protocol_version: u32 },
    Error { message: String, protocol_version: u32 },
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

/// Bloat summary emitted by `ai-cleaner status [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReportDto {
    pub index_initialized: bool,
    pub scan_count: u64,
    pub project_count: usize,
    pub node_modules_space: SpaceAccounting,
    pub venv_space: SpaceAccounting,
    pub estimated_reclaimable_npm_allocated_bytes: u64,
    pub already_shared_paths: u64,
    pub already_store_backed_projects: usize,
    pub untracked_count: usize,
    pub duplicate_count: usize,
    pub store_size_allocated_bytes: u64,
    pub store_exists: bool,
}

/// Deterministic, redacted bloat summary emitted by `ai-cleaner status --share [--json]`.
///
/// Contains NO usernames, home paths, repository owners/names, project names,
/// or volatile runtime timestamps — byte-identical across runs on the same machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedStatusReportDto {
    pub project_labels: Vec<String>,
    pub project_count: usize,
    pub node_modules_space: SpaceAccounting,
    pub venv_space: SpaceAccounting,
    pub estimated_reclaimable_npm_allocated_bytes: u64,
    pub already_shared_paths: u64,
    pub already_store_backed_projects: usize,
    pub untracked_count: usize,
    pub duplicate_count: usize,
    pub store_size_allocated_bytes: u64,
}

/// Report emitted by `ai-cleaner repos [--json]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReposReportDto {
    pub repo_count: usize,
    pub repos: Vec<RepoEntry>,
}

/// Report emitted by `ai-cleaner untracked [--json]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UntrackedReportDto {
    pub count: usize,
    pub projects: Vec<UntrackedProjectEntry>,
}

/// Re-exported duplicate detection report for JSON bridge serialization.
pub type DuplicatesReportDto = DuplicateReport;

/// Re-exported store status list for JSON bridge serialization.
pub type StoreStatusListDto = Vec<StoreStatus>;
pub type StoreVerifyListDto = Vec<StoreVerifyReport>;
pub type StoreGcListDto = Vec<StoreGcReport>;
pub type StoreVacuumListDto = Vec<StoreVacuumReport>;

/// Re-exported dedupe / verify / undo / prune / wake / cache / env-setup DTOs.
pub type DedupeReportListDto = Vec<DedupeRunReport>;
pub type VerifyReportDto = VerifyReport;
pub type UndoReportDto = UndoReport;
pub type PruneReportListDto = Vec<PruneRunReport>;
pub type WakeReportDto = WakeReport;
pub type QuarantineGcReportDto = QuarantineGcReport;
pub type CacheSweepReportDto = CacheSweepReport;
pub type EnvSetupReportDto = EnvSetupReport;
pub type PortsReportDto = PortsReport;
pub type KillReportDto = KillReport;

/// Structured error envelope for `--json` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDto {
    pub error: String,
    pub exit_code: i32,
}
