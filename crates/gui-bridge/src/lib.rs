//! Shared serde DTOs for CLI `--json`, daemon IPC, and the Tauri GUI bridge.
//!
//! Every value serialized here is measured at runtime from the host machine.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use ai_cleaner_core::cache::CacheSweepReport;
use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::DbStatus;
use ai_cleaner_core::dedupe::{
    DedupeRunReport, NonHardlinkLibraryInfo, PackageLibraryEntry, ProjectLibrarySummary,
    UndoReport, VerifyReport,
};
use ai_cleaner_core::delete_project::{DeleteProjectPreview, DeleteProjectReport};
use ai_cleaner_core::duplicates::DuplicateReport;
use ai_cleaner_core::env_setup::EnvSetupReport;
use ai_cleaner_core::exclusions::{DriveScanPreflight, ScanExclusionRule};
use ai_cleaner_core::fs_identity::{DriveDescriptor, FilesystemInfo, LinkProbeOutcome};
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
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub current: Option<u64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub eta_secs: Option<u64>,
}

/// Typed mutation payload validated by both Tauri IPC and the daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigUpdateDto {
    pub store_size_cap_gb: u64,
    pub quiet_start: String,
    pub quiet_end: String,
    pub auto_prune_enabled: bool,
}

/// IPC request frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    Subscribe,
    StartJob {
        kind: String,
        path: Option<String>,
    },
    ScanDrives {
        roots: Vec<String>,
    },
    CancelActiveJob,
    UpdateScanSettings {
        disabled_default_exclusions: Vec<String>,
        custom_skip_paths: Vec<String>,
    },
    DeleteProject {
        project_root: String,
        mode: String,
        typed_confirm: Option<String>,
        confirmed_yes: bool,
    },
    EmptyProjectQuarantine {
        typed_confirm: String,
    },
    ApplyDedupe {
        project_root: String,
        confirmed_yes: bool,
    },
    RunBatchDedupe {
        project_roots: Vec<String>,
        confirmed_yes: bool,
    },
    ApplyPrune {
        project_root: String,
        confirmed_yes: bool,
    },
    RunBatchPruneCaches {
        project_roots: Vec<String>,
        purge_immediately: bool,
        confirmed_yes: bool,
    },
    CleanUnityLibraries {
        project_roots: Vec<String>,
        purge_immediately: bool,
        confirmed_yes: bool,
    },
    RunSelectedOptions {
        dedupe_roots: Vec<String>,
        cache_roots: Vec<String>,
        unity_roots: Vec<String>,
        purge_immediately: bool,
        confirmed_yes: bool,
    },
    WakeProject {
        project_root: String,
    },
    UndoBatch {
        batch_id: Option<String>,
    },
    SweepCaches {
        categories: Vec<String>,
        confirmed_yes: bool,
    },
    ApplyEnvSetup {
        include_agents: bool,
        confirmed_yes: bool,
    },
    RevertEnvSetup {
        confirmed_yes: bool,
    },
    UpdateConfig {
        update: ConfigUpdateDto,
    },
    KillPort {
        port: u16,
        expected_pid: u32,
        expected_start_time: Option<u64>,
        expected_cmdline: String,
    },
    UninstallPurge {
        purge_store: bool,
        confirmed_yes: bool,
    },
    Shutdown,
}

/// IPC response frame (newline-delimited JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        pid: u32,
        protocol_version: u32,
    },
    Ok {
        daemon: DaemonStatusDto,
        protocol_version: u32,
    },
    JobAccepted {
        kind: String,
        protocol_version: u32,
    },
    ActionOk {
        kind: String,
        summary: String,
        undo_token: Option<String>,
        payload_json: Option<String>,
        protocol_version: u32,
    },
    Event {
        event: DaemonEventDto,
    },
    ShuttingDown {
        protocol_version: u32,
    },
    Error {
        message: String,
        protocol_version: u32,
    },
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
    #[serde(default)]
    pub av_throttling_suspected: bool,
    #[serde(default)]
    pub av_exclusion_doc: String,
}

/// Summary DTO emitted by `ai-cleaner purge --all`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeReportDto {
    pub dry_run: bool,
    pub purged: bool,
    pub env_files_reverted: usize,
    pub removed_paths: Vec<String>,
    pub target_paths: Vec<String>,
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
pub type DriveInfoDto = DriveDescriptor;
pub type ScanExclusionRuleDto = ScanExclusionRule;
pub type DriveScanPreflightDto = DriveScanPreflight;
pub type ProjectLibrarySummaryDto = ProjectLibrarySummary;
pub type PackageLibraryEntryDto = PackageLibraryEntry;
pub type DeleteProjectPreviewDto = DeleteProjectPreview;
pub type DeleteProjectReportDto = DeleteProjectReport;

/// Structured error envelope for `--json` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDto {
    pub error: String,
    pub exit_code: i32,
}

// ============================================================================
// GUI-Specific Read DTOs (all values measured at runtime, paginated in core)
// ============================================================================

/// Single health check row displayed in Overview -> System Health.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiHealthCheckDto {
    pub id: String,
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

/// Single project space bar entry for Overview -> Space by Project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiProjectBarDto {
    pub name: String,
    pub root_path: String,
    pub ecosystem: String,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub unique_inode_bytes: u64,
}

/// Real prune outcome counts for Overview -> Prune Outcomes donut.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiPruneOutcomesDto {
    pub active: usize,
    pub idle_14d: usize,
    pub hibernated: usize,
    pub cloud_synced: usize,
    pub no_lockfile: usize,
    pub excluded: usize,
}

/// Complete Overview snapshot computed from real disk/DB/OS state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiOverviewDto {
    pub index_initialized: bool,
    pub scan_count: u64,
    pub project_count: usize,
    pub ecosystems: BTreeMap<String, usize>,
    pub node_modules_space: SpaceAccounting,
    pub venv_space: SpaceAccounting,
    pub reclaimable_allocated_bytes: u64,
    pub already_shared_paths: u64,
    pub store_backed_projects: usize,
    pub store_allocated_bytes: u64,
    pub store_exists: bool,
    pub untracked_count: usize,
    pub duplicate_count: usize,
    pub unresolved_preconditions: usize,
    pub health_checks_passed: usize,
    pub health_checks_total: usize,
    pub health_checks: Vec<GuiHealthCheckDto>,
    pub space_by_project: Vec<GuiProjectBarDto>,
    pub prune_outcomes: GuiPruneOutcomesDto,
    pub daemon_running: bool,
    pub daemon_pid: Option<u32>,
    pub daemon_active_job: Option<String>,
    pub store_root: String,
    pub last_scan_ts: Option<u64>,
    pub warnings: Vec<String>,
    #[serde(default)]
    pub drives: Vec<DriveInfoDto>,
    #[serde(default)]
    pub exclusions: Vec<ScanExclusionRuleDto>,
}

/// Row in the Dedupe preview table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiDedupeRowDto {
    pub project_root: String,
    pub project_name: String,
    pub package_manager: Option<String>,
    pub files_candidate: u64,
    pub reclaimable_allocated_bytes: u64,
    pub status: String,
    pub skip_reason: Option<String>,
    pub requires_yes_confirmation: bool,
    pub apply_run_number: u64,
    pub strategy: String,
    #[serde(default)]
    pub node_modules_total_bytes: u64,
    #[serde(default)]
    pub shared_with_other_projects_bytes: u64,
    #[serde(default)]
    pub unique_bytes: u64,
    #[serde(default)]
    pub shared_package_count: usize,
    #[serde(default)]
    pub total_package_count: usize,
    #[serde(default)]
    pub other_libraries: Vec<NonHardlinkLibraryInfo>,
}

/// Grouped skip reason summary for Dedupe view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiSkipGroupDto {
    pub reason: String,
    pub count: usize,
}

/// Paginated Dedupe plan preview response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiDedupePreviewDto {
    pub total_rows: usize,
    pub offset: usize,
    pub limit: usize,
    pub rows: Vec<GuiDedupeRowDto>,
    pub skip_groups: Vec<GuiSkipGroupDto>,
    pub total_reclaimable_allocated_bytes: u64,
    pub total_candidate_files: u64,
    pub last_undo_token: Option<String>,
}

/// Row in the Prune/Wake table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiPruneRowDto {
    pub project_root: String,
    pub project_name: String,
    pub ecosystem: String,
    pub status_badge: String,
    pub idle_days: u64,
    pub allocated_bytes: u64,
    pub eligible_dirs: Vec<String>,
    pub eligible_allocated_bytes: u64,
    pub skip_reason: Option<String>,
    pub has_manifest: bool,
    pub hibernated: bool,
    pub can_wake: bool,
    pub can_prune: bool,
}

/// Paginated Prune/Wake response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiPrunePageDto {
    pub total_rows: usize,
    pub offset: usize,
    pub limit: usize,
    pub rows: Vec<GuiPruneRowDto>,
    pub outcomes: GuiPruneOutcomesDto,
    pub auto_prune_enabled: bool,
    pub last_undo_token: Option<String>,
}

/// Single GitHub account grouping with sanitized repositories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiGithubAccountGroupDto {
    pub account_label: String,
    pub host: String,
    pub repos: Vec<RepoEntry>,
}

/// Complete GitHub view snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiGitHubReportDto {
    pub accounts: Vec<GuiGithubAccountGroupDto>,
    pub untracked: Vec<UntrackedProjectEntry>,
    pub total_repos: usize,
    pub total_untracked: usize,
    #[serde(default)]
    pub duplicates: DuplicateReport,
    #[serde(default)]
    pub quarantined_projects_count: usize,
    #[serde(default)]
    pub quarantined_projects_bytes: u64,
}

/// One context-aware optimization option surfaced in the GUI Dry Run Report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiDryRunOptionDto {
    pub id: String,
    pub title: String,
    pub description: String,
    pub trade_off: String,
    pub savable_bytes: u64,
    pub project_count: usize,
    pub project_roots: Vec<String>,
    pub recommended: bool,
    pub safe_without_redownload: bool,
}

/// Complete post-scan Dry Run Report with situation-aware options and space math.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiDryRunReportDto {
    pub total_capacity_bytes: u64,
    pub current_used_bytes: u64,
    pub current_free_bytes: u64,
    pub project_count: usize,
    pub options: Vec<GuiDryRunOptionDto>,
    pub env_setup_applied: bool,
    pub env_diff_preview: String,
}

/// Safe Track & Push preflight preview returned to the GUI wizard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiTrackPushPreviewDto {
    pub dir: String,
    pub account: String,
    pub repo_name: String,
    pub visibility: String,
    pub branch: String,
    pub is_existing_git: bool,
    pub existing_remote: Option<String>,
    pub nested_inside_repo: Option<String>,
    pub tracked_by_different_account: bool,
    pub files_preview: Vec<String>,
    pub diffstat: String,
    pub secret_findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub low_count: usize,
    pub finding_summaries: Vec<String>,
    pub confirmation_prompt: String,
    pub blockers: Vec<String>,
}

/// Complete Settings view DTO backed by real OS paths and config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiSettingsDto {
    pub config_path: String,
    pub data_dir: String,
    pub store_root: String,
    pub store_size_cap_gb: u64,
    pub store_allocated_bytes: u64,
    pub gc_after_days: u32,
    pub quiet_start: String,
    pub quiet_end: String,
    pub auto_prune_enabled: bool,
    pub notify_after_days: u32,
    pub prune_after_days: u32,
    pub env_setup_applied: bool,
    pub env_diff_preview: String,
    pub env_target_path: Option<String>,
    pub warning: Option<String>,
}

/// Real progress event emitted over IPC / Tauri events during long operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiProgressEventDto {
    pub phase: String,
    pub current: u64,
    pub total: u64,
    pub bytes: u64,
    pub eta_secs: Option<u64>,
    pub message: String,
}

/// Action completion result surfaced in the GUI summary banner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiActionResultDto {
    pub ok: bool,
    pub kind: String,
    pub summary: String,
    pub undo_token: Option<String>,
    pub warnings: Vec<String>,
}
