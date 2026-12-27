//! Simulation-before-mutation plan builder and precondition validator.
//!
//! Safety Constitution S8: Every mutation batch is modeled as a complete
//! `SimulationPlan` and validated against live preconditions before touching
//! disk. Any failure aborts the entire batch.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{CleanerError, Pid, PreconditionReason, Result};
use crate::fs_identity::FilesystemInfo;

/// Windows legacy `MAX_PATH` character limit used when checking non-verbatim paths.
pub const WINDOWS_LEGACY_MAX_PATH: usize = 260;

/// Single planned filesystem operation within a simulated batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedOp {
    pub source_path: PathBuf,
    pub target_blob: String,
    pub size_bytes: u64,
    pub target_device_hex: String,
    pub current_link_count: u64,
}

/// Complete mutation plan validated before any disk write executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationPlan {
    pub project_root: PathBuf,
    pub device_hex: String,
    pub has_patches: bool,
    pub has_lockfile: bool,
    pub open_handle_pids: Vec<Pid>,
    pub requires_lockfile: bool,
    pub required_free_bytes: u64,
    pub ops: Vec<PlannedOp>,
}

/// Result of validating a `SimulationPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationSummary {
    pub project_root: PathBuf,
    pub op_count: usize,
    pub total_bytes: u64,
    pub max_link_limit: u64,
}

/// Validate every safety precondition for `plan` against the live `FilesystemInfo`.
///
/// Fails loudly with a structured `PreconditionFailed` error on the very first
/// violation so partial mutations can never begin.
pub fn validate_plan(plan: &SimulationPlan, fs_info: &FilesystemInfo) -> Result<ValidationSummary> {
    if fs_info.is_readonly {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::ReadOnlyMount,
        });
    }

    if fs_info.is_cloud_synced {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::CloudSynced,
        });
    }

    if !fs_info.supports_hardlinks && !fs_info.supports_reflinks {
        return Err(CleanerError::UnsupportedFilesystem {
            path: plan.project_root.clone(),
            fs_type: fs_info.fs_kind.clone(),
            reason: fs_info
                .reason
                .clone()
                .unwrap_or_else(|| "filesystem does not support safe linking".to_string()),
        });
    }

    if plan.has_patches {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::HasPatches,
        });
    }

    if !plan.open_handle_pids.is_empty() {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::OpenHandles(plan.open_handle_pids.clone()),
        });
    }

    if plan.requires_lockfile && !plan.has_lockfile {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::NoLockfile,
        });
    }

    if plan.device_hex != fs_info.device_hex {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::CrossVolume,
        });
    }

    if fs_info.available_bytes < plan.required_free_bytes {
        return Err(CleanerError::PreconditionFailed {
            project: plan.project_root.clone(),
            reason: PreconditionReason::InsufficientSpace {
                need: plan.required_free_bytes,
                have: fs_info.available_bytes,
            },
        });
    }

    let max_links = fs_info.max_hardlinks();
    let mut total_bytes: u64 = 0;

    for op in &plan.ops {
        if op.target_device_hex != plan.device_hex {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::CrossVolume,
            });
        }
        if op.current_link_count >= max_links {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::LinkLimitReached,
            });
        }
        if cfg!(target_os = "windows")
            && op.source_path.to_string_lossy().len() >= WINDOWS_LEGACY_MAX_PATH
            && !op.source_path.to_string_lossy().starts_with(r"\\?\")
        {
            return Err(CleanerError::PreconditionFailed {
                project: plan.project_root.clone(),
                reason: PreconditionReason::PathTooLong,
            });
        }
        total_bytes = total_bytes.saturating_add(op.size_bytes);
    }

    Ok(ValidationSummary {
        project_root: plan.project_root.clone(),
        op_count: plan.ops.len(),
        total_bytes,
        max_link_limit: max_links,
    })
}
