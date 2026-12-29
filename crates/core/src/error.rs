//! Structured, user-displayable error taxonomy for AI-Cleaner.
//!
//! Safety Constitution S8/R8: Every failure returns a real, structured error
//! describing what failed and why. No error is ever swallowed or turned into a
//! fake success.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Operating-system process identifier.
pub type Pid = u32;

/// Specific reason a precondition check rejected an operation before mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreconditionReason {
    /// Target resides inside a cloud-synchronized folder (e.g. OneDrive, Dropbox).
    CloudSynced,
    /// Project contains patch metadata (e.g. `patches/` for `patch-package`).
    HasPatches,
    /// One or more running processes hold open handles inside the target tree.
    OpenHandles(Vec<Pid>),
    /// Project lacks a verified lockfile required for reproducible restoration.
    NoLockfile,
    /// Target filesystem is mounted read-only.
    ReadOnlyMount,
    /// Source and destination reside on different filesystems or subvolumes.
    CrossVolume,
    /// Target filesystem does not have enough free space for the planned batch.
    InsufficientSpace { need: u64, have: u64 },
    /// Linking would reach or exceed the filesystem's maximum hard-link count.
    LinkLimitReached,
    /// A path exceeds the platform's supported path length limit.
    PathTooLong,
    /// The current user lacks permission to access or modify the path.
    PermissionDenied,
}

impl fmt::Display for PreconditionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CloudSynced => write!(f, "target is inside a cloud-synced directory"),
            Self::HasPatches => write!(
                f,
                "project contains patch-package modifications that risk shared-inode corruption"
            ),
            Self::OpenHandles(pids) => {
                let list: Vec<String> = pids.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "open handles held by running process(es): {}",
                    list.join(", ")
                )
            }
            Self::NoLockfile => {
                write!(
                    f,
                    "project has no lockfile guaranteeing reproducible restore"
                )
            }
            Self::ReadOnlyMount => write!(f, "filesystem is mounted read-only"),
            Self::CrossVolume => {
                write!(
                    f,
                    "operation would cross filesystem or subvolume boundaries"
                )
            }
            Self::InsufficientSpace { need, have } => {
                write!(
                    f,
                    "insufficient free disk space (need {need} bytes, have {have} bytes)"
                )
            }
            Self::LinkLimitReached => {
                write!(f, "filesystem hard-link limit reached for target blob")
            }
            Self::PathTooLong => write!(f, "path exceeds platform length limit"),
            Self::PermissionDenied => write!(f, "permission denied"),
        }
    }
}

/// Top-level error type across `ai-cleaner-core`.
#[derive(Debug, Error)]
pub enum CleanerError {
    /// Filesystem cannot safely support the requested linking strategy.
    #[error("unsupported filesystem '{fs_type}' at {path}: {reason}")]
    UnsupportedFilesystem {
        path: PathBuf,
        fs_type: String,
        reason: String,
    },

    /// A safety precondition failed during planning/validation.
    #[error("precondition failed for project {project}: {reason}")]
    PreconditionFailed {
        project: PathBuf,
        reason: PreconditionReason,
    },

    /// A mutating operation was aborted mid-flight after recording progress.
    #[error("operation {op_id} aborted ({completed} completed, {failed} failed): {reason}")]
    Aborted {
        op_id: String,
        completed: u64,
        failed: u64,
        reason: String,
    },

    /// A content-addressed store blob failed cryptographic integrity verification.
    #[error("store integrity failure for blob {blob}: expected {expected}, actual {actual}")]
    StoreIntegrity {
        blob: String,
        expected: String,
        actual: String,
    },

    /// Another live instance holds the single-writer lock.
    #[error("single-writer lock is currently held by {holder}")]
    LockHeld { holder: String },

    /// Filesystem I/O failure tied to a concrete path.
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// SQLite database error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// Cooperative cancellation requested by the caller.
    #[error("operation cancelled")]
    Cancelled,

    /// Configuration serialization or validation error.
    #[error("configuration error: {0}")]
    Config(String),

    /// JSON/TOML serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl CleanerError {
    /// Construct an `Io` error bound to the exact path that failed.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// Convenience result alias for core operations.
pub type Result<T> = std::result::Result<T, CleanerError>;
