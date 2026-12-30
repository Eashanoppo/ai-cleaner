//! Platform-resolved TOML configuration for AI-Cleaner.
//!
//! All config, data, and default store paths are resolved at runtime through
//! the `directories` crate and OS environment variables — never hard-coded.
//! If the config file is missing or malformed, safe defaults are loaded and a
//! warning is emitted instead of crashing.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::{CleanerError, Result};

/// Default upper limit (in MiB) above which files are skipped unless `--thorough`.
pub const DEFAULT_HASH_MAX_MB: u64 = 64;

/// Default store size cap in GiB before LRU eviction of unreferenced blobs applies.
pub const DEFAULT_STORE_SIZE_CAP_GB: u64 = 25;

/// Default retention days before unreferenced (refcount 0) blobs become GC-eligible.
pub const DEFAULT_GC_AFTER_DAYS: u32 = 30;

/// Default days of inactivity before notifying about a project.
pub const DEFAULT_NOTIFY_AFTER_DAYS: u32 = 14;

/// Default days of inactivity before eligible auto-prune (still OFF by default).
pub const DEFAULT_PRUNE_AFTER_DAYS: u32 = 30;

/// Application folder name on Unix/XDG (lowercase convention).
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const APP_DIR_NAME: &str = "ai-cleaner";

/// Application folder name on Windows and macOS.
#[cfg(any(target_os = "windows", target_os = "macos"))]
const APP_DIR_NAME: &str = "AI-Cleaner";

/// Config filename stored inside the platform config directory.
const CONFIG_FILE_NAME: &str = "config.toml";

/// Single-writer lock filename stored inside the platform data directory.
const LOCK_FILE_NAME: &str = "ai-cleaner.lock";

/// SQLite index filename stored inside the platform data directory.
const DB_FILE_NAME: &str = "index.db";

/// Subdirectory name for the content-addressed store under the data root.
const STORE_DIR_NAME: &str = "store";

/// I/O scheduling priority hint for background hashing and scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IoPriority {
    #[default]
    Low,
    Normal,
}

/// Strategy used when deduplicating identical dependency blobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LinkStrategy {
    /// Prefer reflink/clonefile where supported, otherwise hard links.
    #[default]
    Auto,
    /// Hard links only; refuse filesystems without hard-link support.
    Hardlink,
    /// Copy-on-write reflinks only; refuse filesystems without reflink support.
    Reflink,
}

/// Quiet-hours window (`HH:MM` 24-hour local time strings) during which
/// background notifications are suppressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuietHours {
    pub start: String,
    pub end: String,
}

impl Default for QuietHours {
    fn default() -> Self {
        Self {
            start: "22:00".to_string(),
            end: "08:00".to_string(),
        }
    }
}

/// `[store]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    /// `"auto"` resolves via OS data directory (`ProgramData` on Windows when set).
    pub root: String,
    /// Maximum store footprint in GiB.
    pub size_cap_gb: u64,
    /// Retention days after a blob reaches `refcount == 0`.
    pub gc_after_days: u32,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            root: "auto".to_string(),
            size_cap_gb: DEFAULT_STORE_SIZE_CAP_GB,
            gc_after_days: DEFAULT_GC_AFTER_DAYS,
        }
    }
}

/// `[scan]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    /// Maximum worker threads; `0` means derive from available CPU parallelism at runtime.
    pub max_threads: usize,
    /// Background I/O priority hint.
    pub io_priority: IoPriority,
    /// Pause background hashing while running on battery power.
    pub pause_on_battery: bool,
    /// Additional user-configured directory paths to skip during scans.
    pub skip_paths: Vec<PathBuf>,
    /// Default exclusion rule IDs explicitly disabled by the user (all defaults are ON unless listed here).
    pub disabled_default_exclusions: Vec<String>,
    /// Files larger than this (MiB) are skipped unless `--thorough` is passed.
    pub hash_max_mb: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_threads: 0,
            io_priority: IoPriority::Low,
            pause_on_battery: true,
            skip_paths: Vec::new(),
            disabled_default_exclusions: Vec::new(),
            hash_max_mb: DEFAULT_HASH_MAX_MB,
        }
    }
}

/// `[prune]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PruneConfig {
    /// Automatic pruning is strictly OFF by default (Safety Constitution).
    pub enable_auto: bool,
    /// Days of inactivity before surfacing a project reminder.
    pub notify_after_days: u32,
    /// Days of inactivity before a project becomes eligible for auto-prune.
    pub prune_after_days: u32,
    /// Local time window suppressing background notifications.
    pub quiet_hours: QuietHours,
}

impl Default for PruneConfig {
    fn default() -> Self {
        Self {
            enable_auto: false,
            notify_after_days: DEFAULT_NOTIFY_AFTER_DAYS,
            prune_after_days: DEFAULT_PRUNE_AFTER_DAYS,
            quiet_hours: QuietHours::default(),
        }
    }
}

/// `[links]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LinksConfig {
    pub strategy: LinkStrategy,
}

/// `[telemetry]` configuration section.
///
/// Always OFF by default. Per Reality Mandate R4, no code in this application
/// may read `telemetry.enabled` to initiate any outbound network call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TelemetryConfig {
    pub enabled: bool,
}

/// Root configuration loaded from the OS-standard `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub store: StoreConfig,
    pub scan: ScanConfig,
    pub prune: PruneConfig,
    pub links: LinksConfig,
    pub telemetry: TelemetryConfig,
}

/// OS-resolved runtime paths derived solely via `directories` and env vars.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub lock_file: PathBuf,
    pub db_file: PathBuf,
    pub default_store_root: PathBuf,
    pub ipc_addr_file: PathBuf,
}

impl AppPaths {
    /// Resolve platform-correct paths using `directories::BaseDirs`.
    ///
    /// - Linux: `$XDG_CONFIG_HOME/ai-cleaner/config.toml` (fallback `~/.config/...`)
    /// - Windows: `%APPDATA%\AI-Cleaner\config.toml`
    /// - macOS: `~/Library/Application Support/AI-Cleaner/config.toml`
    pub fn resolve() -> Result<Self> {
        let base_dirs = BaseDirs::new().ok_or_else(|| {
            CleanerError::Config(
                "could not resolve OS user directories (home/config/data)".to_string(),
            )
        })?;

        let config_dir = base_dirs.config_dir().join(APP_DIR_NAME);
        let config_file = config_dir.join(CONFIG_FILE_NAME);
        let data_dir = base_dirs.data_local_dir().join(APP_DIR_NAME);
        let lock_file = data_dir.join(LOCK_FILE_NAME);
        let db_file = data_dir.join(DB_FILE_NAME);
        let ipc_addr_file = data_dir.join("daemon.ipc");

        // On Windows prefer %ProgramData%\AI-Cleaner\store when the OS provides it;
        // otherwise place the store under the resolved user data directory.
        let default_store_root = resolve_default_store_root(&data_dir);

        Ok(Self {
            config_dir,
            config_file,
            data_dir,
            lock_file,
            db_file,
            default_store_root,
            ipc_addr_file,
        })
    }
}

fn resolve_default_store_root(fallback_data_dir: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(program_data) = std::env::var_os("ProgramData") {
            let candidate = PathBuf::from(program_data)
                .join(APP_DIR_NAME)
                .join(STORE_DIR_NAME);
            return candidate;
        }
    }
    fallback_data_dir.join(STORE_DIR_NAME)
}

/// Result of loading configuration, preserving honest fallback diagnostics.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub path: PathBuf,
    /// `true` when defaults were substituted because the file was missing or invalid.
    pub used_defaults: bool,
    /// Non-fatal warning message when falling back to defaults.
    pub warning: Option<String>,
}

impl Config {
    /// Load configuration from the platform-resolved path.
    pub fn load_default() -> Result<LoadedConfig> {
        let paths = AppPaths::resolve()?;
        Ok(Self::load_from_path(&paths.config_file))
    }

    /// Load configuration from an explicit TOML path.
    ///
    /// Missing or malformed files never crash: safe defaults are returned
    /// alongside a warning logged via `tracing`.
    pub fn load_from_path(path: &Path) -> LoadedConfig {
        let content = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let msg = format!(
                    "config file not found at {}; using safe defaults",
                    path.display()
                );
                warn!("{msg}");
                return LoadedConfig {
                    config: Self::default(),
                    path: path.to_path_buf(),
                    used_defaults: true,
                    warning: Some(msg),
                };
            }
            Err(err) => {
                let msg = format!(
                    "failed to read config file at {}: {err}; using safe defaults",
                    path.display()
                );
                warn!("{msg}");
                return LoadedConfig {
                    config: Self::default(),
                    path: path.to_path_buf(),
                    used_defaults: true,
                    warning: Some(msg),
                };
            }
        };

        match toml::from_str::<Self>(&content) {
            Ok(cfg) => LoadedConfig {
                config: cfg,
                path: path.to_path_buf(),
                used_defaults: false,
                warning: None,
            },
            Err(err) => {
                let msg = format!(
                    "malformed config TOML at {}: {err}; using safe defaults",
                    path.display()
                );
                warn!("{msg}");
                LoadedConfig {
                    config: Self::default(),
                    path: path.to_path_buf(),
                    used_defaults: true,
                    warning: Some(msg),
                }
            }
        }
    }

    /// Resolve the active store root path based on `store.root`.
    pub fn resolve_store_root(&self, paths: &AppPaths) -> PathBuf {
        if self.store.root.trim().eq_ignore_ascii_case("auto") || self.store.root.trim().is_empty()
        {
            paths.default_store_root.clone()
        } else {
            PathBuf::from(self.store.root.trim())
        }
    }

    /// Serialize this configuration as TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| CleanerError::Serialization(e.to_string()))
    }
}
