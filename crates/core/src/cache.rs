//! Hidden cache sweeper discovering real OS/tooling cache locations.
//!
//! Safety rules (Prompt 5 §5):
//! - Default `--dry-run`; `--apply` confirms per category.
//! - Reports real per-category allocated and apparent sizes.
//! - Gives HuggingFace an explicit multi-GB re-download warning.
//! - NEVER deletes a cache directory held open by a running process.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use directories::BaseDirs;
use serde::{Deserialize, Serialize};

use crate::error::{CleanerError, Result};
use crate::long_path::to_extended_path;
use crate::metrics;
use crate::sys;

/// Discovered hidden cache entry with live measured disk usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheCategoryEntry {
    pub category: String,
    pub path: PathBuf,
    pub exists: bool,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_inode_bytes: u64,
    pub file_count: u64,
    pub open_handle_pids: Vec<u32>,
    pub warning: Option<String>,
    pub swept: bool,
    pub skip_reason: Option<String>,
}

/// Complete report emitted by `ai-cleaner cache sweep`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSweepReport {
    pub dry_run: bool,
    pub categories: Vec<CacheCategoryEntry>,
    pub total_allocated_bytes: u64,
    pub total_reclaimed_allocated_bytes: u64,
}

/// Discover real cache paths for Playwright, HuggingFace, npm `_cacache`, pip,
/// uv, Yarn, Cargo registry cache, and Gradle cache using OS directories & env vars.
pub fn discover_real_caches() -> Vec<(String, PathBuf, Option<String>)> {
    let mut found = Vec::new();
    let base = BaseDirs::new();

    // 1. Playwright browsers
    let playwright = std::env::var_os("PLAYWRIGHT_BROWSERS_PATH")
        .map(PathBuf::from)
        .filter(|p| p.to_string_lossy() != "0")
        .or_else(|| {
            base.as_ref().map(|b| {
                if cfg!(target_os = "windows") {
                    b.data_local_dir().join("ms-playwright")
                } else if cfg!(target_os = "macos") {
                    b.home_dir()
                        .join("Library")
                        .join("Caches")
                        .join("ms-playwright")
                } else {
                    b.cache_dir().join("ms-playwright")
                }
            })
        });
    if let Some(p) = playwright {
        found.push(("playwright".to_string(), p, None));
    }

    // 2. HuggingFace models (explicit multi-GB re-download warning!)
    let hf = std::env::var_os("HF_HUB_CACHE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HF_HOME").map(|h| PathBuf::from(h).join("hub")))
        .or_else(|| {
            base.as_ref()
                .map(|b| b.home_dir().join(".cache").join("huggingface").join("hub"))
        });
    if let Some(p) = hf {
        found.push((
            "huggingface".to_string(),
            p,
            Some(
                "WARNING: deleting HuggingFace model cache may trigger multi-GB re-downloads"
                    .to_string(),
            ),
        ));
    }

    // 3. npm `_cacache`
    let npm_cache = query_npm_cache_dir()
        .map(|p| p.join("_cacache"))
        .or_else(|| std::env::var_os("npm_config_cache").map(|p| PathBuf::from(p).join("_cacache")))
        .or_else(|| {
            base.as_ref().map(|b| {
                if cfg!(target_os = "windows") {
                    b.data_local_dir().join("npm-cache").join("_cacache")
                } else {
                    b.home_dir().join(".npm").join("_cacache")
                }
            })
        });
    if let Some(p) = npm_cache {
        found.push(("npm".to_string(), p, None));
    }

    // 4. pip wheel cache
    let pip_cache = std::env::var_os("PIP_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            base.as_ref().map(|b| {
                if cfg!(target_os = "windows") {
                    b.data_local_dir().join("pip").join("Cache")
                } else if cfg!(target_os = "macos") {
                    b.home_dir().join("Library").join("Caches").join("pip")
                } else {
                    b.cache_dir().join("pip")
                }
            })
        });
    if let Some(p) = pip_cache {
        found.push(("pip".to_string(), p, None));
    }

    // 5. uv cache
    let uv_cache = std::env::var_os("UV_CACHE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            base.as_ref().map(|b| {
                if cfg!(target_os = "windows") {
                    b.data_local_dir().join("uv").join("cache")
                } else if cfg!(target_os = "macos") {
                    b.home_dir().join("Library").join("Caches").join("uv")
                } else {
                    b.cache_dir().join("uv")
                }
            })
        });
    if let Some(p) = uv_cache {
        found.push(("uv".to_string(), p, None));
    }

    // 6. Yarn cache
    let yarn_cache = std::env::var_os("YARN_CACHE_FOLDER")
        .map(PathBuf::from)
        .or_else(|| {
            base.as_ref().map(|b| {
                if cfg!(target_os = "windows") {
                    b.data_local_dir().join("Yarn").join("Cache")
                } else if cfg!(target_os = "macos") {
                    b.home_dir().join("Library").join("Caches").join("Yarn")
                } else {
                    b.cache_dir().join("yarn")
                }
            })
        });
    if let Some(p) = yarn_cache {
        found.push(("yarn".to_string(), p, None));
    }

    // 7. Cargo registry cache
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| base.as_ref().map(|b| b.home_dir().join(".cargo")));
    if let Some(p) = cargo_home {
        found.push(("cargo".to_string(), p.join("registry").join("cache"), None));
    }

    // 8. Gradle cache
    let gradle_home = std::env::var_os("GRADLE_USER_HOME")
        .map(PathBuf::from)
        .or_else(|| base.as_ref().map(|b| b.home_dir().join(".gradle")));
    if let Some(p) = gradle_home {
        found.push(("gradle".to_string(), p.join("caches"), None));
    }

    found
}

/// Inspect (dry-run) or sweep real cache directories.
/// Never deletes a cache directory held open by any running process.
pub fn sweep_caches(
    category_filter: Option<&str>,
    apply: bool,
    allow_delete: &dyn Fn(&CacheCategoryEntry) -> bool,
) -> Result<CacheSweepReport> {
    let discovered = discover_real_caches();
    sweep_explicit_caches(&discovered, category_filter, apply, allow_delete)
}

/// Core testable sweep implementation operating on explicit `(category, path, warning)` entries.
pub fn sweep_explicit_caches(
    entries: &[(String, PathBuf, Option<String>)],
    category_filter: Option<&str>,
    apply: bool,
    allow_delete: &dyn Fn(&CacheCategoryEntry) -> bool,
) -> Result<CacheSweepReport> {
    let mut report = CacheSweepReport {
        dry_run: !apply,
        ..Default::default()
    };

    for (cat, path, warning) in entries {
        if let Some(filter) = category_filter {
            if !cat.eq_ignore_ascii_case(filter) {
                continue;
            }
        }

        let exists = path.exists();
        if !exists {
            report.categories.push(CacheCategoryEntry {
                category: cat.clone(),
                path: path.clone(),
                exists: false,
                apparent_bytes: 0,
                allocated_bytes: 0,
                unique_inode_bytes: 0,
                file_count: 0,
                open_handle_pids: Vec::new(),
                warning: warning.clone(),
                swept: false,
                skip_reason: Some("cache directory not present on this machine".to_string()),
            });
            continue;
        }

        let (space, file_count) = metrics::measure_tree_space(path);
        let open_pids = sys::find_open_handles_in_dir(path);
        report.total_allocated_bytes = report
            .total_allocated_bytes
            .saturating_add(space.unique_inode_bytes);

        let mut item = CacheCategoryEntry {
            category: cat.clone(),
            path: path.clone(),
            exists: true,
            apparent_bytes: space.apparent_bytes,
            allocated_bytes: space.allocated_bytes,
            unique_inode_bytes: space.unique_inode_bytes,
            file_count,
            open_handle_pids: open_pids.clone(),
            warning: warning.clone(),
            swept: false,
            skip_reason: None,
        };

        if !open_pids.is_empty() {
            item.skip_reason = Some(format!(
                "refusing to delete: open handles held by PID(s) {}",
                open_pids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else if apply {
            if allow_delete(&item) {
                remove_dir_contents(path)?;
                item.swept = true;
                report.total_reclaimed_allocated_bytes = report
                    .total_reclaimed_allocated_bytes
                    .saturating_add(space.unique_inode_bytes);
            } else {
                item.skip_reason = Some("not confirmed".to_string());
            }
        }

        report.categories.push(item);
    }

    Ok(report)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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

fn remove_dir_contents(dir: &Path) -> Result<()> {
    let ext = to_extended_path(dir);
    let root_meta = fs::symlink_metadata(&ext).map_err(|e| CleanerError::io(dir, e))?;
    if is_symlink_or_reparse(&root_meta) {
        return Err(CleanerError::Config(format!(
            "refusing to sweep symlink or reparse-point cache root: {}",
            dir.display()
        )));
    }
    remove_dir_contents_recursive(&ext, dir)
}

fn remove_dir_contents_recursive(ext_dir: &Path, display_root: &Path) -> Result<()> {
    for entry in fs::read_dir(ext_dir).map_err(|e| CleanerError::io(display_root, e))? {
        let entry = entry.map_err(|e| CleanerError::io(display_root, e))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| CleanerError::io(&p, e))?;
        // Never follow or recurse through symlinks / Windows junctions.
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            remove_dir_contents_recursive(&p, &p)?;
            // Only remove the directory once empty (ignore if a skipped symlink stayed inside).
            let _ = fs::remove_dir(&p);
        } else {
            fs::remove_file(&p).map_err(|e| CleanerError::io(&p, e))?;
        }
    }
    Ok(())
}

fn query_npm_cache_dir() -> Option<PathBuf> {
    let cmd = if cfg!(target_os = "windows") {
        "npm.cmd"
    } else {
        "npm"
    };
    let out = Command::new(cmd)
        .args(["config", "get", "cache"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() || text == "undefined" {
        None
    } else {
        Some(PathBuf::from(text))
    }
}
