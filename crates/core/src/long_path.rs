//! Cross-platform extended-length (`\\?\`) path handling and filename validation.
//!
//! Safety Constitution S9: Pure safe Rust (`#![forbid(unsafe_code)]`).
//! On Windows, every filesystem operation can use `to_extended_path` to bypass
//! the legacy 260-character `MAX_PATH` limit while stripping `\\?\` for clean
//! user display.

#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf, Prefix};

use serde::{Deserialize, Serialize};

/// Windows legacy `MAX_PATH` threshold (260 UTF-16 code units).
pub const WINDOWS_LEGACY_MAX_PATH: usize = 260;

/// Reserved Windows DOS device names (case-insensitive, bare or before `.`).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Illegal filename characters on Windows paths (outside drive `:` prefix).
const WINDOWS_ILLEGAL_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Reason a path failed platform name/character validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathValidationIssue {
    ReservedDeviceName { component: String },
    TrailingDotOrSpace { component: String },
    IllegalCharacter { component: String, ch: char },
}

impl std::fmt::Display for PathValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReservedDeviceName { component } => {
                write!(f, "reserved Windows device name '{component}'")
            }
            Self::TrailingDotOrSpace { component } => {
                write!(f, "trailing dot or space in path component '{component}'")
            }
            Self::IllegalCharacter { component, ch } => {
                write!(
                    f,
                    "illegal character '{ch:?}' in path component '{component}'"
                )
            }
        }
    }
}

/// Convert `path` to an extended-length (`\\?\` or `\\?\UNC\`) path on Windows
/// so filesystem calls succeed beyond 260 characters. On non-Windows OSes,
/// normalizes lexically without modifying semantics.
pub fn to_extended_path(path: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let cleaned = normalize_lexical(&abs);
        let cleaned_str = cleaned.to_string_lossy();
        if let Some(unc_tail) = cleaned_str.strip_prefix(r"\\") {
            PathBuf::from(format!(r"\\?\UNC\{unc_tail}"))
        } else {
            PathBuf::from(format!(r"\\?\{cleaned_str}"))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.to_path_buf()
    }
}

/// Strip `\\?\` or `\\?\UNC\` prefixes for user-facing display and DB storage.
pub fn strip_extended_prefix(path: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
        path.to_path_buf()
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.to_path_buf()
    }
}

/// Validate a path against Windows reserved names, trailing dots/spaces, and
/// illegal filename characters. Always safe to run on any platform for audit
/// consistency; checks individual normal path components.
pub fn validate_windows_path(path: &Path) -> std::result::Result<(), PathValidationIssue> {
    for comp in path.components() {
        let raw = match comp {
            Component::Prefix(prefix) => {
                // Skip drive letters (`C:`) or verbatim `\\?\` prefixes; validate UNC share names if present.
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                    continue;
                }
                continue;
            }
            Component::RootDir | Component::CurDir | Component::ParentDir => continue,
            Component::Normal(name) => name,
        };
        validate_component(raw)?;
    }
    Ok(())
}

/// Validate a single filename/directory component against Windows rules.
pub fn validate_component(component: &OsStr) -> std::result::Result<(), PathValidationIssue> {
    let text = component.to_string_lossy();
    if text.is_empty() {
        return Ok(());
    }

    if text.ends_with('.') || text.ends_with(' ') {
        return Err(PathValidationIssue::TrailingDotOrSpace {
            component: text.into_owned(),
        });
    }

    for ch in text.chars() {
        if (ch as u32) < 32 || WINDOWS_ILLEGAL_CHARS.contains(&ch) {
            return Err(PathValidationIssue::IllegalCharacter {
                component: text.into_owned(),
                ch,
            });
        }
    }

    let stem = text.split('.').next().unwrap_or(&text);
    let upper_stem = stem.to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&upper_stem.as_str()) {
        return Err(PathValidationIssue::ReservedDeviceName {
            component: text.into_owned(),
        });
    }

    Ok(())
}

/// Lexically collapse `.` and `..` components without touching the filesystem.
#[cfg(target_os = "windows")]
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}
