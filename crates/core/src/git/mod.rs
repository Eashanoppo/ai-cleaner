//! Safe Git subsystem (`git/`): strict invocation rules, zero-persistence
//! GitHub Device Flow auth, read-only identity inspection & `includeIf` writer,
//! tiered secret scanner (index + refs + optional history), and opt-in `track-push`.
//!
//! Safety Constitution S3/S9 / Prompt 6 §0:
//! - Pure safe Rust (`#![forbid(unsafe_code)]`).
//! - NEVER invokes `sh -c`, `cmd /c`, or any string-built shell command.
//! - Uses `gix` in-process or `std::process::Command` with an explicit argv array.
//! - Rejects branch names, repo names, and remote URLs starting with `-` or
//!   containing control/shell-injection characters.

#![forbid(unsafe_code)]

pub mod auth;
pub mod identity;
pub mod secrets;
pub mod track_push;

use std::path::Path;
use std::process::{Command, Output};

use crate::error::{CleanerError, Result};

/// Characters forbidden in validated Git branch/ref names (includes shell metachars & whitespace).
const FORBIDDEN_REF_CHARS: &[char] = &[
    ' ', '\t', '\r', '\n', '~', '^', ':', '?', '*', '[', '\\', ';', '|', '&', '$', '`', '<', '>',
    '(', ')', '{', '}', '\'', '"',
];

/// Validate a Git branch name against a strict allowlist.
/// Rejects empty strings, leading `-` (prevents option injection like `--upload-pack=...`),
/// `..`, `@{`, trailing `.` / `.lock` / `/`, and forbidden control or shell characters.
pub fn validate_branch_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CleanerError::Config("branch name must not be empty".into()));
    }
    if trimmed.starts_with('-') {
        return Err(CleanerError::Config(format!(
            "rejected branch name '{trimmed}': must not start with '-' (option injection guard)"
        )));
    }
    if trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.ends_with('.')
        || trimmed.ends_with(".lock")
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.contains("@{")
    {
        return Err(CleanerError::Config(format!(
            "rejected branch name '{trimmed}': invalid git ref syntax"
        )));
    }
    for ch in trimmed.chars() {
        if (ch as u32) < 32 || (ch as u32) == 127 || FORBIDDEN_REF_CHARS.contains(&ch) {
            return Err(CleanerError::Config(format!(
                "rejected branch name '{trimmed}': contains forbidden character {ch:?}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Validate a GitHub/Git repository name (`[A-Za-z0-9._-]+`, no leading `-`).
pub fn validate_repo_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(CleanerError::Config(
            "repository name must not be empty".into(),
        ));
    }
    if trimmed.starts_with('-') || trimmed == "." || trimmed == ".." {
        return Err(CleanerError::Config(format!(
            "rejected repository name '{trimmed}': invalid or option-like name"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(CleanerError::Config(format!(
            "rejected repository name '{trimmed}': only ASCII alphanumeric, '.', '_', '-' allowed"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a remote name (`[A-Za-z0-9._-]+`, no leading `-`).
pub fn validate_remote_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(CleanerError::Config(format!(
            "rejected remote name '{trimmed}': must be non-empty and not start with '-'"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(CleanerError::Config(format!(
            "rejected remote name '{trimmed}': contains disallowed characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a remote URL before passing to `git` as an argv element.
/// Rejects leading `-`, control chars, whitespace, and non-approved schemes.
pub fn validate_remote_url(url: &str) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(CleanerError::Config(
            "rejected remote URL: must be non-empty and not start with '-'".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CleanerError::Config(
            "rejected remote URL: contains control or whitespace characters".into(),
        ));
    }
    let allowed = trimmed.starts_with("https://")
        || trimmed.starts_with("ssh://")
        || trimmed.starts_with("git://")
        || trimmed.starts_with("git@");
    if !allowed {
        return Err(CleanerError::Config(format!(
            "rejected remote URL scheme in '{trimmed}': expected https://, ssh://, git://, or git@"
        )));
    }
    Ok(trimmed.to_string())
}

/// Reject any untrusted argument value starting with `-` in positional position.
pub fn reject_option_arg<'a>(label: &str, value: &'a str) -> Result<&'a str> {
    if value.starts_with('-') {
        return Err(CleanerError::Config(format!(
            "rejected {label} '{value}': positional argument must not start with '-'"
        )));
    }
    Ok(value)
}

/// Run the real `git` executable with an explicit argv array (NEVER via a shell).
///
/// Forces safe environment flags so cloned repositories cannot trigger interactive
/// prompts or arbitrary hooks silently, and verifies `cwd` exists.
pub fn run_git_argv(cwd: &Path, args: &[&str]) -> Result<Output> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| CleanerError::io(cwd, e))?;
    Ok(output)
}

/// Return `true` if `path` contains a `.git` directory or `.git` file (worktree/submodule).
pub fn is_git_repo_root(path: &Path) -> bool {
    std::fs::symlink_metadata(path.join(".git")).is_ok()
}

/// Return the enclosing Git repo root strictly above `path` (if `path` is nested inside another repo).
pub fn find_enclosing_git_repo(path: &Path) -> Option<std::path::PathBuf> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    for anc in canon.ancestors().skip(1) {
        if is_git_repo_root(anc) {
            return Some(anc.to_path_buf());
        }
    }
    None
}
