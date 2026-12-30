//! Read-only Git repository and remote inspection using `gix`.
//!
//! Safety Constitution S3:
//! - Credentials embedded in remote URLs (e.g. `https://user:token@host/org/repo`)
//!   are ALWAYS stripped before storing or displaying.
//! - Private keys and credential stores are never read.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::duplicates::{detect_store_backed_project, read_git_root_commit_sha};
use crate::long_path::{strip_extended_prefix, to_extended_path};

/// A single Git remote read from `.git/config` with credentials stripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRemoteInfo {
    /// Remote name (e.g. `origin`, `upstream`).
    pub name: String,
    /// Credential-stripped remote URL.
    pub sanitized_url: String,
    /// Parsed host (if recognizable).
    pub host: Option<String>,
    /// Parsed owner/group path (if recognizable).
    pub owner: Option<String>,
    /// Parsed repository name without trailing `.git` (if recognizable).
    pub repo: Option<String>,
}

/// Complete read-only report entry for a single Git repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoEntry {
    pub root_path: PathBuf,
    pub is_worktree: bool,
    pub root_commit_sha: Option<String>,
    pub remotes: Vec<GitRemoteInfo>,
    pub package_manager: Option<String>,
    pub already_store_backed: bool,
    #[serde(default)]
    pub local_user_name: Option<String>,
    #[serde(default)]
    pub local_user_email: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub ahead_count: Option<u64>,
    #[serde(default)]
    pub dirty_count: u64,
    #[serde(default)]
    pub safe_to_delete_via_github: bool,
    #[serde(default)]
    pub delete_safety_reason: String,
}

fn read_git_stdout_trimmed(root: &Path, args: &[&str]) -> Option<String> {
    let out = crate::git::run_git_argv(root, args).ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Inspect a single Git repository on disk using `gix` and return its remotes
/// (credentials stripped), real root-commit SHA, local git identity, and
/// safe-to-delete-via-GitHub status (read-only; never mutates `.git`).
pub fn inspect_git_repo(
    root_path: &Path,
    is_worktree: bool,
    package_manager: Option<String>,
) -> Option<RepoEntry> {
    let ext = to_extended_path(root_path);
    let repo = gix::open(&ext).ok()?;

    let mut remote_names: Vec<String> = repo
        .remote_names()
        .into_iter()
        .map(|n| n.to_string())
        .collect();
    remote_names.sort();
    remote_names.dedup();

    let mut remotes = Vec::new();
    for name in remote_names {
        if let Ok(remote) = repo.find_remote(name.as_str()) {
            if let Some(url) = remote
                .url(gix::remote::Direction::Fetch)
                .or_else(|| remote.url(gix::remote::Direction::Push))
            {
                let raw = url.to_bstring().to_string();
                let sanitized = strip_url_credentials(&raw);
                let (host, owner, repo_name) = parse_host_owner_repo(&sanitized);
                remotes.push(GitRemoteInfo {
                    name,
                    sanitized_url: sanitized,
                    host,
                    owner,
                    repo: repo_name,
                });
            }
        }
    }

    // Deduplicate remote entries while keeping deterministic order.
    let mut seen = BTreeSet::new();
    remotes.retain(|r| seen.insert((r.name.clone(), r.sanitized_url.clone())));

    let root_commit_sha = read_git_root_commit_sha(root_path);
    let already_store_backed =
        detect_store_backed_project(root_path, package_manager.as_deref()).is_some();

    let clean_root = strip_extended_prefix(root_path);
    let local_user_name = read_git_stdout_trimmed(&clean_root, &["config", "--get", "user.name"]);
    let local_user_email = read_git_stdout_trimmed(&clean_root, &["config", "--get", "user.email"]);
    let branch = read_git_stdout_trimmed(&clean_root, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let ahead_count = read_git_stdout_trimmed(&clean_root, &["rev-list", "--count", "@{u}..HEAD"])
        .and_then(|s| s.parse::<u64>().ok());
    let dirty_count = crate::git::run_git_argv(&clean_root, &["status", "--porcelain"])
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64
        })
        .unwrap_or(0);

    let (safe_to_delete_via_github, delete_safety_reason) = if remotes.is_empty() {
        (
            false,
            "Local-only repository (no GitHub remote)".to_string(),
        )
    } else if dirty_count > 0 {
        (
            false,
            format!("Has {dirty_count} uncommitted/untracked file(s)"),
        )
    } else if ahead_count.unwrap_or(1) > 0 {
        match ahead_count {
            Some(n) => (false, format!("Has {n} unpushed commit(s) ahead of origin")),
            None => (false, "No upstream tracking branch configured".to_string()),
        }
    } else {
        (
            true,
            "Clean & synced with origin (0 dirty, 0 unpushed)".to_string(),
        )
    };

    Some(RepoEntry {
        root_path: clean_root,
        is_worktree,
        root_commit_sha,
        remotes,
        package_manager,
        already_store_backed,
        local_user_name,
        local_user_email,
        branch,
        ahead_count,
        dirty_count,
        safe_to_delete_via_github,
        delete_safety_reason,
    })
}

/// Strip any embedded username/password/token from HTTP(S), SSH, or Git URLs.
///
/// Examples:
/// - `https://ghp_secret@github.com/org/repo.git` -> `https://github.com/org/repo.git`
/// - `https://user:pass@gitlab.com/team/app.git`  -> `https://gitlab.com/team/app.git`
/// - `ssh://git:token@github.com:22/org/repo.git` -> `ssh://github.com:22/org/repo.git`
/// - `git@github.com:org/repo.git`                -> `github.com:org/repo.git`
pub fn strip_url_credentials(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    for scheme in ["https://", "http://", "ssh://", "git://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            // Find the authority segment before the first `/`, `?`, or `#`.
            let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(split_idx);
            let clean_authority = authority
                .rsplit_once('@')
                .map(|(_, host_part)| host_part)
                .unwrap_or(authority);
            return format!("{scheme}{clean_authority}{tail}");
        }
    }

    // SCP-like SSH URL: `user@host:owner/repo.git`
    if let Some((left, path)) = trimmed.split_once(':') {
        if !left.contains('/') && !left.contains('\\') {
            if let Some((_, host)) = left.rsplit_once('@') {
                return format!("{host}:{path}");
            }
        }
    }

    trimmed.to_string()
}

/// Extract `(host, owner, repo)` from an already credential-stripped remote URL.
pub fn parse_host_owner_repo(
    sanitized_url: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    for scheme in ["https://", "http://", "ssh://", "git://"] {
        if let Some(rest) = sanitized_url.strip_prefix(scheme) {
            let clean = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
            let mut parts = clean.splitn(2, '/');
            let host = parts.next().unwrap_or("").split(':').next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            return split_host_owner_repo(host, path);
        }
    }

    if let Some((left, path)) = sanitized_url.split_once(':') {
        if !left.contains('/') && !left.contains('\\') {
            let host = left.rsplit_once('@').map(|(_, h)| h).unwrap_or(left);
            return split_host_owner_repo(host, path);
        }
    }

    (None, None, None)
}

fn split_host_owner_repo(
    host: &str,
    path: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = path.trim_matches('/').trim_end_matches(".git");
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if host.is_empty() || segs.len() < 2 {
        return (
            if host.is_empty() {
                None
            } else {
                Some(host.to_string())
            },
            None,
            None,
        );
    }
    let repo = segs[segs.len() - 1].to_string();
    let owner = segs[..segs.len() - 1].join("/");
    (Some(host.to_string()), Some(owner), Some(repo))
}
