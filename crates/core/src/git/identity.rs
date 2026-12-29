//! Read-only Git/SSH identity inspection and `includeIf` writer.
//!
//! Safety Constitution S3 / Prompt 6 §2:
//! - NEVER reads `~/.ssh/id_*` private keys.
//! - NEVER parses `~/.git-credentials` or Windows Credential Manager directly.
//! - Uses `git credential fill` (returning username ONLY — never password/token).
//! - Uses `ssh -G` and `ssh-keygen -lf` strictly on PUBLIC `.pub` files.
//! - Always backs up `~/.gitconfig` to `~/.gitconfig.bak.<ts>` before writing
//!   and produces an exact preview diff first.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use directories::BaseDirs;
use serde::{Deserialize, Serialize};

use crate::error::{CleanerError, Result};
use crate::git::auth::assert_no_token_in_log;
use crate::git::run_git_argv;
use crate::lock::unix_now_secs;

/// Public SSH key fingerprint extracted via `ssh-keygen -lf <key>.pub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshPublicFingerprint {
    pub pub_key_path: PathBuf,
    pub fingerprint_line: String,
}

/// Read-only identity snapshot for a host/repo directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInspection {
    pub effective_user_name: Option<String>,
    pub effective_user_email: Option<String>,
    pub credential_username: Option<String>,
    pub ssh_public_fingerprints: Vec<SshPublicFingerprint>,
    pub conflicting_global_user: bool,
}

/// Planned `includeIf` write against `~/.gitconfig` and its sibling profile file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludeIfPlan {
    pub gitconfig_path: PathBuf,
    pub profile_path: PathBuf,
    pub gitdir_pattern: String,
    pub user_name: String,
    pub user_email: String,
    pub already_configured: bool,
    pub conflicting_user_entries: Vec<String>,
    pub diff_preview: String,
    pub original_gitconfig: String,
    pub updated_gitconfig: String,
    pub profile_content: String,
}

/// Result of applying an `IncludeIfPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncludeIfApplyResult {
    pub gitconfig_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub profile_path: PathBuf,
    pub applied: bool,
}

/// Resolve the user's real `~/.gitconfig` path.
pub fn default_gitconfig_path() -> Option<PathBuf> {
    BaseDirs::new().map(|b| b.home_dir().join(".gitconfig"))
}

/// Inspect effective Git identity read-only using supported interfaces:
/// `git config`, `git credential fill` (username only!), `ssh -G`, and
/// `ssh-keygen -lf` on PUBLIC `.pub` files.
pub fn inspect_identity(repo_or_dir: &Path, host: &str) -> IdentityInspection {
    let mut info = IdentityInspection::default();

    if let Ok(out) = run_git_argv(repo_or_dir, &["config", "--get", "user.name"]) {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                info.effective_user_name = Some(v);
            }
        }
    }
    if let Ok(out) = run_git_argv(repo_or_dir, &["config", "--get", "user.email"]) {
        if out.status.success() {
            let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !v.is_empty() {
                info.effective_user_email = Some(v);
            }
        }
    }

    // Supported credential query: `git credential fill`, discarding `password=` immediately!
    info.credential_username = query_git_credential_username(host);

    // Public SSH key fingerprints ONLY via `ssh -G` + `ssh-keygen -lf <file>.pub`.
    info.ssh_public_fingerprints = query_ssh_public_fingerprints(host);

    if let Some(gc) = default_gitconfig_path() {
        if let Ok(raw) = fs::read_to_string(&gc) {
            info.conflicting_global_user = !find_global_user_conflicts(&raw).is_empty();
        }
    }

    info
}

/// Query ONLY the `username` field from `git credential fill`.
/// The `password` field is NEVER stored, returned, or logged.
pub fn query_git_credential_username(host: &str) -> Option<String> {
    if host.trim().is_empty() || host.starts_with('-') || host.chars().any(char::is_whitespace) {
        return None;
    }
    let mut child = Command::new("git")
        .args(["credential", "fill"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let req = format!("protocol=https\nhost={host}\n\n");
        let _ = stdin.write_all(req.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if let Some(user) = line.strip_prefix("username=") {
            let trimmed = user.trim();
            if !trimmed.is_empty() {
                assert_no_token_in_log(trimmed);
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolve SSH `identityfile` entries via `ssh -G <host>` and fingerprint ONLY
/// their corresponding PUBLIC `.pub` files using `ssh-keygen -lf`.
/// Never opens any private key file.
pub fn query_ssh_public_fingerprints(host: &str) -> Vec<SshPublicFingerprint> {
    if host.trim().is_empty() || host.starts_with('-') || host.chars().any(char::is_whitespace) {
        return Vec::new();
    }
    let out = match Command::new("ssh").args(["-G", host]).output() {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let home = BaseDirs::new().map(|b| b.home_dir().to_path_buf());
    let mut results = Vec::new();

    for line in text.lines() {
        let Some(raw_key_path) = line.strip_prefix("identityfile ") else {
            continue;
        };
        let expanded = expand_tilde(raw_key_path.trim(), home.as_deref());
        // Strictly append `.pub` — NEVER touch the private key path!
        let pub_path = if expanded.extension().and_then(|e| e.to_str()) == Some("pub") {
            expanded
        } else {
            PathBuf::from(format!("{}.pub", expanded.display()))
        };
        if !pub_path.is_file() {
            continue;
        }
        if let Ok(fp_out) = Command::new("ssh-keygen")
            .args(["-lf"])
            .arg(&pub_path)
            .output()
        {
            if fp_out.status.success() {
                let fp = String::from_utf8_lossy(&fp_out.stdout).trim().to_string();
                if !fp.is_empty() {
                    results.push(SshPublicFingerprint {
                        pub_key_path: pub_path,
                        fingerprint_line: fp,
                    });
                }
            }
        }
    }

    results
}

/// Build an idempotent `includeIf "gitdir:..."` edit plan for `gitconfig_path`.
/// Handles missing files, existing `[include]`, duplicate patterns, and conflicting `user.*`.
pub fn plan_include_if(
    gitconfig_path: &Path,
    gitdir: &Path,
    user_name: &str,
    user_email: &str,
) -> Result<IncludeIfPlan> {
    let original = if gitconfig_path.exists() {
        fs::read_to_string(gitconfig_path).map_err(|e| CleanerError::io(gitconfig_path, e))?
    } else {
        String::new()
    };

    let mut pattern = gitdir.to_string_lossy().replace('\\', "/");
    if !pattern.ends_with('/') {
        pattern.push('/');
    }

    let slug = sanitize_slug(user_email);
    let profile_path = gitconfig_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".gitconfig-{slug}"));
    let profile_display = profile_path.to_string_lossy().replace('\\', "/");

    let section_header = format!("[includeIf \"gitdir:{pattern}\"]");
    let section_block = format!("{section_header}\n\tpath = {profile_display}");

    let updated = upsert_include_if_section(&original, &section_header, &section_block);
    let already_configured = updated == original;
    let conflicts = find_global_user_conflicts(&original);
    let diff_preview = render_diff(&original, &updated);

    let profile_content = format!("[user]\n\tname = {user_name}\n\temail = {user_email}\n");

    Ok(IncludeIfPlan {
        gitconfig_path: gitconfig_path.to_path_buf(),
        profile_path,
        gitdir_pattern: pattern,
        user_name: user_name.to_string(),
        user_email: user_email.to_string(),
        already_configured,
        conflicting_user_entries: conflicts,
        diff_preview,
        original_gitconfig: original,
        updated_gitconfig: updated,
        profile_content,
    })
}

/// Apply an `IncludeIfPlan`, always backing up an existing `~/.gitconfig` to
/// `~/.gitconfig.bak.<ts>` first.
pub fn apply_include_if(plan: &IncludeIfPlan) -> Result<IncludeIfApplyResult> {
    let mut backup_path = None;
    if plan.gitconfig_path.exists() && !plan.already_configured {
        let ts = unix_now_secs();
        let file_name = plan
            .gitconfig_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(".gitconfig");
        let bak = plan
            .gitconfig_path
            .with_file_name(format!("{file_name}.bak.{ts}"));
        fs::copy(&plan.gitconfig_path, &bak).map_err(|e| CleanerError::io(&bak, e))?;
        backup_path = Some(bak);
    }

    if let Some(parent) = plan.profile_path.parent() {
        fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
    }
    atomic_write_durable(&plan.profile_path, plan.profile_content.as_bytes())?;

    if !plan.already_configured {
        if let Some(parent) = plan.gitconfig_path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }
        atomic_write_durable(&plan.gitconfig_path, plan.updated_gitconfig.as_bytes())?;
    }

    Ok(IncludeIfApplyResult {
        gitconfig_path: plan.gitconfig_path.clone(),
        backup_path,
        profile_path: plan.profile_path.clone(),
        applied: !plan.already_configured,
    })
}

fn atomic_write_durable(target: &Path, bytes: &[u8]) -> Result<()> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp_path = target.with_file_name(format!(".{file_name}.tmp.{}", uuid::Uuid::new_v4()));
    {
        let mut f = fs::File::create(&tmp_path).map_err(|e| CleanerError::io(&tmp_path, e))?;
        f.write_all(bytes)
            .map_err(|e| CleanerError::io(&tmp_path, e))?;
        f.sync_all().map_err(|e| CleanerError::io(&tmp_path, e))?;
    }
    crate::sys::rename_durable(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        CleanerError::io(target, e)
    })
}

fn upsert_include_if_section(original: &str, header: &str, new_section: &str) -> String {
    let mut out_sections: Vec<String> = Vec::new();
    let mut lines = original.lines().peekable();
    let mut found_existing = false;

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case(header) {
            // Skip duplicate/old body lines of this exact includeIf section.
            while let Some(next_line) = lines.peek() {
                if next_line.trim_start().starts_with('[') {
                    break;
                }
                lines.next();
            }
            if !found_existing {
                out_sections.push(new_section.to_string());
                found_existing = true;
            }
        } else {
            out_sections.push(line.to_string());
        }
    }

    if !found_existing {
        if !original.trim().is_empty()
            && !out_sections.last().map(|s| s.is_empty()).unwrap_or(false)
        {
            out_sections.push(String::new());
        }
        out_sections.push(new_section.to_string());
    }

    let mut joined = out_sections.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn find_global_user_conflicts(gitconfig: &str) -> Vec<String> {
    let mut conflicts = Vec::new();
    let mut in_user = false;
    for raw in gitconfig.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_user = trimmed.eq_ignore_ascii_case("[user]");
            continue;
        }
        if in_user && (trimmed.starts_with("name") || trimmed.starts_with("email")) {
            conflicts.push(trimmed.to_string());
        }
    }
    conflicts
}

fn sanitize_slug(email: &str) -> String {
    let mut s: String = email
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    s.trim_matches('-').to_string()
}

fn expand_tilde(raw: &str, home: Option<&Path>) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(h) = home {
            return h.join(rest);
        }
    }
    PathBuf::from(raw)
}

fn render_diff(before: &str, after: &str) -> String {
    if before == after {
        return "(no changes — includeIf already configured)".to_string();
    }
    let mut out = Vec::new();
    for line in before.lines() {
        if !after.lines().any(|l| l == line) {
            out.push(format!("- {line}"));
        }
    }
    for line in after.lines() {
        if !before.lines().any(|l| l == line) {
            out.push(format!("+ {line}"));
        }
    }
    out.join("\n")
}
