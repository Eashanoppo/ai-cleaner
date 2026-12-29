//! Opt-in `track-push` workflow — NEVER automatic, defaults to PRIVATE.
//!
//! Flow (Prompt 6 §4):
//! secret scan -> redacted real file list & real diffstat -> account ->
//! repo name -> visibility (DEFAULT PRIVATE) -> final confirmation naming
//! account, repo, and visibility -> execute -> record `operations` row.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::IndexDb;
use crate::error::{CleanerError, Result};
use crate::git::auth::{HttpResponse, HttpTransport, SessionToken};
use crate::git::secrets::{scan_repo_secrets, SecretScanReport};
use crate::git::{
    find_enclosing_git_repo, is_git_repo_root, run_git_argv, validate_branch_name,
    validate_remote_url, validate_repo_name,
};
use crate::lock::unix_now_secs;

/// Repository visibility — strictly defaults to `Private`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoVisibility {
    #[default]
    Private,
    Public,
}

impl std::fmt::Display for RepoVisibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Private => write!(f, "private"),
            Self::Public => write!(f, "public"),
        }
    }
}

/// Complete preflight review before pushing anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackPushPreview {
    pub dir: PathBuf,
    pub account: String,
    pub repo_name: String,
    pub visibility: RepoVisibility,
    pub branch: String,
    pub is_existing_git: bool,
    pub existing_remote: Option<String>,
    pub nested_inside_repo: Option<PathBuf>,
    pub tracked_by_different_account: bool,
    pub files_preview: Vec<String>,
    pub diffstat: String,
    pub secret_report: SecretScanReport,
    pub confirmation_prompt: String,
    pub blockers: Vec<String>,
}

/// Build a safe read-only preflight preview for `ai-cleaner track-push <dir>`.
pub fn prepare_track_push_preview(
    dir: &Path,
    account: &str,
    repo_name: &str,
    visibility: RepoVisibility,
    branch: &str,
) -> Result<TrackPushPreview> {
    let valid_repo = validate_repo_name(repo_name)?;
    let valid_branch = validate_branch_name(branch)?;

    let nested_inside_repo = find_enclosing_git_repo(dir);
    let is_existing_git = is_git_repo_root(dir);
    let mut blockers = Vec::new();

    if let Some(ref outer) = nested_inside_repo {
        blockers.push(format!(
            "directory is nested inside another Git repository: {}",
            outer.display()
        ));
    }

    let mut existing_remote = None;
    let mut tracked_by_different_account = false;
    let mut files_preview = Vec::new();
    let mut diffstat = String::new();
    let mut secret_report = SecretScanReport {
        repo_root: dir.to_path_buf(),
        ..Default::default()
    };

    if is_existing_git {
        if let Ok(rem) = run_git_argv(dir, &["remote", "get-url", "origin"]) {
            if rem.status.success() {
                let raw = String::from_utf8_lossy(&rem.stdout).trim().to_string();
                let sanitized = crate::repos::strip_url_credentials(&raw);
                if !sanitized.is_empty() {
                    let (_, owner, _) = crate::repos::parse_host_owner_repo(&sanitized);
                    if let Some(ref o) = owner {
                        if !account.is_empty() && !o.eq_ignore_ascii_case(account) {
                            tracked_by_different_account = true;
                            blockers.push(format!(
                                "folder is already tracked by remote owner '{o}' (differs from '{account}')"
                            ));
                        }
                    }
                    existing_remote = Some(sanitized);
                }
            }
        }

        if let Ok(st) = run_git_argv(dir, &["status", "--porcelain"]) {
            if st.status.success() {
                files_preview = String::from_utf8_lossy(&st.stdout)
                    .lines()
                    .map(|l| l.to_string())
                    .collect();
            }
        }

        if let Ok(ds) = run_git_argv(dir, &["diff", "--stat"]) {
            if ds.status.success() {
                diffstat = String::from_utf8_lossy(&ds.stdout).trim().to_string();
            }
        }

        secret_report = scan_repo_secrets(dir, &[])?;
        if secret_report.blocks_push() {
            blockers.push(format!(
                "{} CRITICAL secret finding(s) block push; remediate before pushing",
                secret_report.critical_count
            ));
        }
    }

    let confirmation_prompt = format!(
        "Confirm push to GitHub account='{account}' repo='{valid_repo}' visibility='{visibility}' branch='{valid_branch}'?"
    );

    Ok(TrackPushPreview {
        dir: dir.to_path_buf(),
        account: account.to_string(),
        repo_name: valid_repo,
        visibility,
        branch: valid_branch,
        is_existing_git,
        existing_remote,
        nested_inside_repo,
        tracked_by_different_account,
        files_preview,
        diffstat,
        secret_report,
        confirmation_prompt,
        blockers,
    })
}

/// Generate a safe default `.gitignore` tailored to the detected ecosystem.
pub fn generate_gitignore(ecosystem: &str) -> &'static str {
    match ecosystem {
        "node" => "node_modules/\n.next/\n.turbo/\n.env\n.env.*\n!.env.example\n*.log\n",
        "python" => ".venv/\nvenv/\n__pycache__/\n*.pyc\n.pytest_cache/\n.mypy_cache/\n.env\n.env.*\n!.env.example\n",
        "rust" => "target/\n.env\n.env.*\n!.env.example\n",
        _ => ".env\n.env.*\n!.env.example\nnode_modules/\n.venv/\n__pycache__/\n",
    }
}

/// Generate a clean LICENSE template (`MIT` or `Apache-2.0`).
pub fn generate_license_text(kind: &str, holder: &str, year: &str) -> Option<String> {
    if kind.eq_ignore_ascii_case("mit") {
        Some(format!(
            "MIT License\n\nCopyright (c) {year} {holder}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction.\n"
        ))
    } else if kind.eq_ignore_ascii_case("apache-2.0") || kind.eq_ignore_ascii_case("apache") {
        Some(format!(
            "Apache License, Version 2.0\n\nCopyright {year} {holder}\n\nLicensed under the Apache License, Version 2.0.\n"
        ))
    } else {
        None
    }
}

/// Create a GitHub repository via `transport` with rate-limit retry/backoff.
pub fn create_github_repo_with_retry<T: HttpTransport>(
    transport: &T,
    token: &SessionToken,
    repo_name: &str,
    visibility: RepoVisibility,
    max_retries: u32,
) -> Result<String> {
    let valid_repo = validate_repo_name(repo_name)?;
    let body = serde_json::json!({
        "name": valid_repo,
        "private": visibility == RepoVisibility::Private,
    })
    .to_string();

    for attempt in 0..=max_retries {
        let resp: HttpResponse = transport.request_json(
            "POST",
            "https://api.github.com/user/repos",
            token.expose_for_api_header(),
            Some(&body),
        )?;

        if resp.status == 201 || resp.status == 200 {
            let val: serde_json::Value = serde_json::from_str(&resp.body)
                .map_err(|e| CleanerError::Serialization(e.to_string()))?;
            let clone_url = val
                .get("clone_url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    CleanerError::Config("GitHub API response missing clone_url".into())
                })?;
            return validate_remote_url(clone_url);
        }

        if resp.status == 422 {
            return Err(CleanerError::Config(format!(
                "repository name collision: '{valid_repo}' already exists on this GitHub account"
            )));
        }

        if (resp.status == 429 || resp.status == 403) && attempt < max_retries {
            let wait_secs = resp.retry_after_secs.unwrap_or(1u64 << attempt.min(5));
            thread::sleep(Duration::from_secs(wait_secs));
            continue;
        }

        return Err(CleanerError::Config(format!(
            "GitHub API repo creation failed (HTTP {})",
            resp.status
        )));
    }

    Err(CleanerError::Config(
        "GitHub API rate limit exhausted after retries".into(),
    ))
}

/// Record a completed `track-push` operation in `operations` (NEVER stores tokens!).
pub fn record_track_push_operation(
    db: &IndexDb,
    account: &str,
    repo_name: &str,
    visibility: RepoVisibility,
    branch: &str,
    status: &str,
) -> Result<String> {
    let op_id = Uuid::new_v4().to_string();
    let now = unix_now_secs();
    let stats = serde_json::json!({
        "account": account,
        "repo": repo_name,
        "visibility": visibility.to_string(),
        "branch": branch,
    })
    .to_string();
    db.record_operation(&op_id, "track_push", status, now, Some(now), &stats)?;
    Ok(op_id)
}

/// Optionally write `.gitignore` or `LICENSE` if missing and user chose one.
pub fn write_repo_scaffold(
    dir: &Path,
    gitignore_ecosystem: Option<&str>,
    license_kind: Option<&str>,
    holder: &str,
) -> Result<()> {
    if let Some(eco) = gitignore_ecosystem {
        let p = dir.join(".gitignore");
        if !p.exists() {
            fs::write(&p, generate_gitignore(eco)).map_err(|e| CleanerError::io(&p, e))?;
        }
    }
    if let Some(lic) = license_kind {
        let p = dir.join("LICENSE");
        if !p.exists() {
            if let Some(text) = generate_license_text(lic, holder, "2026") {
                fs::write(&p, text).map_err(|e| CleanerError::io(&p, e))?;
            }
        }
    }
    Ok(())
}
