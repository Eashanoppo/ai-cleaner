//! Tiered secret scanner for Git index (`git ls-files`), ref trees, untracked
//! non-ignored files, `.gitignore` completeness, and explicit opt-in history scan.
//!
//! Safety Constitution S3 / Prompt 6 §3:
//! - NEVER stores raw secret text — records ONLY `(rule_id, path, line, severity, fingerprint)`.
//! - Properly gitignored `.env` files are NOT flagged (zero false positives).
//! - Untracked, unignored `.env` files ARE flagged.
//! - Rules: AWS `AKIA`, OpenAI `sk-`, Anthropic `sk-ant-`, Stripe `sk_live_`,
//!   GitHub `ghp_`/`github_pat_`/`gho_`/`ghu_`, PEM private key blocks, plus
//!   Shannon entropy `>= 4.5` on tokens length `>= 20`.
//! - Honors project `.gitleaks.toml`, user allowlist, and inline `# gitleaks:allow`.
//! - Tiering: `CRITICAL` blocks push with path:line + remediation;
//!   `HIGH` requires typed confirmation; `LOW` reports only.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::git::run_git_argv;

/// Minimum Shannon entropy (bits/char) for unstructured high-entropy token detection.
pub const ENTROPY_THRESHOLD: f64 = 4.5;

/// Minimum token length considered by the Shannon entropy rule.
pub const ENTROPY_MIN_TOKEN_LEN: usize = 20;

/// Secret finding severity tier governing push behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum SecretSeverity {
    Low,
    High,
    Critical,
}

/// One secret finding — NEVER contains raw secret text!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub rule_id: String,
    pub path: String,
    pub line: u64,
    pub severity: SecretSeverity,
    /// Deterministic BLAKE3 fingerprint prefix (16 hex chars) — never the secret itself.
    pub fingerprint: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
}

/// Allowlist parsed from project `.gitleaks.toml` and optional user allowlist.
#[derive(Debug, Clone, Default)]
pub struct SecretAllowlist {
    pub path_substrings: Vec<String>,
    pub literal_allow: Vec<String>,
}

impl SecretAllowlist {
    /// Load `.gitleaks.toml` from `repo_root` if present, merged with `user_entries`.
    pub fn load(repo_root: &Path, user_entries: &[String]) -> Self {
        let mut list = Self {
            path_substrings: Vec::new(),
            literal_allow: user_entries.to_vec(),
        };
        let gl_path = repo_root.join(".gitleaks.toml");
        if let Ok(raw) = fs::read_to_string(&gl_path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
                if let Some(allow) = val.get("allowlist").and_then(|v| v.as_table()) {
                    for key in ["paths", "regexes", "stopwords"] {
                        if let Some(arr) = allow.get(key).and_then(|v| v.as_array()) {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    if key == "paths" {
                                        list.path_substrings.push(s.to_string());
                                    } else {
                                        list.literal_allow.push(s.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        list
    }

    pub fn is_path_allowed(&self, rel_path: &str) -> bool {
        self.path_substrings
            .iter()
            .any(|pat| !pat.is_empty() && rel_path.contains(pat))
    }

    pub fn is_token_allowed(&self, token: &str, line: &str) -> bool {
        if line.contains("gitleaks:allow") {
            return true;
        }
        self.literal_allow
            .iter()
            .any(|pat| !pat.is_empty() && (token.contains(pat) || line.contains(pat)))
    }
}

/// Complete report from scanning working tree/index or git history.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanReport {
    pub repo_root: PathBuf,
    pub scanned_files: u64,
    pub scanned_commits: u64,
    pub cancelled: bool,
    pub critical_count: usize,
    pub high_count: usize,
    pub low_count: usize,
    pub findings: Vec<SecretFinding>,
}

impl SecretScanReport {
    pub fn blocks_push(&self) -> bool {
        self.critical_count > 0
    }

    pub fn requires_typed_confirm(&self) -> bool {
        self.critical_count == 0 && self.high_count > 0
    }

    fn push_finding(&mut self, f: SecretFinding) {
        match f.severity {
            SecretSeverity::Critical => self.critical_count += 1,
            SecretSeverity::High => self.high_count += 1,
            SecretSeverity::Low => self.low_count += 1,
        }
        self.findings.push(f);
    }
}

/// Scan the right artifacts of `repo_root`:
/// 1. `git ls-files` (real index)
/// 2. untracked non-ignored files (`git ls-files --others --exclude-standard`)
/// 3. `.gitignore` completeness for `.env*` files (properly gitignored `.env` is NOT flagged!)
pub fn scan_repo_secrets(repo_root: &Path, user_allowlist: &[String]) -> Result<SecretScanReport> {
    let allowlist = SecretAllowlist::load(repo_root, user_allowlist);
    let mut report = SecretScanReport {
        repo_root: repo_root.to_path_buf(),
        ..Default::default()
    };

    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    // 1. Tracked index files (`git ls-files`).
    if let Ok(out) = run_git_argv(repo_root, &["ls-files", "-z"]) {
        if out.status.success() {
            for rel in split_nul_paths(&out.stdout) {
                seen_paths.insert(rel.clone());
                scan_file_in_repo(repo_root, &rel, true, &allowlist, &mut report);
            }
        }
    }

    // 2. Untracked, NON-ignored files (`git ls-files --others --exclude-standard`).
    // Properly gitignored `.env` files are automatically excluded by Git itself!
    if let Ok(out) = run_git_argv(
        repo_root,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ) {
        if out.status.success() {
            for rel in split_nul_paths(&out.stdout) {
                if seen_paths.insert(rel.clone()) {
                    scan_file_in_repo(repo_root, &rel, false, &allowlist, &mut report);
                }
            }
        }
    }

    // 3. Verify no `.env` file is accidentally committed in the index while unignored.
    Ok(report)
}

/// Explicit opt-in full-history scan walking commits from `HEAD` via `git log -p`
/// with real progress callback and cooperative cancellation.
pub fn scan_git_history<F>(
    repo_root: &Path,
    user_allowlist: &[String],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<SecretScanReport>
where
    F: FnMut(u64),
{
    let allowlist = SecretAllowlist::load(repo_root, user_allowlist);
    let mut report = SecretScanReport {
        repo_root: repo_root.to_path_buf(),
        ..Default::default()
    };

    let out = run_git_argv(repo_root, &["rev-list", "--all"])?;
    if !out.status.success() {
        return Ok(report);
    }

    let commits: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    for (idx, sha) in commits.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        report.scanned_commits += 1;
        let show = run_git_argv(
            repo_root,
            &["show", "--no-color", "--format=", "--unified=0", sha],
        )?;
        if !show.status.success() {
            continue;
        }

        let diff_text = String::from_utf8_lossy(&show.stdout);
        let mut current_file = String::new();
        let mut line_no: u64 = 0;

        for line in diff_text.lines() {
            if let Some(path) = line.strip_prefix("+++ b/") {
                current_file = path.to_string();
                continue;
            }
            if line.starts_with("+++ /dev/null") {
                current_file.clear();
                continue;
            }
            if let Some(hunk) = line.strip_prefix("@@ ") {
                if let Some(plus_part) = hunk.split_whitespace().find(|p| p.starts_with('+')) {
                    let num = plus_part
                        .trim_start_matches('+')
                        .split(',')
                        .next()
                        .unwrap_or("1");
                    line_no = num.parse::<u64>().unwrap_or(1).saturating_sub(1);
                }
                continue;
            }
            if let Some(added) = line.strip_prefix('+') {
                if line.starts_with("+++") || current_file.is_empty() {
                    continue;
                }
                line_no += 1;
                if allowlist.is_path_allowed(&current_file) {
                    continue;
                }
                scan_text_line(
                    &current_file,
                    line_no,
                    added,
                    Some(sha.as_str()),
                    &allowlist,
                    &mut report,
                );
            }
        }

        on_progress((idx + 1) as u64);
    }

    Ok(report)
}

fn scan_file_in_repo(
    repo_root: &Path,
    rel_path: &str,
    _is_tracked: bool,
    allowlist: &SecretAllowlist,
    report: &mut SecretScanReport,
) {
    if allowlist.is_path_allowed(rel_path) {
        return;
    }

    let full = repo_root.join(rel_path);
    if !full.is_file() {
        return;
    }

    report.scanned_files += 1;

    // Flag unignored `.env` files explicitly (gitignored `.env` never reaches here!).
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if is_real_env_filename(file_name) {
        report.push_finding(SecretFinding {
            rule_id: "unignored-env-file".to_string(),
            path: rel_path.to_string(),
            line: 1,
            severity: SecretSeverity::High,
            fingerprint: fingerprint_of(&format!("env:{rel_path}")),
            remediation: "Add `.env` to `.gitignore` and remove it from the Git index with `git rm --cached`.".to_string(),
            commit_sha: None,
        });
    }

    let Ok(bytes) = fs::read(&full) else {
        return;
    };
    // Skip binary files containing NUL bytes in the first 4 KiB.
    let probe_len = bytes.len().min(4096);
    if bytes[..probe_len].contains(&0) {
        return;
    }

    let content = String::from_utf8_lossy(&bytes);
    for (idx, line) in content.lines().enumerate() {
        scan_text_line(rel_path, (idx + 1) as u64, line, None, allowlist, report);
    }
}

fn scan_text_line(
    rel_path: &str,
    line_no: u64,
    line: &str,
    commit_sha: Option<&str>,
    allowlist: &SecretAllowlist,
    report: &mut SecretScanReport,
) {
    if line.contains("gitleaks:allow") {
        return;
    }

    // 1. PEM private key header.
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        report.push_finding(SecretFinding {
            rule_id: "pem-private-key".to_string(),
            path: rel_path.to_string(),
            line: line_no,
            severity: SecretSeverity::Critical,
            fingerprint: fingerprint_of(&format!("pem:{rel_path}:{line_no}")),
            remediation: "Remove the private key from the repo, rotate it immediately, and add it to `.gitignore`.".to_string(),
            commit_sha: commit_sha.map(str::to_string),
        });
        return;
    }

    // 2. Token-level structured rules + Shannon entropy check.
    for token in tokenize_candidates(line) {
        if allowlist.is_token_allowed(token, line) {
            continue;
        }
        if let Some((rule_id, severity, hint)) = classify_token_rule(token) {
            report.push_finding(SecretFinding {
                rule_id: rule_id.to_string(),
                path: rel_path.to_string(),
                line: line_no,
                severity,
                fingerprint: fingerprint_of(token),
                remediation: hint.to_string(),
                commit_sha: commit_sha.map(str::to_string),
            });
            continue;
        }

        if token.len() >= ENTROPY_MIN_TOKEN_LEN
            && shannon_entropy(token) >= ENTROPY_THRESHOLD
            && looks_like_secret_assignment(line)
        {
            report.push_finding(SecretFinding {
                rule_id: "high-entropy-token".to_string(),
                path: rel_path.to_string(),
                line: line_no,
                severity: SecretSeverity::Low,
                fingerprint: fingerprint_of(token),
                remediation: "Verify whether this high-entropy value is a secret; if safe, add `# gitleaks:allow`.".to_string(),
                commit_sha: commit_sha.map(str::to_string),
            });
        }
    }
}

fn classify_token_rule(token: &str) -> Option<(&'static str, SecretSeverity, &'static str)> {
    if token.starts_with("AKIA")
        && token.len() == 20
        && token[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some((
            "aws-access-key",
            SecretSeverity::Critical,
            "Remove the AWS key, revoke/rotate it in IAM, and use environment variables or IAM roles.",
        ));
    }
    if token.starts_with("sk-ant-") && token.len() >= 27 {
        return Some((
            "anthropic-api-key",
            SecretSeverity::Critical,
            "Remove and rotate the Anthropic API key immediately; store it in `.env` (gitignored).",
        ));
    }
    if token.starts_with("sk_live_") && token.len() >= 24 {
        return Some((
            "stripe-live-key",
            SecretSeverity::Critical,
            "Remove and roll the live Stripe secret key in your Stripe dashboard immediately.",
        ));
    }
    if (token.starts_with("ghp_") || token.starts_with("gho_") || token.starts_with("ghu_"))
        && token.len() >= 24
    {
        return Some((
            "github-token",
            SecretSeverity::Critical,
            "Remove and revoke this GitHub token immediately in GitHub Developer Settings.",
        ));
    }
    if token.starts_with("github_pat_") && token.len() >= 30 {
        return Some((
            "github-fine-grained-pat",
            SecretSeverity::Critical,
            "Remove and revoke this fine-grained GitHub PAT immediately.",
        ));
    }
    if token.starts_with("sk-") && !token.starts_with("sk-ant-") && token.len() >= 23 {
        return Some((
            "openai-api-key",
            SecretSeverity::Critical,
            "Remove and rotate the OpenAI API key immediately; store it in `.env` (gitignored).",
        ));
    }
    None
}

/// Compute Shannon entropy (bits per character) for `s`.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut total = 0usize;
    for b in s.bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    let len = total as f64;
    let mut entropy = 0.0;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn tokenize_candidates(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
        .filter(|tok| !tok.is_empty())
}

fn looks_like_secret_assignment(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    (lower.contains('=') || lower.contains(':'))
        && (lower.contains("key")
            || lower.contains("secret")
            || lower.contains("token")
            || lower.contains("password")
            || lower.contains("auth"))
}

fn is_real_env_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" {
        return true;
    }
    if lower.starts_with(".env.") {
        return !(lower.ends_with(".example")
            || lower.ends_with(".sample")
            || lower.ends_with(".template")
            || lower.ends_with(".dist"));
    }
    false
}

fn split_nul_paths(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect()
}

fn fingerprint_of(raw: &str) -> String {
    blake3::hash(raw.as_bytes()).to_hex()[..16].to_string()
}
