//! Deterministic `--share` redaction producing byte-identical anonymous output.
//!
//! Redacts:
//! - OS usernames (`USERNAME` / `USER`)
//! - Home directory path (`directories::BaseDirs::home_dir()`)
//! - Project names and absolute paths -> stable anonymous labels (`p01`, `p02`, ...)
//! - Git remote owners and repository names -> `owner-XX/repo-XX` or project label
//!
//! Assignment order is strictly sorted by canonical path string so two runs on
//! the same machine produce byte-identical output.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use directories::BaseDirs;

/// Deterministic redactor scoped to a snapshot of project paths.
#[derive(Debug, Clone)]
pub struct ShareRedactor {
    project_labels: BTreeMap<String, String>,
    home_dir_variants: Vec<String>,
    username_variants: Vec<String>,
}

impl ShareRedactor {
    /// Build a deterministic redactor from all known project paths.
    ///
    /// Labels `p01`, `p02`, ... are assigned after sorting normalized paths
    /// lexicographically.
    pub fn from_project_paths(paths: &[PathBuf]) -> Self {
        let mut norm_paths: Vec<String> = paths
            .iter()
            .map(|p| normalize_key(p))
            .collect();
        norm_paths.sort();
        norm_paths.dedup();

        let width = norm_paths.len().to_string().len().max(2);
        let mut project_labels = BTreeMap::new();
        for (idx, norm) in norm_paths.into_iter().enumerate() {
            let label = format!("p{:0width$}", idx + 1, width = width);
            project_labels.insert(norm, label);
        }

        let mut home_dir_variants = Vec::new();
        if let Some(base) = BaseDirs::new() {
            let home = base.home_dir().to_string_lossy().to_string();
            if !home.is_empty() {
                home_dir_variants.push(home.clone());
                home_dir_variants.push(home.replace('\\', "/"));
                home_dir_variants.push(home.replace('/', "\\"));
            }
        }
        home_dir_variants.sort_by_key(|s| std::cmp::Reverse(s.len()));
        home_dir_variants.dedup();

        let mut username_variants = Vec::new();
        for key in ["USERNAME", "USER", "LOGNAME"] {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim().to_string();
                if trimmed.len() >= 2 {
                    username_variants.push(trimmed);
                }
            }
        }
        username_variants.sort_by_key(|s| std::cmp::Reverse(s.len()));
        username_variants.dedup();

        Self {
            project_labels,
            home_dir_variants,
            username_variants,
        }
    }

    /// Return the stable anonymous label (`p01`, `p02`, ...) for a project path.
    pub fn label_for_project(&self, path: &Path) -> String {
        let key = normalize_key(path);
        if let Some(lbl) = self.project_labels.get(&key) {
            return lbl.clone();
        }
        // Fallback: stable BLAKE3 short label (never leaks the path).
        let digest = blake3::hash(key.as_bytes()).to_hex();
        format!("p-{}", &digest[..6])
    }

    /// Return deterministic sorted project labels `(label, project_key_hash)`.
    pub fn labels(&self) -> Vec<String> {
        let mut vals: Vec<String> = self.project_labels.values().cloned().collect();
        vals.sort();
        vals
    }

    /// Scrub home paths, usernames, and known project paths/names from arbitrary text.
    pub fn redact_text(&self, input: &str) -> String {
        let mut out = input.to_string();

        // 1. Replace full project paths (longest first).
        let mut path_pairs: Vec<(&String, &String)> = self.project_labels.iter().collect();
        path_pairs.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        for (norm_path, label) in &path_pairs {
            out = replace_case_insensitive(&out, norm_path, label);
            let backslash = norm_path.replace('/', "\\");
            out = replace_case_insensitive(&out, &backslash, label);
        }

        // 2. Replace home directory paths.
        for home in &self.home_dir_variants {
            out = replace_case_insensitive(&out, home, "<home>");
        }

        // 3. Replace usernames (case-insensitive).
        for user in &self.username_variants {
            out = replace_case_insensitive(&out, user, "<user>");
        }

        // 4. Replace project folder basenames when distinct (>= 3 chars to avoid noise).
        for (norm_path, label) in &path_pairs {
            if let Some(base) = norm_path.rsplit('/').next() {
                if base.len() >= 3 {
                    out = replace_case_insensitive(&out, base, label);
                }
            }
        }

        out
    }

    /// Redact a Git remote `owner/repo` string into deterministic anonymous labels.
    pub fn redact_repo_slug(&self, owner: &str, repo: &str) -> String {
        let o_hash = blake3::hash(owner.to_ascii_lowercase().as_bytes()).to_hex();
        let r_hash = blake3::hash(repo.to_ascii_lowercase().as_bytes()).to_hex();
        format!("owner-{}/repo-{}", &o_hash[..6], &r_hash[..6])
    }
}

fn normalize_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.trim_end_matches('/');
    if cfg!(target_os = "windows") {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_string()
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut result = String::with_capacity(haystack.len());
    let mut cursor = 0;

    while let Some(pos) = hay_lower[cursor..].find(&needle_lower) {
        let abs_start = cursor + pos;
        let abs_end = abs_start + needle_lower.len();
        result.push_str(&haystack[cursor..abs_start]);
        result.push_str(replacement);
        cursor = abs_end;
    }
    result.push_str(&haystack[cursor..]);
    result
}
