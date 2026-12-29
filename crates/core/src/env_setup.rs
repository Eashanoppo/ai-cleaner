//! Zero-interception cache-environment setup (`env_setup.rs`).
//!
//! Writes `npm_config_cache`, `PIP_CACHE_DIR`, and `UV_CACHE_DIR` into the
//! user's real shell profile (and optionally AI agent config files).
//! **NEVER** creates a `PATH` shim (PRD review P0-5 / Prompt 5 §6).
//! Records every edit in `env_changes` so `env-setup --revert` (and uninstall)
//! restores the exact original file bytes. Fully idempotent.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
use serde::{Deserialize, Serialize};

use crate::db::IndexDb;
use crate::error::{CleanerError, Result};
use crate::lock::unix_now_secs;

/// Managed cache environment variable names.
pub const MANAGED_KEYS: &[&str] = &["npm_config_cache", "PIP_CACHE_DIR", "UV_CACHE_DIR"];

/// Planned edit to a single real shell profile or agent config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEditPlan {
    pub target_path: PathBuf,
    pub kind: String,
    pub already_applied: bool,
    pub diff_preview: String,
    pub original_content: String,
    pub updated_content: String,
    pub entries: Vec<(String, String)>,
}

/// Summary of planning, applying, or reverting environment setup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSetupReport {
    pub dry_run: bool,
    pub applied: bool,
    pub reverted: bool,
    pub plans: Vec<EnvEditPlan>,
    pub files_reverted: usize,
}

/// Resolve the user's real shell profile path (PowerShell `$PROFILE` / `.bashrc` / `.zshrc`).
pub fn resolve_user_shell_profile() -> Option<PathBuf> {
    let base = BaseDirs::new()?;
    #[cfg(target_os = "windows")]
    {
        let docs = directories::UserDirs::new()
            .and_then(|u| u.document_dir().map(Path::to_path_buf))
            .unwrap_or_else(|| base.home_dir().join("Documents"));
        Some(
            docs.join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let shell = std::env::var("SHELL").unwrap_or_default();
        if shell.ends_with("zsh") {
            Some(base.home_dir().join(".zshrc"))
        } else {
            Some(base.home_dir().join(".bashrc"))
        }
    }
}

/// Resolve managed cache directories derived from `store_base`.
pub fn managed_cache_env_vars(store_base: &Path) -> Vec<(String, String)> {
    let cache_root = store_base.join("shared-cache");
    vec![
        (
            "npm_config_cache".to_string(),
            cache_root.join("npm").display().to_string(),
        ),
        (
            "PIP_CACHE_DIR".to_string(),
            cache_root.join("pip").display().to_string(),
        ),
        (
            "UV_CACHE_DIR".to_string(),
            cache_root.join("uv").display().to_string(),
        ),
    ]
}

/// Build an idempotent edit plan for `target_path` (shell profile).
pub fn plan_shell_profile_edit(
    target_path: &Path,
    kv_pairs: &[(String, String)],
    is_powershell: bool,
) -> Result<EnvEditPlan> {
    let original = if target_path.exists() {
        fs::read_to_string(target_path).map_err(|e| CleanerError::io(target_path, e))?
    } else {
        String::new()
    };

    let marker_start = "# >>> ai-cleaner managed cache env >>>";
    let marker_end = "# <<< ai-cleaner managed cache env <<<";

    let mut block_lines = vec![marker_start.to_string()];
    for (k, v) in kv_pairs {
        if is_powershell {
            block_lines.push(format!("$env:{k} = \"{v}\""));
        } else {
            block_lines.push(format!("export {k}=\"{v}\""));
        }
    }
    block_lines.push(marker_end.to_string());
    let new_block = block_lines.join("\n");

    let updated = replace_or_append_block(&original, marker_start, marker_end, &new_block);
    let already_applied = updated == original;
    let diff_preview = render_simple_diff(&original, &updated);

    Ok(EnvEditPlan {
        target_path: target_path.to_path_buf(),
        kind: "shell_profile".to_string(),
        already_applied,
        diff_preview,
        original_content: original,
        updated_content: updated,
        entries: kv_pairs.to_vec(),
    })
}

/// Build an idempotent edit plan for an optional JSON agent config file (e.g. `.claude/settings.json`).
pub fn plan_agent_json_edit(
    target_path: &Path,
    kv_pairs: &[(String, String)],
) -> Result<EnvEditPlan> {
    let original = if target_path.exists() {
        fs::read_to_string(target_path).map_err(|e| CleanerError::io(target_path, e))?
    } else {
        "{}\n".to_string()
    };

    let mut val: serde_json::Value = if original.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(&original).map_err(|e| {
            CleanerError::Config(format!("invalid JSON in {}: {e}", target_path.display()))
        })?
    };

    let obj = val
        .as_object_mut()
        .ok_or_else(|| CleanerError::Config("agent config root must be a JSON object".into()))?;
    let env_obj = obj
        .entry("env".to_string())
        .or_insert_with(|| serde_json::json!({}));
    let env_map = env_obj
        .as_object_mut()
        .ok_or_else(|| CleanerError::Config("agent config `env` field must be an object".into()))?;

    let mut changed = false;
    for (k, v) in kv_pairs {
        if env_map.get(k).and_then(|x| x.as_str()) != Some(v.as_str()) {
            env_map.insert(k.clone(), serde_json::Value::String(v.clone()));
            changed = true;
        }
    }

    let updated = if changed {
        format!(
            "{}\n",
            serde_json::to_string_pretty(&val)
                .map_err(|e| CleanerError::Serialization(e.to_string()))?
        )
    } else {
        original.clone()
    };

    let diff_preview = render_simple_diff(&original, &updated);
    Ok(EnvEditPlan {
        target_path: target_path.to_path_buf(),
        kind: "agent_config".to_string(),
        already_applied: !changed,
        diff_preview,
        original_content: original,
        updated_content: updated,
        entries: kv_pairs.to_vec(),
    })
}

/// Apply `plans` atomically, recording exact prior file bytes/values in `env_changes`
/// before writing so `--revert` restores byte-identical originals.
pub fn apply_env_plans(db: &IndexDb, plans: &[EnvEditPlan]) -> Result<usize> {
    let now = unix_now_secs();
    let mut written = 0usize;

    for plan in plans {
        if plan.already_applied {
            continue;
        }
        let existed = plan.target_path.exists();
        let old_value = if existed {
            Some(plan.original_content.as_str())
        } else {
            None
        };

        // Record full original snapshot under `__file_snapshot__` + individual keys for audit clarity.
        db.insert_env_change(
            &plan.kind,
            &plan.target_path,
            "__file_snapshot__",
            old_value,
            Some(&plan.updated_content),
            now,
        )?;
        for (k, v) in &plan.entries {
            db.insert_env_change(&plan.kind, &plan.target_path, k, None, Some(v), now)?;
        }

        if let Some(parent) = plan.target_path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }
        fs::write(&plan.target_path, plan.updated_content.as_bytes())
            .map_err(|e| CleanerError::io(&plan.target_path, e))?;
        written += 1;
    }

    Ok(written)
}

/// Revert all un-reverted `env_changes` in reverse chronological order, restoring
/// exact original file bytes (or removing files that did not previously exist).
pub fn revert_env_changes(db: &IndexDb) -> Result<usize> {
    let rows = db.load_unreverted_env_changes()?;
    let now = unix_now_secs();
    let mut reverted_files = 0usize;

    for row in rows.into_iter().rev() {
        if row.key == "__file_snapshot__" {
            let target = PathBuf::from(&row.target_path);
            match row.old_value {
                Some(orig) => {
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
                    }
                    fs::write(&target, orig.as_bytes())
                        .map_err(|e| CleanerError::io(&target, e))?;
                }
                None => {
                    if target.exists() {
                        fs::remove_file(&target).map_err(|e| CleanerError::io(&target, e))?;
                    }
                }
            }
            reverted_files += 1;
        }
        db.mark_env_change_reverted(row.id, now)?;
    }

    Ok(reverted_files)
}

fn replace_or_append_block(
    original: &str,
    marker_start: &str,
    marker_end: &str,
    new_block: &str,
) -> String {
    if let (Some(start_idx), Some(end_idx)) =
        (original.find(marker_start), original.find(marker_end))
    {
        if end_idx >= start_idx {
            let after_end = end_idx + marker_end.len();
            let prefix = &original[..start_idx];
            let suffix = &original[after_end..];
            return format!("{prefix}{new_block}{suffix}");
        }
    }

    if original.is_empty() {
        format!("{new_block}\n")
    } else if original.ends_with('\n') {
        format!("{original}\n{new_block}\n")
    } else {
        format!("{original}\n\n{new_block}\n")
    }
}

fn render_simple_diff(before: &str, after: &str) -> String {
    if before == after {
        return "(no changes — already configured)".to_string();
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
