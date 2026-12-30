//! Phase 0 read-only scanner, filesystem identity, long-path, and CLI contract tests.
//!
//! Uses disposable `tempfile` directories exclusively (Reality Mandate R5).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;

use ai_cleaner_core::config::Config;
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::fs_identity::{
    detect_cloud_sync, inspect_path, is_self_excluded, probe_hardlink, LinkProbeOutcome,
};
use ai_cleaner_core::long_path::{
    strip_extended_prefix, to_extended_path, validate_windows_path, PathValidationIssue,
};
use ai_cleaner_core::scanner::{
    run_scan, ScanIssueKind, ScanMode, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH,
};
use tempfile::TempDir;

fn default_req<'a>(scan_root: PathBuf, config: &'a Config) -> ScanRequest<'a> {
    ScanRequest {
        scan_root,
        mode: ScanMode::Full,
        max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
        config,
        excluded_roots: Vec::new(),
        previous_cursor: None,
        known_project_roots: Vec::new(),
    }
}

#[test]
fn nested_monorepo_collapses_subpackages_under_git_root() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("mono");
    let pkg_a = repo.join("packages").join("web");
    let pkg_b = repo.join("packages").join("api");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(
        repo.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/mono.git\n",
    )
    .unwrap();
    fs::write(repo.join("package.json"), r#"{"name":"mono"}"#).unwrap();
    fs::write(repo.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::create_dir_all(&pkg_a).unwrap();
    fs::write(pkg_a.join("package.json"), r#"{"name":"web"}"#).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    fs::write(pkg_b.join("package.json"), r#"{"name":"api"}"#).unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(report.projects.len(), 1, "monorepo must collapse to 1 root");
    let p = &report.projects[0];
    assert!(p.is_git);
    assert!(!p.is_worktree);
    assert_eq!(p.nested_projects, 2);
    assert_eq!(p.package_manager.as_deref(), Some("pnpm"));
    assert_eq!(p.lockfile_kind.as_deref(), Some("pnpm-lock.yaml"));
    assert_eq!(p.git_remote_host.as_deref(), Some("github.com"));
    assert_eq!(p.git_remote_owner.as_deref(), Some("acme"));
    assert_eq!(p.git_remote_repo.as_deref(), Some("mono"));
}

#[test]
fn git_worktree_dot_git_file_is_not_flagged_untracked() {
    let dir = TempDir::new().unwrap();
    let main_git = dir
        .path()
        .join("bare-or-main")
        .join(".git")
        .join("worktrees")
        .join("wt1");
    fs::create_dir_all(&main_git).unwrap();
    fs::write(main_git.join("commondir"), "../..\n").unwrap();
    let common_dir = dir.path().join("bare-or-main").join(".git");
    fs::write(
        common_dir.join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:org/worktree-repo.git\n",
    )
    .unwrap();

    let wt = dir.path().join("wt1");
    fs::create_dir_all(&wt).unwrap();
    fs::write(wt.join(".git"), format!("gitdir: {}\n", main_git.display())).unwrap();
    fs::write(
        wt.join("Cargo.toml"),
        "[package]\nname = \"wt\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(wt.join("Cargo.lock"), "# lock\n").unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(report.projects.len(), 1);
    let p = &report.projects[0];
    assert!(
        p.is_git,
        ".git file worktree must be recognized as git-tracked"
    );
    assert!(p.is_worktree);
    assert_eq!(p.package_manager.as_deref(), Some("cargo"));
    assert_eq!(p.git_remote_host.as_deref(), Some("github.com"));
    assert_eq!(p.git_remote_owner.as_deref(), Some("org"));
    assert_eq!(p.git_remote_repo.as_deref(), Some("worktree-repo"));
}

#[test]
fn ghost_venv_detection_catches_missing_cfg_and_dead_home() {
    let dir = TempDir::new().unwrap();

    // Case 1: .venv missing pyvenv.cfg
    let p1 = dir.path().join("proj-missing-cfg");
    fs::create_dir_all(p1.join(".venv").join("Scripts")).unwrap();
    fs::write(p1.join("requirements.txt"), "fastapi\n").unwrap();

    // Case 2: .venv with pyvenv.cfg pointing to nonexistent Python home
    let p2 = dir.path().join("proj-dead-home");
    fs::create_dir_all(p2.join(".venv")).unwrap();
    fs::write(p2.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
    fs::write(p2.join("uv.lock"), "version = 1\n").unwrap();
    let nonexistent = dir.path().join("removed-python-3.12");
    fs::write(
        p2.join(".venv").join("pyvenv.cfg"),
        format!(
            "home = {}\ninclude-system-site-packages = false\n",
            nonexistent.display()
        ),
    )
    .unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.projects.len(), 2);

    let r1 = report
        .projects
        .iter()
        .find(|p| p.root_path.ends_with("proj-missing-cfg"))
        .unwrap();
    assert_eq!(r1.ghost_venvs.len(), 1);
    assert!(r1.ghost_venvs[0]
        .reasons
        .iter()
        .any(|r| r.contains("missing pyvenv.cfg")));

    let r2 = report
        .projects
        .iter()
        .find(|p| p.root_path.ends_with("proj-dead-home"))
        .unwrap();
    assert_eq!(r2.package_manager.as_deref(), Some("uv"));
    assert_eq!(r2.ghost_venvs.len(), 1);
    assert!(r2.ghost_venvs[0]
        .reasons
        .iter()
        .any(|r| r.contains("does not exist")));
}

#[test]
fn three_byte_metrics_distinguish_hardlinked_duplicates() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("linked-proj");
    let nm = proj.join("node_modules");
    fs::create_dir_all(&nm).unwrap();
    fs::write(proj.join("package.json"), r#"{"name":"linked"}"#).unwrap();
    fs::write(proj.join("package-lock.json"), "{}").unwrap();

    let payload = vec![b'A'; 16 * 1024];
    let file_a = nm.join("a.js");
    let file_b = nm.join("b.js");
    fs::write(&file_a, &payload).unwrap();
    fs::hard_link(&file_a, &file_b).unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.projects.len(), 1);
    let p = &report.projects[0];

    // Both hardlinks contribute to apparent_bytes and allocated_bytes, while
    // unique_inode_bytes sums allocated_bytes over DISTINCT (fs_id, inode).
    assert!(p.apparent_bytes > p.unique_inode_bytes);
    assert!(p.allocated_bytes > p.unique_inode_bytes);
    assert_eq!(
        p.allocated_bytes - p.unique_inode_bytes,
        payload.len() as u64
    );
}

#[test]
fn symlink_escape_and_cycle_do_not_loop_or_follow() {
    let outside = TempDir::new().unwrap();
    let outside_secret = outside.path().join("outside.bin");
    fs::write(&outside_secret, vec![b'Z'; 65_536]).unwrap();

    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("sym-proj");
    let sub = proj.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(proj.join("package.json"), r#"{"name":"sym"}"#).unwrap();

    // Create symlinks (directory loop + escaping file link) where the OS allows unprivileged symlinks.
    let mut created_any_symlink = false;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink as sym_dir, symlink as sym_file};
        if sym_file(&outside_secret, sub.join("escape.bin")).is_ok() {
            created_any_symlink = true;
        }
        let _ = sym_dir(&proj, sub.join("loop"));
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        if symlink_file(&outside_secret, sub.join("escape.bin")).is_ok() {
            created_any_symlink = true;
        }
        let _ = symlink_dir(&proj, sub.join("loop"));
    }

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.projects.len(), 1);
    let p = &report.projects[0];

    if created_any_symlink {
        assert!(p.symlinks_seen >= 1);
        assert!(p.symlinks_escaped >= 1);
        // Must NEVER include outside_secret's 64 KiB in apparent_bytes!
        assert!(p.apparent_bytes < 65_536);
        assert!(report
            .issues
            .iter()
            .any(|i| i.kind == ScanIssueKind::SymlinkEscape));
    }
}

#[test]
fn permission_denied_path_is_skipped_and_reported_without_aborting() {
    let dir = TempDir::new().unwrap();
    let good_proj = dir.path().join("good");
    fs::create_dir_all(&good_proj).unwrap();
    fs::write(good_proj.join("package.json"), r#"{"name":"good"}"#).unwrap();

    let locked_proj = dir.path().join("locked");
    let secret_dir = locked_proj.join("restricted");
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(locked_proj.join("package.json"), r#"{"name":"locked"}"#).unwrap();
    fs::write(secret_dir.join("file.txt"), b"data").unwrap();

    struct PermRestore(PathBuf);
    impl Drop for PermRestore {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
            #[cfg(target_os = "windows")]
            {
                let _ = Command::new("icacls")
                    .arg(&self.0)
                    .arg("/remove:d")
                    .arg(std::env::var("USERNAME").unwrap_or_default())
                    .output();
            }
        }
    }

    let _restore = PermRestore(secret_dir.clone());
    let mut denied_applied = false;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::set_permissions(&secret_dir, fs::Permissions::from_mode(0o000)).is_ok() {
            denied_applied = true;
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            if let Ok(out) = Command::new("icacls")
                .arg(&secret_dir)
                .arg("/deny")
                .arg(format!("{user}:(OI)(CI)R"))
                .output()
            {
                denied_applied = out.status.success();
            }
        }
    }

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(
        report.projects.len(),
        2,
        "good and locked roots both scanned"
    );

    if denied_applied {
        assert!(
            report.skipped_permission_denied >= 1,
            "expected >=1 permission-denied skip, got {:?}",
            report.issues
        );
        assert!(report.has_partial_failures());
    }
}

#[test]
fn windows_long_path_over_300_chars_and_validation() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("longpath-proj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("package.json"), r#"{"name":"long"}"#).unwrap();

    // Build a real directory hierarchy exceeding 300 characters on disk.
    let mut deep = proj.join("node_modules");
    let seg = "a_very_long_nested_package_directory_segment_1234567890";
    while deep.to_string_lossy().len() < 310 {
        deep = deep.join(seg);
    }
    let ext_deep = to_extended_path(&deep);
    fs::create_dir_all(&ext_deep).unwrap();
    let deep_file = ext_deep.join("deep-module.js");
    fs::write(&deep_file, b"export const ok = true;\n").unwrap();

    let display_len = strip_extended_prefix(&deep_file).to_string_lossy().len();
    assert!(
        display_len > 300,
        "expected >300 char path, got {display_len}"
    );

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(report.projects.len(), 1);
    assert!(
        report.projects[0].file_count >= 2,
        "expected package.json + deep-module.js to both be measured"
    );

    // Reserved names, trailing dots/spaces, and illegal chars must fail validation.
    assert!(matches!(
        validate_windows_path(Path::new("foo/CON.txt")),
        Err(PathValidationIssue::ReservedDeviceName { .. })
    ));
    assert!(matches!(
        validate_windows_path(Path::new("foo/trailing.")),
        Err(PathValidationIssue::TrailingDotOrSpace { .. })
    ));
    assert!(matches!(
        validate_windows_path(Path::new("foo/bad<name")),
        Err(PathValidationIssue::IllegalCharacter { .. })
    ));
}

#[test]
fn cloud_sync_marker_and_self_exclusion_and_real_probe() {
    let dir = TempDir::new().unwrap();

    // 1. Dropbox marker (.dropbox.cache)
    let dbx = dir.path().join("workspace-a");
    fs::create_dir_all(dbx.join(".dropbox.cache")).unwrap();
    let dbx_sub = dbx.join("proj");
    fs::create_dir_all(&dbx_sub).unwrap();
    assert!(detect_cloud_sync(&dbx_sub));

    // 2. OneDrive desktop.ini CLSID marker
    let od = dir.path().join("synced-folder");
    fs::create_dir_all(&od).unwrap();
    fs::write(
        od.join("desktop.ini"),
        "[.ShellClassInfo]\nCLSID={018D5C66-4533-4307-9B53-224DE2ED1FE6}\n",
    )
    .unwrap();
    assert!(detect_cloud_sync(&od));

    // 3. Clean folder is NOT flagged
    let clean = dir.path().join("clean-local");
    fs::create_dir_all(&clean).unwrap();
    assert!(!detect_cloud_sync(&clean));

    // 4. Canonicalized component self-exclusion (never raw string prefix!)
    let store = dir.path().join("store");
    let store_sibling = dir.path().join("store_other");
    fs::create_dir_all(store.join("blobs")).unwrap();
    fs::create_dir_all(&store_sibling).unwrap();
    assert!(is_self_excluded(
        &store.join("blobs"),
        std::slice::from_ref(&store)
    ));
    assert!(!is_self_excluded(
        &store_sibling,
        std::slice::from_ref(&store)
    ));

    // 5. Real hard-link probe on the tempdir filesystem
    let probe_store = dir.path().join("probe-store");
    let probe_target = dir.path().join("probe-target");
    fs::create_dir_all(&probe_target).unwrap();
    assert_eq!(
        probe_hardlink(&probe_store, &probe_target),
        LinkProbeOutcome::Supported {
            same_inode_verified: true
        }
    );

    // 6. Inspect path + DB persistence round-trip
    let fs_info = inspect_path(&clean).unwrap();
    assert!(!fs_info.device_hex.is_empty());

    let db_path = dir.path().join("index.db");
    let mut db = IndexDb::open(&db_path).unwrap();
    let cfg = Config::default();
    fs::write(clean.join("package.json"), r#"{"name":"clean"}"#).unwrap();
    let cancel = AtomicBool::new(false);
    let report = run_scan(&default_req(clean.clone(), &cfg), &cancel, |_| {}).unwrap();
    db.record_scan_report(&report).unwrap();
    let (roots, _cursor) = db.load_incremental_state(&clean).unwrap();
    assert_eq!(roots.len(), 1);
}

#[test]
fn cli_json_contract_and_exit_codes() {
    // Locate the compiled `ai-cleaner` binary alongside the test runner in `target/debug`.
    let test_exe = std::env::current_exe().unwrap();
    let debug_dir = test_exe
        .parent()
        .and_then(|p| p.parent())
        .expect("target/debug dir");
    let bin_name = if cfg!(target_os = "windows") {
        "ai-cleaner.exe"
    } else {
        "ai-cleaner"
    };
    let cli_bin = debug_dir.join(bin_name);
    if !cli_bin.exists() {
        return;
    }

    // 1. Bad usage returns exit code 1 (not clap's default 2).
    let bad = Command::new(&cli_bin)
        .arg("--no-such-flag")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));

    // 2. `doctor --json` emits schema_version 1 envelope and exits 0.
    let doc = Command::new(&cli_bin)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert_eq!(doc.status.code(), Some(0));
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["schema_version"], 1);
    assert_eq!(doc_json["command"], "doctor");
    assert!(doc_json["data"]["filesystems"].is_array());
    assert!(doc_json["warnings"].is_array());

    // 3. `projects --json` emits schema_version 1 envelope with `projects` array and `scan_count`.
    let proj_out = Command::new(&cli_bin)
        .args(["--json", "projects"])
        .output()
        .unwrap();
    assert_eq!(proj_out.status.code(), Some(0));
    let proj_json: serde_json::Value = serde_json::from_slice(&proj_out.stdout).unwrap();
    assert_eq!(proj_json["schema_version"], 1);
    assert_eq!(proj_json["command"], "projects");
    assert!(proj_json["data"]["projects"].is_array());
    assert!(proj_json["data"]["scan_count"].is_number());
}

#[test]
fn non_git_cargo_workspace_collapses_three_members() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("cargo-ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\", \"crates/c\"]\n",
    )
    .unwrap();
    for m in ["a", "b", "c"] {
        let member = ws.join("crates").join(m);
        fs::create_dir_all(member.join("src")).unwrap();
        fs::write(
            member.join("Cargo.toml"),
            format!("[package]\nname = \"{m}\"\nversion = \"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(member.join("src/lib.rs"), "").unwrap();
    }

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(report.projects.len(), 1);
    let p = &report.projects[0];
    assert!(!p.is_git);
    assert_eq!(p.ecosystem, "rust");
    assert_eq!(p.nested_projects, 3);
}

#[test]
fn non_git_npm_and_pnpm_workspaces_collapse_two_packages() {
    // 1. npm workspace (`package.json` with `"workspaces"`)
    let npm_dir = TempDir::new().unwrap();
    let npm_ws = npm_dir.path().join("npm-ws");
    fs::create_dir_all(&npm_ws).unwrap();
    fs::write(
        npm_ws.join("package.json"),
        r#"{"name":"npm-ws","private":true,"workspaces":["packages/*"]}"#,
    )
    .unwrap();
    for pkg in ["web", "api"] {
        let p = npm_ws.join("packages").join(pkg);
        fs::create_dir_all(&p).unwrap();
        fs::write(
            p.join("package.json"),
            format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#),
        )
        .unwrap();
    }

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let npm_rep = run_scan(
        &default_req(npm_dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(npm_rep.projects.len(), 1);
    assert!(!npm_rep.projects[0].is_git);
    assert_eq!(npm_rep.projects[0].nested_projects, 2);

    // 2. pnpm workspace (`pnpm-workspace.yaml`)
    let pnpm_dir = TempDir::new().unwrap();
    let pnpm_ws = pnpm_dir.path().join("pnpm-ws");
    fs::create_dir_all(&pnpm_ws).unwrap();
    fs::write(
        pnpm_ws.join("pnpm-workspace.yaml"),
        "packages:\n  - \"packages/*\"\n",
    )
    .unwrap();
    for pkg in ["core", "cli"] {
        let p = pnpm_ws.join("packages").join(pkg);
        fs::create_dir_all(&p).unwrap();
        fs::write(
            p.join("package.json"),
            format!(r#"{{"name":"{pkg}","version":"1.0.0"}}"#),
        )
        .unwrap();
    }

    let pnpm_rep = run_scan(
        &default_req(pnpm_dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(pnpm_rep.projects.len(), 1);
    assert!(!pnpm_rep.projects[0].is_git);
    assert_eq!(pnpm_rep.projects[0].nested_projects, 2);
}

#[test]
fn unrelated_sibling_non_git_projects_are_not_collapsed() {
    let dir = TempDir::new().unwrap();
    let p1 = dir.path().join("alpha");
    let p2 = dir.path().join("beta");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();
    fs::write(p1.join("package.json"), r#"{"name":"alpha"}"#).unwrap();
    fs::write(
        p2.join("Cargo.toml"),
        "[package]\nname = \"beta\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(report.projects.len(), 2);
    assert!(report.projects.iter().all(|p| p.nested_projects == 0));
}

#[test]
fn cargo_workspace_member_with_own_git_is_not_collapsed() {
    let dir = TempDir::new().unwrap();
    let ws = dir.path().join("ws");
    let sub_git = ws.join("crates").join("sub-repo");
    fs::create_dir_all(sub_git.join(".git")).unwrap();
    fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/sub-repo\"]\n",
    )
    .unwrap();
    fs::write(
        sub_git.join("Cargo.toml"),
        "[package]\nname = \"sub-repo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let cfg = Config::default();
    let cancel = AtomicBool::new(false);
    let report = run_scan(
        &default_req(dir.path().to_path_buf(), &cfg),
        &cancel,
        |_| {},
    )
    .unwrap();

    assert_eq!(
        report.projects.len(),
        2,
        "member with its own .git repo must NOT be collapsed into parent workspace"
    );
}
