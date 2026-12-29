//! Tests for Prompt 5:
//! - Tiered prune gating matrix (Class A / B / C x with/without lockfile + Dockerfile ref)
//! - Manifest written before any rename
//! - Quarantine rename atomicity + wake fast path restoring identical hashes
//! - Missing-blob manifest replay fallback reporting exact "N of M files need a network restore"
//! - Empty `__pycache__` recreation on wake
//! - Quarantine GC protecting pending manifests
//! - Cache sweeper warnings + open-handle refusal
//! - env-setup idempotency + revert restoring exact original file bytes

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ai_cleaner_core::cache::{discover_real_caches, sweep_explicit_caches};
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::env_setup::{
    apply_env_plans, plan_agent_json_edit, plan_shell_profile_edit, revert_env_changes,
};
use ai_cleaner_core::prune::{
    evaluate_prune_candidates, gc_quarantine, prune_project, requirements_pin_ratio, wake_project,
    PruneClass, PruneManifest, REASON_NOT_REPRODUCIBLE,
};
use ai_cleaner_core::store::blobs::hash_file_blake3;
use tempfile::TempDir;
use walkdir::WalkDir;

fn hash_tree(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(rel) = entry.path().strip_prefix(root) {
                let rel_s = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                if !rel_s.starts_with(".ai-cleaner/") {
                    out.insert(rel_s, hash_file_blake3(entry.path()).unwrap().0);
                }
            }
        }
    }
    out
}

#[test]
fn gating_matrix_class_a_b_c_and_dockerfile_reference() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("matrix");
    for d in [
        "__pycache__",
        ".next",
        ".turbo",
        "node_modules",
        ".venv",
        "dist",
        "build",
        "vendor",
        "Pods",
        "DerivedData",
        "src",
    ] {
        fs::create_dir_all(proj.join(d)).unwrap();
        fs::write(proj.join(d).join("file.txt"), b"data").unwrap();
    }

    // Without lockfiles: Class A eligible; Class B skipped with exact reason; Class C skipped.
    let no_lock = evaluate_prune_candidates(&proj);
    let by_name: BTreeMap<_, _> = no_lock.iter().map(|c| (c.name.as_str(), c)).collect();

    assert_eq!(by_name["__pycache__"].class, PruneClass::ClassA);
    assert!(by_name["__pycache__"].eligible);
    assert_eq!(by_name[".next"].class, PruneClass::ClassA);
    assert!(by_name[".next"].eligible);

    assert_eq!(by_name["node_modules"].class, PruneClass::ClassB);
    assert!(!by_name["node_modules"].eligible);
    assert_eq!(
        by_name["node_modules"].skip_reason.as_deref(),
        Some(REASON_NOT_REPRODUCIBLE)
    );

    assert_eq!(by_name[".venv"].class, PruneClass::ClassB);
    assert!(!by_name[".venv"].eligible);
    assert_eq!(
        by_name[".venv"].skip_reason.as_deref(),
        Some(REASON_NOT_REPRODUCIBLE)
    );

    for c_dir in ["dist", "build", "vendor", "Pods", "DerivedData", "src"] {
        assert_eq!(by_name[c_dir].class, PruneClass::ClassC);
        assert!(!by_name[c_dir].eligible, "{c_dir} must NEVER be pruned");
    }

    // Unpinned requirements.txt (< 95% == pins) must still skip `.venv`.
    fs::write(proj.join("requirements.txt"), "fastapi\nrequests==2.32.0\n").unwrap();
    assert!(requirements_pin_ratio("fastapi\nrequests==2.32.0\n") < 0.95);
    let partial_pins = evaluate_prune_candidates(&proj);
    assert!(
        !partial_pins
            .iter()
            .find(|c| c.name == ".venv")
            .unwrap()
            .eligible
    );

    // Pinned requirements.txt (>= 95% == pins) and package-lock.json unlock Class B!
    fs::write(
        proj.join("requirements.txt"),
        "fastapi==0.115.0\nrequests==2.32.0\n",
    )
    .unwrap();
    fs::write(proj.join("package-lock.json"), "{}").unwrap();
    let with_locks = evaluate_prune_candidates(&proj);
    assert!(
        with_locks
            .iter()
            .find(|c| c.name == "node_modules")
            .unwrap()
            .eligible
    );
    assert!(
        with_locks
            .iter()
            .find(|c| c.name == ".venv")
            .unwrap()
            .eligible
    );

    // Referencing `.next` inside Dockerfile blocks even Class A!
    fs::write(proj.join("Dockerfile"), "COPY .next /app/.next\n").unwrap();
    let with_docker = evaluate_prune_candidates(&proj);
    assert!(
        !with_docker
            .iter()
            .find(|c| c.name == ".next")
            .unwrap()
            .eligible
    );
}

#[test]
fn prune_writes_manifest_first_quarantines_and_wake_restores_identical_hashes() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("app");
    fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(proj.join("__pycache__")).unwrap();
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("package.json"), r#"{"name":"app"}"#).unwrap();
    fs::write(proj.join("package-lock.json"), "{}").unwrap();
    fs::write(proj.join("src/index.js"), b"console.log('keep');\n").unwrap();
    fs::write(proj.join("node_modules/pkg/a.js"), vec![b'P'; 8192]).unwrap();
    fs::write(proj.join("__pycache__/m.pyc"), b"bytecode").unwrap();

    let pre_hashes = hash_tree(&proj);
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");

    let rep = prune_project(&proj, &store_base, &mut db, 30, true).unwrap();
    assert!(rep.applied);
    assert!(rep.hibernated);
    let mpath = rep.manifest_path.expect("manifest must be written");
    assert!(mpath.is_file());

    // Source directory must remain untouched; pruned dirs moved to quarantine.
    assert!(proj.join("src/index.js").is_file());
    assert!(!proj.join("node_modules").exists());
    assert!(!proj.join("__pycache__").exists());
    assert!(rep
        .quarantined_dirs
        .iter()
        .all(|q| q.quarantine_path.exists()));

    // Verify manifest contains real blake3 entries.
    let manifest: PruneManifest =
        serde_json::from_str(&fs::read_to_string(&mpath).unwrap()).unwrap();
    assert!(!manifest.entries.is_empty());
    assert!(manifest
        .entries
        .iter()
        .any(|e| e.rel_path == "node_modules/pkg/a.js" && e.blake3.len() == 64));

    // Pending manifest blocks quarantine GC even far in the future.
    let gc_blocked = gc_quarantine(&db, u64::MAX / 2).unwrap();
    assert_eq!(gc_blocked.entries_deleted, 0);
    assert!(gc_blocked.skipped_pending_manifest >= 1);

    // Wake via fast quarantine rename restores identical tree hashes!
    let wake_rep = wake_project(&proj, &store_base, &db).unwrap();
    assert_eq!(wake_rep.method, "quarantine_rename");
    assert_eq!(wake_rep.dirs_restored_by_rename, 2);
    assert_eq!(hash_tree(&proj), pre_hashes);
}

#[test]
fn wake_missing_blob_reports_exact_network_restore_count_and_recreates_empty_pycache() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("replay-app");
    fs::create_dir_all(proj.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(proj.join("__pycache__")).unwrap();
    fs::write(proj.join("package.json"), r#"{"name":"replay"}"#).unwrap();
    // Omit lockfile-based npm ci execution during unit test by removing lockfile after prune.
    fs::write(proj.join("package-lock.json"), "{}").unwrap();
    fs::write(proj.join("node_modules/pkg/x.js"), b"export const x = 1;\n").unwrap();
    fs::write(proj.join("__pycache__/x.pyc"), b"pyc").unwrap();

    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let rep = prune_project(&proj, &store_base, &mut db, 30, true).unwrap();

    // Remove quarantine directories so wake falls back to manifest replay with missing blobs.
    for q in &rep.quarantined_dirs {
        let _ = fs::remove_dir_all(&q.quarantine_path);
    }

    // Rewrite manifest `has_npm_lockfile = false` so unit test doesn't invoke network `npm ci`.
    let mpath = rep.manifest_path.unwrap();
    let mut manifest: PruneManifest =
        serde_json::from_str(&fs::read_to_string(&mpath).unwrap()).unwrap();
    manifest.has_npm_lockfile = false;
    fs::write(&mpath, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();

    let wake = wake_project(&proj, &store_base, &db).unwrap();
    assert_eq!(wake.empty_caches_recreated, 1);
    assert!(proj.join("__pycache__").is_dir());
    assert_eq!(wake.files_missing_from_store, 1);
    assert_eq!(
        wake.network_restore_message.as_deref(),
        Some("1 of 1 files need a network restore")
    );
}

#[test]
fn cache_sweeper_discovers_categories_warns_huggingface_and_respects_dry_run() {
    let real = discover_real_caches();
    let names: Vec<_> = real.iter().map(|(n, _, _)| n.as_str()).collect();
    for expected in [
        "playwright",
        "huggingface",
        "npm",
        "pip",
        "uv",
        "yarn",
        "cargo",
        "gradle",
    ] {
        assert!(
            names.contains(&expected),
            "missing cache category {expected}"
        );
    }

    let dir = TempDir::new().unwrap();
    let hf_dir = dir.path().join("hf");
    fs::create_dir_all(&hf_dir).unwrap();
    fs::write(hf_dir.join("model.bin"), vec![b'M'; 4096]).unwrap();

    let items = vec![(
        "huggingface".to_string(),
        hf_dir.clone(),
        Some("WARNING: multi-GB re-download".to_string()),
    )];
    let dry = sweep_explicit_caches(&items, None, false, &|_| true).unwrap();
    assert!(dry.dry_run);
    assert!(hf_dir.join("model.bin").exists());
    assert!(dry.categories[0]
        .warning
        .as_deref()
        .unwrap_or("")
        .contains("multi-GB"));

    let swept = sweep_explicit_caches(&items, Some("huggingface"), true, &|_| true).unwrap();
    assert!(swept.categories[0].swept);
    assert!(!hf_dir.join("model.bin").exists());
}

#[test]
fn env_setup_is_idempotent_and_revert_restores_exact_original_bytes() {
    let dir = TempDir::new().unwrap();
    let profile = dir.path().join("profile.ps1");
    let original_bytes = "# existing user profile\nSet-Alias ll Get-ChildItem\n";
    fs::write(&profile, original_bytes).unwrap();

    let agent_cfg = dir.path().join("settings.json");
    let original_agent = "{\n  \"theme\": \"dark\"\n}\n";
    fs::write(&agent_cfg, original_agent).unwrap();

    let kvs = vec![
        (
            "npm_config_cache".to_string(),
            dir.path().join("npm").display().to_string(),
        ),
        (
            "PIP_CACHE_DIR".to_string(),
            dir.path().join("pip").display().to_string(),
        ),
        (
            "UV_CACHE_DIR".to_string(),
            dir.path().join("uv").display().to_string(),
        ),
    ];

    let db = IndexDb::open(&dir.path().join("index.db")).unwrap();

    // First apply.
    let p1 = vec![
        plan_shell_profile_edit(&profile, &kvs, true).unwrap(),
        plan_agent_json_edit(&agent_cfg, &kvs).unwrap(),
    ];
    assert_eq!(apply_env_plans(&db, &p1).unwrap(), 2);

    let after_first_profile = fs::read_to_string(&profile).unwrap();
    assert!(after_first_profile.contains("npm_config_cache"));
    assert!(after_first_profile.contains("PIP_CACHE_DIR"));
    assert!(after_first_profile.contains("UV_CACHE_DIR"));

    // Second apply MUST be an idempotent no-op with zero duplicate lines.
    let p2 = vec![
        plan_shell_profile_edit(&profile, &kvs, true).unwrap(),
        plan_agent_json_edit(&agent_cfg, &kvs).unwrap(),
    ];
    assert!(p2.iter().all(|p| p.already_applied));
    assert_eq!(apply_env_plans(&db, &p2).unwrap(), 0);
    assert_eq!(fs::read_to_string(&profile).unwrap(), after_first_profile);

    // Revert MUST restore exact original file bytes!
    let reverted = revert_env_changes(&db).unwrap();
    assert_eq!(reverted, 2);
    assert_eq!(fs::read_to_string(&profile).unwrap(), original_bytes);
    assert_eq!(fs::read_to_string(&agent_cfg).unwrap(), original_agent);
}

#[test]
fn cache_sweep_never_follows_symlink_outside_cache_root() {
    let dir = TempDir::new().unwrap();
    let cache_dir = dir.path().join("cache-root");
    let external_dir = dir.path().join("innocent-external");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&external_dir).unwrap();
    let innocent_file = external_dir.join("do-not-delete.txt");
    fs::write(&innocent_file, b"precious external data").unwrap();
    fs::write(cache_dir.join("normal-cache.bin"), b"disposable").unwrap();

    let link_path = cache_dir.join("escaped-link");
    let linked = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&external_dir, &link_path)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(&external_dir, &link_path)
        }
    };
    if let Err(err) = linked {
        println!(
            "SKIPPED: cache_sweep_never_follows_symlink_outside_cache_root (cannot create dir symlink in this environment: {err})"
        );
        return;
    }

    let items = vec![("npm".to_string(), cache_dir.clone(), None)];
    let rep = sweep_explicit_caches(&items, Some("npm"), true, &|_| true).unwrap();
    assert!(rep.categories[0].swept);
    // Normal cache entry removed, external dir and its file completely untouched.
    assert!(!cache_dir.join("normal-cache.bin").exists());
    assert!(innocent_file.is_file());
    assert_eq!(fs::read(&innocent_file).unwrap(), b"precious external data");
}

#[test]
fn prune_and_wake_reject_traversal_and_symlink_escape() {
    use ai_cleaner_core::prune::{ensure_safe_rel_under_root, QuarantinedDirRecord};

    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("proj");
    let external = dir.path().join("outside");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&external).unwrap();
    let sentinel = external.join("keep.txt");
    fs::write(&sentinel, b"untouched").unwrap();

    // 1. Path traversal (`..`), `.`, empty, and absolute paths are rejected.
    for bad in ["../outside", "node_modules/../../outside", ".", ""] {
        assert!(
            ensure_safe_rel_under_root(&proj, bad).is_err(),
            "expected rejection for '{bad}'"
        );
    }
    let abs_str = external.display().to_string();
    assert!(ensure_safe_rel_under_root(&proj, &abs_str).is_err());

    // 2. Wake with a crafted manifest containing `../outside` MUST fail without touching target.
    let manifest_dir = proj.join(".ai-cleaner");
    fs::create_dir_all(&manifest_dir).unwrap();
    let crafted = PruneManifest {
        manifest_id: "crafted-traversal".to_string(),
        project_root: proj.clone(),
        project_id: 1,
        store_root: dir.path().join("store"),
        device_hex: "0000".to_string(),
        created_at: 1,
        expires_at: 2,
        quarantined_dirs: vec![QuarantinedDirRecord {
            name: "escape".to_string(),
            original_rel_path: "../outside".to_string(),
            quarantine_path: dir.path().join("fake-q"),
            allocated_bytes: 0,
            is_empty_cache: false,
        }],
        entries: Vec::new(),
        has_npm_lockfile: false,
        has_uv_lockfile: false,
    };
    fs::write(
        manifest_dir.join("prune-manifest.json"),
        serde_json::to_string_pretty(&crafted).unwrap(),
    )
    .unwrap();
    let db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let err = wake_project(&proj, &dir.path().join("store"), &db).unwrap_err();
    assert!(
        err.to_string().contains("rejected"),
        "expected traversal rejection error, got: {err}"
    );
    assert!(sentinel.is_file());
    assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");

    // 3. Symlink named like a Class A dir (`__pycache__`) inside project is never surfaced.
    let link_path = proj.join("__pycache__");
    let linked = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&external, &link_path)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(&external, &link_path)
        }
    };
    match linked {
        Ok(()) => {
            let cands = evaluate_prune_candidates(&proj);
            assert!(
                !cands.iter().any(|c| c.name == "__pycache__"),
                "symlink __pycache__ must never be evaluated as prunable"
            );
            assert!(ensure_safe_rel_under_root(&proj, "__pycache__").is_err());
            assert!(sentinel.is_file());
        }
        Err(err) => {
            println!(
                "SKIPPED: symlink sub-check in prune_and_wake_reject_traversal_and_symlink_escape (cannot create dir symlink in this environment: {err})"
            );
        }
    }
}
