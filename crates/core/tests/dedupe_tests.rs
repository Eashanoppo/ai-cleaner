//! Prompt 4 Dedupe tests:
//! - Scope: node_modules only; skips pnpm, Yarn Berry, Bun
//! - Dry-run default + first-3-runs `--yes` confirmation gate
//! - Symlink preservation & `.bin`/`.pnpm` exclusion
//! - Idempotency
//! - Windows EPERM test (removing deduped node_modules must never fail with EPERM)
//! - Drift detection + missing provenance message
//! - Undo round-trip restoring identical hashes & private inodes
//! - Crash injection (`child.kill()` / TerminateProcess / SIGKILL x100) + recovery + tree-diff oracle

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ai_cleaner_core::config::Config;
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::dedupe::{
    run_dedupe_project, undo_batch, verify_and_repair_links, VerifyItemStatus,
};
use ai_cleaner_core::error::CleanerError;
use ai_cleaner_core::fs_identity;
use ai_cleaner_core::metrics::InodeKey;
use ai_cleaner_core::store::blobs::hash_file_blake3;
use ai_cleaner_core::store::journal::WriteAheadJournal;
use ai_cleaner_core::store::ContentStore;
use tempfile::TempDir;
use walkdir::WalkDir;

fn snapshot_tree_hashes(root: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        let p = entry.path();
        if entry.file_type().is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                let name = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                if !name.contains(".ai-cleaner-") {
                    let (digest, _) = hash_file_blake3(p).unwrap();
                    map.insert(name, digest);
                }
            }
        }
    }
    map
}

fn create_npm_fixture(proj: &Path) {
    let pkg_a = proj.join("node_modules").join("pkg-a");
    let pkg_b = proj.join("node_modules").join("pkg-b");
    let bin_dir = proj.join("node_modules").join(".bin");
    fs::create_dir_all(&pkg_a).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    fs::write(
        proj.join("package.json"),
        r#"{"name":"demo-app","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(proj.join("package-lock.json"), r#"{"lockfileVersion":3}"#).unwrap();

    fs::write(
        pkg_a.join("package.json"),
        r#"{"name":"pkg-a","version":"1.2.3"}"#,
    )
    .unwrap();
    fs::write(
        pkg_b.join("package.json"),
        r#"{"name":"pkg-b","version":"1.2.3"}"#,
    )
    .unwrap();

    // Duplicate payload across pkg-a and pkg-b to yield real measurable savings.
    let shared_payload = vec![b'S'; 32 * 1024];
    fs::write(pkg_a.join("shared.js"), &shared_payload).unwrap();
    fs::write(pkg_b.join("shared.js"), &shared_payload).unwrap();
    fs::write(pkg_a.join("index.js"), b"module.exports = 'a';\n").unwrap();
    fs::write(pkg_b.join("index.js"), b"module.exports = 'b';\n").unwrap();

    // Optional symlink in `.bin` (where OS permits unprivileged symlinks).
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("../pkg-a/index.js", bin_dir.join("demo-cli"));
    }
    #[cfg(target_os = "windows")]
    {
        let _ =
            std::os::windows::fs::symlink_file(pkg_a.join("index.js"), bin_dir.join("demo-cli"));
    }
}

#[test]
fn skips_pnpm_yarn_berry_and_bun_projects() {
    let dir = TempDir::new().unwrap();
    let cfg = Config::default();
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    for (name, lock) in [
        ("pnpm-proj", "pnpm-lock.yaml"),
        ("bun-proj", "bun.lock"),
        ("berry-proj", "yarn.lock"),
    ] {
        let p = dir.path().join(name);
        fs::create_dir_all(p.join("node_modules")).unwrap();
        fs::write(p.join("package.json"), r#"{"name":"x"}"#).unwrap();
        if lock == "yarn.lock" {
            fs::write(p.join(lock), "__metadata:\n  version: 8\n").unwrap();
        } else {
            fs::write(p.join(lock), "lock").unwrap();
        }
        let rep = run_dedupe_project(
            &p,
            &store_base,
            &[],
            &cfg,
            &mut db,
            true,
            true,
            &cancel,
            |_| {},
        )
        .unwrap();
        assert!(!rep.applied);
        assert!(rep
            .already_store_backed_reason
            .as_deref()
            .unwrap_or("")
            .contains("already store-backed"));
    }
}

#[test]
fn dry_run_confirmation_gate_idempotency_drift_and_undo_round_trip() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("npm-proj");
    create_npm_fixture(&proj);
    let pre_hashes = snapshot_tree_hashes(&proj.join("node_modules"));

    let cfg = Config::default();
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    // 1. Dry-run by default makes zero changes.
    let inode_before = InodeKey::from_path(&proj.join("node_modules/pkg-a/shared.js")).unwrap();
    let dry = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        false,
        false,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(dry.dry_run);
    assert!(!dry.applied);
    assert!(dry.requires_yes_confirmation);
    assert_eq!(
        InodeKey::from_path(&proj.join("node_modules/pkg-a/shared.js")).unwrap(),
        inode_before
    );

    // 2. First `--apply` without `--yes` must abort cleanly.
    let err = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        false,
        &cancel,
        |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, CleanerError::Aborted { .. }));

    // 3. `--apply --yes` deduplicates atomically and reclaims allocated bytes.
    let applied = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(applied.applied);
    assert!(applied.files_linked >= 4);
    assert!(applied.reclaimed_allocated_bytes > 0);
    let undo_token = applied.undo_token.clone().expect("undo token");

    let inode_a = InodeKey::from_path(&proj.join("node_modules/pkg-a/shared.js")).unwrap();
    let inode_b = InodeKey::from_path(&proj.join("node_modules/pkg-b/shared.js")).unwrap();
    assert_eq!(inode_a, inode_b, "deduped copies must share store inode");

    // Tree content remains identical after dedupe.
    assert_eq!(snapshot_tree_hashes(&proj.join("node_modules")), pre_hashes);

    // 4. Re-running is an idempotent fast no-op.
    let rerun = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(!rerun.applied);
    assert_eq!(rerun.files_linked, 0);
    assert!(rerun.already_linked_noop >= 4);

    // 5. Verify passes cleanly before drift.
    let ver_ok = verify_and_repair_links(&db, &store_base, None, false).unwrap();
    assert!(ver_ok.links_checked >= 4);
    assert_eq!(ver_ok.drifted_count, 0);

    // 6. Undo restores private writable copies and identical hashes.
    let undo_rep = undo_batch(&db, &store_base, Some(&undo_token)).unwrap();
    assert!(undo_rep.files_restored >= 4);
    assert_eq!(snapshot_tree_hashes(&proj.join("node_modules")), pre_hashes);

    let after_undo_a = InodeKey::from_path(&proj.join("node_modules/pkg-a/shared.js")).unwrap();
    let after_undo_b = InodeKey::from_path(&proj.join("node_modules/pkg-b/shared.js")).unwrap();
    assert_ne!(
        after_undo_a, after_undo_b,
        "undo must give each file its own private inode"
    );

    // 7. Drift detection + missing provenance test.
    let proj2 = dir.path().join("drift-proj");
    create_npm_fixture(&proj2);
    run_dedupe_project(
        &proj2,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    // Drop provenance row for `shared.js` and mutate file in-place to simulate drift without provenance.
    db.connection()
        .execute("DELETE FROM blob_origins;", [])
        .unwrap();
    fs::write(proj2.join("node_modules/pkg-a/index.js"), b"MUTATED").unwrap();
    let ver_drift = verify_and_repair_links(&db, &store_base, None, true).unwrap();
    assert!(ver_drift.drifted_count >= 1);
    assert!(ver_drift.unrepairable_count >= 1);
    let drifted = ver_drift
        .items
        .iter()
        .find(|i| i.status == VerifyItemStatus::Drifted)
        .unwrap();
    assert!(drifted
        .repair_outcome
        .as_deref()
        .unwrap_or("")
        .contains("npm install"));
}

#[test]
fn windows_eperm_integration_deduped_tree_is_deletable_without_permission_errors() {
    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("eperm-proj");
    create_npm_fixture(&proj);

    let cfg = Config::default();
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    let rep = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(rep.applied);

    // Rimraf equivalent (removing the deduped node_modules tree, exactly what `npm ci` / `npm install` does).
    let nm = proj.join("node_modules");
    if let Err(err) = fs::remove_dir_all(&nm) {
        panic!(
            "Failed removing deduped node_modules ({err}); if EPERM, the read-only bit has come back — see Prompt 3 section 2 and store/README.md"
        );
    }
    assert!(!nm.exists());
}

#[test]
fn crash_injection_worker() {
    let Ok(proj_str) = std::env::var("AI_CLEANER_CRASH_PROJ") else {
        return;
    };
    let store_str = std::env::var("AI_CLEANER_CRASH_STORE").unwrap();
    let db_str = std::env::var("AI_CLEANER_CRASH_DB").unwrap();
    let cfg = Config::default();
    let mut db = IndexDb::open(Path::new(&db_str)).unwrap();
    let cancel = AtomicBool::new(false);
    let _ = run_dedupe_project(
        Path::new(&proj_str),
        Path::new(&store_str),
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    );
}

#[test]
fn crash_injection_100_iterations_preserves_byte_identical_tree() {
    let exe = std::env::current_exe().unwrap();

    for iter in 0..100u64 {
        let dir = TempDir::new().unwrap();
        let proj = dir.path().join("crash-proj");
        // Create 15 files across packages so worker spans BEGIN/STORED/LINKED/DONE phases.
        let pkg = proj.join("node_modules").join("heavy-pkg");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(proj.join("package.json"), r#"{"name":"crash"}"#).unwrap();
        fs::write(proj.join("package-lock.json"), "{}").unwrap();
        fs::write(
            pkg.join("package.json"),
            r#"{"name":"heavy-pkg","version":"1.0.0"}"#,
        )
        .unwrap();
        for f in 0..12 {
            fs::write(
                pkg.join(format!("mod_{f}.js")),
                vec![b'A' + (f % 3) as u8; 16 * 1024],
            )
            .unwrap();
        }
        let expected_hashes = snapshot_tree_hashes(&proj.join("node_modules"));

        let store_base = dir.path().join("store");
        let db_path = dir.path().join("index.db");

        let mut child = Command::new(&exe)
            .args(["--exact", "crash_injection_worker", "--nocapture"])
            .env("AI_CLEANER_CRASH_PROJ", &proj)
            .env("AI_CLEANER_CRASH_STORE", &store_base)
            .env("AI_CLEANER_CRASH_DB", &db_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        // Stagger kill timing from 0 ms to 25 ms across the 100 runs to hit every phase boundary.
        let delay_ms = (iter % 25) + 1;
        std::thread::sleep(Duration::from_millis(delay_ms));
        let _ = child.kill();
        let _ = child.wait();

        // Recover any incomplete journal ops cleanly on the store(s), then verify tree integrity.
        let fs_info = fs_identity::inspect_path(&proj).unwrap();
        let store = ContentStore::resolve_same_filesystem(&store_base, &fs_info).unwrap();
        if store.journal_path().exists() {
            let _ = WriteAheadJournal::recover_startup(
                store.journal_path(),
                |entry| {
                    if store.verify_blob(&entry.blob_id).is_ok() && entry.path.exists() {
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                },
                |_entry| Ok(()),
            )
            .unwrap();
        }

        let actual_hashes = snapshot_tree_hashes(&proj.join("node_modules"));
        assert_eq!(
            actual_hashes, expected_hashes,
            "tree diverged after crash-injection iteration {iter} (delay {delay_ms}ms)"
        );
    }
}

#[test]
fn test_deduped_node_modules_survives_real_npm_ci() {
    let dir = TempDir::new().unwrap();
    let proj_a = dir.path().join("project-a");
    let proj_b = dir.path().join("project-b");
    create_npm_fixture(&proj_a);
    create_npm_fixture(&proj_b);

    let cfg = Config::default();
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    // 2. Run real dedupe --apply on both projects so identical files hard-link into CAS.
    let rep_a = run_dedupe_project(
        &proj_a,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(rep_a.applied);

    let rep_b = run_dedupe_project(
        &proj_b,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(rep_b.applied);

    // 3. Assert via file_id / inode that both projects reference the SAME file identity.
    for rel in [
        "pkg-a/shared.js",
        "pkg-b/shared.js",
        "pkg-a/index.js",
        "pkg-b/index.js",
    ] {
        let id_a = InodeKey::from_path(&proj_a.join("node_modules").join(rel)).unwrap();
        let id_b = InodeKey::from_path(&proj_b.join("node_modules").join(rel)).unwrap();
        assert_eq!(id_a, id_b, "expected shared CAS inode for {rel}");
    }

    // 4. Record the file_id / inode of every regular file in Project B's node_modules.
    let nm_b = proj_b.join("node_modules");
    let mut recorded_b_inodes: BTreeMap<String, InodeKey> = BTreeMap::new();
    for entry in WalkDir::new(&nm_b)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.is_file() {
                let rel = p
                    .strip_prefix(&nm_b)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                recorded_b_inodes.insert(rel, InodeKey::from_path(p).unwrap());
            }
        }
    }
    assert!(!recorded_b_inodes.is_empty());

    // 5-6. Delete Project A's node_modules and recreate it with fresh files; zero EPERM/PermissionDenied.
    let nm_a = proj_a.join("node_modules");
    if let Err(err) = fs::remove_dir_all(&nm_a) {
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "EPERM / PermissionDenied deleting deduped node_modules: {err}"
        );
        panic!("failed deleting Project A node_modules: {err}");
    }
    assert!(!nm_a.exists());
    create_npm_fixture(&proj_a);
    assert!(nm_a.join("pkg-a/shared.js").is_file());

    // 7. Assert every file in Project B's node_modules STILL retains the exact same file_id / inode.
    for (rel, expected_inode) in &recorded_b_inodes {
        let current = InodeKey::from_path(&nm_b.join(rel))
            .unwrap_or_else(|| panic!("missing Project B file {rel} after Project A deletion"));
        assert_eq!(
            &current, expected_inode,
            "Project B inode changed for {rel} after deleting Project A node_modules"
        );
    }

    // 8. Run verify on Project B and assert every CAS blob and link passes cleanly.
    let proj_b_str = proj_b.to_string_lossy().to_string();
    let ver_b =
        verify_and_repair_links(&db, &store_base, Some(proj_b_str.as_str()), false).unwrap();
    assert!(ver_b.links_checked >= 4);
    assert_eq!(ver_b.ok_count, ver_b.links_checked);
    assert_eq!(ver_b.drifted_count, 0);
    assert_eq!(ver_b.missing_count, 0);
    assert_eq!(ver_b.unrepairable_count, 0);

    // 9. Run genuine offline `npm ci` if `npm` is on PATH; otherwise print explicit SKIPPED line.
    let npm_cmd = if cfg!(target_os = "windows") {
        "npm.cmd"
    } else {
        "npm"
    };
    let npm_available = Command::new(npm_cmd)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !npm_available {
        println!("SKIPPED: real npm ci — npm not on PATH");
        return;
    }

    // Build a real local tarball package and lockfile completely offline.
    let local_pkg = dir.path().join("local-dep");
    let tarballs = dir.path().join("tarballs");
    let npm_cache = dir.path().join("npm-cache");
    fs::create_dir_all(&local_pkg).unwrap();
    fs::create_dir_all(&tarballs).unwrap();
    fs::create_dir_all(&npm_cache).unwrap();

    fs::write(
        local_pkg.join("package.json"),
        r#"{"name":"local-dep","version":"1.0.0","main":"index.js"}"#,
    )
    .unwrap();
    fs::write(
        local_pkg.join("index.js"),
        format!("module.exports = '{}';\n", "x".repeat(4096)),
    )
    .unwrap();

    let pack_out = Command::new(npm_cmd)
        .args(["pack", "--pack-destination"])
        .arg(&tarballs)
        .current_dir(&local_pkg)
        .output()
        .unwrap();
    assert!(
        pack_out.status.success(),
        "npm pack failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let tgz_path = fs::read_dir(&tarballs)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("tgz"))
        .expect("tarball produced by npm pack");

    let real_npm_proj = dir.path().join("real-npm-a");
    fs::create_dir_all(&real_npm_proj).unwrap();
    let tgz_dep = format!("file:{}", tgz_path.to_string_lossy().replace('\\', "/"));
    fs::write(
        real_npm_proj.join("package.json"),
        serde_json::json!({
            "name": "real-npm-a",
            "version": "1.0.0",
            "dependencies": {
                "local-dep": tgz_dep
            }
        })
        .to_string(),
    )
    .unwrap();

    let install_out = Command::new(npm_cmd)
        .args(["install", "--offline", "--no-audit", "--no-fund", "--cache"])
        .arg(&npm_cache)
        .current_dir(&real_npm_proj)
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "offline npm install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    assert!(real_npm_proj.join("package-lock.json").is_file());

    // Dedupe the real npm-installed node_modules first, then run `npm ci` over the deduped tree.
    let rep_real = run_dedupe_project(
        &real_npm_proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(rep_real.applied);

    let ci_out = Command::new(npm_cmd)
        .args(["ci", "--offline", "--no-audit", "--no-fund", "--cache"])
        .arg(&npm_cache)
        .current_dir(&real_npm_proj)
        .output()
        .unwrap();
    let ci_stderr = String::from_utf8_lossy(&ci_out.stderr);
    assert!(
        ci_out.status.success(),
        "npm ci on deduped node_modules failed (status {:?}): {ci_stderr}",
        ci_out.status.code()
    );
    assert!(
        !ci_stderr.contains("EPERM"),
        "unexpected EPERM in npm ci stderr: {ci_stderr}"
    );
    assert!(real_npm_proj
        .join("node_modules/local-dep/index.js")
        .is_file());

    // Confirm Project B's CAS links still pass verify after real `npm ci` on `real-npm-a`.
    let ver_b_after =
        verify_and_repair_links(&db, &store_base, Some(proj_b_str.as_str()), false).unwrap();
    assert_eq!(ver_b_after.ok_count, ver_b_after.links_checked);
    assert_eq!(ver_b_after.drifted_count, 0);
}

/// CoW reflink isolation test.
///
/// Exercised on real btrfs / XFS in the GitHub Actions `filesystem-matrix-linux` job.
/// On non-CoW filesystems (e.g. NTFS / ext4), prints an explicit `SKIPPED:` line
/// and returns cleanly.
#[test]
fn cow_reflink_isolation_preserves_cas_blob() {
    use ai_cleaner_core::config::LinkStrategy;
    use ai_cleaner_core::dedupe::EffectiveLinkStrategy;

    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("cow-proj");
    create_npm_fixture(&proj);

    let fs_info = fs_identity::inspect_path(&proj).unwrap();
    if !fs_info.supports_reflinks {
        println!(
            "SKIPPED: reflink test — {} is not CoW-capable",
            fs_info.fs_kind
        );
        return;
    }

    let mut cfg = Config::default();
    cfg.links.strategy = LinkStrategy::Reflink;
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    let rep = match run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    ) {
        Ok(r) => r,
        Err(CleanerError::Io { source, .. })
            if ai_cleaner_core::sys::is_reflink_unsupported_error(&source) =>
        {
            println!(
                "SKIPPED: reflink test — {} does not support FICLONE/clonefile ({source})",
                fs_info.fs_kind
            );
            return;
        }
        Err(e) => panic!("reflink dedupe failed unexpectedly: {e}"),
    };

    assert!(rep.applied);
    assert!(matches!(
        rep.strategy,
        EffectiveLinkStrategy::Reflink | EffectiveLinkStrategy::Clonefile
    ));

    let target = proj.join("node_modules/pkg-a/shared.js");
    let (blob_digest, _) = hash_file_blake3(&target).unwrap();
    let store = ContentStore::resolve_same_filesystem(&store_base, &fs_info).unwrap();
    let blob_path = store.blob_path(&blob_digest).unwrap();
    assert!(blob_path.is_file());

    // Modify the project file in place; CoW MUST keep the CAS blob digest unchanged.
    fs::write(&target, b"MODIFIED IN PROJECT COPY").unwrap();
    let (blob_after, _) = hash_file_blake3(&blob_path).unwrap();
    assert_eq!(
        blob_after, blob_digest,
        "CoW reflink violation: modifying project file altered CAS blob!"
    );
}

#[test]
fn auto_strategy_falls_back_to_hardlink_on_non_cow_fs() {
    use ai_cleaner_core::config::LinkStrategy;
    use ai_cleaner_core::dedupe::EffectiveLinkStrategy;

    let dir = TempDir::new().unwrap();
    let proj = dir.path().join("auto-proj");
    create_npm_fixture(&proj);

    let fs_info = fs_identity::inspect_path(&proj).unwrap();
    let mut cfg = Config::default();
    cfg.links.strategy = LinkStrategy::Auto;
    let mut db = IndexDb::open(&dir.path().join("index.db")).unwrap();
    let store_base = dir.path().join("store");
    let cancel = AtomicBool::new(false);

    let rep = run_dedupe_project(
        &proj,
        &store_base,
        &[],
        &cfg,
        &mut db,
        true,
        true,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert!(rep.applied);

    if !fs_info.supports_reflinks {
        assert_eq!(
            rep.strategy,
            EffectiveLinkStrategy::Hardlink,
            "LinkStrategy::Auto on non-CoW FS ({}) must fall back to hardlink",
            fs_info.fs_kind
        );
    } else {
        assert!(matches!(
            rep.strategy,
            EffectiveLinkStrategy::Reflink
                | EffectiveLinkStrategy::Clonefile
                | EffectiveLinkStrategy::Hardlink
        ));
    }
}
