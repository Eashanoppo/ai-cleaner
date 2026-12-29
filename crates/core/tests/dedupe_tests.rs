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
