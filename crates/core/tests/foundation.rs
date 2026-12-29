//! Integration tests for AI-Cleaner foundation (Task 8).
//!
//! Uses disposable `tempfile` directories exclusively — production code has
//! zero knowledge of tests or fixtures (Reality Mandate R5).

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ai_cleaner_core::config::{AppPaths, Config, IoPriority, LinkStrategy};
use ai_cleaner_core::db::{IndexDb, ALL_TABLES, LATEST_SCHEMA_VERSION};
use ai_cleaner_core::error::{CleanerError, PreconditionReason};
use ai_cleaner_core::fs_identity::{self, classify_fs, FilesystemInfo, LinkProbeOutcome};
use ai_cleaner_core::hasher::{
    hash_file_cached, scan_and_hash_tree, FileHashOutcome, HashCache, HashCacheKey, HashOptions,
};
use ai_cleaner_core::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use ai_cleaner_core::lock::{is_stale, LockMetadata, WriterLock, STALE_LOCK_HEARTBEAT_SECS};
use ai_cleaner_core::planner::{validate_plan, PlannedOp, SimulationPlan};
use ai_cleaner_core::store::ContentStore;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Config tests
// ---------------------------------------------------------------------------

#[test]
fn config_fallback_on_missing_file() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does-not-exist.toml");

    let loaded = Config::load_from_path(&missing);
    assert!(loaded.used_defaults);
    assert!(loaded.warning.is_some());
    assert!(!loaded.config.prune.enable_auto);
    assert!(!loaded.config.telemetry.enabled);
    assert!(loaded.config.scan.pause_on_battery);
    assert_eq!(loaded.config.scan.io_priority, IoPriority::Low);
    assert_eq!(loaded.config.links.strategy, LinkStrategy::Auto);
    assert_eq!(loaded.config.store.root, "auto");
}

#[test]
fn config_fallback_on_malformed_file() {
    let dir = TempDir::new().unwrap();
    let bad = dir.path().join("config.toml");
    fs::write(&bad, "[store\nnot valid toml = = =").unwrap();

    let loaded = Config::load_from_path(&bad);
    assert!(loaded.used_defaults);
    assert!(loaded.warning.as_deref().unwrap().contains("malformed"));
    assert!(!loaded.config.prune.enable_auto);
    assert!(!loaded.config.telemetry.enabled);
}

#[test]
fn config_parses_valid_toml_and_resolves_os_paths() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.toml");
    fs::write(
        &cfg_path,
        r#"
[store]
root = "auto"
size_cap_gb = 40
gc_after_days = 15

[scan]
max_threads = 4
io_priority = "normal"
pause_on_battery = false
skip_paths = []
hash_max_mb = 32

[prune]
enable_auto = false
notify_after_days = 7
prune_after_days = 21

[prune.quiet_hours]
start = "23:00"
end = "07:00"

[links]
strategy = "hardlink"

[telemetry]
enabled = false
"#,
    )
    .unwrap();

    let loaded = Config::load_from_path(&cfg_path);
    assert!(!loaded.used_defaults);
    assert!(loaded.warning.is_none());
    assert_eq!(loaded.config.store.size_cap_gb, 40);
    assert_eq!(loaded.config.scan.max_threads, 4);
    assert_eq!(loaded.config.scan.io_priority, IoPriority::Normal);
    assert_eq!(loaded.config.scan.hash_max_mb, 32);
    assert_eq!(loaded.config.links.strategy, LinkStrategy::Hardlink);
    assert_eq!(loaded.config.prune.quiet_hours.start, "23:00");

    let paths = AppPaths::resolve().unwrap();
    assert!(paths.config_file.ends_with("config.toml"));
    assert!(paths.lock_file.ends_with("ai-cleaner.lock"));
    assert_eq!(
        loaded.config.resolve_store_root(&paths),
        paths.default_store_root
    );
}

// ---------------------------------------------------------------------------
// Database tests
// ---------------------------------------------------------------------------

#[test]
fn db_creation_wal_and_all_tables() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("index.db");

    let db = IndexDb::open(&db_path).unwrap();
    assert!(!db.recovered_from_corrupt());

    let mode = db.journal_mode().unwrap();
    assert_eq!(
        mode.to_ascii_lowercase(),
        "wal",
        "expected WAL journal_mode, got {mode}"
    );
    assert!(db.integrity_check().unwrap());
    assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

    let status = db.status().unwrap();
    for table in ALL_TABLES {
        assert!(
            status.table_counts.contains_key(*table),
            "missing table {table}"
        );
        assert_eq!(status.table_counts[*table], 0);
    }

    // Foreign keys must be enabled.
    let fk_enabled: i64 = db
        .connection()
        .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fk_enabled, 1);
}

#[test]
fn db_migration_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("index.db");

    let mut db = IndexDb::open(&db_path).unwrap();
    let v1 = db.schema_version().unwrap();
    db.migrate().unwrap();
    db.migrate().unwrap();
    let v2 = db.schema_version().unwrap();
    assert_eq!(v1, LATEST_SCHEMA_VERSION);
    assert_eq!(v2, LATEST_SCHEMA_VERSION);

    // Re-opening preserves schema version cleanly.
    drop(db);
    let reopened = IndexDb::open(&db_path).unwrap();
    assert!(!reopened.recovered_from_corrupt());
    assert_eq!(reopened.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
}

#[test]
fn db_corrupted_file_is_renamed_to_corrupt_and_rebuilt() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("index.db");

    // Seed with garbage bytes so SQLite fails integrity_check / NotADatabase.
    fs::write(
        &db_path,
        b"this is definitely not a valid sqlite database file!",
    )
    .unwrap();

    let db = IndexDb::open(&db_path).unwrap();
    assert!(db.recovered_from_corrupt());
    assert!(db.integrity_check().unwrap());
    assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    assert_eq!(db.schema_version().unwrap(), LATEST_SCHEMA_VERSION);

    let corrupt_path = dir.path().join("index.db.corrupt");
    assert!(
        corrupt_path.exists(),
        "expected corrupt DB to be renamed to {}",
        corrupt_path.display()
    );
}

// ---------------------------------------------------------------------------
// Two-process lock contention + stale-lock rule
// ---------------------------------------------------------------------------

#[test]
fn lock_helper_child_process() {
    // Only executes lock-holding behavior when spawned by `lock_two_process_contention`.
    let Ok(lock_path) = std::env::var("AI_CLEANER_TEST_LOCK_PATH") else {
        return;
    };
    let _guard = WriterLock::acquire(Path::new(&lock_path)).expect("child should acquire lock");
    let mut stdout = std::io::stdout();
    writeln!(stdout, "LOCKED").unwrap();
    stdout.flush().unwrap();

    // Wait until parent signals release via stdin EOF or newline.
    let mut stdin_line = String::new();
    let _ = BufReader::new(std::io::stdin()).read_line(&mut stdin_line);
}

#[test]
fn lock_two_process_contention() {
    let dir = TempDir::new().unwrap();
    let lock_path = dir.path().join("ai-cleaner.lock");
    let exe = std::env::current_exe().unwrap();

    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("lock_helper_child_process")
        .arg("--nocapture")
        .env("AI_CLEANER_TEST_LOCK_PATH", &lock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn lock-holder child process");

    let child_stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(child_stdout);
    let mut line = String::new();
    let mut locked_seen = false;
    while reader.read_line(&mut line).unwrap() > 0 {
        if line.trim() == "LOCKED" {
            locked_seen = true;
            break;
        }
        line.clear();
    }
    assert!(locked_seen, "child process never reported LOCKED");

    // Parent must fail with LockHeld while child owns the OS flock.
    let err = WriterLock::acquire(&lock_path)
        .err()
        .expect("parent must not acquire lock while child holds it");
    match err {
        CleanerError::LockHeld { holder } => {
            assert!(!holder.is_empty());
        }
        other => panic!("expected LockHeld, got {other:?}"),
    }

    // Release child and wait for clean exit.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "RELEASE");
        let _ = stdin.flush();
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "child exited unsuccessfully: {status}");

    // Give the OS a brief moment if needed, then verify parent can now acquire.
    let mut acquired = None;
    for _ in 0..10 {
        match WriterLock::acquire(&lock_path) {
            Ok(guard) => {
                acquired = Some(guard);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    assert!(
        acquired.is_some(),
        "parent should acquire lock after child released it"
    );
}

#[test]
fn stale_lock_rule_requires_absent_pid_and_60s_silence() {
    let meta = LockMetadata {
        pid: 999_999,
        start_time: 1_000,
        hostname: "test-host".to_string(),
        heartbeat_at: 2_000,
    };

    // Alive PID is never stale regardless of heartbeat age.
    assert!(!is_stale(
        &meta,
        2_000 + STALE_LOCK_HEARTBEAT_SECS + 100,
        true
    ));
    // Absent PID with < 60s silence is NOT stale yet.
    assert!(!is_stale(
        &meta,
        2_000 + STALE_LOCK_HEARTBEAT_SECS - 1,
        false
    ));
    // Absent PID with >= 60s silence IS stale.
    assert!(is_stale(&meta, 2_000 + STALE_LOCK_HEARTBEAT_SECS, false));
}

// ---------------------------------------------------------------------------
// Hasher tests
// ---------------------------------------------------------------------------

#[test]
fn hasher_cache_hit_miss_and_inode_swap_invalidation() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("bundle.js");
    fs::write(&file_path, b"export const answer = 42;\n").unwrap();

    let mut cache = HashCache::new();
    let opts = HashOptions {
        hash_max_mb: 64,
        thorough: false,
        io_priority: IoPriority::Normal,
    };
    let cancel = AtomicBool::new(false);

    // First call: cache miss.
    let first = hash_file_cached(&file_path, &mut cache, &opts, &cancel).unwrap();
    let digest_a = match first.outcome {
        FileHashOutcome::Hashed { digest, cache_hit } => {
            assert!(!cache_hit);
            digest
        }
        other => panic!("expected Hashed, got {other:?}"),
    };
    assert_eq!(cache.misses, 1);
    assert_eq!(cache.hits, 0);

    // Second call on unchanged file: cache hit.
    let second = hash_file_cached(&file_path, &mut cache, &opts, &cancel).unwrap();
    match second.outcome {
        FileHashOutcome::Hashed { digest, cache_hit } => {
            assert!(cache_hit);
            assert_eq!(digest, digest_a);
        }
        other => panic!("expected Hashed, got {other:?}"),
    }
    assert_eq!(cache.hits, 1);

    // Simulate an atomic link swap by writing a brand-new file and renaming over original.
    let replacement = dir.path().join("bundle.js.new");
    fs::write(&replacement, b"export const answer = 99;\n").unwrap();
    fs::rename(&replacement, &file_path).unwrap();

    let third = hash_file_cached(&file_path, &mut cache, &opts, &cancel).unwrap();
    match third.outcome {
        FileHashOutcome::Hashed { digest, cache_hit } => {
            assert!(!cache_hit, "inode/metadata swap must invalidate cache");
            assert_ne!(digest, digest_a);
        }
        other => panic!("expected Hashed, got {other:?}"),
    }
    assert_eq!(cache.misses, 2);

    // Verify DB hash_cache persistence round-trip too.
    let db_path = dir.path().join("hash.db");
    let db = IndexDb::open(&db_path).unwrap();
    let key = HashCacheKey::from_path(&file_path).unwrap();
    assert!(db.get_cached_hash(&key).unwrap().is_none());
    db.put_cached_hash(&key, &digest_a).unwrap();
    assert_eq!(
        db.get_cached_hash(&key).unwrap().as_deref(),
        Some(digest_a.as_str())
    );
}

#[test]
fn hasher_prefilter_and_size_limit_and_cancellation() {
    let dir = TempDir::new().unwrap();
    let proj_a = dir.path().join("a");
    let proj_b = dir.path().join("b");
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    // Two identical files sharing (size, basename) -> hashed & grouped as duplicate.
    let payload = vec![b'x'; 4096];
    fs::write(proj_a.join("index.js"), &payload).unwrap();
    fs::write(proj_b.join("index.js"), &payload).unwrap();
    // Unique file -> skipped by prefilter without hashing.
    fs::write(proj_a.join("unique.js"), b"only here").unwrap();

    let mut cache = HashCache::new();
    let cancel = AtomicBool::new(false);
    let summary = scan_and_hash_tree(
        dir.path(),
        &mut cache,
        &HashOptions {
            hash_max_mb: 64,
            thorough: false,
            io_priority: IoPriority::Normal,
        },
        &cancel,
    )
    .unwrap();

    assert_eq!(summary.files_seen, 3);
    assert_eq!(summary.candidates_prefiltered, 2);
    assert_eq!(summary.files_hashed, 2);
    assert_eq!(summary.skipped_unique, 1);
    assert_eq!(summary.duplicate_groups, 1);
    assert!(!summary.cancelled);

    // Size limit enforcement: 0 MiB skips non-empty candidate duplicates unless thorough.
    let skipped = scan_and_hash_tree(
        dir.path(),
        &mut cache,
        &HashOptions {
            hash_max_mb: 0,
            thorough: false,
            io_priority: IoPriority::Normal,
        },
        &cancel,
    )
    .unwrap();
    assert_eq!(skipped.skipped_too_large, 2);
    assert_eq!(skipped.files_hashed, 0);

    // Cooperative cancellation stops immediately.
    let cancelled_flag = AtomicBool::new(true);
    let aborted = scan_and_hash_tree(
        dir.path(),
        &mut cache,
        &HashOptions::default(),
        &cancelled_flag,
    )
    .unwrap();
    assert!(aborted.cancelled);
}

// ---------------------------------------------------------------------------
// Store, Journal, Planner, and Filesystem classification tests
// ---------------------------------------------------------------------------

#[test]
fn store_journal_and_planner_work_end_to_end() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("sample.js");
    fs::write(&src, b"console.log('real bytes');\n").unwrap();

    let store = ContentStore::for_filesystem(&dir.path().join("store"), "deadbeef");
    let (digest, bytes) = store.put_file(&src, None).unwrap();
    assert_eq!(bytes, 27);
    assert_eq!(store.verify_blob(&digest).unwrap(), 27);
    let blob_path = store.blob_path(&digest).unwrap();
    assert!(store.contains_path(&blob_path));
    // Blobs MUST remain ordinary writable files (Prompt 3 §2: no 0444 / read-only bit).
    assert!(!fs::metadata(&blob_path).unwrap().permissions().readonly());

    // Journal records Begin and detects incomplete ops until Done is appended.
    let mut journal = WriteAheadJournal::open(store.journal_path()).unwrap();
    journal
        .append(&JournalEntry::new(
            "op-1",
            src.clone(),
            &digest,
            JournalPhase::Begin,
        ))
        .unwrap();
    assert_eq!(
        WriteAheadJournal::find_incomplete(store.journal_path())
            .unwrap()
            .len(),
        1
    );
    journal
        .append(&JournalEntry::new(
            "op-1",
            src.clone(),
            &digest,
            JournalPhase::Done,
        ))
        .unwrap();
    assert!(WriteAheadJournal::find_incomplete(store.journal_path())
        .unwrap()
        .is_empty());

    // Live filesystem probe succeeds for our temp dir.
    let real_fs = fs_identity::inspect_path(dir.path()).unwrap();
    assert!(!real_fs.device_hex.is_empty());

    // Unsupported filesystem classification returns honest reasons.
    let (hl, _, reason) = classify_fs("exfat", Path::new("usb"), false);
    assert!(!hl);
    assert!(reason.is_some());

    // Planner rejects patch-package projects before touching disk.
    let fake_fs = FilesystemInfo {
        device_hex: "abc123".to_string(),
        mount_point: dir.path().to_path_buf(),
        fs_kind: "ntfs".to_string(),
        btrfs_subvol_id: None,
        supports_hardlinks: true,
        supports_reflinks: false,
        is_readonly: false,
        is_cloud_synced: false,
        link_probe: LinkProbeOutcome::Supported {
            same_inode_verified: true,
        },
        reason: None,
        total_bytes: 1_000_000,
        available_bytes: 500_000,
        checked_at: 1,
    };
    let plan = SimulationPlan {
        project_root: dir.path().to_path_buf(),
        device_hex: "abc123".to_string(),
        has_patches: true,
        has_lockfile: true,
        open_handle_pids: vec![],
        requires_lockfile: true,
        required_free_bytes: 100,
        ops: vec![PlannedOp {
            source_path: src.clone(),
            target_blob: digest,
            size_bytes: bytes,
            target_device_hex: "abc123".to_string(),
            current_link_count: 1,
        }],
    };
    let err = validate_plan(&plan, &fake_fs).unwrap_err();
    match err {
        CleanerError::PreconditionFailed {
            reason: PreconditionReason::HasPatches,
            ..
        } => {}
        other => panic!("expected HasPatches, got {other:?}"),
    }

    // Also make sure a clean file can be opened (no handle leaks).
    assert!(File::open(&src).is_ok());
}
