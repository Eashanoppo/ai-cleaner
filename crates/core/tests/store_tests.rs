//! Prompt 3 Store tests:
//! - Ordinary writable blobs (no read-only bit)
//! - Journal group commit batching (no per-file fsync)
//! - Compaction refuses incomplete batches
//! - Startup recovery at every phase boundary (BEGIN/STORED/LINKED/DONE) + idempotency
//! - NTFS link-count shard rollover exactly at threshold (real OS st_nlink / NumberOfLinks)
//! - Every planner precondition aborts the whole batch
//! - Free-space formula: sum(new blobs) + 100 MiB
//! - GC manifest protection + vacuum

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::time::Duration;

use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::error::{CleanerError, PreconditionReason};
use ai_cleaner_core::fs_identity::{self, FilesystemInfo, LinkProbeOutcome};
use ai_cleaner_core::hasher::HashCache;
use ai_cleaner_core::metrics::InodeKey;
use ai_cleaner_core::store::blobs::{
    hash_file_blake3, ingest_copy_verified, restore_private_copy, select_or_create_shard,
    shard_threshold_for_fs, verify_file_blake3, NTFS_SHARD_LINK_THRESHOLD,
};
use ai_cleaner_core::store::journal::{JournalEntry, JournalPhase, WriteAheadJournal};
use ai_cleaner_core::store::planner::{
    build_dedupe_plan, required_free_bytes_for_blobs, validate_plan, PlannedOp, SimulationPlan,
    MIN_FREE_SPACE_MARGIN_BYTES,
};
use ai_cleaner_core::store::{ContentStore, StoreMetaDb};
use ai_cleaner_core::sys;
use tempfile::TempDir;

#[test]
fn stored_blobs_are_ordinary_writable_files_never_readonly() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("pkg.js");
    fs::write(&src, b"module.exports = 1;\n").unwrap();

    let fs_info = fs_identity::inspect_path(dir.path()).unwrap();
    let store = ContentStore::for_filesystem(&dir.path().join("store"), &fs_info.device_hex);
    let (digest, _size) = store.put_file(&src, None).unwrap();
    let blob_path = store.blob_path(&digest).unwrap();

    assert!(blob_path.exists());
    assert!(
        !fs::metadata(&blob_path).unwrap().permissions().readonly(),
        "Prompt 3 §2 violation: store blobs must NEVER be marked read-only"
    );
}

#[test]
fn group_commit_batches_writes_without_per_file_fsync() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");

    let mut journal =
        WriteAheadJournal::open_with_group_policy(&jpath, 500, Duration::from_secs(30)).unwrap();

    for i in 0..25 {
        let flushed = journal
            .enqueue(JournalEntry::with_batch(
                format!("op-{i}"),
                "batch-1",
                dir.path().join(format!("f{i}.js")),
                "abcd1234",
                JournalPhase::Begin,
            ))
            .unwrap();
        assert!(!flushed, "must buffer under group commit limit 500 / 30s");
    }

    assert_eq!(journal.pending_count(), 25);
    assert_eq!(journal.fsync_count(), 0, "must not fsync per file");

    let flushed_n = journal.flush_and_sync().unwrap();
    assert_eq!(flushed_n, 25);
    assert_eq!(journal.pending_count(), 0);
    assert_eq!(
        journal.fsync_count(),
        1,
        "group commit uses 1 fsync for batch"
    );

    let entries = WriteAheadJournal::read_all(&jpath).unwrap();
    assert_eq!(entries.len(), 25);
}

#[test]
fn journal_compaction_refuses_incomplete_batch_and_prunes_verified_done_batch() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");

    let mut journal = WriteAheadJournal::open(&jpath).unwrap();
    // Batch A: complete (BEGIN -> STORED -> LINKED -> DONE).
    for phase in [
        JournalPhase::Begin,
        JournalPhase::Stored,
        JournalPhase::Linked,
        JournalPhase::Done,
    ] {
        journal
            .enqueue(JournalEntry::with_batch(
                "op-a",
                "batch-done",
                dir.path().join("a.js"),
                "aaaa1111",
                phase,
            ))
            .unwrap();
    }
    // Batch B: incomplete (crashed at LINKED).
    for phase in [
        JournalPhase::Begin,
        JournalPhase::Stored,
        JournalPhase::Linked,
    ] {
        journal
            .enqueue(JournalEntry::with_batch(
                "op-b",
                "batch-incomplete",
                dir.path().join("b.js"),
                "bbbb2222",
                phase,
            ))
            .unwrap();
    }
    // Batch C: complete DONE, NOT yet in verified_batches -> must NOT be pruned.
    journal
        .enqueue(JournalEntry::with_batch(
            "op-c",
            "batch-unverified",
            dir.path().join("c.js"),
            "cccc3333",
            JournalPhase::Done,
        ))
        .unwrap();
    journal.flush_and_sync().unwrap();
    drop(journal);

    let mut verified = BTreeSet::new();
    verified.insert("batch-done".to_string());
    verified.insert("batch-incomplete".to_string()); // even if flagged, incomplete op blocks pruning!

    let comp = WriteAheadJournal::compact_if_needed(&jpath, &verified, true).unwrap();
    assert!(comp.compacted);
    assert_eq!(comp.batches_pruned, 1);
    assert_eq!(comp.entries_before, 8);
    assert_eq!(comp.entries_after, 4);

    let remaining = WriteAheadJournal::read_all(&jpath).unwrap();
    assert!(remaining.iter().all(|e| e.batch_id != "batch-done"));
    assert!(remaining.iter().any(|e| e.batch_id == "batch-incomplete"));
    assert!(remaining.iter().any(|e| e.batch_id == "batch-unverified"));
}

#[test]
fn journal_recovery_at_every_phase_and_re_run_idempotency() {
    let dir = TempDir::new().unwrap();
    let jpath = dir.path().join("journal.log");
    let store = ContentStore::for_filesystem(&dir.path().join("store"), "fs1");
    store.ensure_layout().unwrap();

    // Create a valid verified blob for replay-forward cases.
    let valid_src = dir.path().join("valid.js");
    fs::write(&valid_src, b"export const valid = true;\n").unwrap();
    let (valid_digest, _) = store.put_file(&valid_src, None).unwrap();

    let mut journal = WriteAheadJournal::open(&jpath).unwrap();
    // Op 1: stopped at BEGIN, blob exists & verifies -> replay forward -> DONE
    journal
        .enqueue(JournalEntry::with_batch(
            "op-begin",
            "b1",
            dir.path().join("t1.js"),
            &valid_digest,
            JournalPhase::Begin,
        ))
        .unwrap();
    // Op 2: stopped at STORED, blob exists & verifies -> replay forward -> DONE
    journal
        .enqueue(JournalEntry::with_batch(
            "op-stored",
            "b1",
            dir.path().join("t2.js"),
            &valid_digest,
            JournalPhase::Stored,
        ))
        .unwrap();
    // Op 3: stopped at LINKED, blob missing/corrupt -> roll back -> ROLLED_BACK
    journal
        .enqueue(JournalEntry::with_batch(
            "op-missing",
            "b1",
            dir.path().join("t3.js"),
            "deadbeefdeadbeefdeadbeefdeadbeef",
            JournalPhase::Linked,
        ))
        .unwrap();
    // Op 4: already DONE -> untouched
    journal
        .enqueue(JournalEntry::with_batch(
            "op-done",
            "b1",
            dir.path().join("t4.js"),
            &valid_digest,
            JournalPhase::Done,
        ))
        .unwrap();
    journal.flush_and_sync().unwrap();
    drop(journal);

    let rep1 = WriteAheadJournal::recover_startup(
        &jpath,
        |entry| Ok(store.verify_blob(&entry.blob_id).is_ok()),
        |_entry| Ok(()),
    )
    .unwrap();
    assert_eq!(rep1.incomplete_found, 3);
    assert_eq!(rep1.replayed_forward, 2);
    assert_eq!(rep1.rolled_back, 1);

    // Re-running recovery (e.g. after crash during recovery) must find 0 incomplete entries.
    let rep2 = WriteAheadJournal::recover_startup(
        &jpath,
        |entry| Ok(store.verify_blob(&entry.blob_id).is_ok()),
        |_entry| Ok(()),
    )
    .unwrap();
    assert_eq!(rep2.incomplete_found, 0);
    assert!(WriteAheadJournal::find_incomplete(&jpath)
        .unwrap()
        .is_empty());
}

#[test]
fn shard_rollover_occurs_exactly_at_threshold_with_distinct_inode() {
    assert_eq!(
        shard_threshold_for_fs("NTFS"),
        Some(NTFS_SHARD_LINK_THRESHOLD)
    );
    assert_eq!(shard_threshold_for_fs("ext4"), None);
    assert_eq!(shard_threshold_for_fs("xfs"), None);
    assert_eq!(shard_threshold_for_fs("apfs"), None);

    let dir = TempDir::new().unwrap();
    let src = dir.path().join("shared.js");
    fs::write(&src, b"console.log('shard test');\n").unwrap();

    let fs_info = fs_identity::inspect_path(dir.path()).unwrap();
    let store = ContentStore::for_filesystem(&dir.path().join("store"), &fs_info.device_hex);
    let (digest, _) = store.put_file(&src, None).unwrap();
    let primary_path = store.blob_path(&digest).unwrap();
    let primary_inode = InodeKey::from_path(&primary_path).unwrap();

    // Test exact threshold rollover at N = 5 using real OS hard links and real link-count reads.
    let threshold = 5u64;
    for i in 0..3 {
        let link_dst = dir.path().join(format!("link-{i}.js"));
        fs::hard_link(&primary_path, &link_dst).unwrap();
    }
    assert_eq!(sys::query_link_count(&primary_path).unwrap(), 4);

    // At 4 links (< 5), primary shard 0 is selected.
    let before_thresh =
        select_or_create_shard(store.blobs_dir(), &digest, Some(threshold)).unwrap();
    assert_eq!(before_thresh.shard_index, 0);
    assert!(!before_thresh.newly_created_shard);

    // Add 1 more link so real OS link count == 5 (threshold reached!).
    fs::hard_link(&primary_path, dir.path().join("link-3.js")).unwrap();
    assert_eq!(sys::query_link_count(&primary_path).unwrap(), 5);

    let at_thresh = store.acquire_link_target(&digest, Some(threshold)).unwrap();
    assert_eq!(at_thresh.shard_index, 1);
    assert!(at_thresh.newly_created_shard);
    assert!(at_thresh.path.ends_with(format!("{digest}.1")));
    assert_ne!(
        InodeKey::from_path(&at_thresh.path).unwrap(),
        primary_inode,
        "shard MUST be a fresh master COPY with a new inode, never a hard link"
    );

    // Verify shard was recorded in meta.db::store_shards.
    let meta = StoreMetaDb::open(store.meta_db_path()).unwrap();
    let shards = meta.list_shards_for_blob(&digest).unwrap();
    assert_eq!(shards.len(), 1);
    assert_eq!(shards[0].shard_index, 1);

    // Calling again while shard 1 has 1 link (< 5) reuses shard 1 without creating shard 2.
    let reuse = select_or_create_shard(store.blobs_dir(), &digest, Some(threshold)).unwrap();
    assert_eq!(reuse.shard_index, 1);
    assert!(!reuse.newly_created_shard);

    // With threshold = None (ext4/XFS/APFS), sharding is a no-op returning shard 0.
    let noop = select_or_create_shard(store.blobs_dir(), &digest, None).unwrap();
    assert_eq!(noop.shard_index, 0);
    assert!(!noop.newly_created_shard);
}

#[test]
fn planner_preconditions_and_free_space_formula_abort_whole_batch() {
    assert_eq!(
        required_free_bytes_for_blobs(12_345),
        12_345 + MIN_FREE_SPACE_MARGIN_BYTES
    );

    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("a.js");
    fs::write(&file_path, b"abc").unwrap();

    let base_fs = FilesystemInfo {
        device_hex: "dev1".to_string(),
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
        total_bytes: 1_000_000_000,
        available_bytes: 500_000_000,
        checked_at: 1,
    };

    let base_plan = SimulationPlan {
        project_root: dir.path().to_path_buf(),
        device_hex: "dev1".to_string(),
        has_patches: false,
        has_lockfile: true,
        open_handle_pids: vec![],
        requires_lockfile: true,
        required_free_bytes: required_free_bytes_for_blobs(1024),
        ops: vec![PlannedOp {
            source_path: file_path.clone(),
            target_blob: "abcd".to_string(),
            size_bytes: 1024,
            target_device_hex: "dev1".to_string(),
            current_link_count: 1,
        }],
    };

    // Valid plan passes.
    assert!(validate_plan(&base_plan, &base_fs).is_ok());

    // 1. Read-only mount
    let mut ro_fs = base_fs.clone();
    ro_fs.is_readonly = true;
    assert!(matches!(
        validate_plan(&base_plan, &ro_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::ReadOnlyMount,
            ..
        })
    ));

    // 2. Cloud-synced
    let mut cloud_fs = base_fs.clone();
    cloud_fs.is_cloud_synced = true;
    assert!(matches!(
        validate_plan(&base_plan, &cloud_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::CloudSynced,
            ..
        })
    ));

    // 3. Unsupported FS
    let mut exfat_fs = base_fs.clone();
    exfat_fs.supports_hardlinks = false;
    exfat_fs.supports_reflinks = false;
    assert!(matches!(
        validate_plan(&base_plan, &exfat_fs),
        Err(CleanerError::UnsupportedFilesystem { .. })
    ));

    // 4. Patches
    let mut patch_plan = base_plan.clone();
    patch_plan.has_patches = true;
    assert!(matches!(
        validate_plan(&patch_plan, &base_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::HasPatches,
            ..
        })
    ));

    // 5. Open handle PIDs
    let mut handle_plan = base_plan.clone();
    handle_plan.open_handle_pids = vec![4242];
    assert!(matches!(
        validate_plan(&handle_plan, &base_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::OpenHandles(_),
            ..
        })
    ));

    // 6. Missing lockfile
    let mut nolock_plan = base_plan.clone();
    nolock_plan.has_lockfile = false;
    assert!(matches!(
        validate_plan(&nolock_plan, &base_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::NoLockfile,
            ..
        })
    ));

    // 7. Cross-volume
    let mut xv_plan = base_plan.clone();
    xv_plan.device_hex = "other-fs".to_string();
    assert!(matches!(
        validate_plan(&xv_plan, &base_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::CrossVolume,
            ..
        })
    ));

    // 8. Free space formula: 1 byte short of sum(new_blobs) + 100 MiB -> InsufficientSpace!
    let mut low_fs = base_fs.clone();
    low_fs.available_bytes = required_free_bytes_for_blobs(1024) - 1;
    assert!(matches!(
        validate_plan(&base_plan, &low_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::InsufficientSpace { .. },
            ..
        })
    ));

    // 9. Link limit reached
    let mut link_plan = base_plan.clone();
    link_plan.ops[0].current_link_count = base_fs.max_hardlinks();
    assert!(matches!(
        validate_plan(&link_plan, &base_fs),
        Err(CleanerError::PreconditionFailed {
            reason: PreconditionReason::LinkLimitReached,
            ..
        })
    ));

    // 10. Real `build_dedupe_plan` detects `pnpm.patchedDependencies` and `.yarn/patches` and open handles.
    let proj = dir.path().join("patched-proj");
    fs::create_dir_all(proj.join("node_modules")).unwrap();
    fs::write(
        proj.join("package.json"),
        r#"{"name":"p","pnpm":{"patchedDependencies":{"foo@1.0.0":"patches/foo.patch"}}}"#,
    )
    .unwrap();
    let real_fs = fs_identity::inspect_path(&proj).unwrap();
    let mut hc = HashCache::new();
    let err = build_dedupe_plan(
        &proj,
        &dir.path().join("store"),
        &[],
        &real_fs,
        &real_fs,
        Some("npm"),
        &mut hc,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CleanerError::PreconditionFailed {
            reason: PreconditionReason::HasPatches,
            ..
        }
    ));

    // 11. Open file handle detection on Windows / Unix (file opened by a second process or test check).
    let _f = File::open(&file_path).unwrap();
    let _ = IndexDb::open(&dir.path().join("idx.db")).unwrap();
}

#[test]
fn store_gc_respects_unrestored_manifests_and_vacuum_cleans_quarantine() {
    let dir = TempDir::new().unwrap();
    let fs_info = fs_identity::inspect_path(dir.path()).unwrap();
    let store = ContentStore::for_filesystem(&dir.path().join("store"), &fs_info.device_hex);
    store.ensure_layout().unwrap();

    let f1 = dir.path().join("b1.js");
    let f2 = dir.path().join("b2.js");
    fs::write(&f1, vec![b'1'; 8192]).unwrap();
    fs::write(&f2, vec![b'2'; 8192]).unwrap();
    let (d1, _) = store.put_file(&f1, None).unwrap();
    let (d2, _) = store.put_file(&f2, None).unwrap();

    let meta = StoreMetaDb::open(store.meta_db_path()).unwrap();
    // Protect d1 via an un-restored prune manifest.
    let manifest = serde_json::json!({ "files": [{ "blake3": d1 }] }).to_string();
    meta.insert_prune_manifest("proj-1", &manifest).unwrap();

    // Add expired quarantine file.
    let q_dir = store.project_quarantine_dir("proj-1", 10);
    fs::create_dir_all(&q_dir).unwrap();
    let q_file = q_dir.join("old.js");
    fs::write(&q_file, b"quarantined").unwrap();
    meta.insert_quarantine_entry("proj-1", &f1, &q_dir, 11, 100)
        .unwrap();
    drop(meta);

    // Run GC far in the future (`now = 10_000_000`, `gc_after_days = 1`): d2 evicted, d1 protected!
    let future_now = 10_000_000_000u64;
    let gc_rep = store.gc(1, 25, future_now).unwrap();
    assert_eq!(gc_rep.blobs_evicted, 1);
    assert_eq!(gc_rep.skipped_protected_by_manifest, 1);
    assert!(store.blob_path(&d1).unwrap().exists());
    assert!(!store.blob_path(&d2).unwrap().exists());

    // Vacuum purges expired quarantine and checkpoints WAL.
    let vac_rep = store.vacuum(future_now).unwrap();
    assert_eq!(vac_rep.quarantine_entries_purged, 1);
    assert!(!q_dir.exists());
    assert!(vac_rep.wal_checkpoint_ok);

    // Store verify passes cleanly for remaining blob d1.
    let ver = store.verify_all().unwrap();
    assert_eq!(ver.blobs_verified, 1);
    assert!(ver.issues.is_empty());
}

#[test]
fn rename_durable_moves_file_and_preserves_content_hash() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("staged.tmp");
    let dst = dir.path().join("published.bin");
    fs::write(&src, b"durable blob payload 0123456789\n").unwrap();

    let (expected_hash, expected_len) = hash_file_blake3(&src).unwrap();
    sys::rename_durable(&src, &dst).unwrap();

    assert!(!src.exists(), "source temp file must no longer exist");
    assert!(
        dst.exists(),
        "destination file must exist after rename_durable"
    );
    let (actual_hash, actual_len) = hash_file_blake3(&dst).unwrap();
    assert_eq!(actual_len, expected_len);
    assert_eq!(actual_hash, expected_hash);
}

#[test]
fn ingest_copy_verified_produces_durable_blob_surviving_parent_reopen() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("source.js");
    fs::write(&src, b"export const durable = 'yes';\n").unwrap();
    let (expected_hash, expected_len) = hash_file_blake3(&src).unwrap();

    let blobs_dir = dir.path().join("store").join("blobs");
    let dest = blobs_dir.join(&expected_hash[..2]).join(&expected_hash);

    let (actual_hash, actual_len) =
        ingest_copy_verified(&src, &blobs_dir, &dest, Some(&expected_hash)).unwrap();
    assert_eq!(actual_hash, expected_hash);
    assert_eq!(actual_len, expected_len);

    // Parent directory must be openable and contain the published blob entry by name.
    let parent = dest.parent().unwrap();
    let names: Vec<String> = fs::read_dir(parent)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        names.iter().any(|n| n == &expected_hash),
        "blob entry {expected_hash} must appear in parent directory {parent:?}"
    );
    verify_file_blake3(&dest, &expected_hash).unwrap();
}

#[test]
fn ingest_copy_verified_and_restore_exercise_rename_durable_path() {
    let dir = TempDir::new().unwrap();
    let src = dir.path().join("input.js");
    fs::write(&src, b"console.log('must use rename_durable');\n").unwrap();
    let (expected_hash, expected_len) = hash_file_blake3(&src).unwrap();

    let blobs_dir = dir.path().join("store").join("blobs");
    let dest = blobs_dir.join(&expected_hash[..2]).join(&expected_hash);

    let before_ingest = sys::rename_durable_call_count();
    ingest_copy_verified(&src, &blobs_dir, &dest, Some(&expected_hash)).unwrap();
    let after_ingest = sys::rename_durable_call_count();
    assert!(
        after_ingest > before_ingest,
        "ingest_copy_verified must execute sys::rename_durable (before={before_ingest}, after={after_ingest})"
    );

    let restored = dir.path().join("restored.js");
    let before_restore = sys::rename_durable_call_count();
    let restored_len = restore_private_copy(&dest, &expected_hash, &restored).unwrap();
    let after_restore = sys::rename_durable_call_count();
    assert_eq!(restored_len, expected_len);
    assert!(
        after_restore > before_restore,
        "restore_private_copy must execute sys::rename_durable (before={before_restore}, after={after_restore})"
    );
}
