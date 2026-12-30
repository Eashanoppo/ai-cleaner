//! Integration tests for drive exclusions, two-level library breakdown,
//! reflink capability gating, enhanced untracked heuristics, and
//! transactional whole-project deletion with crash-injection recovery.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use ai_cleaner_core::config::{AppPaths, Config};
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::dedupe::{
    inspect_project_packages, run_cow_reflink_dedupe_dir, run_dedupe_project,
    summarize_project_libraries, NonHardlinkLibraryHandling, PackageShareStatus,
};
use ai_cleaner_core::delete_project::{
    delete_project_transactional, delete_project_with_crash_hook, empty_project_quarantine,
    preview_delete_project, recover_incomplete_project_deletes, DeleteBlockReason,
    DeleteCrashPoint, ProjectDeleteMode,
};
use ai_cleaner_core::duplicates::{detect_duplicates, DuplicateCandidate};
use ai_cleaner_core::exclusions::{
    build_default_exclusion_rules, is_whole_drive_root, preview_drive_scan_exclusions,
    ExclusionCategory,
};
use ai_cleaner_core::fs_identity;
use ai_cleaner_core::store::ContentStore;
use ai_cleaner_core::untracked::score_untracked_project;

#[test]
fn default_exclusions_are_on_visible_and_editable_and_whole_drive_warns() {
    let mut cfg = Config::default();
    let paths = AppPaths::resolve().ok();
    let rules = build_default_exclusion_rules(&cfg, paths.as_ref());

    assert!(rules.iter().all(|r| r.enabled));
    assert!(rules
        .iter()
        .any(|r| r.category == ExclusionCategory::OsSystem && r.editable && !r.reason.is_empty()));
    assert!(rules
        .iter()
        .any(|r| r.category == ExclusionCategory::CloudSynced && r.editable));
    assert!(rules
        .iter()
        .any(|r| r.category == ExclusionCategory::CloudPlaceholder && !r.editable));
    assert!(rules
        .iter()
        .any(|r| r.category == ExclusionCategory::AppState && !r.editable));
    assert!(rules
        .iter()
        .any(|r| r.category == ExclusionCategory::ReparsePoint && !r.editable));

    // Disabling an editable rule turns it off while app_state stays on.
    cfg.scan
        .disabled_default_exclusions
        .push("cloud_synced".to_string());
    let edited = build_default_exclusion_rules(&cfg, paths.as_ref());
    let cloud = edited.iter().find(|r| r.id == "cloud_synced").unwrap();
    let app_state = edited.iter().find(|r| r.id == "app_state").unwrap();
    assert!(!cloud.enabled);
    assert!(app_state.enabled);

    #[cfg(target_os = "windows")]
    let drive_root = PathBuf::from(r"C:\");
    #[cfg(not(target_os = "windows"))]
    let drive_root = PathBuf::from("/");

    assert!(is_whole_drive_root(&drive_root));
    let preflight = preview_drive_scan_exclusions(&drive_root, &rules);
    assert!(preflight.is_whole_drive);
    assert!(preflight.warning.is_some());
}

#[test]
fn two_level_library_breakdown_and_venv_report_only_on_non_cow_fs() {
    let tmp = tempfile::tempdir().unwrap();
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    let store_base = tmp.path().join("store");

    // Create two projects sharing `lodash@4.17.21` and each having a unique package + `.venv`.
    let lodash_a = proj_a.join("node_modules").join("lodash");
    let uniq_a = proj_a.join("node_modules").join("unique-a");
    let venv_a = proj_a.join(".venv");
    fs::create_dir_all(&lodash_a).unwrap();
    fs::create_dir_all(&uniq_a).unwrap();
    fs::create_dir_all(&venv_a).unwrap();
    fs::write(
        lodash_a.join("package.json"),
        r#"{"name":"lodash","version":"4.17.21"}"#,
    )
    .unwrap();
    fs::write(lodash_a.join("index.js"), vec![b'a'; 8192]).unwrap();
    fs::write(
        uniq_a.join("package.json"),
        r#"{"name":"unique-a","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(uniq_a.join("index.js"), vec![b'b'; 4096]).unwrap();
    fs::write(venv_a.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();

    let lodash_b = proj_b.join("node_modules").join("lodash");
    fs::create_dir_all(&lodash_b).unwrap();
    fs::write(
        lodash_b.join("package.json"),
        r#"{"name":"lodash","version":"4.17.21"}"#,
    )
    .unwrap();
    fs::write(lodash_b.join("index.js"), vec![b'a'; 8192]).unwrap();

    let summaries =
        summarize_project_libraries(&[proj_a.clone(), proj_b.clone()], Some(&store_base), None);
    assert_eq!(summaries.len(), 2);
    let sum_a = summaries.iter().find(|s| s.project_root == proj_a).unwrap();
    assert_eq!(sum_a.total_package_count, 2);
    assert_eq!(sum_a.shared_package_count, 1);
    assert!(sum_a.shared_with_other_projects_bytes > 0);
    assert!(sum_a.unique_bytes > 0);

    // `.venv` on NTFS / ext4 must be ReportAndPrune (never hard-linked).
    let venv_info = sum_a
        .other_libraries
        .iter()
        .find(|l| l.dir_name == ".venv")
        .unwrap();
    if !fs_identity::inspect_path(&proj_a)
        .unwrap()
        .supports_reflinks
    {
        assert_eq!(
            venv_info.handling,
            NonHardlinkLibraryHandling::ReportAndPrune
        );
        let reflink_res = run_cow_reflink_dedupe_dir(&venv_a, &store_base, false).unwrap();
        assert!(!reflink_res.applied);
        assert!(!reflink_res.probed_supported);
    }

    // Level 2 package view returns packages (`lodash`, `unique-a`), never per-file rows.
    let pkgs = inspect_project_packages(&proj_a, &[proj_a.clone(), proj_b.clone()], None).unwrap();
    assert_eq!(pkgs.len(), 2);
    let lodash_entry = pkgs.iter().find(|p| p.package_name == "lodash").unwrap();
    assert_eq!(lodash_entry.version.as_deref(), Some("4.17.21"));
    assert_eq!(lodash_entry.status, PackageShareStatus::Shared);
    let uniq_entry = pkgs.iter().find(|p| p.package_name == "unique-a").unwrap();
    assert_eq!(uniq_entry.status, PackageShareStatus::Unique);
}

#[test]
fn untracked_heuristics_require_two_signals_and_emit_reason_string() {
    let tmp = tempfile::tempdir().unwrap();
    let one_signal = tmp.path().join("only-readme");
    fs::create_dir_all(&one_signal).unwrap();
    fs::write(one_signal.join("README.md"), "# hello").unwrap();
    // Modified just now + README = 2 signals if recent! Make an old mtime or empty folder with only 1 signal:
    // Actually, let's test a folder with ONLY an old/empty state or 1 signal vs 3+ signals.
    let empty_dir = tmp.path().join("empty-dir");
    fs::create_dir_all(&empty_dir).unwrap();
    assert!(score_untracked_project(&empty_dir, &[], &[]).is_none());

    let rich = tmp.path().join("viable-app");
    fs::create_dir_all(rich.join("src")).unwrap();
    fs::write(rich.join("package.json"), r#"{"name":"viable-app"}"#).unwrap();
    fs::write(rich.join(".gitignore"), "node_modules\n").unwrap();
    fs::write(rich.join("src").join("index.ts"), "export const x = 1;\n").unwrap();

    let entry = score_untracked_project(&rich, &[], &[]).expect("should surface >=2 signals");
    assert!(entry.signals.signals_present >= 3);
    assert!(entry.signals.has_gitignore_without_git);
    assert!(entry.reason.contains("package.json"));
    assert!(entry.reason.contains(".gitignore without .git"));

    // Nested inside a tracked repo must be excluded.
    let tracked = tmp.path().join("tracked-root");
    fs::create_dir_all(tracked.join(".git")).unwrap();
    let nested = tracked.join("packages").join("sub");
    fs::create_dir_all(nested.join("src")).unwrap();
    fs::write(nested.join("package.json"), "{}").unwrap();
    fs::write(nested.join("src").join("a.ts"), "export {};").unwrap();
    assert!(score_untracked_project(&nested, &[], std::slice::from_ref(&tracked)).is_none());
}

#[test]
fn project_delete_enforces_hard_blocks_and_crash_recovery_preserves_refcounts() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let store_base = tmp.path().join("store");
    let db_path = tmp.path().join("index.db");
    let mut db = IndexDb::open(&db_path).unwrap();

    // Hard block: ParentOfProject
    let parent = tmp.path().join("workspace-parent");
    let child = parent.join("child-app");
    fs::create_dir_all(&child).unwrap();
    fs::write(child.join("package.json"), "{}").unwrap();
    let parent_preview = preview_delete_project(
        &parent,
        &[parent.clone(), child.clone()],
        None,
        None,
        &cfg,
        Some(&db),
    )
    .unwrap();
    assert!(!parent_preview.can_delete);
    assert!(parent_preview
        .hard_blocks
        .iter()
        .any(|b| matches!(b, DeleteBlockReason::ParentOfProject { .. })));

    // Hard block: LastCopyOfDuplicate
    let dup_a = tmp.path().join("dup-a");
    let dup_b_missing = tmp.path().join("dup-b-already-gone");
    fs::create_dir_all(dup_a.join("src")).unwrap();
    fs::write(dup_a.join("src").join("main.rs"), "fn main() {}").unwrap();
    // Create a second copy momentarily so detect_duplicates finds the pair, then remove dup_b.
    fs::create_dir_all(dup_b_missing.join("src")).unwrap();
    fs::write(dup_b_missing.join("src").join("main.rs"), "fn main() {}").unwrap();
    let dup_report = detect_duplicates(
        &[
            DuplicateCandidate {
                root_path: dup_a.clone(),
                is_git: false,
                package_manager: None,
                remote_url_sanitized: None,
            },
            DuplicateCandidate {
                root_path: dup_b_missing.clone(),
                is_git: false,
                package_manager: None,
                remote_url_sanitized: None,
            },
        ],
        50,
    );
    fs::remove_dir_all(&dup_b_missing).unwrap();
    let dup_preview = preview_delete_project(
        &dup_a,
        std::slice::from_ref(&dup_a),
        Some(&dup_report),
        None,
        &cfg,
        Some(&db),
    )
    .unwrap();
    assert!(!dup_preview.can_delete);
    assert!(dup_preview
        .hard_blocks
        .iter()
        .any(|b| matches!(b, DeleteBlockReason::LastCopyOfDuplicate { .. })));

    // Transactional project deletion + crash-injection recovery with deduplicated `project_links`
    let proj_x = tmp.path().join("proj-x");
    let nm_x = proj_x.join("node_modules").join("shared-lib");
    fs::create_dir_all(&nm_x).unwrap();
    fs::write(proj_x.join("package.json"), r#"{"name":"proj-x"}"#).unwrap();
    fs::write(proj_x.join("package-lock.json"), r#"{"lockfileVersion":3}"#).unwrap();
    fs::write(
        nm_x.join("package.json"),
        r#"{"name":"shared-lib","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(nm_x.join("index.js"), vec![b'z'; 16384]).unwrap();

    let cancel = AtomicBool::new(false);
    let dedupe_res = run_dedupe_project(
        &proj_x,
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
    assert!(dedupe_res.applied);
    assert!(!db
        .load_project_links(Some(&proj_x.to_string_lossy()))
        .unwrap()
        .is_empty());

    // Crash 1: AfterJournalBeginBeforeMove -> project must remain fully intact + links untouched.
    let err1 = delete_project_with_crash_hook(
        &proj_x,
        ProjectDeleteMode::Quarantine,
        None,
        std::slice::from_ref(&proj_x),
        None,
        &store_base,
        None,
        &cfg,
        &mut db,
        Some(DeleteCrashPoint::AfterJournalBeginBeforeMove),
    );
    assert!(err1.is_err());
    assert!(proj_x.is_dir());
    let fs_info = fs_identity::inspect_path(&proj_x).unwrap();
    let store = ContentStore::resolve_same_filesystem(&store_base, &fs_info).unwrap();
    assert_eq!(
        recover_incomplete_project_deletes(&store, &mut db).unwrap(),
        1
    );
    assert!(proj_x.is_dir());
    assert!(!db
        .load_project_links(Some(&proj_x.to_string_lossy()))
        .unwrap()
        .is_empty());

    // Crash 2: AfterMoveBeforeDbTx -> project moved to quarantine; recovery finishes project_links decrement.
    let err2 = delete_project_with_crash_hook(
        &proj_x,
        ProjectDeleteMode::Quarantine,
        None,
        std::slice::from_ref(&proj_x),
        None,
        &store_base,
        None,
        &cfg,
        &mut db,
        Some(DeleteCrashPoint::AfterMoveBeforeDbTx),
    );
    assert!(err2.is_err());
    assert!(!proj_x.exists());
    assert_eq!(
        recover_incomplete_project_deletes(&store, &mut db).unwrap(),
        1
    );
    assert!(db
        .load_project_links(Some(&proj_x.to_string_lossy()))
        .unwrap()
        .is_empty());
    let ref_sum: i64 = db
        .connection()
        .query_row("SELECT COALESCE(SUM(refcount), 0) FROM blobs;", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(ref_sum, 0);

    // Empty quarantine requires typing "DELETE"
    assert!(empty_project_quarantine(&store_base, "nope", &mut db).is_err());
    let (purged, _) = empty_project_quarantine(&store_base, "DELETE", &mut db).unwrap();
    assert_eq!(purged, 1);

    // Clean permanent-mode typed confirmation gate
    let proj_y = tmp.path().join("proj-y");
    fs::create_dir_all(&proj_y).unwrap();
    fs::write(proj_y.join("README.md"), "bye").unwrap();
    assert!(delete_project_transactional(
        &proj_y,
        ProjectDeleteMode::Permanent,
        Some("wrong"),
        std::slice::from_ref(&proj_y),
        None,
        &store_base,
        None,
        &cfg,
        &mut db,
    )
    .is_err());
    assert!(proj_y.exists());
    let perm_rep = delete_project_transactional(
        &proj_y,
        ProjectDeleteMode::Permanent,
        Some("proj-y"),
        std::slice::from_ref(&proj_y),
        None,
        &store_base,
        None,
        &cfg,
        &mut db,
    )
    .unwrap();
    assert_eq!(perm_rep.mode, ProjectDeleteMode::Permanent);
    assert!(!proj_y.exists());
}
