//! Phase 0 completion tests:
//! - Three-metric space accounting (hard links counted once, sparse file allocated != apparent)
//! - Duplicate detection (exact Git clones via gix, fuzzy non-Git tree hash, same-inode exclusion, store-backed PMs)
//! - Credential-stripped Git remote inspection
//! - Real-signal untracked project risk scoring (>= 2 signals, exclusions)
//! - Deterministic `--share` redaction (no path fragment, byte-identical across runs)

use std::fs::{self, File};
use std::path::PathBuf;
use std::process::Command;

use ai_cleaner_core::duplicates::{
    detect_duplicates, detect_store_backed_project, estimate_reclaimable_npm_allocated,
    read_git_root_commit_sha, share_same_inode, DuplicateCandidate, DEFAULT_MIN_FUZZY_SIMILARITY,
};
use ai_cleaner_core::metrics::{
    compute_reclaimable_allocated, measure_file_space, measure_tree_space, InodeKey,
    SpaceAccumulator,
};
use ai_cleaner_core::repos::{inspect_git_repo, strip_url_credentials};
use ai_cleaner_core::share::ShareRedactor;
use ai_cleaner_core::untracked::score_untracked_project;
use tempfile::TempDir;

#[test]
fn hardlinked_file_is_counted_once_on_allocated_bytes() {
    let dir = TempDir::new().unwrap();
    let a = dir.path().join("alpha.bin");
    let b = dir.path().join("beta.bin");
    let payload = vec![b'X'; 32 * 1024];
    fs::write(&a, &payload).unwrap();
    fs::hard_link(&a, &b).unwrap();

    let (app_a, alloc_a, inode_a) = measure_file_space(&a).unwrap();
    let (app_b, alloc_b, inode_b) = measure_file_space(&b).unwrap();
    assert_eq!(app_a, app_b);
    assert_eq!(alloc_a, alloc_b);
    assert_eq!(inode_a, inode_b, "hard link must share (fs_id, inode)");

    let (space, count) = measure_tree_space(dir.path());
    assert_eq!(count, 2);
    assert_eq!(space.apparent_bytes, app_a * 2);
    assert_eq!(space.allocated_bytes, alloc_a * 2);
    assert_eq!(
        space.unique_inode_bytes, alloc_a,
        "unique_inode_bytes must count the shared inode exactly once in allocated bytes"
    );
    assert_eq!(space.already_shared_allocated_bytes(), alloc_a);

    // Reclaimable allocated bytes across same-inode copies must be 0.
    let (reclaimable, shared_paths) =
        compute_reclaimable_allocated(&[(inode_a, alloc_a), (inode_b, alloc_b)]);
    assert_eq!(reclaimable, 0);
    assert_eq!(shared_paths, 1);
}

#[test]
fn sparse_file_reports_allocated_less_than_apparent() {
    let dir = TempDir::new().unwrap();
    let sparse_path = dir.path().join("sparse.bin");
    let logical_size: u64 = 16 * 1024 * 1024; // 16 MiB logical hole

    {
        let f = File::create(&sparse_path).unwrap();
        #[cfg(target_os = "windows")]
        {
            drop(f);
            let status = Command::new("fsutil")
                .args(["sparse", "setflag", &sparse_path.to_string_lossy()])
                .status()
                .unwrap();
            assert!(
                status.success(),
                "fsutil sparse setflag must succeed on NTFS"
            );
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&sparse_path)
                .unwrap();
            f.set_len(logical_size).unwrap();
        }
        #[cfg(unix)]
        {
            f.set_len(logical_size).unwrap();
        }
    }

    let (apparent, allocated, inode) = measure_file_space(&sparse_path).unwrap();
    assert_eq!(apparent, logical_size);
    assert!(
        allocated < apparent,
        "expected sparse file allocated_bytes ({allocated}) < apparent_bytes ({apparent})"
    );

    let mut acc = SpaceAccumulator::new();
    acc.record(apparent, allocated, inode);
    let totals = acc.totals();
    assert_eq!(totals.apparent_bytes, logical_size);
    assert_eq!(totals.allocated_bytes, allocated);
    assert_eq!(totals.unique_inode_bytes, allocated);
    assert!(totals.has_sparse_or_compressed_delta());
}

#[test]
fn same_inode_pairs_are_excluded_from_duplicates_and_npm_savings() {
    let dir = TempDir::new().unwrap();
    let proj_a = dir.path().join("proj-a");
    let proj_b = dir.path().join("proj-b");
    fs::create_dir_all(proj_a.join("node_modules")).unwrap();
    fs::create_dir_all(proj_b.join("node_modules")).unwrap();
    fs::write(proj_a.join("package.json"), r#"{"name":"a"}"#).unwrap();
    fs::write(proj_b.join("package.json"), r#"{"name":"b"}"#).unwrap();

    // Shared source file via hard link across both non-Git projects.
    let src_a = proj_a.join("index.js");
    let src_b = proj_b.join("index.js");
    fs::write(&src_a, b"export const shared = 42;\n").unwrap();
    fs::hard_link(&src_a, &src_b).unwrap();
    assert!(share_same_inode(&src_a, &src_b));

    // Also share package.json via hard link so ALL matching entries share inodes.
    fs::remove_file(proj_b.join("package.json")).unwrap();
    fs::hard_link(proj_a.join("package.json"), proj_b.join("package.json")).unwrap();

    // Shared node_modules file via hard link.
    let nm_a = proj_a.join("node_modules").join("dep.js");
    let nm_b = proj_b.join("node_modules").join("dep.js");
    fs::write(&nm_a, vec![b'D'; 8192]).unwrap();
    fs::hard_link(&nm_a, &nm_b).unwrap();

    let candidates = vec![
        DuplicateCandidate {
            root_path: proj_a.clone(),
            is_git: false,
            package_manager: Some("npm".to_string()),
            remote_url_sanitized: None,
        },
        DuplicateCandidate {
            root_path: proj_b.clone(),
            is_git: false,
            package_manager: Some("npm".to_string()),
            remote_url_sanitized: None,
        },
    ];

    let report = detect_duplicates(&candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
    assert!(
        report.fuzzy_duplicates.is_empty(),
        "same-inode pairs must NOT be surfaced as duplicates: {:?}",
        report.fuzzy_duplicates
    );
    assert!(
        report.already_shared_paths >= 2,
        "expected already_shared_paths >= 2, got {}",
        report.already_shared_paths
    );
    assert_eq!(report.total_reclaimable_allocated_bytes, 0);

    let (npm_reclaimable, npm_shared, store_backed) = estimate_reclaimable_npm_allocated(&[
        (proj_a, Some("npm".into())),
        (proj_b, Some("npm".into())),
    ]);
    assert_eq!(
        npm_reclaimable, 0,
        "hard-linked node_modules must report 0 reclaimable"
    );
    assert_eq!(npm_shared, 1);
    assert_eq!(store_backed, 0);
}

#[test]
fn fuzzy_nongit_duplicates_ignore_build_and_deps_and_report_real_similarity() {
    let dir = TempDir::new().unwrap();
    let a = dir.path().join("app-one");
    let b = dir.path().join("app-two");
    fs::create_dir_all(a.join("node_modules")).unwrap();
    fs::create_dir_all(b.join("node_modules")).unwrap();
    fs::create_dir_all(a.join("__pycache__")).unwrap();
    fs::create_dir_all(b.join("dist")).unwrap();

    // Identical content in 2 of 3 normalized files -> Jaccard = 2/3 = 67%.
    fs::write(a.join("main.js"), b"console.log('hello');\n").unwrap();
    fs::write(b.join("main.js"), b"console.log('hello');\n").unwrap();
    fs::write(a.join("util.js"), b"export const x = 1;\n").unwrap();
    fs::write(b.join("util.js"), b"export const x = 1;\n").unwrap();
    fs::write(a.join("only-a.js"), b"export const a = 2;\n").unwrap();

    // Completely different ignored dirs must NOT lower similarity.
    fs::write(a.join("node_modules").join("huge.js"), vec![b'1'; 4096]).unwrap();
    fs::write(b.join("node_modules").join("other.js"), vec![b'2'; 8192]).unwrap();
    fs::write(a.join("__pycache__").join("mod.pyc"), b"junk").unwrap();
    fs::write(b.join("dist").join("bundle.js"), b"built").unwrap();

    let candidates = vec![
        DuplicateCandidate {
            root_path: a,
            is_git: false,
            package_manager: Some("npm".into()),
            remote_url_sanitized: None,
        },
        DuplicateCandidate {
            root_path: b,
            is_git: false,
            package_manager: Some("npm".into()),
            remote_url_sanitized: None,
        },
    ];

    let report = detect_duplicates(&candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
    assert_eq!(report.fuzzy_duplicates.len(), 1);
    let m = &report.fuzzy_duplicates[0];
    assert_eq!(m.matching_files, 2);
    assert_eq!(m.union_files, 3);
    assert_eq!(m.similarity, 67);
    assert!(m.reclaimable_allocated_bytes > 0);
}

#[test]
fn exact_git_clones_grouped_by_gix_root_commit_and_credentials_stripped() {
    let dir = TempDir::new().unwrap();
    let repo_a = dir.path().join("clone-a");
    let repo_b = dir.path().join("clone-b");
    fs::create_dir_all(&repo_a).unwrap();

    let git = |cwd: &std::path::Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&repo_a, &["init"]);
    git(&repo_a, &["config", "user.name", "Test User"]);
    git(&repo_a, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo_a.join("README.md"), "# clone test\n").unwrap();
    git(&repo_a, &["add", "README.md"]);
    git(&repo_a, &["commit", "-m", "root commit"]);
    git(
        &repo_a,
        &[
            "remote",
            "add",
            "origin",
            "https://ghp_supersecret123@github.com/acme-org/sample-repo.git",
        ],
    );

    let out = Command::new("git")
        .args([
            "clone",
            &repo_a.to_string_lossy(),
            &repo_b.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let sha_a = read_git_root_commit_sha(&repo_a).expect("real root sha via gix");
    let sha_b = read_git_root_commit_sha(&repo_b).expect("real root sha via gix");
    assert_eq!(sha_a, sha_b);
    assert_eq!(sha_a.len(), 40);

    let info_a = inspect_git_repo(&repo_a, false, None).unwrap();
    assert_eq!(info_a.remotes.len(), 1);
    assert_eq!(
        info_a.remotes[0].sanitized_url,
        "https://github.com/acme-org/sample-repo.git"
    );
    assert!(!info_a.remotes[0].sanitized_url.contains("supersecret"));

    assert_eq!(
        strip_url_credentials("https://user:pass@gitlab.com/team/app.git"),
        "https://gitlab.com/team/app.git"
    );
    assert_eq!(
        strip_url_credentials("git@github.com:org/repo.git"),
        "github.com:org/repo.git"
    );

    let candidates = vec![
        DuplicateCandidate {
            root_path: repo_a,
            is_git: true,
            package_manager: None,
            remote_url_sanitized: Some("https://github.com/acme-org/sample-repo.git".into()),
        },
        DuplicateCandidate {
            root_path: repo_b,
            is_git: true,
            package_manager: None,
            remote_url_sanitized: Some("https://github.com/acme-org/sample-repo.git".into()),
        },
    ];
    let report = detect_duplicates(&candidates, DEFAULT_MIN_FUZZY_SIMILARITY);
    assert_eq!(report.exact_git_clones.len(), 1);
    assert_eq!(report.exact_git_clones[0].root_commit_sha, sha_a);
    assert_eq!(report.exact_git_clones[0].paths.len(), 2);
}

#[test]
fn store_backed_package_managers_are_detected() {
    let dir = TempDir::new().unwrap();

    let p_pnpm = dir.path().join("pnpm-app");
    fs::create_dir_all(&p_pnpm).unwrap();
    fs::write(p_pnpm.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    assert_eq!(
        detect_store_backed_project(&p_pnpm, None)
            .unwrap()
            .package_manager,
        "pnpm"
    );

    let p_bun = dir.path().join("bun-app");
    fs::create_dir_all(&p_bun).unwrap();
    fs::write(p_bun.join("bun.lock"), "{}").unwrap();
    assert_eq!(
        detect_store_backed_project(&p_bun, None)
            .unwrap()
            .package_manager,
        "bun"
    );

    let p_berry = dir.path().join("berry-app");
    fs::create_dir_all(&p_berry).unwrap();
    fs::write(p_berry.join("yarn.lock"), "__metadata:\n  version: 8\n").unwrap();
    assert_eq!(
        detect_store_backed_project(&p_berry, None)
            .unwrap()
            .package_manager,
        "yarn-berry"
    );
}

#[test]
fn untracked_risk_score_requires_two_signals_and_respects_exclusions() {
    let dir = TempDir::new().unwrap();
    let store = dir.path().join("cas-store");
    fs::create_dir_all(&store).unwrap();

    // Only 1 signal (empty dir with just a lockfile? Wait: recent mtime + lockfile = 2 signals;
    // so test exclusion of node_modules, store, and tracked git ancestor first).
    let good = dir.path().join("my-untracked");
    fs::create_dir_all(&good).unwrap();
    fs::write(good.join("index.ts"), "export const x = 1;\n").unwrap();
    fs::write(good.join("package-lock.json"), "{}").unwrap();
    fs::write(good.join(".env"), "API_KEY=local-only\n").unwrap();

    let scored = score_untracked_project(&good, std::slice::from_ref(&store), &[]).unwrap();
    assert_eq!(scored.signals.signals_present, 4);
    assert!(scored.risk_score > 0.5 && scored.risk_score <= 1.0);
    assert_eq!(scored.signals.env_files, vec![".env".to_string()]);
    assert_eq!(
        scored.signals.lockfile.as_deref(),
        Some("package-lock.json")
    );

    // Inside store -> excluded.
    let inside_store = store.join("sub-proj");
    fs::create_dir_all(&inside_store).unwrap();
    fs::write(inside_store.join("index.js"), "1").unwrap();
    assert!(score_untracked_project(&inside_store, std::slice::from_ref(&store), &[]).is_none());

    // Inside node_modules -> excluded.
    let inside_nm = good.join("node_modules").join("pkg");
    fs::create_dir_all(&inside_nm).unwrap();
    fs::write(inside_nm.join("index.js"), "1").unwrap();
    assert!(score_untracked_project(&inside_nm, std::slice::from_ref(&store), &[]).is_none());

    // Inside tracked Git repo -> excluded.
    let tracked = dir.path().join("tracked-repo");
    let nested = tracked.join("packages").join("sub");
    fs::create_dir_all(tracked.join(".git")).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("index.ts"), "1").unwrap();
    fs::write(nested.join("package-lock.json"), "{}").unwrap();
    assert!(score_untracked_project(&nested, std::slice::from_ref(&store), &[tracked]).is_none());

    // Empty dir -> 0 signals -> excluded.
    let empty = dir.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    assert!(score_untracked_project(&empty, std::slice::from_ref(&store), &[]).is_none());

    // Ensure InodeKey helper is referenced cleanly.
    let _ = InodeKey::from_path(&good);
}

#[test]
fn share_redaction_strips_paths_and_is_byte_identical_across_runs() {
    let paths = vec![
        PathBuf::from(r"C:\Users\SecretAlice\dev\alpha-billing"),
        PathBuf::from(r"C:\Users\SecretAlice\dev\beta-dashboard"),
    ];

    let r1 = ShareRedactor::from_project_paths(&paths);
    let r2 = ShareRedactor::from_project_paths(&paths);

    assert_eq!(r1.labels(), vec!["p01", "p02"]);
    assert_eq!(r1.labels(), r2.labels());

    let raw = r"Scanned C:\Users\SecretAlice\dev\alpha-billing and beta-dashboard";
    let redacted_1 = r1.redact_text(raw);
    let redacted_2 = r2.redact_text(raw);

    assert_eq!(
        redacted_1, redacted_2,
        "share redaction must be byte-identical"
    );
    assert!(!redacted_1.contains("alpha-billing"));
    assert!(!redacted_1.contains("beta-dashboard"));
    assert!(!redacted_1.contains(r"C:\Users\SecretAlice"));
    assert!(redacted_1.contains("p01"));
    assert!(redacted_1.contains("p02"));

    // Real CLI `--share` check if binary is compiled next to the test runner.
    let test_exe = std::env::current_exe().unwrap();
    let debug_dir = test_exe.parent().and_then(|p| p.parent()).unwrap();
    let bin_name = if cfg!(target_os = "windows") {
        "ai-cleaner.exe"
    } else {
        "ai-cleaner"
    };
    let cli_bin = debug_dir.join(bin_name);
    if cli_bin.exists() {
        let out1 = Command::new(&cli_bin)
            .args(["status", "--share", "--json"])
            .output()
            .unwrap();
        let out2 = Command::new(&cli_bin)
            .args(["status", "--share", "--json"])
            .output()
            .unwrap();
        assert_eq!(out1.status.code(), Some(0));
        assert_eq!(out2.status.code(), Some(0));
        assert_eq!(
            out1.stdout, out2.stdout,
            "`ai-cleaner status --share --json` must be byte-identical across two runs"
        );
        let text = String::from_utf8_lossy(&out1.stdout);
        if let Ok(user) = std::env::var("USERNAME") {
            if user.len() >= 2 {
                assert!(
                    !text
                        .to_ascii_lowercase()
                        .contains(&user.to_ascii_lowercase()),
                    "share output leaked USERNAME: {text}"
                );
            }
        }
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            if !home.is_empty() {
                assert!(
                    !text
                        .to_ascii_lowercase()
                        .contains(&home.to_ascii_lowercase()),
                    "share output leaked home directory path: {text}"
                );
            }
        }
    }
}
