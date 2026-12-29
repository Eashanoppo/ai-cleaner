//! Tests for Prompt 6 (`core/src/git/`):
//! - Device-flow happy and denied paths (mock transport, zero network calls)
//! - Token never appears in Debug/Display or captured log strings
//! - Gitignored `.env` is NOT flagged while untracked-unignored `.env` IS flagged
//! - Full-history scan finds a secret in an old commit even after deleted from HEAD
//! - Injection payloads in branch names / repo names / remote URLs are rejected
//! - `includeIf` writer round-trips existing config, creates backup, avoids duplicates
//! - Track-push preflight detects nested repos & defaults to private visibility

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ai_cleaner_core::error::Result;
use ai_cleaner_core::git::auth::{
    assert_no_token_in_log, contains_token_prefix, minimum_oauth_scopes, poll_device_flow,
    redact_tokens_for_log, start_device_flow, HttpResponse, HttpTransport, SessionToken,
};
use ai_cleaner_core::git::identity::{apply_include_if, plan_include_if};
use ai_cleaner_core::git::secrets::{scan_git_history, scan_repo_secrets, SecretSeverity};
use ai_cleaner_core::git::track_push::{
    create_github_repo_with_retry, prepare_track_push_preview, RepoVisibility,
};
use ai_cleaner_core::git::{validate_branch_name, validate_remote_url, validate_repo_name};
use tempfile::TempDir;

struct CapturingSubscriber {
    events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl tracing::Subscriber for CapturingSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct FieldVisitor(String);
        impl tracing::field::Visit for FieldVisitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{}={:?} ", field.name(), value));
            }
        }
        let mut visitor = FieldVisitor(String::new());
        event.record(&mut visitor);
        self.events.lock().unwrap().push(visitor.0);
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

struct MockTransport {
    responses: RefCell<VecDeque<HttpResponse>>,
}

impl MockTransport {
    fn new(list: Vec<HttpResponse>) -> Self {
        Self {
            responses: RefCell::new(list.into()),
        }
    }
}

impl HttpTransport for MockTransport {
    fn post_form(&self, _url: &str, _form_fields: &[(&str, &str)]) -> Result<HttpResponse> {
        Ok(self.responses.borrow_mut().pop_front().unwrap())
    }
    fn request_json(
        &self,
        _method: &str,
        _url: &str,
        _bearer_token: &str,
        _json_body: Option<&str>,
    ) -> Result<HttpResponse> {
        Ok(self.responses.borrow_mut().pop_front().unwrap())
    }
}

fn run_git(cwd: &Path, args: &[&str]) {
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
}

#[test]
fn device_flow_happy_and_denied_paths_and_token_redaction() {
    let scopes = minimum_oauth_scopes(false);
    assert_eq!(scopes, vec!["repo"]);
    assert_eq!(minimum_oauth_scopes(true), vec!["repo", "read:org"]);

    // Construct fake token dynamically at runtime so repo never holds a literal token.
    let fake_token = ["gho", "_TestDeviceFlowTokenValue1234567890"].concat();

    // Happy path: initiation -> pending -> approved.
    let happy = MockTransport::new(vec![
        HttpResponse {
            status: 200,
            body: r#"{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://github.com/login/device","expires_in":900,"interval":0}"#.into(),
            retry_after_secs: None,
        },
        HttpResponse {
            status: 200,
            body: r#"{"error":"authorization_pending"}"#.into(),
            retry_after_secs: None,
        },
        HttpResponse {
            status: 200,
            body: format!(r#"{{"access_token":"{fake_token}","token_type":"bearer"}}"#),
            retry_after_secs: None,
        },
    ]);

    let device = start_device_flow(&happy, "public-client-id", &scopes).unwrap();
    assert_eq!(device.user_code, "ABCD-EFGH");

    // Capture real tracing events emitted during poll_device_flow and assert zero token leakage.
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let subscriber = CapturingSubscriber {
        events: captured.clone(),
    };
    let tok = tracing::subscriber::with_default(subscriber, || {
        poll_device_flow(
            &happy,
            "public-client-id",
            &device,
            &scopes,
            5,
            Duration::from_millis(0),
        )
    })
    .unwrap();
    let events = captured.lock().unwrap();
    assert!(
        !events.is_empty(),
        "expected tracing event from poll_device_flow"
    );
    for ev in events.iter() {
        assert!(!ev.contains(&fake_token), "token leaked into tracing: {ev}");
        assert!(!contains_token_prefix(ev), "token prefix in tracing: {ev}");
    }
    drop(events);

    // Assert token NEVER leaks in Debug, Display, or redacted logs.
    let dbg = format!("{tok:?}");
    let disp = format!("{tok}");
    assert!(!dbg.contains(&fake_token));
    assert!(!disp.contains(&fake_token));
    assert_no_token_in_log(&dbg);
    assert_no_token_in_log(&disp);
    assert!(contains_token_prefix(&fake_token));
    let scrubbed = redact_tokens_for_log(&format!("err={fake_token}"));
    assert!(!scrubbed.contains(&fake_token));
    assert_no_token_in_log(&scrubbed);

    // Denied path.
    let denied = MockTransport::new(vec![HttpResponse {
        status: 200,
        body: r#"{"error":"access_denied"}"#.into(),
        retry_after_secs: None,
    }]);
    let err = poll_device_flow(
        &denied,
        "public-client-id",
        &device,
        &scopes,
        3,
        Duration::from_millis(0),
    )
    .unwrap_err();
    assert!(err.to_string().contains("denied"));
}

#[test]
fn secret_scanner_distinguishes_gitignored_env_and_finds_old_commit_secret() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path();
    run_git(repo, &["init"]);
    run_git(repo, &["config", "user.name", "Tester"]);
    run_git(repo, &["config", "user.email", "tester@example.invalid"]);

    // Construct fake secret strings dynamically so this test file itself stays clean.
    let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let fake_openai = ["sk-", "projTest1234567890ABCDEFGHIJ"].concat();

    // 1. Properly gitignored `.env` must NOT be flagged.
    fs::write(repo.join(".gitignore"), ".env\n").unwrap();
    fs::write(repo.join(".env"), format!("AWS_KEY={fake_aws}\n")).unwrap();
    fs::write(repo.join("app.js"), "console.log('ok');\n").unwrap();
    run_git(repo, &["add", ".gitignore", "app.js"]);
    run_git(repo, &["commit", "-m", "initial clean"]);

    let clean = scan_repo_secrets(repo, &[]).unwrap();
    assert!(
        clean.findings.is_empty(),
        "gitignored .env must NOT be flagged, got {:?}",
        clean.findings
    );

    // 2. Untracked UNIGNORED `.env.local` MUST be flagged (HIGH).
    fs::write(repo.join(".env.local"), "LOCAL=1\n").unwrap();
    let flagged = scan_repo_secrets(repo, &[]).unwrap();
    assert!(flagged
        .findings
        .iter()
        .any(|f| f.rule_id == "unignored-env-file" && f.severity == SecretSeverity::High));
    fs::remove_file(repo.join(".env.local")).unwrap();

    // 3. Inline `gitleaks:allow` suppresses finding.
    fs::write(
        repo.join("fixture.js"),
        format!("const k = '{fake_openai}'; // gitleaks:allow\n"),
    )
    .unwrap();
    run_git(repo, &["add", "fixture.js"]);
    let allowed = scan_repo_secrets(repo, &[]).unwrap();
    assert!(allowed.findings.is_empty());

    // 4. Commit a secret in an old commit, then delete it from HEAD -> history scan finds it!
    fs::write(repo.join("leaked.txt"), format!("key={fake_aws}\n")).unwrap();
    run_git(repo, &["add", "leaked.txt"]);
    run_git(repo, &["commit", "-m", "oops commit secret"]);
    fs::remove_file(repo.join("leaked.txt")).unwrap();
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-m", "remove leaked file"]);

    let head_scan = scan_repo_secrets(repo, &[]).unwrap();
    assert_eq!(head_scan.critical_count, 0);

    let cancel = AtomicBool::new(false);
    let mut progress_ticks = 0u64;
    let hist = scan_git_history(repo, &[], &cancel, |n| progress_ticks = n).unwrap();
    assert!(progress_ticks >= 3);
    assert!(hist.critical_count >= 1);
    let finding = hist
        .findings
        .iter()
        .find(|f| f.rule_id == "aws-access-key")
        .expect("history scan must catch old AWS key");
    assert!(finding.commit_sha.is_some());
    // Ensure raw secret text is NEVER stored in finding struct!
    let json = serde_json::to_string(&hist).unwrap();
    assert!(!json.contains(&fake_aws));
}

#[test]
fn injection_payloads_are_rejected_in_branch_repo_and_remote_url() {
    for bad in [
        "--upload-pack=evil",
        "-c",
        "main;rm -rf /",
        "main$(id)",
        "a..b",
        "foo.lock",
        "bad branch",
        "",
    ] {
        assert!(
            validate_branch_name(bad).is_err(),
            "expected reject for '{bad}'"
        );
    }
    assert!(validate_branch_name("feature/safe-branch_1").is_ok());

    assert!(validate_repo_name("-evil").is_err());
    assert!(validate_repo_name("a/b").is_err());
    assert!(validate_repo_name("ai-cleaner_2").is_ok());

    assert!(validate_remote_url("-oProxyCommand=bad").is_err());
    assert!(validate_remote_url("file:///etc/passwd").is_err());
    assert!(validate_remote_url("https://github.com/org/repo.git").is_ok());
}

#[test]
fn include_if_writer_round_trips_config_creates_backup_and_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let gc = dir.path().join(".gitconfig");
    let orig =
        "[user]\n\tname = Global\n\temail = global@example.invalid\n[core]\n\tautocrlf = input\n";
    fs::write(&gc, orig).unwrap();

    let work_dir = dir.path().join("work");
    let plan1 = plan_include_if(&gc, &work_dir, "Work Me", "work@example.invalid").unwrap();
    assert!(!plan1.already_configured);
    assert!(!plan1.conflicting_user_entries.is_empty());
    assert!(plan1.diff_preview.contains("includeIf"));

    let res1 = apply_include_if(&plan1).unwrap();
    assert!(res1.applied);
    assert!(res1.backup_path.as_ref().unwrap().is_file());
    assert_eq!(fs::read_to_string(res1.backup_path.unwrap()).unwrap(), orig);
    assert!(res1.profile_path.is_file());

    let after1 = fs::read_to_string(&gc).unwrap();
    assert!(after1.contains("[core]"));
    assert!(after1.contains("includeIf"));

    // Second run must be idempotent (zero duplicate sections).
    let plan2 = plan_include_if(&gc, &work_dir, "Work Me", "work@example.invalid").unwrap();
    assert!(plan2.already_configured);
    let res2 = apply_include_if(&plan2).unwrap();
    assert!(!res2.applied);
    assert_eq!(fs::read_to_string(&gc).unwrap(), after1);
}

#[test]
fn track_push_defaults_private_detects_nested_repo_and_retries_rate_limits() {
    let dir = TempDir::new().unwrap();
    let outer = dir.path().join("outer");
    let inner = outer.join("nested");
    fs::create_dir_all(outer.join(".git")).unwrap();
    fs::create_dir_all(&inner).unwrap();

    let preview = prepare_track_push_preview(
        &inner,
        "acme",
        "nested-app",
        RepoVisibility::default(),
        "main",
    )
    .unwrap();
    assert_eq!(preview.visibility, RepoVisibility::Private);
    assert!(preview.nested_inside_repo.is_some());
    assert!(preview.blockers.iter().any(|b| b.contains("nested")));

    // Rate limit retry/backoff succeeds on second attempt.
    let fake_tok = SessionToken::new(
        ["ghp", "_MockRetryToken12345678901234567890"].concat(),
        "acme",
        vec!["repo".into()],
        false,
    );
    let transport = MockTransport::new(vec![
        HttpResponse {
            status: 429,
            body: r#"{"message":"rate limit"}"#.into(),
            retry_after_secs: Some(0),
        },
        HttpResponse {
            status: 201,
            body: r#"{"clone_url":"https://github.com/acme/demo.git"}"#.into(),
            retry_after_secs: None,
        },
    ]);
    let url =
        create_github_repo_with_retry(&transport, &fake_tok, "demo", RepoVisibility::Private, 2)
            .unwrap();
    assert_eq!(url, "https://github.com/acme/demo.git");
}
