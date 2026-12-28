//! Security, privacy, and release posture verification tests (Prompt 9).

use std::fs;
use std::path::Path;

use ai_cleaner_core::git::auth::redact_tokens_for_log;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn tauri_config_enforces_strict_csp_and_hardening() {
    let conf_path = repo_root().join("gui/src-tauri/tauri.conf.json");
    let raw = fs::read_to_string(&conf_path).expect("read tauri.conf.json");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("parse tauri.conf.json");

    let app = &json["app"];
    assert_eq!(
        app["withGlobalTauri"].as_bool(),
        Some(false),
        "app.withGlobalTauri must be false"
    );
    assert_eq!(
        app["security"]["freezePrototype"].as_bool(),
        Some(true),
        "app.security.freezePrototype must be true"
    );
    let csp = app["security"]["csp"].as_str().expect("CSP string present");
    assert!(
        csp.contains("default-src 'self'"),
        "CSP must enforce default-src 'self': {csp}"
    );
    assert!(
        !csp.contains("unsafe-eval") && !csp.contains("eval"),
        "CSP must forbid eval: {csp}"
    );
}

#[test]
fn tauri_capabilities_forbid_shell_and_arbitrary_fs() {
    let cap_path = repo_root().join("gui/src-tauri/capabilities/default.json");
    let raw = fs::read_to_string(&cap_path).expect("read capabilities/default.json");
    let json: serde_json::Value = serde_json::from_str(&raw).expect("parse capabilities JSON");

    let windows = json["windows"].as_array().expect("windows allowlist array");
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].as_str(), Some("main"));

    let perms = json["permissions"].as_array().expect("permissions array");
    for perm in perms {
        let s = perm.as_str().unwrap_or_default().to_ascii_lowercase();
        assert!(!s.contains("shell"), "shell capability forbidden: {s}");
        assert!(!s.starts_with("fs:"), "arbitrary fs capability forbidden: {s}");
    }
}

#[test]
fn required_security_and_release_artifacts_exist() {
    let root = repo_root();
    for rel in [
        "docs/SECURITY-THREAT-MODEL.md",
        "docs/RELEASE.md",
        "docs/AV-EXCLUSIONS.md",
        "PRIVACY.md",
        "rust-toolchain.toml",
        "deny.toml",
        ".github/workflows/ci.yml",
        ".github/workflows/security-audit.yml",
    ] {
        let path = root.join(rel);
        assert!(path.is_file(), "missing required artifact: {}", path.display());
    }
}

#[test]
fn no_token_shaped_string_appears_in_redacted_logs_or_docs() {
    // Construct token-shaped test strings dynamically so source scans stay clean.
    let fake_ghp = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let fake_pat = format!("{}{}", "github_pat_", "11ABCDEFG_0123456789abcdef012345");
    let fake_gho = format!("{}{}", "gho_", "0123456789abcdef0123456789abcdef0123");
    let fake_ghu = format!("{}{}", "ghu_", "0123456789abcdef0123456789abcdef0123");

    let sample_log = format!(
        "auth failed tokens: {fake_ghp} {fake_pat} {fake_gho} {fake_ghu}"
    );
    let redacted = redact_tokens_for_log(&sample_log);
    for prefix in ["ghp_", "github_pat_", "gho_", "ghu_"] {
        assert!(
            !redacted.contains(prefix),
            "token prefix {prefix} leaked into redacted log: {redacted}"
        );
    }

    // Verify no real token prefix + long body sits inside shipped config/CI files.
    let root = repo_root();
    for rel in [
        "gui/src-tauri/tauri.conf.json",
        "gui/src-tauri/capabilities/default.json",
        "deny.toml",
        "rust-toolchain.toml",
        ".github/workflows/ci.yml",
        ".github/workflows/security-audit.yml",
    ] {
        let text = fs::read_to_string(root.join(rel)).expect("read config file");
        assert!(
            !text.contains("ghp_") && !text.contains("github_pat_"),
            "unexpected token-shaped string in {rel}"
        );
    }
}
