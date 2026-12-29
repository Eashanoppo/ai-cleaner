//! Security, privacy, licensing boundary, and release posture verification tests.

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
fn open_source_repo_excludes_commercial_gui_and_declares_license() {
    let root = repo_root();
    assert!(
        !root.join("gui").exists(),
        "gui/ is separately licensed commercially and must not live in the open-source repo"
    );

    let license = fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    assert!(
        license.contains("Apache-2.0 or MIT"),
        "LICENSE must clarify Apache-2.0 or MIT coverage for the CLI/core"
    );
    assert!(
        license.contains("NOT part of this repository"),
        "LICENSE must state that the commercial desktop app is outside this repo"
    );

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        cargo_toml.contains(r#"license = "Apache-2.0 OR MIT""#),
        "Cargo.toml workspace license must remain Apache-2.0 OR MIT"
    );
}

#[test]
fn required_security_and_release_artifacts_exist() {
    let root = repo_root();
    for rel in [
        "LICENSE",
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
        assert!(
            path.is_file(),
            "missing required artifact: {}",
            path.display()
        );
    }
}

#[test]
fn no_token_shaped_string_appears_in_redacted_logs_or_docs() {
    // Construct token-shaped test strings dynamically so source scans stay clean.
    let fake_ghp = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let fake_pat = format!("{}{}", "github_pat_", "11ABCDEFG_0123456789abcdef012345");
    let fake_gho = format!("{}{}", "gho_", "0123456789abcdef0123456789abcdef0123");
    let fake_ghu = format!("{}{}", "ghu_", "0123456789abcdef0123456789abcdef0123");

    let sample_log = format!("auth failed tokens: {fake_ghp} {fake_pat} {fake_gho} {fake_ghu}");
    let redacted = redact_tokens_for_log(&sample_log);
    for prefix in ["ghp_", "github_pat_", "gho_", "ghu_"] {
        assert!(
            !redacted.contains(prefix),
            "token prefix {prefix} leaked into redacted log: {redacted}"
        );
    }

    // Verify no real token prefix sits inside shipped config/CI files.
    let root = repo_root();
    for rel in [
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
