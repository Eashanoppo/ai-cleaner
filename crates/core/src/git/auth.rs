//! Zero-persistence GitHub authentication (Device Flow + optional OS keychain
//! + fine-grained PAT fallback for SAML/SSO organizations).
//!
//! Safety Constitution S3 / Prompt 6 §1:
//! - Public client Device Flow (no backend, no client secret).
//! - Minimum real scopes: `repo`, plus `read:org` only when explicitly requested.
//! - Displays exact scope list BEFORE approval.
//! - Default is strictly in-memory for the session only (`SessionToken`).
//! - Optional persistence uses the OS keychain via the `keyring` crate —
//!   NEVER SQLite, NEVER a config file, NEVER a log, NEVER a crash dump.
//! - `debug_assert_no_token_leak` asserts no logged string matches `ghp_`,
//!   `github_pat_`, `gho_`, or `ghu_`.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{CleanerError, Result};

/// OS keychain service name used ONLY when the user explicitly opts into persistence.
pub const KEYRING_SERVICE_NAME: &str = "ai-cleaner.github";

/// Token prefixes that must NEVER appear in any log line or error message.
pub const SENSITIVE_TOKEN_PREFIXES: &[&str] = &["ghp_", "github_pat_", "gho_", "ghu_"];

/// GitHub Device Flow endpoints.
pub const GITHUB_DEVICE_CODE_URL: &str = "https://github.com/login/device/code";
pub const GITHUB_OAUTH_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";

/// In-memory session token whose `Debug` and `Display` always redact the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken {
    value: String,
    account: String,
    scopes: Vec<String>,
    persisted_in_keychain: bool,
}

impl SessionToken {
    pub fn new(
        value: impl Into<String>,
        account: impl Into<String>,
        scopes: Vec<String>,
        persisted_in_keychain: bool,
    ) -> Self {
        Self {
            value: value.into(),
            account: account.into(),
            scopes,
            persisted_in_keychain,
        }
    }

    /// Borrow the raw token strictly when attaching an outbound GitHub API header.
    pub fn expose_for_api_header(&self) -> &str {
        &self.value
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    pub fn is_persisted(&self) -> bool {
        self.persisted_in_keychain
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("value", &"<REDACTED>")
            .field("account", &self.account)
            .field("scopes", &self.scopes)
            .field("persisted_in_keychain", &self.persisted_in_keychain)
            .finish()
    }
}

impl fmt::Display for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionToken(account={}, <REDACTED>)", self.account)
    }
}

/// Returns `true` if `text` contains any GitHub token prefix (`ghp_`, `github_pat_`, `gho_`, `ghu_`).
pub fn contains_token_prefix(text: &str) -> bool {
    SENSITIVE_TOKEN_PREFIXES.iter().any(|p| text.contains(p))
}

/// Debug assertion verifying no logged string contains a raw GitHub token prefix.
pub fn assert_no_token_in_log(text: &str) {
    debug_assert!(
        !contains_token_prefix(text),
        "SECURITY VIOLATION: GitHub token prefix detected in log string"
    );
}

/// Scrub any known GitHub token prefix sequences from a string before logging.
pub fn redact_tokens_for_log(text: &str) -> String {
    let mut out = text.to_string();
    for prefix in SENSITIVE_TOKEN_PREFIXES {
        while let Some(pos) = out.find(prefix) {
            let end = out[pos..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(|rel| pos + rel)
                .unwrap_or(out.len());
            out.replace_range(pos..end, "<REDACTED_TOKEN>");
        }
    }
    out
}

/// Compute the minimum real OAuth scopes to request for GitHub Device Flow.
pub fn minimum_oauth_scopes(include_org_read: bool) -> Vec<String> {
    let mut scopes = vec!["repo".to_string()];
    if include_org_read {
        scopes.push("read:org".to_string());
    }
    scopes
}

/// Device Flow initiation response returned by GitHub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCodeResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// HTTP response abstraction allowing deterministic unit tests with zero network calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    pub retry_after_secs: Option<u64>,
}

/// Pluggable HTTP transport (real `curl` argv implementation or mock test transport).
pub trait HttpTransport {
    fn post_form(&self, url: &str, form_fields: &[(&str, &str)]) -> Result<HttpResponse>;
    fn request_json(
        &self,
        method: &str,
        url: &str,
        bearer_token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse>;
}

/// Safe `curl` transport passing sensitive headers via stdin (`--config -`) so
/// tokens never appear in OS process command lines / argv.
#[derive(Debug, Default)]
pub struct CurlTransport;

impl HttpTransport for CurlTransport {
    fn post_form(&self, url: &str, form_fields: &[(&str, &str)]) -> Result<HttpResponse> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "--max-time",
            "30",
            "-w",
            "\n%{http_code}",
            "-H",
            "Accept: application/json",
            "-X",
            "POST",
        ]);
        for (k, v) in form_fields {
            cmd.arg("--data-urlencode").arg(format!("{k}={v}"));
        }
        cmd.arg(url);

        let out = cmd
            .output()
            .map_err(|e| CleanerError::Config(format!("failed invoking curl: {e}")))?;
        parse_curl_output(&out.stdout, out.status.success(), &out.stderr)
    }

    fn request_json(
        &self,
        method: &str,
        url: &str,
        bearer_token: &str,
        json_body: Option<&str>,
    ) -> Result<HttpResponse> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-sS",
            "--max-time",
            "30",
            "-w",
            "\n%{http_code}",
            "-X",
            method,
            "--config",
            "-",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: ai-cleaner",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
        ]);
        if let Some(body) = json_body {
            cmd.args(["-H", "Content-Type: application/json", "-d", body]);
        }
        cmd.arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| CleanerError::Config(format!("failed spawning curl: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            // Pass Authorization header via stdin so the token is never exposed in argv.
            let header_line = format!("header = \"Authorization: Bearer {bearer_token}\"\n");
            let _ = stdin.write_all(header_line.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| CleanerError::Config(format!("curl execution failed: {e}")))?;
        parse_curl_output(&out.stdout, out.status.success(), &out.stderr)
    }
}

fn parse_curl_output(stdout: &[u8], success: bool, stderr: &[u8]) -> Result<HttpResponse> {
    if !success {
        let err = redact_tokens_for_log(&String::from_utf8_lossy(stderr));
        return Err(CleanerError::Config(format!("HTTP request failed: {err}")));
    }
    let text = String::from_utf8_lossy(stdout).to_string();
    let (body, status) = match text.rsplit_once('\n') {
        Some((b, code)) => (b.to_string(), code.trim().parse::<u16>().unwrap_or(0)),
        None => (text, 0),
    };
    Ok(HttpResponse {
        status,
        body,
        retry_after_secs: None,
    })
}

/// Step 1 of GitHub Device Flow: request a device/user code for `client_id` and `scopes`.
pub fn start_device_flow<T: HttpTransport>(
    transport: &T,
    client_id: &str,
    scopes: &[String],
) -> Result<DeviceCodeResponse> {
    let scope_str = scopes.join(" ");
    let resp = transport.post_form(
        GITHUB_DEVICE_CODE_URL,
        &[("client_id", client_id), ("scope", &scope_str)],
    )?;
    if resp.status != 200 {
        return Err(CleanerError::Config(format!(
            "GitHub device flow initiation failed (HTTP {})",
            resp.status
        )));
    }
    let parsed: DeviceCodeResponse = serde_json::from_str(&resp.body)
        .map_err(|e| CleanerError::Serialization(format!("invalid device flow response: {e}")))?;
    Ok(parsed)
}

/// Step 2 of GitHub Device Flow: poll GitHub until approval, denial, or expiry.
pub fn poll_device_flow<T: HttpTransport>(
    transport: &T,
    client_id: &str,
    device: &DeviceCodeResponse,
    scopes: &[String],
    max_attempts: u32,
    poll_sleep: Duration,
) -> Result<SessionToken> {
    for _ in 0..max_attempts {
        let resp = transport.post_form(
            GITHUB_OAUTH_TOKEN_URL,
            &[
                ("client_id", client_id),
                ("device_code", &device.device_code),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ],
        )?;
        let val: serde_json::Value = serde_json::from_str(&resp.body).map_err(|e| {
            CleanerError::Serialization(format!("invalid device token response: {e}"))
        })?;

        if let Some(access_token) = val.get("access_token").and_then(|v| v.as_str()) {
            let log_msg = "GitHub Device Flow approved; token held in memory only";
            assert_no_token_in_log(log_msg);
            tracing::info!("{log_msg}");
            return Ok(SessionToken::new(
                access_token,
                "github-device-session",
                scopes.to_vec(),
                false,
            ));
        }

        match val.get("error").and_then(|v| v.as_str()) {
            Some("authorization_pending") => {
                if !poll_sleep.is_zero() {
                    thread::sleep(poll_sleep);
                }
            }
            Some("slow_down") => {
                if !poll_sleep.is_zero() {
                    thread::sleep(poll_sleep.saturating_mul(2));
                }
            }
            Some("access_denied") => {
                return Err(CleanerError::Config(
                    "GitHub Device Flow denied by user; no token stored".into(),
                ));
            }
            Some("expired_token") => {
                return Err(CleanerError::Config(
                    "GitHub Device Flow code expired; please restart login".into(),
                ));
            }
            Some(other) => {
                return Err(CleanerError::Config(format!(
                    "GitHub Device Flow failed with error '{other}'"
                )));
            }
            None => {
                return Err(CleanerError::Config(
                    "GitHub Device Flow returned neither access_token nor error".into(),
                ));
            }
        }
    }

    Err(CleanerError::Config(
        "GitHub Device Flow timed out waiting for approval".into(),
    ))
}

/// Accept a fine-grained PAT fallback (for SAML/SSO organizations that block
/// third-party OAuth apps) and validate its basic format without logging it.
pub fn session_from_fine_grained_pat(
    pat: &str,
    account: &str,
    scopes: Vec<String>,
) -> Result<SessionToken> {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        return Err(CleanerError::Config("PAT must not be empty".into()));
    }
    if !(trimmed.starts_with("github_pat_") || trimmed.starts_with("ghp_")) {
        return Err(CleanerError::Config(
            "expected a fine-grained PAT ('github_pat_...') or classic token ('ghp_...')".into(),
        ));
    }
    Ok(SessionToken::new(trimmed, account, scopes, false))
}

/// Optionally persist a session token ONLY in the OS keychain via `keyring`.
/// Never writes to SQLite, config files, or logs.
pub fn store_token_in_keychain(account: &str, token: &SessionToken) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, account)
        .map_err(|e| CleanerError::Config(format!("OS keychain unavailable: {e}")))?;
    entry
        .set_password(token.expose_for_api_header())
        .map_err(|e| CleanerError::Config(format!("failed storing token in OS keychain: {e}")))?;
    Ok(())
}

/// Load a previously persisted token from the OS keychain via `keyring`.
pub fn load_token_from_keychain(account: &str) -> Result<Option<SessionToken>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, account)
        .map_err(|e| CleanerError::Config(format!("OS keychain unavailable: {e}")))?;
    match entry.get_password() {
        Ok(secret) => Ok(Some(SessionToken::new(secret, account, Vec::new(), true))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(CleanerError::Config(format!(
            "failed reading OS keychain: {e}"
        ))),
    }
}

/// Remove a persisted token from the OS keychain.
pub fn delete_token_from_keychain(account: &str) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE_NAME, account)
        .map_err(|e| CleanerError::Config(format!("OS keychain unavailable: {e}")))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(CleanerError::Config(format!(
            "failed deleting OS keychain entry: {e}"
        ))),
    }
}
