# Security Threat Model — AI-Cleaner

Status: Active baseline (reviewed against the current workspace source).  
Scope: `crates/core`, `crates/gui-bridge`, `crates/daemon`, `crates/cli`, and `gui/` (Tauri v2 desktop client).

## 1. Security Objectives
- Protect user credentials, source trees, and filesystem integrity on a local developer machine.
- Operate offline by default with zero telemetry, zero remote reporting, and zero hidden persistence.
- Fail closed and abort the entire batch whenever a precondition or integrity check fails.

## 2. Assets & Controls

| Asset | Sensitivity | Where it exists | Implemented Controls |
| --- | --- | --- | --- |
| **GitHub tokens** | Critical | In-memory `SessionToken`; optional OS keychain via `keyring` crate | Never written to SQLite, TOML config, logs, or crash dumps. Minimum OAuth scopes (`repo`, optional `read:org`) shown prior to Device Flow approval. Debug/redaction checks assert tokens matching `ghp_`, `github_pat_`, `gho_`, `ghu_` never enter logs (`crates/core/src/git/auth.rs`, `crates/core/tests/git_tests.rs`). |
| **SSH public fingerprints** | Low–Medium | Output of `ssh-keygen -lf` on `.pub` files | AI-Cleaner never reads `~/.ssh/id_*` private keys and never parses `~/.git-credentials` or Windows Credential Manager directly. Uses `git credential fill`, `ssh -G`, and public `.pub` files only (`crates/core/src/git/identity.rs`). |
| **Repository contents** | High | User working trees on disk; staging/push previews | Secret scanner inspects `git ls-files`, untracked non-ignored files, and `.gitignore` completeness (respecting `.gitleaks.toml` and `# gitleaks:allow`). Stores only `(rule_id, path, line, severity, fingerprint)` — never the secret text. Track & Push defaults to **private** and requires explicit confirmation naming account, repo, and visibility (`crates/core/src/git/secrets.rs`, `crates/core/src/git/track_push.rs`). |
| **File paths & hostnames** | Medium | Local SQLite `index.db`, CLI `--json`, `--share` output, IPC | `--share` redacts usernames, home paths, repository owners/names, and project names deterministically into anonymous labels (`p01`, `p02`, ...) with no path fragments (`crates/core/src/share.rs`). No file paths, repo names, or hostnames leave the machine. |
| **CAS content store** | High | `%ProgramData%\AI-Cleaner\store\<fs_id>\` / `$XDG_DATA_HOME/ai-cleaner/store/<fs_id>/` / `~/Library/Application Support/AI-Cleaner/store/<fs_id>/` | Placed on the same filesystem as served projects (never drive root); self-excluded from every scan. Blobs are verified by BLAKE3 before rename and on verify/undo. Write-ahead journal (`BEGIN -> STORED -> LINKED -> DONE`) with group commit and atomic compaction. Blobs remain ordinary writable files (NOT read-only) so `npm ci` and `patch-package` do not hit `EPERM`; immutability is enforced by drift detection (`crates/core/src/store/`). |

## 3. Adversary Profiles & Mitigations

### 3.1 Local Malware
- **Goal:** Steal tokens, tamper with store blobs to hijack future hard-linked projects, or hijack IPC.
- **Controls:**
  - Tokens are held in memory or OS keychain — never SQLite or plaintext config.
  - Every `verify`, `undo`, and `wake` re-hashes store blobs with BLAKE3 and refuses unverified restores.
  - Daemon IPC binds strictly to `127.0.0.1` loopback with versioned JSON frames (`IPC_PROTOCOL_VERSION`).
  - **Residual risk:** Malware executing with the same OS user UID can read user-writable files (including CAS blobs and running process memory). Code signing, OS endpoint protection, and `verify` drift detection mitigate distribution tampering and post-hoc silent corruption.

### 3.2 Another Local User (Shared Workstation)
- **Goal:** Poison shared store directories, read another user's index/config, or terminate another user's processes.
- **Controls:**
  - Index DB, config, lockfile, and IPC endpoint file reside inside the current user's OS config/data directories.
  - Process killing (`ports`/`kill`) hard-excludes processes not owned by the current user, PID 0/1/4, PID 1 direct children, AI agents/LSPs, and AI-Cleaner's own PID tree (`crates/core/src/ports.rs`).
  - No writing into other users' profiles.
  - **Residual risk:** On Windows, `%ProgramData%\AI-Cleaner\store\<fs_id>\` is a shared system root; ACL hardening during installer setup must restrict write access to the owning user/administrators group when packaging the MSI.

### 3.3 Hostile Cloned Repository
- **Goal:** Execute arbitrary commands via malicious branch names (`--upload-pack=...`), remote URLs, symlinks escaping project root, or nested `.git` traps.
- **Controls:**
  - Zero shell interpolation (`sh -c`, `cmd /c`) anywhere in Git execution; `gix` in-process or `Command::new("git")` with explicit argv arrays only.
  - Strict allowlist validation rejects argument-position values starting with `-` in branch names, repo names, and remote URLs (`crates/core/src/git/mod.rs`).
  - Symlinks are never followed, never hashed, and never replaced (`crates/core/src/dedupe.rs`, `crates/core/src/scanner.rs`).
  - Remote URL credentials are stripped before storing or displaying (`crates/core/src/repos.rs`).

### 3.4 Compromised Dependency / Supply Chain
- **Goal:** Inject malicious code via crates.io or npm packages during build.
- **Controls:**
  - `rust-toolchain.toml` pins the exact Rust toolchain version.
  - CI builds and tests run with `--locked` (`Cargo.lock` enforced).
  - `deny.toml` enforces `cargo deny` checks for advisories, licenses, bans, and duplicate crate audits.
  - Scheduled GitHub Actions workflow runs `cargo audit` and generates a CycloneDX SBOM.
  - Workspace lints set `unsafe_code = "deny"` and `clippy::all = "deny"`.

### 3.5 Malicious `.gitconfig`
- **Goal:** Hijack `git` calls via hostile `core.sshCommand`, credential helpers, or corrupt `[includeIf]` sections.
- **Controls:**
  - `setup-identity` is read-only by default, previews the exact diff, always backs up to `~/.gitconfig.bak.<ts>` before writing, and handles conflicting `user.*` / duplicate `includeIf` entries explicitly.
  - No automatic rewriting of `.git/config`.

### 3.6 Malicious Project Tree / Hostile Renderer
- **Goal:** Trick dedupe/prune into deleting source code, following symlink loops, exhausting file descriptors/AV, or passing arbitrary paths via Tauri IPC.
- **Controls:**
  - Tiered prune gating strictly forbids Class C (`dist/`, `build/`, `vendor/`, `Pods/`, `DerivedData`, `src/`, Dockerfile/CI-referenced dirs).
  - Prune writes `prune-manifest.json` first and atomically renames into same-filesystem quarantine — never `rm` on prune.
  - Dedupe planner checks open handles, `patches/`, cloud-sync markers, read-only mounts, free space (`required + 100 MB`), and NTFS link-count sharding (`1000 < 1023`), aborting the whole batch on any failure.
  - Tauri security: `withGlobalTauri: false`, `freezePrototype: true`, strict CSP (`default-src 'self'`), no shell/fs/http plugins, window-scoped capability list. Every mutating IPC command validates inputs strictly and refuses unindexed project paths (`gui/src-tauri/src/main.rs`).

## 4. Reporting & Remediation
- Run `ai-cleaner purge --all --yes` (after confirming) to destroy the local index, store, and config and revert recorded shell env edits.
- Re-run `ai-cleaner verify` after any suspected tampering or unclean shutdown.
