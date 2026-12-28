# Changelog

All notable changes to AI-Cleaner are documented here. Format follows Keep a Changelog.

## [0.1.0] - Unreleased
### Added
- Core foundation (`crates/core`): platform config, single-writer lock, SQLite WAL index, filesystem capability probing, BLAKE3 streaming hash cache, Windows long-path handling.
- Phase 0 read-only scanner & reporting: 3-metric space accounting (apparent, allocated, unique inode), exact Git clone detection (`gix`), fuzzy non-Git duplicate detection, deterministic `--share` redaction, credential-stripped `repos`, 4-signal `untracked` scorer.
- Content-addressed store (`crates/core/src/store/`): same-filesystem placement, writable blobs, NTFS link-count sharding (1000 threshold), group-commit WAL journal with crash recovery and compaction, whole-batch abort planner.
- Atomic `dedupe` / `verify` / `undo` with symlink protection, provenance recording, and dry-run confirmation gating.
- Tiered `prune` (Class A/B/C), manifest-first same-filesystem quarantine, `wake`, hidden `cache sweep`, zero-interception `env-setup` with revert, and single-writer background `daemon`.
- Git/GitHub module (`crates/core/src/git/`): argv-safe invocation, Device Flow auth with zero token persistence, `includeIf` identity setup with backup, tiered secret scanner, private-by-default `track-push` preflight.
- Real OS `ports` / `kill` inspector with AI-agent/LSP hard exclusions, proxy detection, and TOCTOU stop guard.
- Tauri v2 desktop client (`gui/`): React 19, TypeScript, Tailwind v4, Vite, offline fonts, 5-locale i18n, virtualised tables, strict CSP, daemon-routed IPC mutations.
- Security & release pass: `docs/SECURITY-THREAT-MODEL.md`, `docs/RELEASE.md`, `docs/AV-EXCLUSIONS.md`, `PRIVACY.md`, `rust-toolchain.toml`, `deny.toml`, `ai-cleaner purge --all`, AV guidance in `doctor`, CI matrix, mutation testing workflow, and Criterion benchmark harness.

### Changed
- Renamed the GitHub repository reference to `ai-cleaner` (retiring the previous repository name); GitHub automatically redirects existing clones and URLs. Binaries, crates, and data directories remain `ai-cleaner` / `ai-cleaner-cli` / `AI-Cleaner`.
- **2026-12-28 — Licensing boundary (Branch A, open-core):** Moved `gui/` out of this open-source repository to a separate commercial repository (`E:\ai-cleaner-desktop`) with `LICENSE-COMMERCIAL`. The Rust workspace (`crates/core`, `crates/cli`, `crates/daemon`, `crates/gui-bridge`) remains `Apache-2.0 OR MIT`. Added CI guards verifying `gui/` is absent and `LICENSE` matches `Cargo.toml`. No license checks, activation keys, or telemetry were added to the open-source crates.
