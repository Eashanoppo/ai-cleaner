# Privacy Policy — AI-Cleaner

Effective date: 2026-12-28

## Zero Telemetry
- **Telemetry is OFF permanently by default**, and no code path in AI-Cleaner collects analytics, usage metrics, crash reports, device identifiers, or behavioral events.
- No telemetry can be enabled without an explicit future user action and separate release opt-in.

## What Never Leaves Your Machine
AI-Cleaner does **not** transmit:
- File paths, directory names, or project names
- Repository names, owners, or commit contents
- Hostnames, usernames, or OS identifiers
- Secret values or tokens

All scanning, deduplication, pruning, port inspection, and secret scanning execute 100% locally and work offline indefinitely.

## Explicit User-Initiated Network Calls Only
The only outbound network requests AI-Cleaner can ever perform are actions explicitly triggered by the user:
1. **GitHub API / Device Flow** (`track-push`, `git auth login`) — minimum scopes (`repo`, optional `read:org`) shown prior to approval; tokens stay in memory or the OS keychain via `keyring`, never in SQLite or config files.
2. **npm registry fetch** (`ai-cleaner verify --repair`) — only when repairing a drifted blob whose provenance exists and the local npm cache does not contain the tarball.

## Local Data Storage & Complete Deletion
Local state is stored exclusively in your OS-standard directories (inspect exact resolved paths with `ai-cleaner config`):
- Index database (`index.db`)
- Configuration file (`config.toml`)
- Content-addressed store and quarantine (`store/<fs_id>/`)
- Single-writer lock and loopback IPC address file

To permanently destroy the local index, store, configuration, and revert any managed shell environment variable edits:
```bash
ai-cleaner purge --all
```
(Add `--yes` for non-interactive confirmation after reviewing the listed paths.)
