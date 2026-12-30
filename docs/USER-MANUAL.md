# AI-Cleaner User Manual

Welcome to **AI-Cleaner**, a local-first disk auditor, `node_modules` deduplicator, lockfile-gated project pruner, port inspector, and Git/GitHub hygiene tool.

This manual covers both the open-source **CLI & background daemon** (`ai-cleaner` / `ai-cleaner-daemon`) and the **Desktop GUI** (`ai-cleaner-desktop`).

---

## 1. Safety Guarantees & Core Concepts

- **Dry-run by default:** Mutating commands (`dedupe`, `prune`, `cache sweep`, `env-setup`, `git setup-identity`) preview changes without modifying disk files until you pass `--apply`. Destructive or first-time actions also require `--yes`.
- **No source-file deletion:** User source directories (`src/`), manifests, and Class C build/dependency directories (`dist/`, `build/`, `vendor/`, `Pods/`, `DerivedData/`) are never pruned.
- **Same-filesystem quarantine (never `rm`):** `prune` writes a BLAKE3 manifest (`<project>/.ai-cleaner/prune-manifest.json`) and records it in SQLite first, then atomically renames eligible directories into `<store>/quarantine/` on the same volume.
- **Three-metric byte accounting:**
  - `apparent_bytes`: logical file sizes (`sum(st_size)`).
  - `allocated_bytes`: actual disk blocks (`sum(st_blocks * 512)` on Unix, NTFS `AllocationSize` on Windows).
  - `unique_inode_bytes`: allocated bytes counted once per distinct `(fs_id, inode)` so hard-linked duplicates are never double-counted.
- **Zero telemetry:** AI-Cleaner performs no analytics, phone-home requests, or background network calls. Network access occurs only when you explicitly run GitHub Device Flow login, `track-push`, `verify --repair` (fetching from npm), or `wake` when offline blobs are missing.
- **Hard agent/LSP protection:** `ports` and `kill` exclude AI coding agents and language servers (`claude`, `cursor`, `cursor-agent`, `opencode`, `antigravity`, `mcp`, `tsserver`, `rust-analyzer`, `pylance`), non-current-user processes, and system PIDs.

---

## 2. Installation & Starting the Product

### CLI & Daemon (Open Source)
Build from source or install a release archive:

```bash
cargo build --release --locked
```

This produces:
- `target/release/ai-cleaner` (`ai-cleaner.exe` on Windows)
- `target/release/ai-cleaner-daemon` (`ai-cleaner-daemon.exe` on Windows)

### Background Daemon (`ai-cleaner-daemon`)
The daemon owns single-writer SQLite access, watches indexed project roots using OS filesystem notifications (`notify`), runs Day-14 digest reminders (quiet hours respected), and exposes loopback IPC (`127.0.0.1`) for the CLI and desktop app.

```bash
# Run in foreground
ai-cleaner-daemon run

# Query live daemon status over loopback IPC
ai-cleaner-daemon status

# Drain active jobs, checkpoint WAL, and stop cleanly
ai-cleaner-daemon stop

# Install or remove OS logon autostart
ai-cleaner-daemon autostart install
ai-cleaner-daemon autostart uninstall
```

### Desktop GUI (`ai-cleaner-desktop`)
The desktop client connects to `ai-cleaner-daemon` over loopback IPC (and starts a sibling daemon automatically if none is running):

```bash
# Development mode
npm run tauri dev
```

---

## 3. First-Time Workflow (CLI)

1. **Check environment & filesystem probes:**
   ```bash
   ai-cleaner doctor
   ```
   Verifies OS elevation, Windows `LongPathsEnabled`, Linux `inotify` watch limits, single-writer lock state, and runs a real hard-link probe on each supported filesystem.
2. **Scan a workspace directory (read-only):**
   ```bash
   ai-cleaner scan --path /path/to/projects
   ```
   Discovers Git repos, worktrees (`.git` files), non-Git workspaces (`Cargo.toml` `[workspace]`, `package.json` `"workspaces"`, `pnpm-workspace.yaml`), and Python virtual environments.
   Use `--full` for a full walk or `--incremental` to attempt OS change-journal acceleration.
3. **Review indexed status & shareable summary:**
   ```bash
   ai-cleaner status
   ai-cleaner status --share   # redacts usernames, home paths, and repo/project names
   ```
4. **Open the live read-only terminal dashboard:**
   ```bash
   ai-cleaner tui
   ```

---

## 4. Command Reference

Global flag: `--json` emits structured JSON (`schema_version: 1`) for scripting on any command.

### Diagnostics & Auditing
| Command | Purpose |
| --- | --- |
| `ai-cleaner config` | Show resolved OS config/data/store paths and active settings. |
| `ai-cleaner fs` | List mounted filesystems, capabilities, and free space. |
| `ai-cleaner db` | Inspect SQLite WAL health, schema version, and row counts. |
| `ai-cleaner lock` | Inspect single-writer lock state and active writer PID. |
| `ai-cleaner doctor` | Run full environment diagnostics + live hard-link probe. |
| `ai-cleaner scan [--path <dir>] [--full \| --incremental]` | Read-only project and space audit. |
| `ai-cleaner projects [--path <dir>]` | List indexed projects (read-only). |
| `ai-cleaner hash <dir> [--thorough] [--hash-max-mb <N>]` | Stream-hash candidate files with BLAKE3. |
| `ai-cleaner repos [--path <dir>]` | List Git repositories and credential-stripped origin remotes. |
| `ai-cleaner untracked [--path <dir>]` | Score non-Git projects (>= 2 signals required to surface). |
| `ai-cleaner duplicates [--path <dir>] [--min-similarity <0-100>]` | Detect exact Git clones (`gix` root-commit SHA) and fuzzy non-Git duplicates. |

### `node_modules` Deduplication (`dedupe`, `verify`, `undo`, `store`)
*Scope: standard `npm` `node_modules` trees only. `pnpm`, Yarn Berry, and `bun` are skipped (`already store-backed`).*

1. **Preview deduplication (dry-run):**
   ```bash
   ai-cleaner dedupe --project /path/to/app
   ```
2. **Apply deduplication:**
   The first 3 `--apply` runs per project require explicit `--yes`:
   ```bash
   ai-cleaner dedupe --apply --yes --project /path/to/app
   ```
   - Uses **hard links** on NTFS / ext4 (ordinary writable files so `npm ci` / `rimraf` never hit `EPERM`; NTFS shards at 1000 links) and **copy-on-write reflinks** (`clonefile` on APFS, `FICLONE` on btrfs / XFS).
   - Writes every step to a write-ahead journal before renaming.
3. **Verify & repair drifted links:**
   ```bash
   ai-cleaner verify [--project <path-or-id>]
   ai-cleaner verify [--project <path-or-id>] --repair
   ```
4. **Undo a deduplication batch:**
   ```bash
   ai-cleaner undo --last
   ai-cleaner undo --batch <undo_token>
   ```
   Restores private writable copies verified against the CAS BLAKE3 digest.
5. **Manage the CAS store:**
   ```bash
   ai-cleaner store status   # blob count, refcounts, shards, quarantine usage
   ai-cleaner store verify   # re-hash every stored blob
   ai-cleaner store gc       # evict refcount-0 blobs past gc_after_days / size_cap_gb
   ai-cleaner store vacuum   # compact journal, purge expired quarantine, checkpoint WAL
   ```

### Tiered Prune & Wake (`prune`, `wake`)
- **Class A (always safe):** `__pycache__`, `.next`, `.nuxt`, `.turbo`, `.astro`, `.svelte-kit`, `.parcel-cache`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`.
- **Class B (lockfile-gated):** `node_modules` (requires `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, or `bun.lockb`), `.venv` (requires `uv.lock`, `poetry.lock`, or `requirements.txt` with >= 95% `==` pins).
- **Class C (never pruned):** `dist/`, `build/`, `vendor/`, `Pods/`, `DerivedData/`, `src/`, plus anything referenced by `Dockerfile`, `docker-compose`, or CI workflows.

```bash
ai-cleaner prune [--project <path-or-id>]                  # dry-run preview
ai-cleaner prune --apply --yes [--project <path-or-id>]    # move to same-FS quarantine
ai-cleaner prune --gc                                      # purge expired quarantine (only if restored)
ai-cleaner wake /path/to/project                           # restore via rename, CAS replay, or npm ci / uv sync
```

### Hidden Tooling Caches & Environment Setup (`cache`, `env-setup`)
Discovers `playwright`, `huggingface` (with multi-GB re-download warning), `npm`, `pip`, `uv`, `yarn`, `cargo`, and `gradle` caches, refusing to delete any directory held open by a running process:

```bash
ai-cleaner cache sweep                          # dry-run all categories
ai-cleaner cache sweep --category npm --apply --yes
```

Configure shared cache environment variables (`npm_config_cache`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`) in your shell profile without `PATH` shims:

```bash
ai-cleaner env-setup                            # preview diff
ai-cleaner env-setup --apply --yes [--agent-config <path>]
ai-cleaner env-setup --revert --yes             # restore exact original file bytes
```

### Git Identity, GitHub Auth, Secret Scanning & `track-push`
- **Inspect effective Git/SSH identity (never reads private keys or `.git-credentials`):**
  ```bash
  ai-cleaner git inspect-identity [--path <dir>] [--host github.com]
  ```
- **Add scoped `includeIf "gitdir:..."` profile (backs up `~/.gitconfig` first):**
  ```bash
  ai-cleaner git setup-identity --gitdir /path/to/work --name "Your Name" --email "you@example.com"
  ai-cleaner git setup-identity --gitdir /path/to/work --name "Your Name" --email "you@example.com" --apply --yes
  ```
- **GitHub Device Flow login (in-memory by default; `--persist` uses OS keychain, never SQLite):**
  ```bash
  ai-cleaner auth login --client-id <OAUTH_CLIENT_ID> [--org-scope] [--persist]
  ai-cleaner auth status --account <account>
  ai-cleaner auth logout --account <account>
  ```
- **Secret scanning (stores rule ID, path, line, severity, and 16-char BLAKE3 fingerprint — never raw secrets):**
  ```bash
  ai-cleaner secrets scan [--path <dir>]       # index + untracked non-ignored files
  ai-cleaner secrets history [--path <dir>]    # opt-in full commit history scan
  ```
- **Review and push an untracked project (defaults to `private`):**
  ```bash
  ai-cleaner track-push <dir> --account <owner> --repo <name> [--visibility private|public] [--branch main]
  ```

### Listening Ports & Dev Server Cleanup (`ports`, `kill`)
```bash
ai-cleaner ports               # dev servers and proxy forwarders (e.g. Docker/WSL)
ai-cleaner ports --all         # include unclassified non-dev listeners (agents/LSPs still excluded)
ai-cleaner kill <port> --yes   # TOCTOU-guarded stop (graceful signal first, then escalate)
```

### Complete Uninstall Cleanup (`purge`)
Reverts managed `env-setup` changes and permanently removes the local index DB, store, IPC file, lock, and config:

```bash
ai-cleaner purge --all --yes
```

---

## 5. Desktop GUI (`ai-cleaner-desktop`)

The desktop application provides 7 views backed by `ai-cleaner-core` and `ai-cleaner-daemon`:

1. **Overview:** Space breakdown charts, scan trigger, daemon status, and live progress indicator.
2. **Dedupe:** Searchable `node_modules` dedupe previews, reclaimable bytes, `--apply` confirmation modal, and one-click batch Undo.
3. **Prune & Wake:** Paginated Class A/B/C gating table, quarantine execution, and Wake restoration for hibernated projects.
4. **Caches:** Real cache category sizes, open-handle warnings, HuggingFace re-download notice, and confirmed sweeps.
5. **GitHub & Hygiene:** Grouped repositories, untracked projects, secret findings, and `track-push` preflight review (defaulting to private).
6. **Ports:** Live listening sockets, exposure badges (`loopback` vs `wildcard`), proxy forwarder notices, and TOCTOU-guarded dev-server stop.
7. **Settings:** Theme (`light` / `dark`), language switcher, daemon config updates (`size_cap_gb`, `gc_after_days`, `pause_on_battery`, quiet hours, `enable_auto`), shell `env-setup` apply/revert, and full data purge.

---

## 6. Configuration (`config.toml`)

Resolved per OS (never hardcoded):
- **Windows:** `%APPDATA%\AI-Cleaner\config.toml` (data: `%LOCALAPPDATA%\AI-Cleaner\`, default store: `%ProgramData%\AI-Cleaner\store`)
- **macOS:** `~/Library/Application Support/AI-Cleaner/config.toml`
- **Linux:** `$XDG_CONFIG_HOME/ai-cleaner/config.toml` (fallback `~/.config/ai-cleaner/config.toml`)

Example `config.toml` (all fields optional; missing or malformed files safely fall back to defaults):

```toml
[store]
root = "auto"
size_cap_gb = 25
gc_after_days = 30

[scan]
max_threads = 0          # 0 = auto CPU parallelism
io_priority = "low"      # "low" | "normal"
pause_on_battery = true
skip_paths = []
hash_max_mb = 64

[prune]
enable_auto = false      # strictly off by default
notify_after_days = 14
prune_after_days = 30

[prune.quiet_hours]
start = "22:00"
end = "08:00"

[links]
strategy = "auto"        # "auto" | "hardlink" | "reflink"
```

---

## 7. Exit Codes (CLI)

| Code | Meaning |
| --- | --- |
| `0` | Success (or intentional dry-run). |
| `1` | Usage / invalid CLI arguments. |
| `2` | Precondition failed or operation aborted cleanly (missing `--yes`, cross-volume, open handles, read-only/cloud-synced mount). |
| `3` | Partial scan failure (e.g., permission-denied paths skipped and reported). |
| `4` | Store integrity / BLAKE3 verification failure. |
| `5` | Single-writer lock already held by another live writer or daemon. |
