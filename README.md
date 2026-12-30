# AI-Cleaner

**AI-Cleaner** is a safe, local-first disk, dependency, port, and Git hygiene engine (`ai-cleaner` CLI + `ai-cleaner-daemon` background service) written in Rust.

- **Repository:** <https://github.com/Eashanoppo/ai-cleaner>
- **License:** Dual-licensed under `Apache-2.0 OR MIT` ([LICENSE](LICENSE), [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT))
- **Open-Core Boundary:** The CLI, core library, GUI bridge contract, and background daemon in this repository are open source. The paid desktop GUI application lives separately in `ai-cleaner-desktop` and is not part of this repository.

---

## Safety Constitution

- **Dry-run by default:** Every mutating command (`dedupe`, `prune`, `cache sweep`, `env-setup`) defaults to dry-run and requires `--apply` (plus `--yes` for destructive actions and the first 3 `dedupe --apply` runs per project).
- **Never deletes user source files:** Source trees, manifests, and non-reproducible build outputs (`dist/`, `build/`, `vendor/`, `Pods/`, `DerivedData/`, `src/`) are never pruned.
- **No telemetry or phone-home:** Zero analytics, zero background network calls, and zero credential persistence in SQLite or logs.
- **Same-filesystem quarantine & journaled recovery:** `prune` writes a SHA/BLAKE3 manifest first and atomically renames eligible directories into a same-filesystem quarantine; `dedupe` uses a write-ahead JSONL journal (`BEGIN -> STORED -> LINKED -> DONE`) and durable renames (`MoveFileExW` write-through on Windows, `rename` + parent `fsync` on Unix).
- **Lockfile-gated `prune`:** Reproducible dependency directories (`node_modules`, `.venv`) are only eligible when a real lockfile (or >= 95% pinned `requirements.txt`) is present and not referenced by `Dockerfile`, `docker-compose`, or CI workflows.
- **Agent-safe port killer:** `ports` / `kill` require a live `LISTEN` socket owned by the current user, enforce hard exclusions for AI agents and language servers (`claude`, `cursor`, `cursor-agent`, `opencode`, `antigravity`, `mcp`, `tsserver`, `rust-analyzer`, `pylance`), verify PID + start time + executable path (TOCTOU guard), and send graceful termination before escalating.
- **Audited `unsafe` boundary:** Every workspace crate except the isolated OS FFI module ([crates/core/src/sys.rs](crates/core/src/sys.rs)) enforces `#![forbid(unsafe_code)]`, verified in CI.

---

## Honest Scope

- **`dedupe` (`npm` `node_modules` only):** Deduplicates standard `npm` `node_modules` trees using hard links on NTFS / ext4 (keeping blobs ordinary writable so `npm ci` / `rimraf` never hit `EPERM`, with NTFS link-count sharding at 1000 links) and copy-on-write reflinks (`clonefile` / `FICLONE`) on APFS / btrfs / XFS. Projects using `pnpm`, Yarn Berry, or `bun` are skipped cleanly (`already store-backed`).
- **Audit & lockfile-gated quarantine only:** `.venv`, `.next`, `.turbo`, `.nuxt`, `.astro`, `.svelte-kit`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `__pycache__`, and `target/` are measured/audited and, where eligible, moved to same-filesystem quarantine via `prune` — never deduplicated into the CAS.
- **`wake` restoration:** Restores a hibernated project via atomic quarantine directory rename when still present, CAS blob replay if previously deduplicated and verified, or package-manager network restore (`npm ci` / `uv sync`) when blobs are absent.

---

## Quick Start

```bash
cargo build --release --locked
cargo run --locked -p ai-cleaner-cli -- doctor
cargo run --locked -p ai-cleaner-cli -- scan .
cargo run --locked -p ai-cleaner-cli -- status --share
```

See [docs/USER-MANUAL.md](docs/USER-MANUAL.md), [docs/SECURITY-THREAT-MODEL.md](docs/SECURITY-THREAT-MODEL.md), [docs/QUALITY-GATES.md](docs/QUALITY-GATES.md), [docs/AV-EXCLUSIONS.md](docs/AV-EXCLUSIONS.md), and [docs/RELEASE.md](docs/RELEASE.md) for usage, architecture, threat model, and signing details.

---

## Measured Results

No published cross-project benchmark recorded yet.
