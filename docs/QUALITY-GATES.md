# Quality Gates, Phase Exit Criteria, Definition of Done & Release Checklist

Safety must be measurable, not asserted. Every item below tracks real verification status honestly.

## 1. Phase Exit Criteria

| Phase | Required Exit Gate | Current Status |
| --- | --- | --- |
| **Phase 0** | Filesystem-wide write monitor proves the app wrote nothing outside its own data directory. | **PARTIAL / PENDING** — Unit/integration tests cover self-exclusion, read-only scanner, and `data_dir` probe (`phase0_scanner.rs`, `phase0_complete.rs`). An OS-wide syscall/ETW/strace write-monitor run across a full host scan has **not** yet been executed. |
| **Phase 1** | 10,000-project fuzz corpus; 0 source-file mutations; 0 crash-injection failures; `npm ci` still succeeds on a deduped fixture; undo round-trips 100%. | **PARTIAL / PENDING** — Crash injection (100 iterations), Windows EPERM deletability, idempotency, and undo round-trip pass in `dedupe_tests.rs`. A 10,000-project fuzz corpus and live `npm ci` run on a deduped fixture have **not** yet been executed. |
| **Phase 2** | Prune never touches a Class C path in the corpus; `wake` restores >= 99.9% of manifest entries offline; open-handle refusal verified. | **PARTIAL / PENDING** — Class A/B/C gating matrix, manifest-first quarantine, identical-hash wake, and missing-blob reporting pass in `phase2_tests.rs`. Large corpus verification and dedicated cross-OS open-handle refusal benchmark remain CI/reference-host tasks. |
| **Phase 3** | No token in any log (asserted); injection corpus fully rejected; gitignored secrets produce zero findings. | **MET (TEST SUITE)** — Enforced by `git_tests.rs` and `security_release_tests.rs` (`redact_tokens_for_log`, `assert_no_token_in_log`, branch/repo/remote injection rejection, gitignored `.env` exclusion). |
| **Phase 5** | Signed artifacts; AV submission done; accessibility audit passes; offline mode works. | **PENDING** — Offline fonts/CSP/i18n/focus rings implemented; signed artifacts, EV certs, macOS notarization, AV submission, and automated axe/WCAG screen-reader audit are **not** yet completed. |

## 2. Mutation Testing Policy (`cargo-mutants`)
- Scoped strictly to: `store/mod.rs`, `store/blobs.rs`, `store/journal.rs`, `store/planner.rs`, `prune.rs`, and `dedupe.rs` (symlink policy).
- Workflow: `.github/workflows/mutants.yml`.
- **Release Blocker:** Any surviving mutant inside a precondition check, symlink guard, or link-count threshold check blocks release.

## 3. Definition of Done (Per Feature)
Every feature must check every box before merging as complete:
- [ ] Written specification with testable thresholds
- [ ] Unit tests covering edge cases and failure modes
- [ ] Integration test on a disposable filesystem
- [ ] Crash-injection test for any mutating code path
- [ ] Human-readable dry-run report (zero mutations by default)
- [ ] Documented failure modes and honest skip reasons
- [ ] Security review for any code touching credentials, Git, IPC, or the filesystem
- [ ] All user-facing UI strings extracted to `gui/src/i18n.ts` (`en`, `zh-CN`, `hi`, `es`, `pt-BR`)
- [ ] Accessibility labels, focus rings, and keyboard operation present

## 4. Release Checklist
- [ ] Version bump across root `Cargo.toml`, `gui/package.json`, `gui/src-tauri/Cargo.toml`, and `gui/src-tauri/tauri.conf.json`
- [ ] `CHANGELOG.md` updated with user-visible changes and breaking notes
- [ ] CI matrix green (`windows-x64`, `windows-arm64`, `ubuntu-22.04`, `ubuntu-24.04`, `macos-14`, `macos-13`)
- [ ] `cargo-mutants` shows 0 surviving mutants in safety-core preconditions
- [ ] Benchmark regression check passes (`<= 15%` regression)
- [ ] Signed artifacts on all platforms (Authenticode EV, Developer ID, `minisign`)
- [ ] macOS notarized (`notarytool submit --wait`) and stapled (`xcrun stapler staple`)
- [ ] Microsoft Security Intelligence false-positive submission completed & IDs logged in `docs/RELEASE.md`
- [ ] CycloneDX SBOM (`ai-cleaner.cdx.json`) generated and published
- [ ] `SHA256SUMS` and detached signatures published
- [ ] Documentation (`PRIVACY.md`, `docs/RELEASE.md`, `docs/SECURITY-THREAT-MODEL.md`, `docs/AV-EXCLUSIONS.md`) updated
- [ ] Rollback plan stated (previous signed installer retained + `ai-cleaner undo --last` + `ai-cleaner wake <project>`)
