# AI-Cleaner PRD — Deep Review, Loophole Analysis, Feasibility & Gap Closure

**Document reviewed:** `ai_cleaner_product_requirements_document.md` (v1.0, Draft/Blueprint)
**Review date:** 2026-12-27
**Review type:** Technical due diligence, risk audit, scope feasibility
**Verdict in one line:** The product idea is strong and the wedge is real, but **four of the PRD's load-bearing claims are technically false as written**, the destructive core has **no safety model**, and the 12-week plan is roughly **2× optimistic**. Fixable — but only with a re-sequenced roadmap that ships read-only value first.

---

## 0. Executive Summary

### 0.1 What the PRD gets right

| Strength | Why it matters |
|---|---|
| The problem is real and underserved | AI coding agents do create dozens of throwaway projects; `node_modules` sprawl is a genuine 10–100 GB/year problem for active builders. |
| Rust core + CLI/TUI + Tauri GUI split | Correct architecture for sharing one safety-critical engine across surfaces. |
| "Never auto-push" is the right instinct | Auto-push is the single most dangerous feature in this category; the PRD correctly forbids it. |
| Human-in-the-loop on destructive actions | Aligns with the only acceptable model for a tool that deletes files. |
| Per-drive CAS instinct | The PRD correctly identifies that hard links cannot cross volumes. The instinct is right; the primitive is wrong (see P0-4). |
| Open-core with a paid GUI | Matches the actual buyer (the vibe coder who wants buttons, not flags). |

### 0.2 The five things that will sink it if unchanged

1. **"Zero-Breakage Guarantee" is not achievable with hard links.** A hard link is one inode with two names. Any in-place write to a linked file mutates *every* project sharing it — and corrupts the master copy in the store. The PRD's own headline feature (`patch-package`-style modification, `npm rebuild`, `.pyc` writes) triggers exactly this. This is not an edge case; it is a routine workflow.
2. **The 30-day auto-prune is not reproducible.** Deleting `node_modules`/`.venv` and "restoring in seconds without re-downloading" only works if the CAS still holds the exact blobs **and** the project has a lockfile. Vibe-coded projects frequently don't. The PRD has no CAS retention, no GC, no refcount, no prune manifest — so "wake" is a promise the architecture cannot keep.
3. **There is no safety model at all.** No dry-run, no rollback, no quarantine, no journaling, no crash recovery, no verification-before-mutation. For a tool whose primary action is *mutating and deleting dependency trees across an entire machine*, this is the single largest omission in the document.
4. **The "interception" and "process killer" features can destroy the thing they serve.** Claude Code, Cursor's agent, and most MCP servers are `node` processes. A name-based dev-server killer will kill the user's AI agent mid-task. The PATH shim is a man-in-the-middle on `npm`/`pip` with a blast radius of "every install on the machine."
5. **The performance and savings numbers are marketing, not metrics.** A cold full-device scan including hashing cannot finish in 15 s (the math is in §2.6), and 60–80% savings is unmeasured. If these ship as targets, the team will either miss them or quietly redefine them.

### 0.3 Feasibility verdict

| Component | Feasibility | Confidence |
|---|---|---|
| Read-only scanning & indexing | ✅ Fully feasible | High |
| SQLite project/repository index | ✅ Fully feasible | High |
| Hard-link deduplication of existing `node_modules` (npm) | ⚠️ Feasible with conditions | Medium-High — pnpm proves the mechanism; the *retroactive retrofit onto arbitrary existing trees* is the novel and hard part |
| Hard-link deduplication of `.venv` | ⚠️ Feasible but low value / higher risk | Medium — recommend descoping (see §6.3) |
| Git/GitHub multi-account grouping | ✅ Feasible (heuristics, not guarantees) | High for grouping, Low for "correct identity" |
| Secret scanning that gates a push | ⚠️ Feasible but must not be a hard gate | Medium |
| 30-day auto-prune + instant wake | ❌ Not feasible as specified | Requires CAS retention design, manifests, and lockfile gating |
| 15 s full scan incl. hashing | ❌ Not feasible | Cold-cache I/O bound; AV interference |
| RAM < 25 MB (daemon) | ✅ Feasible | High (Rust); **not** true of the Tauri GUI |
| Autonomous background daemon | ✅ Feasible | High |
| Tauri GUI in 4 weeks | ⚠️ Feasible only with a reduced feature set | Medium |
| Whole v1.0 in 12 weeks with 3 devs | ❌ Not feasible | Est. 18–24 weeks (§8) |

**Overall: the product is buildable. The PRD as written is not.** The delta is entirely in safety engineering, which the current roadmap budgets zero weeks for.

---

## 1. Structural Problems in the Document Itself

Before the feature-level findings, five document-level issues:

1. **No non-goals.** Nothing says what AI-Cleaner will *never* do (never modify source, never run as root, never push without per-action confirmation, never upload file content). For a destructive tool, non-goals are a safety feature, not documentation hygiene.
2. **No acceptance criteria.** Every requirement is a verb ("detect," "ensure," "rank") with no testable threshold. "Zero data loss" is not a criterion; "0 source files deleted across a 10,000-project fuzz corpus" is.
3. **No error/edge-case matrix.** The document describes the happy path of every feature. Disk-full, permission-denied, path-too-long, files-in-use, case-collision, symlink-escape, and DB-corruption behavior are all undefined.
4. **No threat model or data policy.** The app reads SSH keys, OAuth tokens, `.git/config`, and the contents of every file on every drive. There is no statement of what is stored, where, for how long, or who can read it.
5. **No competitive analysis.** The document never mentions pnpm — which *is* this architecture, shipping, today. That absence signals the authors may not know the prior art, which is the most dangerous kind of gap in a PRD.

---

## 2. Critical Loopholes (P0 — must fix before writing code)

### 2.1 P0-1: Hard links do not isolate anything — "each project retains its own isolated dependency tree" is false at the inode level

**What the PRD says (§3.2):** *"Zero-Breakage Guarantee: Each project retains its own isolated dependency tree (e.g., Project A uses `react@18`, Project B uses `react@19`) while saving 60–80% disk space."*

**Why the version example is misleading but the claim is still broken.** The `react@18` vs `react@19` case is actually fine — different content means different hashes means different blobs in the CAS. The PRD accidentally picked the one example that works. The problem is *identical* content: if Project A and Project B both contain `node_modules/react/index.js` with the same hash, they become **one inode**. From that moment:

| Event | Consequence |
|---|---|
| `patch-package` writes to `node_modules/react/index.js` | Project B's React is silently modified **and** the CAS master is corrupted. `patch-package` is an extremely common workflow. |
| `npm rebuild` compiles a native `.node` binary in place | Same — shared inode mutated. |
| A package writes to its own directory at runtime (some do — caches, generated schemas) | Cross-project contamination. |
| `pip install -e .` or any tool that rewrites `.venv` files | Cross-project contamination of Python environments. |
| mtime changes on the shared inode | Every project sharing it sees a new mtime → build caches (webpack, esbuild, turbopack, `make`) invalidate across projects. |
| On ext4 (no CoW) | In-place writes propagate. **Silent corruption.** |
| On btrfs/APFS (CoW) | Writes break the link and privatize a copy. **Correct, but silently loses the space saving** — and the PRD assumes savings persist. |

**Why "zero breakage" cannot be promised.** You cannot intercept writes to a hard link without either (a) a filesystem-level copy-on-write hook (doesn't exist portably), (b) making the store immutable so writes fail loudly, or (c) accepting drift and repairing it.

**Solution — replace the guarantee with a mechanism (this is the most important fix in the document):**

1. **Make CAS blobs immutable-by-default.** Write them `0444` and set the read-only attribute on Windows. On Linux, attempt `chattr +i` where permitted; fall back to mode bits. Effect: writes that would corrupt silently now fail with `EACCES`. A loud failure is a *feature* — the user re-runs `npm install` or the app re-privatizes the file.
2. **Detect drift.** Persist `path → blake3 hash → store blob id` for every link created. On every scan, compare current hash to the recorded hash. Divergence means someone wrote to a shared blob.
3. **Repair by re-fetch.** This is the elegant part the PRD misses: CAS content is **reproducible from the registry by hash**. A corrupted `react@18.3.1/index.js` can be re-downloaded from npm's tarball. The store is not a unique source of truth — it is a cache with a canonical upstream. Add `ai-cleaner verify --repair` that rehydrates divergent blobs from the npm/pip cache or registry.
4. **Exclude known-write paths from linking entirely.** If a project root contains `patches/` (patch-package) or the tree contains `.venv/lib/*/site-packages/*.egg-link` / `direct_url.json` pointing at the project (editable installs), skip that project or those subtrees.
5. **Retire the phrase "Zero-Breakage Guarantee."** Replace with: *"No user-authored source file is ever modified or deleted. Every dependency tree is restored bit-for-bit from a verified manifest. Any operation that cannot be proven safe in simulation is refused."* That is both true and stronger-sounding than a guarantee no engineer will believe.

**Severity:** P0. This is the product's core claim and it is currently false.

---

### 2.2 P0-2: The Day-30 auto-prune cannot be reversed, so "Safe Auto-Prune" is neither safe nor reversible

**What the PRD says (§3.4):** *"Day 30: Automatically delete only reconstructible bloat… Instant Offline 'Wake Up': One-click restoration that hard-links dependencies back from the global store in seconds without re-downloading."*

**Loopholes:**

- **"Reconstructible" is assumed, never verified.** A `node_modules` tree is reconstructible only if `package-lock.json` exists and is consistent. A `.venv` is reconstructible only if `pyproject.toml`/`uv.lock`/`poetry.lock` or a pinned `requirements.txt` exists. Vibe-coded projects overwhelmingly have **unpinned** `requirements.txt` (`pip install fastapi` with no `==`). Reconstruction then produces a *different* environment than the one the user tested. That is silent breakage, which is worse than obvious breakage.
- **`.venv` is not just packages.** It contains `pyvenv.cfg` (interpreter path), `bin/python` (symlink), `bin/activate` scripts, and — critically — **editable installs**. A `pip install -e .` inside the venv points back at the project. Deleting the venv loses that registration; the project imports fine, then fails at runtime.
- **Deleting `dist/` and `.next` can break running things.** A `file:` dependency, a served static bundle, a Docker `COPY dist/`, or a deployment artifact. `dist/` is also sometimes committed and load-bearing.
- **Deleting `node_modules` under a running dev server** produces confusing ENOENT errors, and on Windows, files in use cannot be deleted at all (sharing violations) — the delete will partially succeed, leaving a half-tree.
- **`vendor/` (PHP/Composer) and `Pods/` (iOS) are sometimes committed and required.** Neither appears in the PRD's list, but a naive "reconstructible bloat" heuristic will find them.
- **No manifest is written before deletion**, so "restore exactly what was there" is impossible. The PRD's own architecture can't support its own promise.

**Solution — make prune a transaction, not a delete:**

1. **Prune only when reproducibility is provable.** Gate on lockfile presence + integrity:
   - npm: `package-lock.json` (or `yarn.lock`/`pnpm-lock.yaml`) present and consistent with `package.json`.
   - Python: `uv.lock` or `poetry.lock`, or a `requirements.txt` where ≥95% of pins are `==`.
   - No lockfile → **do not prune**; report "not reproducible" instead. This single rule eliminates the largest class of silent breakage.
2. **Write a prune manifest first.** Before deleting anything, serialize `{path, size, blake3, store_blob_id, mtime, mode}` to `<project>/.ai-cleaner/prune-manifest.json`. This is what makes `wake` exact rather than approximate.
3. **Quarantine, don't delete.** Move to `<drive>/.ai-cleaner-store/quarantine/<project-id>/<timestamp>/` on the same filesystem (a rename is atomic and instant, cross-device copy is not). Auto-purge quarantine after N days or when the store exceeds a budget. This gives a real rollback window at zero cost.
4. **Never delete `dist/`, `build/`, `vendor/`, `Pods/`, or anything referenced by a `Dockerfile`/`docker-compose.yml`/CI config.** Restrict the auto-prune list to `node_modules`, `.venv`, `__pycache__`, `.next`, `.turbo`, `.nuxt`, `.astro`, `.svelte-kit`, `target/`.
5. **Refuse to prune if a process has an open handle inside the tree** (Windows: enumerate handles; Linux: `/proc/*/cwd` + open fds). Present "in use by PID 1234 (`next dev`) — stop it first."
6. **Wake = manifest replay.** Restore by re-linking from the store by blob id; fall back to `npm ci`/`uv sync` if the blob is missing, and tell the user it's a network restore.

**Severity:** P0. Currently this feature deletes the wrong things and cannot undo it.

---

### 2.3 P0-3: The Content-Addressable Store has no lifecycle — it grows forever and can't support `wake`

**What the PRD says:** create a per-drive CAS; move one master copy there; link duplicates to it.

**What's missing:** the store is treated as a write-only bucket. There is no:

- **Reference counting** — how many projects currently link to each blob?
- **Garbage collection** — when a project is deleted, does its blob stay forever? (Unbounded growth; the tool that saves disk space becomes a disk-space consumer.)
- **Retention policy** — if the user deletes Project A, and it was the *only* linker of `left-pad@1.0.0`, is the blob kept for potential `wake`? For how long?
- **Integrity verification** — blobs can be corrupted by P0-1, by disk error, or by the user.
- **Repair path** — see P0-1 solution #3.
- **Store placement rules** — see P0-4.

**Solution — specify the store contract explicitly:**

```
Blob lifecycle:  DISCOVER → LINK(refcount++) → UNLINK(refcount--) → EVICT
GC policy:       blob with refcount 0 is eligible for eviction after 30 days
                 (configurable 0 = aggressive, -1 = never, for "wake" safety)
Integrity:       blake3 re-verified on every scan; divergent blob → repair-from-registry
Budget:          hard cap (e.g. 25 GB) with LRU eviction of refcount-0 blobs;
                 user warned at 80%
Self-exclusion:  the store directory is never scanned, deduped, or pruned by itself
```

Add a CLI: `ai-cleaner store status|verify|repair|gc|vacuum`.

**Severity:** P0. Without this, the "wake" feature is fictional and the store is a leak.

---

### 2.4 P0-4: "Per-drive" is the wrong primitive — it must be per-*filesystem*, with four documented exceptions

**What the PRD says:** *"one hidden global Content-Addressable Store per drive/partition (e.g., `C:\.ai-cleaner-store`, `D:\.ai-cleaner-store`)."*

**Why it's wrong:**

1. **Linux has no drive letters.** It has mount points, bind mounts, and network mounts. The correct key is `stat().st_dev` (the device ID of the filesystem), not a path prefix. The PRD's design cannot be implemented as written on its own second target platform.
2. **btrfs subvolumes share `st_dev` but reject cross-subvolume hard links.** `st_dev` alone is *insufficient* on btrfs — a project on `@/home` cannot link to a store on `@/`. You must additionally query the subvolume ID (`FS_IOC_GET_SUBVOL_INFO` / `stat` subvolume field) and treat each subvolume as a separate store domain. Getting this wrong produces `EXDEV` at runtime on a mainstream filesystem.
3. **Filesystems where hard links don't exist or don't work as assumed:**

   | Filesystem | Hard links? | Required behavior |
   |---|---|---|
   | NTFS | ✅ (max 1024 links/file) | Primary target |
   | ext4 | ✅ | Primary target |
   | XFS | ✅ | Primary target |
   | btrfs | ⚠️ Yes, but not across subvolumes | Per-subvolume store |
   | **ReFS** | ❌ Not supported | Detect → skip with explanation |
   | **FAT32 / exFAT** | ❌ | Detect → skip (USB sticks, SD cards, some external drives) |
   | **SMB / NFS / 9p** | ❌ or unreliable | Detect (`statfs` magic) → skip |
   | **WSL2 `/mnt/c`** | ❌ (drvfs/9p) | Detect → skip; huge for vibe coders |
   | **APFS (macOS)** | ✅ but **reflink is better** | Use `clonefile` — instant, CoW-safe |
   | **ZFS** | ✅ (but reflink preferred) | Use `FICLONE` where available |
   | **OverlayFS (containers)** | ⚠️ | Out of scope; detect and skip |

4. **`C:\.ai-cleaner-store` is a poor location on Windows.** A hidden folder at the root of the system drive is what malware does, and it will trip AV heuristics and confuse users. `C:\ProgramData\AI-Cleaner\` is the conventional, correct location (ACLs, no UAC friction, expected by enterprise tooling).
5. **`/\.ai-cleaner-store` is a FHS violation on Linux.** Root-level directories require elevation and pollute `/`. Correct: `$XDG_DATA_HOME/ai-cleaner/store` **on the same filesystem as the projects** — which may mean *per-filesystem* stores under a single user data root, or a store adjacent to the project tree.

**Solution:** Rewrite the store placement as:

> *The store is keyed by filesystem identity, derived from `statfs`/`st_dev` (plus btrfs subvolume ID). One store per filesystem. If the filesystem does not support hard links, that filesystem is reported as "deduplication unavailable (reason)" and the tool still offers prune/report. Store root: Windows `%ProgramData%\AI-Cleaner\store`, Linux `$XDG_DATA_HOME/ai-cleaner/store`, with a per-filesystem subdirectory keyed by fs identity. Never at a drive root. Never on a network or removable filesystem. The app self-excludes its own store from all scans.*

**Severity:** P0 — the design as written does not compile on Linux and fails at runtime on ReFS/FAT/WSL2/btrfs-subvolumes.

---

### 2.5 P0-5: The "AI Agent Interception" PATH shim is high-blast-radius, low-coverage, and redundant

**What the PRD says (§3.2, Approach B):** *"Provide lightweight `PATH` shims/wrappers and a one-click AI Agent Auto-Config… so agents pull from the global store instead of re-downloading."*

**Why it's a bad trade:**

- **Blast radius.** Shimming `npm`/`pip` means every install on the machine now runs through your code. A bug in argument forwarding, TTY detection, exit-code propagation, signal handling, or stdin/stdout streaming breaks *all* package management — not just the agent's. This is the worst possible failure domain for a v1 feature.
- **Low coverage.** Agents invoke package managers in ways that bypass a PATH shim constantly: `npx`, `corepack`, `pnpm`, `bun`, `deno`, `uv`, `poetry`, direct `node_modules/.bin/*` paths, inside Docker containers, inside WSL, inside CI. You will shim a minority of invocations while carrying the full risk.
- **It's redundant.** The PRD already lists the *correct* mechanism in the same bullet: `PIP_CACHE_DIR` and `npm_config_cache` are pure environment configuration — safe, reversible, and they solve the *download* problem completely. And Approach A (post-hoc deduplication of materialized trees) solves the *disk* problem. A **file watcher that notices a fresh `node_modules` and dedupes it in the background** delivers "prevention" with zero interception risk.
- **Security optics.** An unsigned third-party binary that inserts itself ahead of `npm` on PATH is behaviorally indistinguishable from a supply-chain attack. Expect AV/EDR flagging and enterprise bans (see P1-6).

**Solution:** Replace "PATH shim" with a **three-layer, zero-interception prevention stack**:

1. **Layer 1 — Cache redirection (ship this).** Set `npm_config_cache` / `PIP_CACHE_DIR` / `UV_CACHE_DIR` to a per-filesystem managed cache, and document the change + one-click revert. This is a config file write, fully reversible, and it eliminates redundant *downloads* (the PRD's stated goal).
2. **Layer 2 — Post-hoc watcher (ship this).** Detect newly-created `node_modules`/`.venv` (fsevents/`ReadDirectoryChangesW`/inotify on project roots only), then dedupe asynchronously with a concurrency cap so it never competes with the user's own I/O.
3. **Layer 3 — Agent config writer (opt-in, and it writes *config files*, not PATH).** Append `PIP_CACHE_DIR` to the agent's env config (`.claude/settings.json`, `.cursor/mcp.json`-adjacent env, `~/.config/opencode/*`) rather than shimming binaries. Never place an executable earlier on `PATH` than the real tool.
4. **Retire the shim.** If a shim is ever built, it must be a *diagnostic* shim (`--dry-run` reporting of what an install would deduplicate), never an enforcement shim, and must be installed only with an explicit, explained, per-user opt-in and an obvious uninstaller.

**Severity:** P0 (risk), P2 (value) — the risk-to-value ratio is inverted.

---

### 2.6 P0-6: The 15-second full scan and the 60–80% savings claim are not achievable as written

**The 15-second claim, arithmetic:**

- 500,000 files at a realistic 4 KB average = **2 GB of content**.
- BLAKE3 on modern x86 with SIMD: ~2–3 GB/s single-threaded; multi-threaded helps, but you become **I/O bound**, not CPU bound.
- Cold NVMe random 4 KB reads: ~500 MB/s–1 GB/s effective. 2 GB / 0.75 GB/s ≈ **2.7 s** just to *read* — for a 4 KB average. But real `node_modules` averages far larger files; a machine with 40 JS projects at 500 MB each is **20 GB**, which at 1 GB/s cold is **20+ seconds for hashing alone**, before walking, before SQLite inserts, before antivirus.
- **Windows makes it worse.** `jwalk` is materially slower on NTFS than `getdents` on Linux; Windows Defender inspects files on first access, which multiplies the cost of the very first scan; and `ReadDirectoryChangesW`/USN is a different code path entirely.
- The 15 s figure is achievable **only** for a metadata-only walk of a warm dentry cache — which is not what the PRD describes (it explicitly stores *file hashes*).

**The savings claim, arithmetic:**

- npm **already** deduplicates downloads via `~/.npm/_cacache` (content-addressable). So the "re-downloading identical libraries" framing in §1 is partly wrong: the *network* cost is mostly already amortized. The real cost is **re-materialized extraction** — `node_modules` holds N extracted copies.
- Deduplicating extracted copies genuinely saves space — but the ceiling is set by *how much content is byte-identical across projects*, which varies enormously (platform-specific binaries differ; different versions differ; scoped packages differ). A realistic measured range on npm-heavy machines is **40–70%**, and 60–80% is plausible only for the most uniform fleets.
- **Python saves far less.** `pip`/`uv` already cache wheels centrally, and `.venv`s are typically 50–500 MB with high internal diversity. Claiming 60–80% there is not credible.

**Solution — split the metrics and make them measurable:**

| Metric (revised) | Target |
|---|---|
| Metadata-only walk, warm cache, 500k entries | ≤ 15 s (achievable) |
| Metadata-only walk, cold cache | ≤ 90 s |
| **Incremental re-scan** (USN journal on Windows / `inotify`+mtime on Linux) | ≤ 5 s |
| Hash backfill | Background, capped at 25% of one core, resumable |
| Dedup savings, npm-only, ≥10 projects | 40–70% (measured, reported per-machine, never promised) |
| Dedup savings, Python | Report-only; do not advertise a number |
| Daemon idle RSS | ≤ 25 MB (daemon only; Tauri WebView2 is 100–200 MB and must be reported separately) |

Also add: **never hash a file larger than the dedup benefit** (skip > 64 MB blobs unless configured), **prefilter by `(size, name)`** before hashing (a cheap `size`+`basename` prefilter eliminates most non-duplicates without reading bytes), and **cache hashes by `(size, mtime, inode)`** so re-scans skip unchanged files entirely.

**Severity:** P0 (credibility). If the team hits 40 s and 45%, the PRD's numbers become a public failure.

---

### 2.7 P0-7: Secret scanning as a hard push gate creates both false blocks and false assurance

**What the PRD says (§3.3):** *"Automatically scan projects for hardcoded API keys… and uncommitted `.env` files before allowing a push."*

**Two logical errors:**

1. **"Uncommitted `.env` files" is a category error.** If `.env` is uncommitted *and* correctly `.gitignore`d, it will not be pushed — flagging it is a **false positive** that trains users to click through warnings. If it is untracked *and not ignored*, it will be pushed only if the user `git add`s it. The meaningful checks are: (a) is `.env` in `.gitignore`?, (b) is it in the index?, (c) is it in the tree of the commit being pushed? The PRD checks the wrong thing.
2. **The scanner cannot see the past.** A secret committed six months ago is already in history and is already exposed — a working-tree scan finds nothing. Scanning must cover **the full history of the refs being pushed**, which is a different (and much more expensive) operation. Scanning only the working tree provides *false assurance*, which is worse than no scanning.

**And the gating problem:** a regex/gitleaks-style scanner on a real codebase produces a steady stream of false positives (example keys, test fixtures, docs, base64 blobs). A **hard gate** means legitimate pushes get blocked, users disable the scanner, and you've delivered zero security. A **soft gate** means users click through, and you've delivered near-zero security. Neither is the PRD's implied outcome.

**Solution — redefine the feature as "evidence, not permission":**

1. **Scan the right artifacts:** `git ls-files` (index) + the tree of every ref being pushed + `.gitignore` correctness, using a curated ruleset (gitleaks rules are a reasonable baseline) plus Shannon-entropy detection for unstructured secrets.
2. **History scan as an explicit, separate, opt-in operation** (`ai-cleaner secrets history`) — because it's expensive and users should choose when to run it.
3. **Tiered severity instead of a gate:**
   - `CRITICAL` (live-pattern AWS key, private key block, `.pem`, `id_rsa`) → **block** the push with a precise path:line and a one-click "add to .gitignore + amend" path.
   - `HIGH` → **require explicit acknowledgment** (typed confirm), never silent.
   - `LOW/INFO` → **report only**, never block.
4. **Pre-push preview (the real safety net):** before any push, show the user a **redacted list of files that will be committed**, with sizes and a diffstat, and require confirmation. This catches the class of mistake that pattern-matching cannot: committing the wrong thing.
5. **Never write scanned content to the index or logs.** Store only `(repo_id, rule_id, path, line, fingerprint, severity)`. Storing matched secret material in SQLite would make the tool a credential-harvesting target.

**Severity:** P0 (logic) — the feature as specified is checking the wrong artifacts and will produce both false blocks and false assurance.

---

### 2.8 P0-8: Credential handling has no threat model, and an unsigned binary doing this will be flagged as malware

**What the PRD says:** *"Automatically parse `.git/config` and SSH/OAuth credentials to group all local projects by their associated GitHub account."*

**What that sentence actually means:** the application reads `~/.ssh/id_*`, `~/.git-credentials` (plaintext on many Linux systems), Windows Credential Manager entries, and `gh`'s token store, then persists derived data in a local SQLite database.

**Loopholes:**

- **This is a credential-aggregation attack surface.** A bug that writes a token to a log file, a crash dump, or an error message is a credential leak. There is no stated rule that secrets are *never* written to disk by the app.
- **Parsing other tools' credential stores is fragile and hostile.** Git Credential Manager's Windows Credential Manager entries, `libsecret` on Linux, and `gh`'s keyring are all implementation details of other projects that change without notice. The PRD treats them as a stable API.
- **GitHub OAuth requires a confidential client for the web flow** — i.e., a backend server holding a client secret. The PRD has no backend, no token-exchange design, and no statement of whether tokens are stored or exchanged per-session. This is a *fundamental architecture gap*, not a detail.
- **Org/SSO tokens don't work with a plain PAT.** Any customer with SAML SSO (i.e., every B2B customer the PRD targets in §2) needs an org-authorized token; the PRD doesn't mention SSO, org policies, or fine-grained PAT scopes.
- **Enterprise AV/EDR will flag this.** An unsigned binary that reads SSH keys, reads the credential manager, modifies `PATH`, creates hidden directories at drive roots, and deletes files is a textbook malware behavioral cluster. Without code signing and a reputation plan, the product will be quarantined on first run for a meaningful share of users.

**Solution:**

1. **Write a threat model before writing code** (STRIDE, one page, reviewed). Enumerate assets (tokens, SSH keys, repo contents, file paths), adversaries (local malware, other local users, a malicious repo, a compromised dependency), and explicit non-goals.
2. **Default to zero persistence of secrets.** Never store tokens. Use the OS keychain via `keyring` crate for anything that must persist; prefer **ephemeral, in-memory, per-session tokens** obtained via **GitHub Device Flow** (public client, no backend, no client secret). Device Flow is the correct answer to "no backend server."
3. **Never read private keys.** Do not parse `~/.ssh/id_*`. Instead, determine the *effective* SSH key the way Git does — `GIT_SSH_COMMAND`/`core.sshCommand` + `ssh -G` resolution — and compare **public key fingerprints** (`ssh-keygen -lf` on the `.pub`). Public fingerprints are not secrets and are sufficient to detect identity mismatch.
4. **Never parse `~/.git-credentials` or the Windows Credential Manager directly.** Use `git credential fill` (the supported interface) to ask Git for a credential, and never log the result.
5. **Code-sign everything from day one.** Windows: Authenticode (EV cert for immediate SmartScreen reputation). macOS: Developer ID + notarization. Linux: reproducible builds + `signify`/`minisign` checksums. Submit to Microsoft for AV false-positive remediation *before* launch. Budget real time and money for this — it is a launch blocker, not a polish task.

**Severity:** P0. This is the difference between a tool and a trojan, and the PRD doesn't currently distinguish them.

---

### 2.9 P0-9: The process killer can kill the AI agents it exists to serve

**What the PRD says (§3.5):** *"detect forgotten background dev servers (`node`, `vite`, `next-server`, `python`, `uvicorn`)… one-click kill switch."*

**Why this is dangerous:** `node` and `python` are the *most overloaded process names in modern development*. A naive name match will flag:

- **Claude Code, Cursor's agent, OpenCode, and most MCP servers** — all `node`. Killing these mid-task destroys the user's active session, and in the case of a long-running agent, loses work.
- **Language servers** (TypeScript's `tsserver`, Pylance, rust-analyzer) — killing them breaks the editor.
- **The user's actual production process** if they run something locally that matters.
- **Watchers and build daemons** that auto-restart (`nodemon`, `pm2`, `vite` HMR) — the "kill" appears to fail and the port stays busy, which is worse UX than not offering the feature.
- **The app's own daemon** if it's ever `node`-based (it isn't, but a plugin could be).

**Solution — classify by behavior, not by name:**

1. **Require a listening socket.** Only consider a process "a dev server" if it owns a `LISTEN` socket on a loopback address. This single filter eliminates LSPs, MCP servers without a port, and most false positives.
2. **Score by evidence, and require multiple signals:**
   - `LISTEN` socket on loopback (`:3000`, `:5173`, `:8000` are strong hints but not proof) — *required*
   - cwd is inside a detected project — *strong*
   - cmdline contains a dev-server flag (`dev`, `serve`, `--watch`, `vite`, `next`, `uvicorn`) — *strong*
   - parent process is a shell in a project directory — *supporting*
   - started > 30 min ago and CPU below threshold — *supporting*
   - **cmdline matches a known agent (`claude`, `cursor-agent`, `opencode`, `mcp`) → hard exclude, never kill**
3. **Never kill without a two-step confirm** that names the project, the port, the PID, and the age, and offers "stop" vs. "snooze this project."
4. **Prefer graceful shutdown** (`SIGTERM` → wait → `SIGKILL`); on Windows, prefer closing the console/job object over `TerminateProcess`.
5. **Detect auto-restart** and, if the port is re-bound within 10 s, report "supervised process — stop the supervisor instead" rather than looping.
6. **Kill only processes owned by the current user**, never elevated, never a system process, never `PID 1`/`systemd`/`init` children of the OS.

**Severity:** P0. As written, this feature's most likely first real-world action is terminating the user's AI agent.

---

### 2.10 P0-10: No dry-run, no rollback, no crash safety — the safety model is entirely absent

**What the PRD has:** "Never delete user source code."

**What it needs:** an explicit, testable safety architecture. The features in this PRD mutate thousands of files across an entire machine. The following are non-negotiable and none of them are in the document:

| Requirement | Specification |
|---|---|
| **Dry-run by default** | Every mutating command (`dedupe`, `prune`, `wake`, `store gc`, `kill`) supports `--dry-run` and **defaults to dry-run for the first N runs per project** until the user explicitly opts in to auto-apply. |
| **Simulation-before-mutation** | Build the complete intended mutation plan (source path, destination blob, link op, refcount delta) in memory; validate every precondition (same filesystem, link count < limit, blob hash matches, no open handles, no patch-package conflict); **abort the entire batch on any failure**. |
| **Atomicity** | Dedupe a file as: copy-to-store → fsync → verify hash → create temp link → `rename` over original → unlink original. The `rename` is atomic; a crash leaves either the old file or the new link, never neither. |
| **Write-ahead journal** | Append `(op_id, path, blob_id, phase)` to `<store>/journal.log` before each mutation; on startup, replay incomplete ops to completion or roll back. |
| **Quarantine over delete** | All deletions are same-filesystem renames into quarantine (P0-2 #3). |
| **Verification pass** | After every mutation batch, re-walk and verify: every expected path exists, every hash matches, link counts are sane. Report a signed summary. |
| **Undo** | `ai-cleaner undo --last` replays the journal in reverse, restoring originals from quarantine. |
| **Crash/kill tests in CI** | Kill the process with `SIGKILL` at every journaled phase, 100×, then assert tree integrity. This is the only way to trust a filesystem mutator. |

**Severity:** P0 — and note this is **the largest unbudgeted cost** in the roadmap (see §8).

---

## 3. High Risks (P1 — fix before v1.0)

### P1-1: Multi-account "Identity Guard" promises certainty it cannot deliver

- **The PRD says "ensure each repository uses the correct… identity."** Correct *according to what*? Inferring intent from the remote host (`github.com` vs `github.com` with different orgs) is a heuristic that fails for personal repos under an org, forks, and repos with mixed history. There is no ground truth without the user.
- **The actual native mechanism is missing.** Git has a supported, per-directory conditional identity system: `includeIf "gitdir:~/work/"` in `~/.gitconfig`. This is the industry-standard fix and the PRD never mentions it. A tool that writes per-repo `user.name`/`user.email` into each `.git/config` fights the user's own global config and breaks when they clone elsewhere.
- **Solution:** (a) read-only *detection* and warning by default; (b) one-click **`includeIf` writer** that generates a correct `~/.gitconfig` block per directory pattern, with a preview and a backup of the original file; (c) per-repo `user.*` override only as an explicit opt-in with a warning that it doesn't travel with the clone; (d) support `core.sshCommand` + `url.insteadOf` for key-per-host routing; (e) **never** silently rewrite a `.git/config` — always back it up first.
- **Also missing:** SSO/SAML org authorization, fine-grained PAT scopes, org-level token policies, and what happens when a token expires mid-flow.

### P1-2: "Untracked project" detection will produce a false-positive storm

A folder that isn't a Git repo is not necessarily an "untracked project." Naive detection will flag:

`node_modules`, `.venv`, `__pycache__`, `.next`, `target/`, caches (`~/.cache`, `~/Library/Caches`, `%LocalAppData%`), **the app's own CAS store**, WSL distro roots (`~/wsl`), Docker volumes, datasets and model weights, `.terraform`, `vendor/`, **nested repos inside a monorepo**, **git worktrees** (which have a `.git` *file*, not a directory — naive `is_dir(".git")` checks misclassify them), **submodules**, **bare repos**, and **the same project reached via multiple paths**.

**Solution:**
1. Define a **project signature** as a scoring function, not a boolean: presence of a manifest (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `*.csproj`) = strong; presence of a lockfile = strong; presence of `.git` = authoritative-negative for "untracked"; `src/` + `README` = weak.
2. Handle `.git` **files** (worktrees/submodules) as Git-tracked, and never treat a worktree as a separate untracked project.
3. **Self-exclude** the store, quarantine, temp, and the app's own data directory — by canonical path, not by string prefix.
4. **Respect a global/user ignore list** seeded with the common cache/venv/weights paths, and learn from user "dismiss" actions.
5. **Collapse nested matches**: a repo containing 8 sub-projects is 1 tracked project, not 9 untracked ones.
6. **Require ≥2 signals** before surfacing, and never auto-act — this is a *report*, not a queue to be pushed.

### P1-3: Cloud-sync folders + hard links = data amplification and possible sync corruption

OneDrive, Dropbox, Google Drive, iCloud Drive, and Nextcloud clients do not preserve hard links consistently. Deduplicating a project inside a synced folder will either (a) upload every project's `node_modules` in full — **increasing** cloud usage and bandwidth, or (b) confuse the sync client into duplicating or conflicting. Same class of problem with network shares and with backup software (Time Machine, Veeam) that may store the store and all projects separately, defeating the savings on the backup target.

**Solution:** Detect sync-managed roots (known path patterns + `FSCTL_...`/`xattr`/`com.dropbox.*` markers), mark them **"dedupe disabled (cloud-synced)"** by default, and offer only report/prune there. Document the backup interaction in an FAQ.

### P1-4: "Space saved" will be computed incorrectly under hard links

`du` and `os.path.getsize` sum apparent sizes per path. After dedupe, summing project trees double-counts every shared inode, so the dashboard will **overstate savings** (or, if computed naively the other way, understate). The PRD's headline metric is therefore likely to be wrong on day one.

**Solution:** Compute savings as `Σ(apparent size of all project trees) − Σ(unique inode size across those trees + store overhead)`, using `st_ino`/`st_nlink` to count each inode once. Report both "logical reclaimed" and "net after store overhead." Never report a per-project number that doesn't account for sharing.

### P1-5: The business model has a structural hole — no recurring revenue against ongoing maintenance

- **One-time $15–29 vs. perpetual maintenance.** Tauri major versions, GitHub API deprecations, Windows/macOS releases, new package managers (`bun`, `deno`, `uv`), and AV false-positive remediation are *ongoing* costs with no recurring revenue to fund them. Every open-core tool that chose one-time pricing for a desktop app eventually added a subscription or a paid cloud tier.
- **The free CLI cannibalizes the paid tier.** If the free OSS CLI does everything (scan, dedupe, prune, wake), the only paid value is the GUI and the daemon. That's a thin moat — and a GUI wrapper is the *least* defensible paid feature, because the audience that pays for GUIs is also the audience least able to evaluate whether the CLI already does it.
- **B2B "audit logs" implies infrastructure.** Audit logs that a team can actually use mean centralized storage, retention, access control, and a security review — i.e., a backend, which the PRD doesn't have. A local log file is not an audit log.
- **No answer for:** license activation/verification, offline use, refunds, seat management, or what happens when the licensing server is unreachable (the correct answer is "the app keeps working").

**Solution:** Pick a model that survives contact with maintenance: (a) free CLI forever as the growth/trust engine, (b) paid **"Pro" as a subscription or a one-time + paid updates** (e.g., $29 for v1 + $15/yr for updates, or $5/mo), (c) B2B tier explicitly scoped to *what a local app can deliver* (config-file-based policy distribution, exported signed audit reports) — or drop the audit-log claim until there's a backend.

### P1-6: Missing platform — macOS, WSL2, ARM64

- **macOS is the largest gap.** Tauri's and the vibe-coding community's center of gravity is macOS. The PRD targets "Windows (NTFS) & Linux" and omits macOS entirely. On APFS the correct primitive is **`clonefile`/reflink**, not hard links — instant, copy-on-write-safe, and strictly better (this is why pnpm has a clonefile path on APFS). Omitting macOS forfeits a large share of the target audience and forfeits the one platform where the mechanism is *safest*.
- **WSL2 is where a huge fraction of vibe coding happens**, and `/mnt/c` is 9p/drvfs — no hard links. The tool must detect and explain, not silently fail.
- **ARM64** (Apple Silicon, ARM Windows on Copilot+ PCs) is free with Rust but needs a stated support matrix and CI runners.

**Solution:** Add macOS (APFS, clonefile-first) to the v1 target, or explicitly declare it out of scope with a dated plan. Add a support matrix table covering Windows 10/11 x64+ARM64, macOS 13+ x64+ARM64, Ubuntu 22.04/24.04 + Fedora, and WSL2 (degraded mode).

### P1-7: Legal, licensing, and compliance are entirely absent

- **No license chosen.** Open-core requires a deliberate license boundary: if `core` is GPL and the GUI is proprietary, the GUI's linking model must be clean (separate process, or GPL-with-exception, or a commercial license). This decision is expensive to reverse and is not in the PRD.
- **No EULA/ToS/disclaimer.** A tool that deletes files and manages credentials needs an explicit limitation of liability, and the B2B tier will be asked for a DPA and security documentation.
- **GDPR/CCPA:** the app reads file paths and hashes across a machine; if any telemetry exists (even crash reports containing paths), a privacy policy and a lawful basis are required.
- **Package-manager ToS:** hard-linking installed packages locally is fine, but *redistributing* blobs or operating a shared store across users/machines would need review.

**Solution:** Decide the license boundary now (recommend `core` = Apache-2.0 OR MIT with a CLA, GUI = proprietary), add an EULA + privacy policy + security.md (disclosure policy), and define a data-retention statement for the index (paths/hashes, no content, local-only, deletable with one command).

---

## 4. Medium & Low Risks (P2)

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| P2-1 | **Long paths on Windows** — `node_modules` routinely exceeds 260 chars | Silent failures, partial trees | Long-path-aware manifest, `\\?\` prefix, explicit length check with a clear error |
| P2-2 | **Permission/elevation** — drive-root writes, cross-user process kills, service install | UAC prompts, or silent failure | Run unelevated by default; enumerate the exact ops needing elevation and request per-op with justification; document it |
| P2-3 | **Daemon autostart** across 3 OSes | Feature silently absent | Windows: Task Scheduler (logon trigger) or service; Linux: systemd user unit + `loginctl enable-linger`; macOS: LaunchAgent. Ship an uninstaller that removes them |
| P2-4 | **Single-writer discipline** — CLI, daemon, and GUI all touch the SQLite index | Corruption, lost updates | One writer (daemon); CLI/GUI go through it via local IPC socket; WAL mode; busy_timeout; documented rebuild path |
| P2-5 | **Inotify watch limits** — Linux default `max_user_watches` = 8192; watching 50 projects × 100k files is impossible | Watcher silently stops | Watch **project roots and depth-1 only**; detect overflow and fall back to periodic mtime sweeps; document `fs.inotify.max_user_watches` |
| P2-6 | **Windows `ReadDirectoryChangesW` buffer overflow** | Lost events | Use larger buffers, detect `ERROR_NOTIFY_ENUM_DIR`, rescan the affected root |
| P2-7 | **Case-insensitive collisions / trailing dots / reserved names on Windows** | Write failures | Normalize and validate paths per-platform before mutation |
| P2-8 | **Unicode normalization (NFC/NFD)** — macOS vs Linux filenames | Missed duplicates, hash mismatches | Hash **content** (not names) for dedupe; store paths as bytes; document the choice |
| P2-9 | **Notification fatigue** — 14-day reminders across 60 projects | Uninstalls | Daily digest at most; quiet hours; global "snooze all"; a hard cap of N notifications/day; per-project mute |
| P2-10 | **Disk-full during CAS move** | Partial state | Pre-flight free-space check (`required = largest blob + margin`); journal rollback on ENOSPC |
| P2-11 | **SQLite at scale / corruption** | Broken index | WAL, `PRAGMA integrity_check` on startup, one-command rebuild, index is *derived data* — never the source of truth |
| P2-12 | **Multi-user machines** | Scanning other users' files, permission storms | Only scan paths readable by the current user; skip with a count, never elevate to read others' data |
| P2-13 | **Battery/thermal** — background hashing on a laptop | Fan noise, user annoyance | Pause on battery by default; cap I/O priority (`Ionice`/`SetFileInformationByHandle` priority); pause when the user is actively compiling |
| P2-14 | **No uninstall story** | Orphaned shims, stores, daemons | `ai-cleaner uninstall` that reverts config writes, removes the daemon, and deletes the store *after* confirming no links remain |
| P2-15 | **Accessibility, i18n, theming, DPI** | Excludes users; looks unpolished | WCAG AA, keyboard-first CLI/TUI, i18n from day one (vibe coding is global — zh, hi, es, pt), dark/light, per-monitor DPI |
| P2-16 | **Telemetry** | Trust | Strictly opt-in, no content, no paths by default, visible "what is sent" page, one-click purge |

---

## 5. Missing Sections — ready to paste into the PRD

### 5.1 Non-Goals (new section)

> **AI-Cleaner will never:**
> 1. Modify, move, or delete **user-authored source files** under any circumstance, including "orphaned" files.
> 2. Push, commit, or create a remote repository without an explicit, per-action confirmation naming the target account, repo name, and visibility.
> 3. Run as root/administrator for routine operation.
> 4. Read, store, or transmit private keys, tokens, or file contents outside the local machine.
> 5. Place an executable ahead of a real package manager on `PATH`.
> 6. Operate on a filesystem that does not support safe linking without first informing the user.
> 7. Act on a project while another process holds an open handle inside it.
> 8. Delete anything without a same-filesystem quarantine window.
> 9. Auto-update without signed artifacts and a user-visible changelog.
> 10. Collect telemetry unless the user opts in.

### 5.2 Safety Model (replaces "Zero-Breakage Guarantee")

> **Guarantees (all testable):**
> - **G1 — Source preservation.** No file outside the enumerated reconstructible set is ever mutated or deleted. Verified by an invariant test suite across a 10,000-project fuzz corpus.
> - **G2 — Bit-exact restoration.** Every pruned tree is restorable byte-for-byte from a persisted manifest, provided the manifest's blobs are still in the store (otherwise a network restore is performed and disclosed).
> - **G3 — Simulation before mutation.** Every destructive operation first computes and validates a full plan; any precondition failure aborts the entire batch with no partial changes.
> - **G4 — Crash safety.** All mutations are journaled and resumable. `SIGKILL` at any journaled phase leaves a consistent tree (CI-enforced).
> - **G5 — Reversibility.** Every operation is undoable for a configurable window (default 30 days) via quarantine.
> - **G6 — Transparency.** Every operation produces a signed, human-readable report of exactly what changed.
>
> **Explicitly NOT guaranteed:** that a third-party tool writing into a shared dependency tree cannot affect another project. Such writes are detected and repaired, not prevented.

### 5.3 Data & Privacy Policy (new section)

> - **Stored locally:** project paths, file sizes, content hashes, Git remote URLs (host + owner + repo, never credentials), dependency names/versions, timestamps.
> - **Never stored:** file contents, environment variables, secret values, SSH private keys, access tokens.
> - **Never transmitted off-device** unless the user opts into crash reporting (paths redacted) or initiates a GitHub action (which necessarily sends the repository content they approved).
> - **Deletion:** `ai-cleaner purge --all` destroys the index and store in one command.
> - **GitHub tokens:** obtained via Device Flow, held in memory for the session, never written to disk.

### 5.4 Platform Support Matrix (new section)

| Platform | Dedupe | Prune | Notes |
|---|---|---|---|
| Windows 10/11, NTFS | ✅ hard links | ✅ | Primary target; long-path handling required |
| Windows, ReFS | ❌ | ✅ | Report "unsupported filesystem" |
| Windows, exFAT/FAT32 | ❌ | ✅ | Removable media |
| Linux, ext4/XFS | ✅ | ✅ | Primary target |
| Linux, btrfs | ⚠️ per-subvolume | ✅ | Subvolume ID required in store key |
| Linux, ZFS | ✅ (FICLONE preferred) | ✅ | |
| macOS, APFS | ✅ clonefile | ✅ | **Recommended addition to v1** |
| WSL2 `/mnt/*` | ❌ | ✅ | Explain drvfs limitation |
| SMB/NFS | ❌ | ✅ | Excluded |
| Containers/OverlayFS | ❌ | ✅ | Out of scope |

### 5.5 Error & Edge-Case Matrix (new section — currently absent)

| Condition | Behavior |
|---|---|
| Disk full during CAS write | Pre-flight check; abort batch; journal rollback; clear error |
| Permission denied on a file | Skip, count, report; never elevate silently |
| File in use (Windows sharing violation) | Skip subtree; report the owning PID; suggest stopping it |
| Path > 260 chars (Windows) | Use `\\?\`; if still invalid, skip and report |
| Symlink pointing outside project | Never follow for hashing; treat as a link, preserve as a link; detect escapes |
| Symlink loop | Detect via visited-inode set; skip |
| Case-colliding filenames on a case-insensitive FS | Detect and skip with an explanation |
| Read-only mount | Skip the entire filesystem |
| Hash mismatch after copy | Abort; do not create the link; quarantine the bad blob |
| Link count at FS limit | Fall back to copy or skip |
| Index corrupt | Detect on startup; offer rebuild; the index is derived data |
| Concurrent CLI + daemon + GUI | Single-writer IPC; queue operations |
| Unknown manifest type | Classify as "unknown project," never auto-prune |

### 5.6 Acceptance Criteria & Definition of Done (new section)

Every feature must ship with: (1) a written spec with testable thresholds, (2) unit tests for the pure logic, (3) integration tests on a disposable filesystem image per supported FS, (4) a crash-injection test for any mutating path, (5) a dry-run report that a non-technical user can read, (6) documentation of failure modes, (7) a signed-off security review for anything touching credentials or the filesystem.

### 5.7 Testing Strategy (new section)

- **Disposable-filesystem harness:** loop-mount ext4/btrfs/xfs images and a VHDX for NTFS in CI; run every mutating command against seeded trees; assert with a tree-diff oracle (`rsync --dry-run`-style) that only intended paths changed.
- **Property-based fuzzing** (`proptest`) on path handling, hash equality, and manifest serialization.
- **Crash injection:** `SIGKILL`/`TerminateProcess` at every journal phase × 100 iterations.
- **Golden-tree corpus:** real `npm install`/`pip install` outputs of 50 representative projects, checked in, used as the dedupe fixture.
- **Chaos:** concurrent installs while dedupe runs; disk-full simulation; AV-enabled scans.

---

## 6. Corrected Technical Design

### 6.1 The store, correctly specified

```
Identity:   filesystem UUID (Windows: volume serial + FS type; Linux: statfs f_fsid)
            + btrfs subvolume ID when applicable
Location:   Windows  %ProgramData%\AI-Cleaner\store\<fs-id>\
            Linux    $XDG_DATA_HOME/ai-cleaner/store/<fs-id>/
            macOS    ~/Library/Application Support/AI-Cleaner/store/<fs-id>/
Layout:     blobs/<blake3[0:2]>/<blake3>     (content-addressed, 0444, read-only attr)
            quarantine/<project-id>/<ts>/     (same fs, rename-based, auto-expiring)
            journal.log                       (write-ahead, append-only, fsync'd)
            meta.db                           (refcounts, manifests, drift records)
Policy:     refcount-based GC; refcount-0 evictable after 30 d (configurable);
            hard size cap with LRU eviction of refcount-0 blobs; verify-on-scan;
            repair-from-registry for divergent blobs; self-excluded from all scans
```

### 6.2 The dedupe algorithm (transaction form)

```
1. PLAN      walk target tree → candidates = files with identical (size, name) prefilter
2. PREFILTER hash only candidates (blake3, cache by (size, mtime, ino))
3. RESOLVE   group by full hash; pick the canonical blob (prefer one already in store)
4. VALIDATE  same filesystem? link count < limit? no patch-package conflict?
             no open handles? blob hash matches manifest? → else ABORT entire batch
5. JOURNAL   append one record per file (op_id, path, blob_id, phase=BEGIN)
6. EXECUTE   per file: copy→store (if absent) → fsync → verify hash →
             link(temp) → rename over original → unlink original → phase=DONE
7. VERIFY    re-walk; assert every path exists with the expected hash and nlink
8. REPORT    emit signed summary: files linked, bytes reclaimed (inode-corrected),
             skipped (with reasons), repaired, and the exact undo command
```

### 6.3 Scope recommendation: npm first, Python as report-only

- **npm is where the space is.** `node_modules` runs 300 MB–2 GB per project and duplicates heavily. Retroactive hard-linking of existing trees is the genuinely novel, defensible feature — pnpm proves the mechanism but requires *adopting pnpm*; AI-Cleaner's value is that it works on trees that already exist.
- **Python is a poor first target.** `pip`/`uv` already cache wheels centrally, `.venv`s are smaller and more internally diverse, editable installs and `.pyc` writes make them write-heavy, and reconstruction is usually unpinned. Deduping `.venv` carries most of the risk for a fraction of the reward.
- **Recommendation:** v1 dedupes **npm only**; for Python, ship **prune + report + ghost-venv detection** (which is genuinely valuable and safe), and consider `uv`-native dedupe later (`uv` already hardlinks from its cache, so there's little left to win).

### 6.4 The "prevention" stack, without interception

| Layer | Mechanism | Risk | Ships in |
|---|---|---|---|
| 1 | Cache env redirection (`npm_config_cache`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`) | None (config, reversible) | Phase 1 |
| 2 | Project-root watcher → async dedupe of new `node_modules` | Low | Phase 2 |
| 3 | Agent config writer (writes env/config files for Cursor, Claude Code, OpenCode) | Low | Phase 2 |
| 4 | Report "this install would have deduplicated X GB" | None | Phase 1 |
| ~~5~~ | ~~PATH shim~~ | **High** | **Cut** |

---

## 7. Revised Roadmap & Effort Estimate

### 7.1 Re-sequencing principle: the trust ladder

The PRD jumps straight to "autonomous mutation." For a tool whose users are asked to trust it with their entire machine, the sequence must be **Observe → Report → Dry-run → Opt-in mutate → Opt-in automate**. Each rung earns the right to the next, and each ships value independently.

| Phase | Weeks | Scope | Ships value? | Risk |
|---|---|---|---|---|
| **0 — Read-only audit** | 1–3 | Scanner, indexer, `scan`/`status`/`repos`/`untracked`/`duplicates`/`ports`, space report, **no mutation at all** | ✅ "I found 47 GB" — shareable, viral, zero risk | None |
| **1 — Dedupe npm, dry-run first** | 4–9 | Store, journal, simulation, dedupe+undo, verify/repair, link-count & FS guards, quarantine | ✅ The headline feature | Medium (contained by simulation + undo) |
| **2 — Prune & wake** | 10–13 | Manifests, lockfile gating, quarantine, `wake`, daemon lifecycle, notifications | ✅ | Medium |
| **3 — Git/GitHub** | 14–17 | Device Flow auth, multi-account grouping (read-only), `includeIf` writer, secret scan (tiered), track-and-push with preview | ✅ | Medium-High (credentials) |
| **4 — Process/ports** | 18–19 | Socket-based classification, two-step kill | ✅ | Low-Medium |
| **5 — Tauri GUI** | 20–24 | Dashboard, Projects, GitHub Radar, Cache Sweeper, Ports; installers; **code signing** | ✅ (the paid tier) | Low |
| **Buffer** | +20% | Crash testing, AV remediation, docs, i18n | — | — |

**Total: ~24 weeks with 3 experienced Rust developers (≈72 dev-weeks).** The PRD's 12 weeks / 36 dev-weeks is roughly half of what the feature set requires once safety engineering is counted. A credible minimum for a *safe* v1 with GUI is **18 weeks**; 12 weeks buys a demo, not a product.

### 7.2 The kill list (what to cut to hit a real deadline)

| Cut | Why |
|---|---|
| PATH shims | Worst risk/value ratio in the document (P0-5) |
| `.venv` deduplication | Low value, high risk; `uv` already solves it (§6.3) |
| RAM monitoring as a "goal" | Port-to-PID is useful; "RAM management" is a commodity OS feature |
| Docker/Cargo dedupe (future) | Fine as future, but don't let it shape v1 architecture |
| "Stack Insights" dashboard | Nice-to-have; it's a SQLite `GROUP BY`, ship it late |
| B2B audit logs | Requires a backend the PRD doesn't have (P1-5) |
| Multi-account *auto-enforcement* | Keep detection + `includeIf` writer; drop the "ensure" promise (P1-1) |

### 7.3 What Phase 0 buys that nothing else does

A read-only audit is (a) the fastest path to a shareable artifact ("AI-Cleaner found 47 GB of duplicate dependencies on my machine"), (b) the best onboarding — users grant trust before granting write access, (c) a **free corpus** for calibrating the real savings numbers before you promise them, and (d) zero risk of a launch-day data-loss headline. If the project runs out of runway after Phase 0, it still shipped something people want.

---

## 8. Revised Success Metrics (replacing §6)

| Metric | Target | Measurement |
|---|---|---|
| **Source-file deletions** | 0, ever | Invariant test suite + fuzz corpus |
| **Crash-consistency** | 0 corrupt trees across 10k crash injections | CI job |
| **Simulation coverage** | 100% of mutating ops validate a full plan before acting | Code review + test |
| **Undo success rate** | 100% within the quarantine window | Integration test |
| **Metadata walk, 500k entries, warm** | ≤ 15 s | Benchmark on 3 reference machines |
| **Incremental re-scan** | ≤ 5 s | Benchmark |
| **Daemon idle RSS** | ≤ 25 MB | Benchmark (daemon only) |
| **GUI RSS** | ≤ 350 MB (WebView2 is heavy; report honestly) | Benchmark |
| **npm dedupe savings** | 40–70% measured, reported per machine, never promised | Telemetry (opt-in) + case studies |
| **Dedupe throughput** | ≥ 2 GB/s on NVMe | Benchmark |
| **False-positive rate, untracked projects** | < 5% on a labeled corpus | Eval |
| **Secret scan precision** | ≥ 95% on a labeled corpus; CRITICAL recall ≥ 99% | Eval against gitleaks corpus |
| **Notification opt-out rate** | < 10% | Telemetry |
| **Uninstall completeness** | 0 orphaned files/dirs/services | Test |

---

## 9. Open Questions for the PRD Author

1. **macOS** — is the omission deliberate? If so, what's the plan, given that macOS is where the clonefile primitive is safest and the vibe-coding audience is densest?
2. **GitHub auth** — is there any backend, or is this strictly Device Flow / PAT? This determines whether the B2B tier is possible at all.
3. **Team & runway** — how many engineers, and is 12 weeks a real constraint or an aspiration? The answer changes the scope recommendation.
4. **Prior art** — has the team evaluated pnpm's approach and `npkill`/`czkawka`/`rmlint`/`WizTree`? The differentiator needs to be stated explicitly against them.
5. **Licensing boundary** — which license for `core`, and how is the proprietary GUI legally separated?
6. **Is there appetite to ship read-only first?** It's the single highest-leverage change to this plan.
7. **What's the position on telemetry**, and does any investor/customer requirement depend on it?

---

## 10. Summary of Recommended PRD Changes

| # | Change | Priority |
|---|---|---|
| 1 | Delete "Zero-Breakage Guarantee"; replace with the six testable guarantees (§5.2) | P0 |
| 2 | Add immutable CAS blobs + drift detection + repair-from-registry (§2.1) | P0 |
| 3 | Gate prune on lockfile presence; write prune manifests; quarantine instead of delete (§2.2) | P0 |
| 4 | Specify the store lifecycle: refcounts, GC, budget, verify, repair (§2.3) | P0 |
| 5 | Replace "per-drive" with per-filesystem identity + btrfs subvolume handling + FS support matrix (§2.4) | P0 |
| 6 | Delete the PATH shim; replace with cache-env + watcher + config writer (§2.5) | P0 |
| 7 | Split the performance metrics; drop the 60–80% promise; add incremental scan (§2.6) | P0 |
| 8 | Fix secret scanning: scan index/tree/history, tier severity, add a pre-push file preview (§2.7) | P0 |
| 9 | Add a threat model; Device Flow; never store tokens; code signing from day one (§2.8) | P0 |
| 10 | Make the process killer socket-based with hard agent exclusions and two-step confirm (§2.9) | P0 |
| 11 | Add the full safety model: dry-run default, simulation, journal, atomic rename, verify, undo (§2.10) | P0 |
| 12 | Add non-goals, error matrix, acceptance criteria, testing strategy, privacy policy, platform matrix (§5) | P0/P1 |
| 13 | Reframe multi-account identity as detection + `includeIf` writer, not enforcement (§P1-1) | P1 |
| 14 | Add cloud-sync exclusion and inode-correct savings math (§P1-3, P1-4) | P1 |
| 15 | Revisit pricing; drop B2B audit logs until there's a backend (§P1-5) | P1 |
| 16 | Add macOS/APFS/clonefile or declare it out of scope with a date (§P1-6) | P1 |
| 17 | Choose a license and add EULA/privacy/disclosure docs (§P1-7) | P1 |
| 18 | Re-sequence to Phase 0 (read-only) first; extend timeline to ~24 weeks (§7) | P0 |
| 19 | Descope `.venv` dedupe and Docker/Cargo from v1 (§6.3) | P1 |
| 20 | Cut the RAM-monitoring goal down to port-to-PID only (§7.2) | P2 |

---

*End of review. The core insight worth keeping: this PRD's risk is concentrated in the gap between "a tool that reports" and "a tool that mutates" — and it currently budgets zero time for crossing that gap safely. Close the gap deliberately and the product is both buildable and defensible.*
