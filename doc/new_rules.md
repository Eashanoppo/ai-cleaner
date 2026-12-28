# REALITY MANDATE — read before writing any code

I do not want a mock, a demo, a stub, or a cosmetic fix. I want a production-grade
fix that is correct on the real filesystem, compiles, and is proven by a real test.

HARD RULES:

R1  NO MOCK OR DEMO. Do not add a "demo mode", sample data, or a fake success path.
    The fix must operate on the real filesystem, the real SQLite file, and the real
    process state.

R2  NO HARDCODED VALUES. No literal user paths, drive letters, or invented numbers.
    Physical constants are allowed only if they are named and justified in a comment
    (e.g. EINVAL = 22 on Linux, MOVEFILE_WRITE_THROUGH = 0x8).

R3  NO STUBS. No todo!(), unimplemented!(), panic!("not implemented"), // TODO,
    or placeholder returns. If you cannot complete the fix, say so in the final
    message instead of shipping a hollow shell.

R4  NO TELEMETRY OR NETWORK. No analytics, no phone-home. The fix must work with
    networking disabled.

R5  NO HARDCODED TEST DATA PRESENTED AS BEHAVIOUR. Tests may construct real files in
    a real tempdir. Production code must not know the tests exist.

R6  THE FIX MUST BE REAL. If the defect is "the rename is not durable", the fix must
    actually fsync the directory, and a test must prove a crash boundary behaves
    correctly. Not a comment saying it is now durable.

R7  FAIL LOUDLY. Never swallow an error and return Ok. Never report success for a
    fix that did not apply.

R8  RUN IT AND PASTE REAL OUTPUT. `cargo build --locked` and `cargo test --locked`
    must pass. Paste the actual commands and their actual output. If you could not
    run them, say so explicitly.

R9  REALITY REPORT. End every prompt with: (a) fully implemented and verified,
    (b) implemented but unverified, (c) not implemented. Never claim more.
```
## §B. Acceptance checklist for D1–D7

Run this after all seven prompts. Every line must be true on the real repository.

```
[ ] D1  `grep -rn "fs::rename" crates/core/src/store/` shows no bare rename in a publish path
[ ] D1  a test exercises `ingest_copy_verified` end to end and asserts the blob name is durable
[ ] D2  dropping a journal with pending entries flushes them (test exists and passes)
[ ] D2  every batch boundary calls `commit()`; listed in the Reality Report
[ ] D3  `gui-build` job exists, installs WebKitGTK, builds the webview AND the Tauri shell
[ ] D3  `gui/src-tauri/Cargo.lock` is committed so `--locked` works
[ ] D3  the Tauri security assertions still run (not deleted)
[ ] D4  the Linux fallback is `<mount>/.local/share/ai-cleaner/store`, never `<mount>/.ai-cleaner`
[ ] D4  an unwritable or foreign-owned store base fails loudly instead of proceeding
[ ] D5  workspace lint is still `deny` (NOT `forbid`) with the explanatory comment
[ ] D5  exactly one module carries `#![allow(unsafe_code)]`; every other module forbids it
[ ] D5  the `unsafe-boundary` CI job passes and fails when a stray `unsafe` is added
[ ] D5  every `unsafe` block has a `// SAFETY:` comment naming its invariant
[ ] D6  `grep -rn "messy-cleaner"` over the repo returns nothing
[ ] D6  the binary, crate, and data directory all read `ai-cleaner`
[ ] D7  the licensing decision is recorded in CHANGELOG with a date
[ ] D7  in Branch A: `gui/` is absent and a CI guard keeps it out
[ ] D7  in Branch B: no document claims a paid edition
[ ] ALL `cargo build --locked` and `cargo test --locked` pass
[ ] ALL no `todo!()`, `unimplemented!()`, or `// TODO` anywhere in the diff
[ ] ALL the app still works with networking disabled
```
