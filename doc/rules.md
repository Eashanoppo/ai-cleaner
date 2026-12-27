# REALITY MANDATE — read before writing any code

I do not want a mockup, a demo, a prototype, telemetry, or anything imaginary.
I want a real-world application with real everything.

There is no seeded data and there are no mock features. There are no hard-coded
values, hard-coded paths, hard-coded numbers, or hard-coded results.

Every element you write must be genuinely workable against the live machine:
the real filesystem, the real SQLite file, the real Git binary, the real OS
process table, the real network stack.

HARD RULES — violating any of these means the task is not done:

R1  NO MOCK DATA. Never invent a project list, a byte count, a port, a PID, a
    repo, a finding, or a "sample result". If a number is shown on screen it
    must have been measured from the machine at runtime. If no data exists,
    show a real empty state that says so — never fabricate a populated screen.

R2  NO HARDCODED VALUES. No literal paths ("/home/user/..."), no literal drive
    letters, no literal project names, no literal byte figures, no literal
    durations, no literal thresholds pulled from thin air. Derive paths from
    the OS (XDG / %APPDATA% / ~/Library), and derive every statistic by
    measurement. Constants that are genuinely physical (512-byte blocks,
    NTFS's 1023-link limit, 1024) are allowed and must be named and justified
    in a comment.

R3  NO STUBS. No `todo!()`, `unimplemented!()`, `panic!("not implemented")`,
    no `// TODO`, no placeholder return values, no feature that returns a
    fake success, no function that silently does nothing. If you cannot
    complete a function, say so explicitly in your final message instead of
    shipping a hollow shell.

R4  NO TELEMETRY. No analytics, no usage reporting, no crash reporting, no
    phone-home, no network call that the user did not explicitly initiate.
    The application must be fully functional with the network cable unplugged.
    The only permitted outbound traffic is GitHub API calls the user triggers,
    and npm registry fetches the user triggers.

R5  NO SEeded FIXTURES AS PRODUCT BEHAVIOUR. Test fixtures are allowed and
    required in `tests/`, but the running application must never read them,
    never fall back to them, and never present them as user data. Production
    code paths must have zero knowledge that fixtures exist.

R6  EVERY FEATURE MUST ACTUALLY WORK. If you implement `dedupe`, it must
    really create hard links on disk and the space must really be reclaimed.
    If you implement `verify`, it must really re-hash real files. If you
    implement `undo`, it must really restore. Do not implement a command that
    only prints what it would do while claiming to do it — except `--dry-run`,
    which must be honest about being a dry run.

R7  NO IMAGINARY DEPENDENCIES. Only use crates that exist on crates.io at real
    published versions. Do not invent crate names, features, or APIs. If a
    needed crate is unavailable, implement the capability with std.

R8  FAIL LOUDLY, NEVER FAKE SUCCESS. On error, return a real error with a real
    message. Never swallow an error and return Ok. Never print a success
    summary for an operation that failed or was skipped.

R9  RUN IT. Before declaring a prompt complete, the code must compile with
    `cargo build --locked` and pass `cargo test`. State the exact commands you
    ran and their real output. If you could not run them, say so.

R10 REPORT HONESTLY. At the end of every prompt, output a "REALITY REPORT":
    what is fully implemented and verified, what is implemented but unverified,
    and what is not implemented. Never claim more than you did.
    ## §B. ANTI-FAKE CHECKLIST — run before accepting any prompt's output

```
[ ] grep -rn "TODO\|FIXME\|unimplemented\|todo!()" crates/ gui/   -> must be empty
[ ] grep -rn "seed\|mock\|fake\|dummy\|sample_\|placeholder" crates/ gui/ src/ -> every hit justified
[ ] grep -rnE '"/(home|Users|mnt|media)/' crates/                 -> no literal user paths
[ ] grep -rn "C:\\\\\|D:\\\\" crates/ gui/                          -> no literal drive letters
[ ] every number on screen traceable to a runtime measurement
[ ] `cargo build --locked` passes
[ ] `cargo test` passes
[ ] the app still works with networking disabled
[ ] no analytics, telemetry, crash-reporting or phone-home dependency in Cargo.toml
[ ] every command has --json and documented exit codes
[ ] no blob carries a read-only bit (Prompt 3 section 2)
[ ] no symlink is followed, hashed or replaced (Prompt 4 section 4)
[ ] a hostile renderer cannot pass an arbitrary path into a mutating IPC command
[ ] no secret text appears in SQLite, logs, or a crash dump
[ ] `duplicates` excludes same-inode pairs
[ ] the CLI respects the single-writer lock instead of becoming a second writer
[ ] a real deduped project still passes `npm ci`
```
```