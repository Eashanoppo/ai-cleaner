"""CI gate: fail if `unsafe` appears outside the audited FFI module."""

import pathlib
import sys

# The single module allowed to contain unsafe. Keep this list to ONE
# entry; a second entry is a design decision, not an edit.
ALLOWED = {"crates/core/src/sys.rs"}
ROOT = pathlib.Path(".")


def code_only(line: str) -> str:
    """Strip line comments so prose mentioning 'unsafe' does not trip the gate."""
    return line.split("//", 1)[0]


def main() -> int:
    offenders = []
    for path in sorted(ROOT.rglob("*.rs")):
        rel = path.as_posix()
        if "/target/" in rel or rel.startswith("target/"):
            continue
        for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = code_only(raw)
            if "unsafe" not in code:
                continue
            # Attribute forms are the policy itself, not violations.
            if (
                "forbid(unsafe_code)" in code
                or "allow(unsafe_code)" in code
                or "deny(unsafe_code)" in code
            ):
                continue
            # Ignore literal CSP string check (`"unsafe-eval"`) in tests.
            if '"unsafe-eval"' in code:
                continue
            if rel in ALLOWED:
                continue
            offenders.append(f"{rel}:{n}: {raw.strip()}")

    if offenders:
        print("ERROR: unsafe code outside the audited FFI module:")
        for o in offenders:
            print("  " + o)
        return 1
    print(f"unsafe boundary OK: only {sorted(ALLOWED)} may contain unsafe")
    return 0


if __name__ == "__main__":
    sys.exit(main())
