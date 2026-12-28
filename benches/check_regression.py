#!/usr/bin/env python3
"""Fail CI if any Criterion benchmark mean regresses by more than --max-regression-pct."""

import argparse
import json
import pathlib
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-regression-pct", type=float, default=15.0)
    parser.add_argument(
        "--baseline",
        type=pathlib.Path,
        default=pathlib.Path("target/criterion/baseline-reference.json"),
    )
    args = parser.parse_args()

    if not args.baseline.is_file():
        print(f"ERROR: baseline file missing: {args.baseline}", file=sys.stderr)
        return 1

    baseline = json.loads(args.baseline.read_text())
    failures = []

    for est_path in sorted(pathlib.Path("target/criterion").rglob("new/estimates.json")):
        rel = str(est_path.parent.parent.relative_to("target/criterion")).replace("\\", "/")
        if rel not in baseline:
            print(f"SKIP (no baseline): {rel}")
            continue
        cur_ns = json.loads(est_path.read_text())["mean"]["point_estimate"]
        base_ns = baseline[rel]
        if base_ns <= 0:
            continue
        pct = ((cur_ns - base_ns) / base_ns) * 100.0
        status = "FAIL" if pct > args.max_regression_pct else "OK"
        print(f"{status:4s}  {rel}: current={cur_ns:.1f}ns baseline={base_ns:.1f}ns ({pct:+.2f}%)")
        if pct > args.max_regression_pct:
            failures.append((rel, pct))

    if failures:
        print(f"\nBenchmark regression guardrail FAILED ({len(failures)} benchmark(s) > {args.max_regression_pct}%)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
