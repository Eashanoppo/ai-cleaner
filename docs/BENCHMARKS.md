# Benchmark Harness — AI-Cleaner

Criterion benchmark suite lives in `benches/` and measures real runtime workloads without modifying root `Cargo.lock`.

## Running Full Reference-Scale Benchmarks
```bash
cd benches
AI_CLEANER_BENCH_ENTRIES=500000 \
AI_CLEANER_BENCH_DEDUPE_FILES=50000 \
AI_CLEANER_BENCH_SQLITE_ROWS=10000 \
cargo bench --bench core_benches
```

## Regression Guardrail
`.github/workflows/benchmarks.yml` executes `benches/check_regression.py --max-regression-pct 15` against `benches/target/criterion/baseline-reference.json` once committed from reference hardware. Any benchmark whose mean regresses by `> 15%` fails CI.

## Reference Hardware Results
| Benchmark | Target Workload | Reference Result | Notes |
| --- | --- | --- | --- |
| `metadata_walk` (cold & warm) | 500,000 entries | *(not yet run at 500k scale)* | Cold OS page-cache flush requires elevated benchmark runner. |
| `hashing_throughput` | 8 MiB BLAKE3 streaming | **3.8982 GiB/s** (`2.0041 ms`) | Measured on local Windows 11 x86_64 host. |
| `incremental_rescan` | Indexed tree re-scan | *(not yet run on reference CI)* | Smoke run (200 files): `15.589 ms` locally. |
| `dedupe_fixture` | 50,000-file fixture | *(not yet run at 50k scale)* | Smoke run (50 files dry-run): `114.01 ms` (`438.54 elem/s`) locally. |
| `sqlite_insert_rate` | WAL `hash_cache` inserts | *(not yet run on reference CI)* | Smoke run (200 rows): `5.7635 ms` (`34.701 Kelem/s`) locally. |

### Local Dev-Host Smoke Run (Windows 11 x86_64, reduced fixture sizes)
Measured with `AI_CLEANER_BENCH_ENTRIES=500 AI_CLEANER_BENCH_SCAN_FILES=200 AI_CLEANER_BENCH_DEDUPE_FILES=50 AI_CLEANER_BENCH_SQLITE_ROWS=200`:
- `metadata_walk/warm_tree/500`: `[30.242 ms 30.732 ms 31.435 ms]` (`16.270 Kelem/s`)
- `hashing_throughput/blake3_8mib`: `[1.9604 ms 2.0041 ms 2.0503 ms]` (`3.8982 GiB/s`)
- `incremental_rescan/scan_incremental/200`: `[15.312 ms 15.589 ms 15.775 ms]`
- `dedupe_fixture/dedupe_dry_run/50`: `[113.05 ms 114.01 ms 115.08 ms]` (`438.54 elem/s`)
- `sqlite_insert_rate/hash_cache_put/200`: `[5.6018 ms 5.7635 ms 5.9079 ms]` (`34.701 Kelem/s`)
