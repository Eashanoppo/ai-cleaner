use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use ai_cleaner_core::config::Config;
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::hasher::HashCacheKey;
use ai_cleaner_core::dedupe::run_dedupe_project;
use ai_cleaner_core::metrics::measure_tree_space;
use ai_cleaner_core::scanner::{run_scan, ScanMode, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH};
use ai_cleaner_core::store::blobs::hash_file_blake3;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use tempfile::TempDir;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

fn create_tree(root: &Path, count: usize) {
    let dir = root.join("node_modules").join("bench-pkg");
    fs::create_dir_all(&dir).expect("create bench dir");
    fs::write(
        dir.join("package.json"),
        r#"{"name":"bench-pkg","version":"1.0.0"}"#,
    )
    .expect("write package.json");
    for i in 0..count {
        let sub = dir.join(format!("s{}", i / 250));
        if i % 250 == 0 {
            fs::create_dir_all(&sub).expect("create shard subdir");
        }
        fs::write(sub.join(format!("f{i}.js")), b"export const v = 42;\n").expect("write file");
    }
}

fn bench_metadata_walk(c: &mut Criterion) {
    let count = env_usize("AI_CLEANER_BENCH_ENTRIES", 1_000);
    let tmp = TempDir::new().expect("tempdir");
    create_tree(tmp.path(), count);

    let mut group = c.benchmark_group("metadata_walk");
    group.sample_size(10);
    group.throughput(Throughput::Elements(count as u64));
    group.bench_with_input(BenchmarkId::new("warm_tree", count), &count, |b, _| {
        b.iter(|| measure_tree_space(tmp.path()));
    });
    group.finish();
}

fn bench_hashing_throughput(c: &mut Criterion) {
    let tmp = TempDir::new().expect("tempdir");
    let blob_path = tmp.path().join("payload.bin");
    let size_bytes: usize = 8 * 1024 * 1024;
    let payload = vec![0x5Au8; size_bytes];
    fs::write(&blob_path, &payload).expect("write payload");

    let mut group = c.benchmark_group("hashing_throughput");
    group.throughput(Throughput::Bytes(size_bytes as u64));
    group.bench_function("blake3_8mib", |b| {
        b.iter(|| hash_file_blake3(&blob_path).expect("hash"));
    });
    group.finish();
}

fn bench_incremental_rescan(c: &mut Criterion) {
    let count = env_usize("AI_CLEANER_BENCH_SCAN_FILES", 400);
    let tmp = TempDir::new().expect("tempdir");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).expect("mkdir");
    fs::write(proj.join("package.json"), r#"{"name":"proj"}"#).expect("pkg");
    create_tree(&proj, count);
    let cfg = Config::default();
    let cancel = AtomicBool::new(false);

    let mut group = c.benchmark_group("incremental_rescan");
    group.sample_size(10);
    group.bench_function(BenchmarkId::new("scan_incremental", count), |b| {
        b.iter(|| {
            let req = ScanRequest {
                scan_root: tmp.path().to_path_buf(),
                mode: ScanMode::Incremental,
                max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
                config: &cfg,
                excluded_roots: Vec::new(),
                previous_cursor: None,
                known_project_roots: vec![proj.clone()],
            };
            run_scan(&req, &cancel, |_| {}).expect("scan")
        });
    });
    group.finish();
}

fn bench_dedupe_fixture(c: &mut Criterion) {
    let files = env_usize("AI_CLEANER_BENCH_DEDUPE_FILES", 100);
    let mut group = c.benchmark_group("dedupe_fixture");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(10));
    group.throughput(Throughput::Elements(files as u64));

    group.bench_with_input(BenchmarkId::new("dedupe_dry_run", files), &files, |b, &n| {
        let tmp = TempDir::new().expect("tempdir");
        let proj = tmp.path().join("app");
        let store = tmp.path().join("store");
        fs::create_dir_all(&proj).expect("mkdir");
        fs::write(proj.join("package.json"), r#"{"name":"app"}"#).expect("pkg");
        fs::write(proj.join("package-lock.json"), r#"{"lockfileVersion":3}"#).expect("lock");
        create_tree(&proj, n);
        let db_path = tmp.path().join("index.db");
        let mut db = IndexDb::open(&db_path).expect("db");
        let cfg = Config::default();
        let cancel = AtomicBool::new(false);

        b.iter(|| {
            run_dedupe_project(
                &proj,
                &store,
                std::slice::from_ref(&store),
                &cfg,
                &mut db,
                false,
                false,
                &cancel,
                |_| {},
            )
            .expect("dedupe dry run")
        });
    });
    group.finish();
}

fn bench_sqlite_insert_rate(c: &mut Criterion) {
    let rows = env_usize("AI_CLEANER_BENCH_SQLITE_ROWS", 250);
    let mut group = c.benchmark_group("sqlite_insert_rate");
    group.sample_size(10);
    group.throughput(Throughput::Elements(rows as u64));

    group.bench_with_input(BenchmarkId::new("hash_cache_put", rows), &rows, |b, &n| {
        let tmp = TempDir::new().expect("tempdir");
        let db = IndexDb::open(&tmp.path().join("bench.db")).expect("db");
        let digest = "0".repeat(64);
        let mut seq = 1u64;
        b.iter(|| {
            for i in 0..n as u64 {
                let key = HashCacheKey {
                    fs_id: "bench-fs".to_string(),
                    inode: seq + i,
                    size: 1024,
                    mtime_ns: 1,
                    ctime_ns: 1,
                };
                db.put_cached_hash(&key, &digest).expect("insert");
            }
            seq += n as u64;
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_metadata_walk,
    bench_hashing_throughput,
    bench_incremental_rescan,
    bench_dedupe_fixture,
    bench_sqlite_insert_rate
);
criterion_main!(benches);
