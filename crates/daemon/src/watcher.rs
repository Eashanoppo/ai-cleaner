//! Unelevated real-time project watcher powered by `notify` (zero unsafe FFI).
//!
//! - Watches ONLY indexed project roots from `index.db::projects` (never whole drives).
//! - Keeps Windows USN journal scanning as an opportunistic fast path when elevated;
//!   never requests elevation.
//! - Debounces change events, honors `pause_on_battery`, and runs targeted incremental
//!   scans + optional read-only drift checks without mutating user source files.
//! - On watcher queue overflow (`event.need_rescan()`), marks the affected root(s)
//!   for a targeted rescan.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ai_cleaner_core::config::Config;
use ai_cleaner_core::db::IndexDb;
use ai_cleaner_core::dedupe::verify_and_repair_links;
use ai_cleaner_core::scanner::{run_scan, ScanMode, ScanRequest, DEFAULT_DISCOVERY_MAX_DEPTH};
use ai_cleaner_core::sys;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};

/// Default debounce window before flushing a dirty project root.
pub const DEFAULT_DEBOUNCE_MS: u64 = 500;

/// Live counters for watcher observability and deterministic tests.
#[derive(Debug, Default)]
pub struct WatcherStats {
    pub dirty_events_seen: AtomicU64,
    pub rescan_events: AtomicU64,
    pub walk_count: AtomicU64,
    pub drifted_links_seen: AtomicU64,
}

/// Context passed to `ProjectWatcher::poll_and_process`.
pub struct PollContext<'a> {
    pub paused_on_battery: bool,
    pub db: &'a Arc<Mutex<IndexDb>>,
    pub config: &'a Config,
    pub store_base: &'a Path,
    pub excluded_roots: &'a [PathBuf],
    pub check_drift: bool,
}

/// Real-time `notify`-based watcher scoped exclusively to indexed project roots.
pub struct ProjectWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<notify::Result<Event>>,
    watched_roots: Vec<PathBuf>,
    dirty_roots: HashMap<PathBuf, Instant>,
    debounce: Duration,
    pub stats: Arc<WatcherStats>,
}

impl ProjectWatcher {
    /// Start watching ONLY `roots` (typically loaded from `index.db::projects`).
    pub fn start(roots: Vec<PathBuf>, debounce: Duration) -> notify::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })?;

        let mut active_roots = Vec::new();
        for root in roots {
            if root.is_dir() && watcher.watch(&root, RecursiveMode::Recursive).is_ok() {
                active_roots.push(root);
            }
        }

        Ok(Self {
            _watcher: watcher,
            rx,
            watched_roots: active_roots,
            dirty_roots: HashMap::new(),
            debounce,
            stats: Arc::new(WatcherStats::default()),
        })
    }

    /// Update the list of watched roots dynamically when projects are added/removed.
    #[allow(dead_code)]
    pub fn sync_roots(&mut self, desired: &[PathBuf]) {
        for root in desired {
            if !self.watched_roots.contains(root)
                && root.is_dir()
                && self._watcher.watch(root, RecursiveMode::Recursive).is_ok()
            {
                self.watched_roots.push(root.clone());
            }
        }
        let mut retained = Vec::with_capacity(self.watched_roots.len());
        for existing in self.watched_roots.drain(..) {
            if desired.contains(&existing) {
                retained.push(existing);
            } else {
                let _ = self._watcher.unwatch(&existing);
            }
        }
        self.watched_roots = retained;
    }

    /// Drain all currently pending `notify` events without blocking, marking
    /// matching indexed project roots dirty.
    pub fn drain_events(&mut self) {
        let now = Instant::now();
        while let Ok(res) = self.rx.try_recv() {
            let Ok(event) = res else {
                continue;
            };
            if event.need_rescan() {
                self.stats.rescan_events.fetch_add(1, Ordering::Relaxed);
                let matched = self.match_event_roots(&event.paths);
                if matched.is_empty() {
                    for root in &self.watched_roots {
                        self.dirty_roots.insert(root.clone(), now);
                    }
                } else {
                    for root in matched {
                        self.dirty_roots.insert(root, now);
                    }
                }
                continue;
            }

            if !is_relevant_change(&event) {
                continue;
            }

            let matched = self.match_event_roots(&event.paths);
            for root in matched {
                self.stats.dirty_events_seen.fetch_add(1, Ordering::Relaxed);
                self.dirty_roots.insert(root, now);
            }
        }
    }

    /// Return roots whose debounce window has elapsed. When `paused_on_battery`
    /// is true, keeps roots queued and returns an empty list.
    pub fn take_ready_dirty_roots(&mut self, paused_on_battery: bool) -> Vec<PathBuf> {
        if paused_on_battery || self.dirty_roots.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let ready: Vec<PathBuf> = self
            .dirty_roots
            .iter()
            .filter(|(_, ts)| now.duration_since(**ts) >= self.debounce)
            .map(|(root, _)| root.clone())
            .collect();
        for r in &ready {
            self.dirty_roots.remove(r);
        }
        ready
    }

    /// Drain pending events and process any ready dirty project roots with a
    /// targeted incremental scan (using Windows USN fast path opportunistically
    /// when elevated; never requesting elevation) and optional read-only drift check.
    pub fn poll_and_process(
        &mut self,
        ctx: &PollContext<'_>,
        mut on_event: impl FnMut(&str, String),
    ) {
        self.drain_events();
        let ready = self.take_ready_dirty_roots(ctx.paused_on_battery);
        if ready.is_empty() {
            return;
        }

        // Windows USN journal is an opportunistic fast path only when already elevated.
        let use_usn_fast_path = cfg!(target_os = "windows") && sys::is_process_elevated();

        for root in ready {
            self.stats.walk_count.fetch_add(1, Ordering::Relaxed);
            let mode = if use_usn_fast_path {
                ScanMode::Incremental
            } else {
                ScanMode::Full
            };
            let req = ScanRequest {
                scan_root: root.clone(),
                mode,
                max_depth: DEFAULT_DISCOVERY_MAX_DEPTH,
                config: ctx.config,
                excluded_roots: ctx.excluded_roots.to_vec(),
                previous_cursor: None,
                known_project_roots: vec![root.clone()],
            };
            let cancel = AtomicBool::new(false);
            if let Ok(rep) = run_scan(&req, &cancel, |_| {}) {
                if let Ok(mut db_guard) = ctx.db.lock() {
                    let _ = db_guard.record_scan_report(&rep);
                }
                on_event(
                    "root_changed",
                    format!(
                        "notify change scanned in {} ({} file(s))",
                        root.display(),
                        rep.total_files_seen
                    ),
                );
            }

            if ctx.check_drift {
                let root_str = root.to_string_lossy().to_string();
                let drift = ctx.db.lock().ok().and_then(|g| {
                    verify_and_repair_links(&g, ctx.store_base, Some(&root_str), false).ok()
                });
                if let Some(d) = drift {
                    if d.drifted_count > 0 {
                        self.stats
                            .drifted_links_seen
                            .fetch_add(d.drifted_count, Ordering::Relaxed);
                        on_event(
                            "drift_detected",
                            format!(
                                "{} drifted linked file(s) detected in {}",
                                d.drifted_count,
                                root.display()
                            ),
                        );
                    }
                }
            }
        }
    }

    fn match_event_roots(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
        let mut matched = Vec::new();
        for p in paths {
            for root in &self.watched_roots {
                if path_is_within(p, root) && !matched.contains(root) {
                    matched.push(root.clone());
                }
            }
        }
        matched
    }
}

fn is_relevant_change(event: &Event) -> bool {
    matches!(
        event.kind,
        notify::EventKind::Create(_)
            | notify::EventKind::Modify(_)
            | notify::EventKind::Remove(_)
            | notify::EventKind::Any
    )
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        let r = root.to_string_lossy().to_ascii_lowercase();
        c == r || c.starts_with(&format!("{r}\\")) || c.starts_with(&format!("{r}/"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        candidate.starts_with(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::thread;
    use tempfile::TempDir;

    #[test]
    fn watcher_detects_create_modify_and_delete_within_timeout() {
        let dir = TempDir::new().unwrap();
        let proj = dir.path().join("watched-proj");
        fs::create_dir_all(&proj).unwrap();

        let mut watcher =
            ProjectWatcher::start(vec![proj.clone()], Duration::from_millis(80)).unwrap();

        // Allow backend watcher thread to register.
        thread::sleep(Duration::from_millis(120));

        let file_path = proj.join("hello.js");
        fs::write(&file_path, b"console.log(1);\n").unwrap();
        thread::sleep(Duration::from_millis(60));
        fs::write(&file_path, b"console.log(2);\n").unwrap();
        thread::sleep(Duration::from_millis(60));
        fs::remove_file(&file_path).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ready = Vec::new();
        while Instant::now() < deadline {
            watcher.drain_events();
            ready = watcher.take_ready_dirty_roots(false);
            if !ready.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert!(
            ready.contains(&proj),
            "expected watched project root to be marked dirty, got {ready:?}"
        );
        assert!(
            watcher.stats.dirty_events_seen.load(Ordering::Relaxed) >= 1,
            "expected at least one dirty filesystem event"
        );
    }

    #[test]
    fn idle_watcher_performs_zero_directory_walks() {
        let dir = TempDir::new().unwrap();
        let proj = dir.path().join("idle-proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("package.json"), r#"{"name":"idle"}"#).unwrap();

        let db = Arc::new(Mutex::new(
            IndexDb::open(&dir.path().join("index.db")).unwrap(),
        ));
        let cfg = Config::default();
        let store_base = dir.path().join("store");

        let mut watcher =
            ProjectWatcher::start(vec![proj.clone()], Duration::from_millis(50)).unwrap();
        // Wait well past debounce with zero filesystem mutations.
        let mut events = Vec::new();
        let ctx = PollContext {
            paused_on_battery: false,
            db: &db,
            config: &cfg,
            store_base: &store_base,
            excluded_roots: &[],
            check_drift: false,
        };
        for _ in 0..8 {
            watcher.poll_and_process(&ctx, |k, m| events.push((k.to_string(), m)));
            thread::sleep(Duration::from_millis(50));
        }

        assert_eq!(
            watcher.stats.walk_count.load(Ordering::Relaxed),
            0,
            "idle watcher must perform zero directory walks"
        );
        assert!(events.is_empty(), "expected zero change events when idle");
    }
}
