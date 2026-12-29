//! Single-writer lock built on OS-enforced exclusive `flock` (`fs2`).
//!
//! The daemon holds `<data>/ai-cleaner.lock` for its lifetime and owns all
//! SQLite writes. CLI and GUI clients that find the lock held communicate with
//! the daemon over local IPC rather than opening the database for writing.
//! When no daemon is running, the CLI acquires the lock for a single command.
//!
//! Stale-lock detection records `{ pid, start_time, hostname, heartbeat_at }`.
//! A lock record is considered stale ONLY when the recorded `pid` is absent
//! from the OS process table AND no heartbeat has been recorded for at least
//! `STALE_LOCK_HEARTBEAT_SECS` (60 seconds).

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::error::{CleanerError, Result};

/// Minimum silence duration (in seconds) required — in addition to the owning
/// PID being absent — before a lock record may be classified as stale.
pub const STALE_LOCK_HEARTBEAT_SECS: u64 = 60;

/// Metadata persisted inside the lock file to identify the active writer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockMetadata {
    pub pid: u32,
    pub start_time: u64,
    pub hostname: String,
    pub heartbeat_at: u64,
}

impl LockMetadata {
    /// Capture real OS metadata for the current process.
    pub fn current() -> Self {
        let pid = std::process::id();
        let now = unix_now_secs();
        let start_time = match System::new() {
            Ok(mut sys) => {
                let sys_pid = Pid::from_u32(pid);
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::Some(&[sys_pid]),
                    true,
                    ProcessRefreshKind::nothing(),
                );
                sys.process(sys_pid).map(|p| p.start_time()).unwrap_or(now)
            }
            Err(_) => now,
        };
        let hostname = System::host_name().unwrap_or_else(|_| "unknown-host".to_string());

        Self {
            pid,
            start_time,
            hostname,
            heartbeat_at: now,
        }
    }
}

/// Observed state of a lock file without taking ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockStatus {
    Unlocked,
    Held { meta: LockMetadata, is_stale: bool },
}

/// Exclusive single-writer lock guard. Releases the OS flock automatically on drop.
pub struct WriterLock {
    file: File,
    path: PathBuf,
    meta: LockMetadata,
}

impl WriterLock {
    /// Acquire the exclusive lock at `path`, refusing immediately if held by a
    /// live writer.
    ///
    /// If the OS flock cannot be acquired, reads the recorded metadata to
    /// report the holder clearly. If the metadata proves the lock is stale
    /// (owning PID absent AND heartbeat age >= 60s) and the OS flock can be
    /// taken after cleanup, it is reclaimed safely.
    pub fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }

        let file = open_lock_file(path)?;

        match file.try_lock_exclusive() {
            Ok(()) => {
                // Even when the OS flock is free, inspect existing metadata so
                // a leftover metadata file from a live remote/crashed process
                // is checked honestly against the stale-lock rule.
                if let Some(existing) = read_metadata_from_file(&file) {
                    let now = unix_now_secs();
                    let alive = is_pid_alive(existing.pid, existing.start_time);
                    if existing.pid != std::process::id()
                        && !is_stale(&existing, now, alive)
                        && alive
                    {
                        let _ = FileExt::unlock(&file);
                        return Err(CleanerError::LockHeld {
                            holder: format_holder(&existing),
                        });
                    }
                }
                Self::finalize_acquired(file, path)
            }
            Err(err) if is_would_block(&err) => {
                let holder = match read_metadata_path(path) {
                    Some(meta) => {
                        let now = unix_now_secs();
                        let alive = is_pid_alive(meta.pid, meta.start_time);
                        if is_stale(&meta, now, alive) {
                            format!(
                                "{} (stale metadata, OS flock still active)",
                                format_holder(&meta)
                            )
                        } else {
                            format_holder(&meta)
                        }
                    }
                    None => format!("another process holding {}", path.display()),
                };
                Err(CleanerError::LockHeld { holder })
            }
            Err(err) => Err(CleanerError::io(path, err)),
        }
    }

    fn finalize_acquired(mut file: File, path: &Path) -> Result<Self> {
        let meta = LockMetadata::current();
        write_metadata(&mut file, &meta, path)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            meta,
        })
    }

    /// Update the persisted heartbeat timestamp while retaining the flock.
    pub fn heartbeat(&mut self) -> Result<u64> {
        let now = unix_now_secs();
        self.meta.heartbeat_at = now;
        write_metadata(&mut self.file, &self.meta, &self.path)?;
        Ok(now)
    }

    /// Current metadata recorded in this lock.
    pub fn metadata(&self) -> &LockMetadata {
        &self.meta
    }

    /// Path to the underlying lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Inspect whether `path` is currently locked without modifying it.
    pub fn inspect(path: &Path) -> Result<LockStatus> {
        if !path.exists() {
            return Ok(LockStatus::Unlocked);
        }

        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LockStatus::Unlocked);
            }
            Err(err) => return Err(CleanerError::io(path, err)),
        };

        let meta = read_metadata_path(path);
        match file.try_lock_exclusive() {
            Ok(()) => {
                // Immediately release the probe lock.
                let _ = FileExt::unlock(&file);
                match meta {
                    Some(m) => {
                        let now = unix_now_secs();
                        let alive = is_pid_alive(m.pid, m.start_time);
                        if alive {
                            Ok(LockStatus::Held {
                                meta: m,
                                is_stale: false,
                            })
                        } else if is_stale(&m, now, false) {
                            Ok(LockStatus::Held {
                                meta: m,
                                is_stale: true,
                            })
                        } else {
                            Ok(LockStatus::Unlocked)
                        }
                    }
                    None => Ok(LockStatus::Unlocked),
                }
            }
            Err(err) if is_would_block(&err) => {
                let m = meta.unwrap_or_else(|| LockMetadata {
                    pid: 0,
                    start_time: 0,
                    hostname: "unknown-host".to_string(),
                    heartbeat_at: 0,
                });
                let now = unix_now_secs();
                let alive = m.pid != 0 && is_pid_alive(m.pid, m.start_time);
                let stale = m.pid != 0 && is_stale(&m, now, alive);
                Ok(LockStatus::Held {
                    meta: m,
                    is_stale: stale,
                })
            }
            Err(err) => Err(CleanerError::io(path, err)),
        }
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // Best-effort clear of metadata before releasing the flock so subsequent
        // inspectors see an unlocked file rather than our exited PID.
        let _ = self.file.set_len(0);
        let _ = self.file.sync_all();
        let _ = FileExt::unlock(&self.file);
    }
}

/// Evaluate the stale-lock rule:
/// a lock is stale ONLY when the owning PID is absent AND no heartbeat has
/// occurred for at least `STALE_LOCK_HEARTBEAT_SECS` (60 seconds).
pub fn is_stale(meta: &LockMetadata, now_secs: u64, pid_alive: bool) -> bool {
    if pid_alive {
        return false;
    }
    let elapsed = now_secs.saturating_sub(meta.heartbeat_at);
    elapsed >= STALE_LOCK_HEARTBEAT_SECS
}

/// Check whether a recorded `(pid, start_time)` process is currently alive on
/// this host via `sysinfo`.
pub fn is_pid_alive(pid: u32, expected_start_time: u64) -> bool {
    if pid == 0 {
        return false;
    }
    let mut sys = match System::new() {
        Ok(s) => s,
        Err(_) => return false,
    };
    let sys_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[sys_pid]),
        true,
        ProcessRefreshKind::nothing().with_cmd(UpdateKind::Never),
    );
    match sys.process(sys_pid) {
        Some(proc_info) => {
            if expected_start_time == 0 {
                true
            } else {
                // Guard against OS PID reuse by matching process start time.
                proc_info.start_time() == expected_start_time
            }
        }
        None => false,
    }
}

/// Current Unix timestamp in whole seconds.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_lock_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| CleanerError::io(path, e))
}

fn write_metadata(file: &mut File, meta: &LockMetadata, path: &Path) -> Result<()> {
    let encoded =
        serde_json::to_vec(meta).map_err(|e| CleanerError::Serialization(e.to_string()))?;
    file.set_len(0).map_err(|e| CleanerError::io(path, e))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| CleanerError::io(path, e))?;
    file.write_all(&encoded)
        .map_err(|e| CleanerError::io(path, e))?;
    file.sync_all().map_err(|e| CleanerError::io(path, e))?;
    Ok(())
}

fn read_metadata_from_file(file: &File) -> Option<LockMetadata> {
    let mut cloned = file.try_clone().ok()?;
    cloned.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = String::new();
    cloned.read_to_string(&mut buf).ok()?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn read_metadata_path(path: &Path) -> Option<LockMetadata> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn is_would_block(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    // Windows ERROR_LOCK_VIOLATION (33) and ERROR_SHARING_VIOLATION (32)
    #[cfg(target_os = "windows")]
    {
        if matches!(err.raw_os_error(), Some(32) | Some(33)) {
            return true;
        }
    }
    false
}

fn format_holder(meta: &LockMetadata) -> String {
    format!(
        "pid {} on {} (started {}, last heartbeat {})",
        meta.pid, meta.hostname, meta.start_time, meta.heartbeat_at
    )
}
