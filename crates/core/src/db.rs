//! Versioned SQLite index database with WAL, integrity checks, and corruption recovery.
//!
//! Safety Constitution S3: No column ever stores file contents, private keys,
//! or access tokens. Only paths, sizes, hashes, metadata, and finding fingerprints.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::{CleanerError, Result};
use crate::fs_identity::FilesystemInfo;
use crate::hasher::{HashCacheKey, HashHex};
use crate::lock::unix_now_secs;
use crate::scanner::{ScanMode, ScanReport};
use crate::sys::IncrementalCursor;

/// SQLite busy timeout (milliseconds), matching Task 7.
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Latest schema version applied by `migrate()`.
pub const LATEST_SCHEMA_VERSION: i64 = 2;

/// Tables expected in a healthy AI-Cleaner database (Task 7 + additive v2 hash_cache).
pub const ALL_TABLES: &[&str] = &[
    "filesystems",
    "projects",
    "blobs",
    "blob_origins",
    "project_links",
    "prune_manifests",
    "quarantine",
    "operations",
    "env_changes",
    "secrets_findings",
    "scans",
    "hash_cache",
];

/// Health and exact row-count snapshot of the index database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbStatus {
    pub path: PathBuf,
    pub journal_mode: String,
    pub schema_version: i64,
    pub integrity_ok: bool,
    pub recovered_from_corrupt: bool,
    pub table_counts: BTreeMap<String, u64>,
}

/// Handle owning a single SQLite connection configured with WAL and safety pragmas.
pub struct IndexDb {
    conn: Connection,
    path: PathBuf,
    recovered_from_corrupt: bool,
}

impl IndexDb {
    /// Open or create the database at `path`, run `PRAGMA integrity_check`,
    /// recover by renaming a corrupt DB to `.corrupt` and rebuilding if needed,
    /// and apply pending additive migrations inside a transaction.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
        }

        let mut recovered = false;

        let conn = match try_open_and_verify(path) {
            Ok(c) => c,
            Err(err) if is_corruption_error(&err) => {
                warn!(
                    "SQLite integrity check failed for {}: {err}; quarantining to .corrupt and rebuilding",
                    path.display()
                );
                quarantine_corrupt_db(path)?;
                recovered = true;
                try_open_and_verify(path)?
            }
            Err(err) => return Err(err),
        };

        let mut db = Self {
            conn,
            path: path.to_path_buf(),
            recovered_from_corrupt: recovered,
        };
        db.migrate()?;
        Ok(db)
    }

    /// Underlying file path of this SQLite database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `true` if opening this database required moving a corrupt file to `.corrupt`.
    pub fn recovered_from_corrupt(&self) -> bool {
        self.recovered_from_corrupt
    }

    /// Query the live `PRAGMA journal_mode` directly from SQLite.
    pub fn journal_mode(&self) -> Result<String> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Query the highest applied schema version.
    pub fn schema_version(&self) -> Result<i64> {
        let ver: Option<i64> = self
            .conn
            .query_row("SELECT MAX(version) FROM schema_version;", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(ver.unwrap_or(0))
    }

    /// Run `PRAGMA integrity_check` and return `true` iff SQLite responds `"ok"`.
    pub fn integrity_check(&self) -> Result<bool> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
        Ok(result.eq_ignore_ascii_case("ok"))
    }

    /// Collect exact live status and row counts across all schema tables.
    pub fn status(&self) -> Result<DbStatus> {
        let journal_mode = self.journal_mode()?;
        let schema_version = self.schema_version()?;
        let integrity_ok = self.integrity_check()?;
        let mut table_counts = BTreeMap::new();
        for &table in ALL_TABLES {
            let count: i64 = self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table};"), [], |row| {
                    row.get(0)
                })?;
            table_counts.insert(table.to_string(), count.max(0) as u64);
        }
        Ok(DbStatus {
            path: self.path.clone(),
            journal_mode,
            schema_version,
            integrity_ok,
            recovered_from_corrupt: self.recovered_from_corrupt,
            table_counts,
        })
    }

    /// Apply all additive migrations transactionally. Fully idempotent.
    pub fn migrate(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at INTEGER NOT NULL
            );",
        )?;

        let current: i64 = tx
            .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version;", [], |r| {
                r.get(0)
            })?;
        let now = unix_now_secs() as i64;

        if current < 1 {
            tx.execute_batch(MIGRATION_V1_SQL)?;
            tx.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (1, ?1);",
                [now],
            )?;
        }

        if current < 2 {
            tx.execute_batch(MIGRATION_V2_SQL)?;
            tx.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (2, ?1);",
                [now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Insert or update a measured filesystem capability record.
    pub fn upsert_filesystem(&self, fs: &FilesystemInfo) -> Result<()> {
        self.conn.execute(
            "INSERT INTO filesystems (
                device_hex, mount_point, fs_kind, supports_hardlinks,
                supports_reflinks, is_readonly, is_cloud_synced, checked_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(device_hex) DO UPDATE SET
                mount_point = excluded.mount_point,
                fs_kind = excluded.fs_kind,
                supports_hardlinks = excluded.supports_hardlinks,
                supports_reflinks = excluded.supports_reflinks,
                is_readonly = excluded.is_readonly,
                is_cloud_synced = excluded.is_cloud_synced,
                checked_at = excluded.checked_at;",
            rusqlite::params![
                fs.device_hex,
                fs.mount_point.to_string_lossy().to_string(),
                fs.fs_kind,
                fs.supports_hardlinks as i64,
                fs.supports_reflinks as i64,
                fs.is_readonly as i64,
                fs.is_cloud_synced as i64,
                fs.checked_at as i64,
            ],
        )?;
        Ok(())
    }

    /// Look up a cached BLAKE3 digest matching all five stat fields.
    pub fn get_cached_hash(&self, key: &HashCacheKey) -> Result<Option<HashHex>> {
        let digest: Option<String> = self
            .conn
            .query_row(
                "SELECT blake3 FROM hash_cache
                 WHERE fs_id = ?1 AND inode = ?2 AND size = ?3
                   AND mtime_ns = ?4 AND ctime_ns = ?5;",
                rusqlite::params![
                    key.fs_id,
                    key.inode as i64,
                    key.size as i64,
                    key.mtime_ns.to_string(),
                    key.ctime_ns.to_string(),
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(digest)
    }

    /// Persist a computed BLAKE3 digest keyed by `(fs_id, inode, size, mtime_ns, ctime_ns)`.
    pub fn put_cached_hash(&self, key: &HashCacheKey, blake3_hex: &str) -> Result<()> {
        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT INTO hash_cache (fs_id, inode, size, mtime_ns, ctime_ns, blake3, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(fs_id, inode) DO UPDATE SET
                 size = excluded.size,
                 mtime_ns = excluded.mtime_ns,
                 ctime_ns = excluded.ctime_ns,
                 blake3 = excluded.blake3,
                 updated_at = excluded.updated_at;",
            rusqlite::params![
                key.fs_id,
                key.inode as i64,
                key.size as i64,
                key.mtime_ns.to_string(),
                key.ctime_ns.to_string(),
                blake3_hex,
                now,
            ],
        )?;
        Ok(())
    }

    /// Borrow the inner SQLite connection for advanced queries in core/tests.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Load all previously known project roots under `scan_root` and the latest
    /// incremental cursor from `scans`.
    pub fn load_incremental_state(
        &self,
        scan_root: &Path,
    ) -> Result<(Vec<PathBuf>, Option<IncrementalCursor>)> {
        let mut stmt = self.conn.prepare("SELECT root_path FROM projects;")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut known_roots = Vec::new();
        for row in rows {
            let p = PathBuf::from(row?);
            if p.starts_with(scan_root) {
                known_roots.push(p);
            }
        }

        let cursor_json: Option<String> = self
            .conn
            .query_row(
                "SELECT incremental_cursor FROM scans
                 WHERE incremental_cursor IS NOT NULL
                 ORDER BY id DESC LIMIT 1;",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();

        let cursor = match cursor_json {
            Some(raw) => serde_json::from_str::<IncrementalCursor>(&raw).ok(),
            None => None,
        };

        Ok((known_roots, cursor))
    }

    /// Persist a completed Phase 0 `ScanReport` into `filesystems`, `projects`, and `scans`
    /// inside a single atomic SQLite transaction.
    pub fn record_scan_report(&mut self, report: &ScanReport) -> Result<()> {
        let cursor_json = report
            .next_cursor
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| CleanerError::Serialization(e.to_string()))?;

        let tx = self.conn.transaction()?;
        for fs in &report.filesystems {
            tx.execute(
                "INSERT INTO filesystems (
                    device_hex, mount_point, fs_kind, supports_hardlinks,
                    supports_reflinks, is_readonly, is_cloud_synced, checked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(device_hex) DO UPDATE SET
                    mount_point = excluded.mount_point,
                    fs_kind = excluded.fs_kind,
                    supports_hardlinks = excluded.supports_hardlinks,
                    supports_reflinks = excluded.supports_reflinks,
                    is_readonly = excluded.is_readonly,
                    is_cloud_synced = excluded.is_cloud_synced,
                    checked_at = excluded.checked_at;",
                rusqlite::params![
                    fs.device_hex,
                    fs.mount_point.to_string_lossy().to_string(),
                    fs.fs_kind,
                    fs.supports_hardlinks as i64,
                    fs.supports_reflinks as i64,
                    fs.is_readonly as i64,
                    fs.is_cloud_synced as i64,
                    fs.checked_at as i64,
                ],
            )?;
        }

        for proj in &report.projects {
            // Ensure FK target exists even if fs probe fell back to "unknown".
            tx.execute(
                "INSERT OR IGNORE INTO filesystems (
                    device_hex, mount_point, fs_kind, supports_hardlinks,
                    supports_reflinks, is_readonly, is_cloud_synced, checked_at
                ) VALUES (?1, ?2, 'unknown', 0, 0, 0, ?3, ?4);",
                rusqlite::params![
                    proj.device_hex,
                    proj.root_path.to_string_lossy().to_string(),
                    proj.is_cloud_synced as i64,
                    proj.last_scanned as i64,
                ],
            )?;

            tx.execute(
                "INSERT INTO projects (
                    root_path, device_hex, ecosystem, package_manager, lockfile_kind,
                    is_git, is_worktree, git_remote_host, git_remote_owner, git_remote_repo,
                    has_patches, is_excluded, last_modified, last_scanned,
                    apparent_bytes, allocated_bytes, unique_inode_bytes, file_count
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                ON CONFLICT(root_path) DO UPDATE SET
                    device_hex = excluded.device_hex,
                    ecosystem = excluded.ecosystem,
                    package_manager = excluded.package_manager,
                    lockfile_kind = excluded.lockfile_kind,
                    is_git = excluded.is_git,
                    is_worktree = excluded.is_worktree,
                    git_remote_host = excluded.git_remote_host,
                    git_remote_owner = excluded.git_remote_owner,
                    git_remote_repo = excluded.git_remote_repo,
                    has_patches = excluded.has_patches,
                    is_excluded = excluded.is_excluded,
                    last_modified = excluded.last_modified,
                    last_scanned = excluded.last_scanned,
                    apparent_bytes = excluded.apparent_bytes,
                    allocated_bytes = excluded.allocated_bytes,
                    unique_inode_bytes = excluded.unique_inode_bytes,
                    file_count = excluded.file_count;",
                rusqlite::params![
                    proj.root_path.to_string_lossy().to_string(),
                    proj.device_hex,
                    proj.ecosystem,
                    proj.package_manager,
                    proj.lockfile_kind,
                    proj.is_git as i64,
                    proj.is_worktree as i64,
                    proj.git_remote_host,
                    proj.git_remote_owner,
                    proj.git_remote_repo,
                    proj.has_patches as i64,
                    proj.is_excluded as i64,
                    proj.last_modified as i64,
                    proj.last_scanned as i64,
                    proj.apparent_bytes as i64,
                    proj.allocated_bytes as i64,
                    proj.unique_inode_bytes as i64,
                    proj.file_count as i64,
                ],
            )?;
        }

        let mode_label = match report.effective_mode {
            ScanMode::Full => "full",
            ScanMode::Incremental => "incremental",
        };
        tx.execute(
            "INSERT INTO scans (started_at, finished_at, mode, files_seen, bytes_hashed, incremental_cursor)
             VALUES (?1, ?2, ?3, ?4, 0, ?5);",
            rusqlite::params![
                report.started_at as i64,
                report.finished_at as i64,
                mode_label,
                report.total_files_seen as i64,
                cursor_json,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }
}

fn try_open_and_verify(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))?;

    // Check integrity before mutating journal_mode if the file already exists
    // and contains data so corrupt bytes are caught immediately.
    let existing_len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if existing_len > 0 {
        let check: String = conn.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(CleanerError::Database(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(format!("integrity_check failed: {check}")),
            )));
        }
    }

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )?;

    // Post-open integrity check confirming the live DB is healthy.
    let post_check: String = conn.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
    if !post_check.eq_ignore_ascii_case("ok") {
        return Err(CleanerError::Database(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some(format!("post-WAL integrity_check failed: {post_check}")),
        )));
    }

    Ok(conn)
}

fn is_corruption_error(err: &CleanerError) -> bool {
    match err {
        CleanerError::Database(rusqlite::Error::SqliteFailure(ffi, msg)) => {
            matches!(
                ffi.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ) || msg
                .as_deref()
                .map(|m| m.contains("integrity_check failed"))
                .unwrap_or(false)
        }
        _ => false,
    }
}

/// Rename a corrupt SQLite database (and its `-wal`/`-shm` sidecars) to `.corrupt`.
fn quarantine_corrupt_db(path: &Path) -> Result<()> {
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("index.db");
    let corrupt_path = path.with_file_name(format!("{base_name}.corrupt"));
    if corrupt_path.exists() {
        let ts = unix_now_secs();
        let backup = path.with_file_name(format!("{base_name}.{ts}.corrupt"));
        fs::rename(path, &backup).map_err(|e| CleanerError::io(path, e))?;
    } else {
        fs::rename(path, &corrupt_path).map_err(|e| CleanerError::io(path, e))?;
    }

    for suffix in ["-wal", "-shm"] {
        let sidecar = path.with_file_name(format!("{base_name}{suffix}"));
        if sidecar.exists() {
            let sidecar_corrupt = path.with_file_name(format!("{base_name}{suffix}.corrupt"));
            let _ = fs::rename(&sidecar, &sidecar_corrupt);
        }
    }
    Ok(())
}

/// Schema v1 — exact table set specified in Task 7.
const MIGRATION_V1_SQL: &str = "
CREATE TABLE IF NOT EXISTS filesystems (
    device_hex TEXT PRIMARY KEY,
    mount_point TEXT NOT NULL,
    fs_kind TEXT NOT NULL,
    supports_hardlinks INTEGER NOT NULL,
    supports_reflinks INTEGER NOT NULL,
    is_readonly INTEGER NOT NULL,
    is_cloud_synced INTEGER NOT NULL,
    checked_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root_path TEXT NOT NULL UNIQUE,
    device_hex TEXT NOT NULL,
    ecosystem TEXT,
    package_manager TEXT,
    lockfile_kind TEXT,
    is_git INTEGER NOT NULL DEFAULT 0,
    is_worktree INTEGER NOT NULL DEFAULT 0,
    git_remote_host TEXT,
    git_remote_owner TEXT,
    git_remote_repo TEXT,
    has_patches INTEGER NOT NULL DEFAULT 0,
    is_excluded INTEGER NOT NULL DEFAULT 0,
    last_modified INTEGER,
    last_scanned INTEGER,
    apparent_bytes INTEGER NOT NULL DEFAULT 0,
    allocated_bytes INTEGER NOT NULL DEFAULT 0,
    unique_inode_bytes INTEGER NOT NULL DEFAULT 0,
    file_count INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (device_hex) REFERENCES filesystems(device_hex)
);

CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    device_hex TEXT NOT NULL,
    size INTEGER NOT NULL,
    refcount INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_verified INTEGER,
    FOREIGN KEY (device_hex) REFERENCES filesystems(device_hex)
);

CREATE TABLE IF NOT EXISTS blob_origins (
    sha256 TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version TEXT NOT NULL,
    inner_path TEXT NOT NULL,
    PRIMARY KEY (sha256, ecosystem, package_name, version, inner_path),
    FOREIGN KEY (sha256) REFERENCES blobs(sha256) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS project_links (
    project_id INTEGER NOT NULL,
    rel_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    linked_at INTEGER NOT NULL,
    PRIMARY KEY (project_id, rel_path),
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (sha256) REFERENCES blobs(sha256)
);

CREATE TABLE IF NOT EXISTS prune_manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    restored_at INTEGER NULL,
    manifest_json TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    restored_at INTEGER NULL,
    purged_at INTEGER NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    stats_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS env_changes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    target_path TEXT NOT NULL,
    key TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    created_at INTEGER NOT NULL,
    reverted_at INTEGER NULL
);

CREATE TABLE IF NOT EXISTS secrets_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    path TEXT NOT NULL,
    line INTEGER NOT NULL,
    severity TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    mode TEXT NOT NULL,
    files_seen INTEGER NOT NULL DEFAULT 0,
    bytes_hashed INTEGER NOT NULL DEFAULT 0,
    incremental_cursor TEXT NULL
);
";

/// Schema v2 — additive persistent cache for streaming BLAKE3 file hashes.
const MIGRATION_V2_SQL: &str = "
CREATE TABLE IF NOT EXISTS hash_cache (
    fs_id TEXT NOT NULL,
    inode INTEGER NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns TEXT NOT NULL,
    ctime_ns TEXT NOT NULL,
    blake3 TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (fs_id, inode)
);
";
