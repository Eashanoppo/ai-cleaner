//! Versioned SQLite index database with WAL, integrity checks, and corruption recovery.
//!
//! Safety Constitution S3: No column ever stores file contents, private keys,
//! or access tokens. Only paths, sizes, hashes, metadata, and finding fingerprints.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension};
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
pub const LATEST_SCHEMA_VERSION: i64 = 4;

/// Tables expected in a healthy AI-Cleaner database.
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
    "store_shards",
    "project_apply_runs",
    "project_hibernation",
    "daemon_notifications",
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

/// Fast SQLite aggregate summary used by the CLI/GUI overview.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuiStoreSummary {
    pub store_allocated_bytes: u64,
    pub already_shared_paths: u64,
    pub linked_projects: BTreeMap<String, (u64, u64)>,
}

/// Real project metadata row read back from the SQLite `projects` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedProjectRow {
    pub root_path: PathBuf,
    pub device_hex: String,
    pub ecosystem: Option<String>,
    pub package_manager: Option<String>,
    pub lockfile_kind: Option<String>,
    pub is_git: bool,
    pub is_worktree: bool,
    pub git_remote_host: Option<String>,
    pub git_remote_owner: Option<String>,
    pub git_remote_repo: Option<String>,
    pub has_patches: bool,
    pub is_excluded: bool,
    pub last_modified: u64,
    pub last_scanned: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_inode_bytes: u64,
    pub file_count: u64,
}

/// Recorded link row from `project_links` joined with its project root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLinkRow {
    pub project_id: i64,
    pub project_root: PathBuf,
    pub rel_path: String,
    pub blob_id: String,
    pub size: u64,
    pub linked_at: u64,
}

/// Provenance row from `blob_origins`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobOriginRow {
    pub sha256: String,
    pub ecosystem: String,
    pub package_name: String,
    pub version: String,
    pub inner_path: String,
}

/// Quarantine row loaded from `index.db::quarantine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineDbRow {
    pub id: i64,
    pub project_id: i64,
    pub original_path: PathBuf,
    pub quarantine_path: PathBuf,
    pub bytes: u64,
    pub expires_at: u64,
}

/// Environment change audit row loaded from `index.db::env_changes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvChangeDbRow {
    pub id: i64,
    pub kind: String,
    pub target_path: String,
    pub key: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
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

    /// Fast read-only open for CLI/GUI queries (`projects`, `status`, `repos`).
    /// Uses `SQLITE_OPEN_READ_ONLY` + `PRAGMA quick_check` so large indexes do
    /// not trigger multi-second full B-tree scans or write-lock contention.
    pub fn open_readonly_fast(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))?;
        let check: String = conn.query_row("PRAGMA quick_check;", [], |row| row.get(0))?;
        if !check.eq_ignore_ascii_case("ok") {
            drop(conn);
            return Self::open(path);
        }
        Ok(Self {
            conn,
            path: path.to_path_buf(),
            recovered_from_corrupt: false,
        })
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
            let count: i64 =
                self.conn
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

    /// Fast status snapshot for daemon IPC polling (`PRAGMA quick_check` + table counts,
    /// avoiding multi-second full B-tree `PRAGMA integrity_check` on large databases).
    pub fn status_lightweight(&self) -> Result<DbStatus> {
        let journal_mode = self.journal_mode()?;
        let schema_version = self.schema_version()?;
        let quick: String = self
            .conn
            .query_row("PRAGMA quick_check(1);", [], |row| row.get(0))?;
        let integrity_ok = quick.eq_ignore_ascii_case("ok");
        let mut table_counts = BTreeMap::new();
        for &table in ALL_TABLES {
            let count: i64 =
                self.conn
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

        let current: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version;",
            [],
            |r| r.get(0),
        )?;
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

        if current < 3 {
            tx.execute_batch(MIGRATION_V3_SQL)?;
            tx.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (3, ?1);",
                [now],
            )?;
        }

        if current < 4 {
            tx.execute_batch(MIGRATION_V4_SQL)?;
            tx.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (4, ?1);",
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

    /// Snapshot of a project row loaded from the real SQLite index.
    pub fn load_indexed_projects(&self) -> Result<Vec<IndexedProjectRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT root_path, device_hex, ecosystem, package_manager, lockfile_kind,
                    is_git, is_worktree, git_remote_host, git_remote_owner, git_remote_repo,
                    has_patches, is_excluded, last_modified, last_scanned,
                    apparent_bytes, allocated_bytes, unique_inode_bytes, file_count
             FROM projects
             ORDER BY root_path ASC;",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(IndexedProjectRow {
                root_path: PathBuf::from(row.get::<_, String>(0)?),
                device_hex: row.get(1)?,
                ecosystem: row.get(2)?,
                package_manager: row.get(3)?,
                lockfile_kind: row.get(4)?,
                is_git: row.get::<_, i64>(5)? != 0,
                is_worktree: row.get::<_, i64>(6)? != 0,
                git_remote_host: row.get(7)?,
                git_remote_owner: row.get(8)?,
                git_remote_repo: row.get(9)?,
                has_patches: row.get::<_, i64>(10)? != 0,
                is_excluded: row.get::<_, i64>(11)? != 0,
                last_modified: row.get::<_, Option<i64>>(12)?.unwrap_or(0).max(0) as u64,
                last_scanned: row.get::<_, Option<i64>>(13)?.unwrap_or(0).max(0) as u64,
                apparent_bytes: row.get::<_, i64>(14)?.max(0) as u64,
                allocated_bytes: row.get::<_, i64>(15)?.max(0) as u64,
                unique_inode_bytes: row.get::<_, i64>(16)?.max(0) as u64,
                file_count: row.get::<_, i64>(17)?.max(0) as u64,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Return the total count of scan records persisted in `scans`.
    pub fn scan_count(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM scans;", [], |row| row.get(0))?;
        Ok(count.max(0) as u64)
    }

    /// Look up or insert a project row (returning its SQLite `id`).
    pub fn ensure_project_id(&self, project_root: &Path, fs: &FilesystemInfo) -> Result<i64> {
        self.upsert_filesystem(fs)?;
        let root_str = project_root.to_string_lossy().to_string();
        if let Some(id) = self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE root_path = ?1;",
                [&root_str],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(id);
        }

        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT INTO projects (root_path, device_hex, ecosystem, last_scanned)
             VALUES (?1, ?2, 'node', ?3);",
            rusqlite::params![root_str, fs.device_hex, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Query how many `--apply` runs have already been executed for `project_id`.
    pub fn get_apply_count(&self, project_id: i64) -> Result<u64> {
        let cnt: Option<i64> = self
            .conn
            .query_row(
                "SELECT apply_count FROM project_apply_runs WHERE project_id = ?1;",
                [project_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(cnt.unwrap_or(0).max(0) as u64)
    }

    /// Increment the `--apply` run counter for `project_id` and return the new count.
    pub fn increment_apply_count(&self, project_id: i64) -> Result<u64> {
        let now = unix_now_secs() as i64;
        self.conn.execute(
            "INSERT INTO project_apply_runs (project_id, apply_count, last_applied_at)
             VALUES (?1, 1, ?2)
             ON CONFLICT(project_id) DO UPDATE SET
                 apply_count = project_apply_runs.apply_count + 1,
                 last_applied_at = excluded.last_applied_at;",
            rusqlite::params![project_id, now],
        )?;
        self.get_apply_count(project_id)
    }

    /// Record a blob, optional npm provenance, and a `project_links` entry atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn record_dedupe_link(
        &self,
        project_id: i64,
        rel_path: &str,
        blob_id: &str,
        device_hex: &str,
        size: u64,
        refcount: u64,
        provenance: Option<(&str, &str, &str, &str)>,
    ) -> Result<()> {
        let now = unix_now_secs() as i64;
        let lower = blob_id.to_ascii_lowercase();
        self.conn.execute(
            "INSERT INTO blobs (sha256, device_hex, size, refcount, created_at, last_verified)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(sha256) DO UPDATE SET
                 refcount = excluded.refcount,
                 last_verified = excluded.last_verified;",
            rusqlite::params![lower, device_hex, size as i64, refcount as i64, now],
        )?;

        if let Some((ecosystem, pkg, ver, inner)) = provenance {
            self.conn.execute(
                "INSERT OR IGNORE INTO blob_origins (sha256, ecosystem, package_name, version, inner_path)
                 VALUES (?1, ?2, ?3, ?4, ?5);",
                rusqlite::params![lower, ecosystem, pkg, ver, inner],
            )?;
        }

        self.conn.execute(
            "INSERT INTO project_links (project_id, rel_path, sha256, size, linked_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(project_id, rel_path) DO UPDATE SET
                 sha256 = excluded.sha256,
                 size = excluded.size,
                 linked_at = excluded.linked_at;",
            rusqlite::params![project_id, rel_path, lower, size as i64, now],
        )?;
        Ok(())
    }

    /// Record an operation lifecycle entry in `operations`.
    pub fn record_operation(
        &self,
        op_id: &str,
        kind: &str,
        status: &str,
        started_at: u64,
        finished_at: Option<u64>,
        stats_json: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO operations (id, kind, status, started_at, finished_at, stats_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 status = excluded.status,
                 finished_at = excluded.finished_at,
                 stats_json = excluded.stats_json;",
            rusqlite::params![
                op_id,
                kind,
                status,
                started_at as i64,
                finished_at.map(|v| v as i64),
                stats_json
            ],
        )?;
        Ok(())
    }

    /// Load all `project_links` optionally filtered by `project_id` or `project_root`.
    pub fn load_project_links(&self, project_filter: Option<&str>) -> Result<Vec<ProjectLinkRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT pl.project_id, p.root_path, pl.rel_path, pl.sha256, pl.size, pl.linked_at
             FROM project_links pl
             JOIN projects p ON p.id = pl.project_id
             ORDER BY p.root_path ASC, pl.rel_path ASC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ProjectLinkRow {
                project_id: r.get(0)?,
                project_root: PathBuf::from(r.get::<_, String>(1)?),
                rel_path: r.get(2)?,
                blob_id: r.get(3)?,
                size: r.get::<_, i64>(4)?.max(0) as u64,
                linked_at: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let item = r?;
            if let Some(f) = project_filter {
                let id_str = item.project_id.to_string();
                let root_str = item.project_root.to_string_lossy();
                if id_str != f && !root_str.eq_ignore_ascii_case(f) {
                    continue;
                }
            }
            out.push(item);
        }
        Ok(out)
    }

    /// Load recorded `blob_origins` for `blob_id`.
    pub fn load_blob_origins(&self, blob_id: &str) -> Result<Vec<BlobOriginRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT sha256, ecosystem, package_name, version, inner_path
             FROM blob_origins
             WHERE sha256 = ?1;",
        )?;
        let rows = stmt.query_map([blob_id.to_ascii_lowercase()], |r| {
            Ok(BlobOriginRow {
                sha256: r.get(0)?,
                ecosystem: r.get(1)?,
                package_name: r.get(2)?,
                version: r.get(3)?,
                inner_path: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Remove a `project_links` row and decrement the blob refcount after undo.
    pub fn remove_project_link_and_decrement(
        &self,
        project_root: &Path,
        rel_path: &str,
        blob_id: &str,
    ) -> Result<()> {
        let root_str = project_root.to_string_lossy().to_string();
        if let Some(pid) = self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE root_path = ?1;",
                [&root_str],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            self.conn.execute(
                "DELETE FROM project_links WHERE project_id = ?1 AND rel_path = ?2;",
                rusqlite::params![pid, rel_path],
            )?;
        }
        self.conn.execute(
            "UPDATE blobs SET refcount = MAX(0, refcount - 1) WHERE sha256 = ?1;",
            [blob_id.to_ascii_lowercase()],
        )?;
        Ok(())
    }

    /// Atomically remove all `project_links` for `project_root`, decrement corresponding
    /// `blobs.refcount` values, and optionally record a `quarantine` row or remove the
    /// `projects` row — all inside a single SQLite `BEGIN IMMEDIATE` transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_project_delete_tx(
        &mut self,
        project_root: &Path,
        quarantine_path: Option<&Path>,
        bytes: u64,
        now_secs: u64,
        expires_at: u64,
        manifest_json: Option<&str>,
    ) -> Result<Vec<(String, u64)>> {
        let root_str = project_root.to_string_lossy().to_string();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let pid: Option<i64> = tx
            .query_row(
                "SELECT id FROM projects WHERE root_path = ?1;",
                [&root_str],
                |r| r.get(0),
            )
            .optional()?;

        let mut decremented: Vec<(String, u64)> = Vec::new();
        if let Some(pid) = pid {
            {
                let mut stmt = tx.prepare(
                    "SELECT sha256, COUNT(*) FROM project_links WHERE project_id = ?1 GROUP BY sha256;",
                )?;
                let rows = stmt.query_map([pid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
                })?;
                for row in rows {
                    decremented.push(row?);
                }
            }

            tx.execute("DELETE FROM project_links WHERE project_id = ?1;", [pid])?;

            for (sha, count) in &decremented {
                tx.execute(
                    "UPDATE blobs SET refcount = MAX(0, refcount - ?2) WHERE sha256 = ?1;",
                    rusqlite::params![sha.to_ascii_lowercase(), *count as i64],
                )?;
            }

            if let Some(qpath) = quarantine_path {
                if let Some(mj) = manifest_json {
                    tx.execute(
                        "INSERT INTO prune_manifests (project_id, created_at, restored_at, manifest_json)
                         VALUES (?1, ?2, NULL, ?3);",
                        rusqlite::params![pid, now_secs as i64, mj],
                    )?;
                }
                tx.execute(
                    "INSERT INTO quarantine (project_id, original_path, quarantine_path, bytes, created_at, expires_at, restored_at, purged_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL);",
                    rusqlite::params![
                        pid,
                        root_str,
                        qpath.to_string_lossy().to_string(),
                        bytes as i64,
                        now_secs as i64,
                        expires_at as i64,
                    ],
                )?;
                // Mark excluded so it is not surfaced as an active indexed project while quarantined.
                tx.execute("UPDATE projects SET is_excluded = 1 WHERE id = ?1;", [pid])?;
            } else {
                tx.execute("DELETE FROM projects WHERE id = ?1;", [pid])?;
            }
        }

        tx.commit()?;
        Ok(decremented)
    }

    /// List active (unrestored, unpurged) project-level quarantine entries.
    pub fn list_active_quarantine_rows(&self) -> Result<Vec<QuarantineDbRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, project_id, original_path, quarantine_path, bytes, expires_at
             FROM quarantine
             WHERE purged_at IS NULL AND restored_at IS NULL
             ORDER BY created_at DESC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(QuarantineDbRow {
                id: r.get(0)?,
                project_id: r.get(1)?,
                original_path: PathBuf::from(r.get::<_, String>(2)?),
                quarantine_path: PathBuf::from(r.get::<_, String>(3)?),
                bytes: r.get::<_, i64>(4)?.max(0) as u64,
                expires_at: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Persist a prune manifest row BEFORE quarantine rename occurs.
    pub fn insert_prune_manifest(
        &self,
        project_id: i64,
        created_at: u64,
        manifest_json: &str,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO prune_manifests (project_id, created_at, restored_at, manifest_json)
             VALUES (?1, ?2, NULL, ?3);",
            rusqlite::params![project_id, created_at as i64, manifest_json],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn load_latest_unrestored_manifest(&self, project_root: &Path) -> Result<Option<String>> {
        let root_str = project_root.to_string_lossy().to_string();
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT pm.manifest_json
                 FROM prune_manifests pm
                 JOIN projects p ON p.id = pm.project_id
                 WHERE p.root_path = ?1 AND pm.restored_at IS NULL
                 ORDER BY pm.id DESC LIMIT 1;",
                [&root_str],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw)
    }

    pub fn project_has_pending_manifest(&self, project_id: i64) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM prune_manifests WHERE project_id = ?1 AND restored_at IS NULL;",
            [project_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn mark_manifest_restored(&self, project_id: i64, restored_at: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE prune_manifests SET restored_at = ?2 WHERE project_id = ?1 AND restored_at IS NULL;",
            rusqlite::params![project_id, restored_at as i64],
        )?;
        self.conn.execute(
            "UPDATE quarantine SET restored_at = ?2 WHERE project_id = ?1 AND restored_at IS NULL;",
            rusqlite::params![project_id, restored_at as i64],
        )?;
        Ok(())
    }

    pub fn insert_quarantine_row(
        &self,
        project_id: i64,
        original_path: &Path,
        quarantine_path: &Path,
        bytes: u64,
        created_at: u64,
        expires_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO quarantine (project_id, original_path, quarantine_path, bytes, created_at, expires_at, restored_at, purged_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL);",
            rusqlite::params![
                project_id,
                original_path.to_string_lossy().to_string(),
                quarantine_path.to_string_lossy().to_string(),
                bytes as i64,
                created_at as i64,
                expires_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn list_expired_quarantine_rows(&self, now_secs: u64) -> Result<Vec<QuarantineDbRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, project_id, original_path, quarantine_path, bytes, expires_at
             FROM quarantine
             WHERE purged_at IS NULL AND restored_at IS NULL AND expires_at <= ?1;",
        )?;
        let rows = stmt.query_map([now_secs as i64], |r| {
            Ok(QuarantineDbRow {
                id: r.get(0)?,
                project_id: r.get(1)?,
                original_path: PathBuf::from(r.get::<_, String>(2)?),
                quarantine_path: PathBuf::from(r.get::<_, String>(3)?),
                bytes: r.get::<_, i64>(4)?.max(0) as u64,
                expires_at: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_quarantine_row_purged(&self, id: i64, purged_at: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE quarantine SET purged_at = ?2 WHERE id = ?1;",
            rusqlite::params![id, purged_at as i64],
        )?;
        Ok(())
    }

    pub fn mark_project_hibernated(
        &self,
        project_id: i64,
        hibernated_at: u64,
        manifest_id: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO project_hibernation (project_id, hibernated_at, manifest_id)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(project_id) DO UPDATE SET
                 hibernated_at = excluded.hibernated_at,
                 manifest_id = excluded.manifest_id;",
            rusqlite::params![project_id, hibernated_at as i64, manifest_id],
        )?;
        Ok(())
    }

    pub fn clear_project_hibernation(&self, project_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM project_hibernation WHERE project_id = ?1;",
            [project_id],
        )?;
        Ok(())
    }

    pub fn insert_env_change(
        &self,
        kind: &str,
        target_path: &Path,
        key: &str,
        old_value: Option<&str>,
        new_value: Option<&str>,
        created_at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO env_changes (kind, target_path, key, old_value, new_value, created_at, reverted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL);",
            rusqlite::params![
                kind,
                target_path.to_string_lossy().to_string(),
                key,
                old_value,
                new_value,
                created_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn load_unreverted_env_changes(&self) -> Result<Vec<EnvChangeDbRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, target_path, key, old_value, new_value
             FROM env_changes
             WHERE reverted_at IS NULL
             ORDER BY id ASC;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(EnvChangeDbRow {
                id: r.get(0)?,
                kind: r.get(1)?,
                target_path: r.get(2)?,
                key: r.get(3)?,
                old_value: r.get(4)?,
                new_value: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_env_change_reverted(&self, id: i64, reverted_at: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE env_changes SET reverted_at = ?2 WHERE id = ?1;",
            rusqlite::params![id, reverted_at as i64],
        )?;
        Ok(())
    }

    /// Record a daily digest notification timestamp so at most one digest fires per day.
    pub fn last_notification_at(&self, kind: &str) -> Result<Option<u64>> {
        let ts: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(sent_at) FROM daemon_notifications WHERE kind = ?1;",
                [kind],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(ts.map(|v| v.max(0) as u64))
    }

    pub fn record_notification(&self, kind: &str, sent_at: u64, summary: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO daemon_notifications (kind, sent_at, summary) VALUES (?1, ?2, ?3);",
            rusqlite::params![kind, sent_at as i64, summary],
        )?;
        Ok(())
    }

    /// Fast aggregate summary for GUI/CLI overview (`total_blob_bytes`, `total_links`,
    /// and per-project `(link_count, link_bytes)` keyed by `root_path`).
    pub fn load_gui_store_summary(&self) -> Result<GuiStoreSummary> {
        let store_bytes: i64 =
            self.conn
                .query_row("SELECT COALESCE(SUM(size), 0) FROM blobs;", [], |r| {
                    r.get(0)
                })?;
        let total_links: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM project_links;", [], |r| r.get(0))?;
        let mut stmt = self.conn.prepare(
            "SELECT p.root_path, COUNT(*), COALESCE(SUM(pl.size), 0)
             FROM project_links pl
             JOIN projects p ON p.id = pl.project_id
             GROUP BY pl.project_id;",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })?;
        let mut per_project = BTreeMap::new();
        for row in rows {
            let (root, cnt, bytes) = row?;
            per_project.insert(root, (cnt, bytes));
        }
        Ok(GuiStoreSummary {
            store_allocated_bytes: store_bytes.max(0) as u64,
            already_shared_paths: total_links.max(0) as u64,
            linked_projects: per_project,
        })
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

    if existing_len == 0 {
        let post_check: String = conn.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
        if !post_check.eq_ignore_ascii_case("ok") {
            return Err(CleanerError::Database(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(format!("post-WAL integrity_check failed: {post_check}")),
            )));
        }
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

/// Schema v3 — additive shard tracking + per-project `--apply` run counter.
const MIGRATION_V3_SQL: &str = "
CREATE TABLE IF NOT EXISTS store_shards (
    sha256 TEXT NOT NULL,
    shard_index INTEGER NOT NULL,
    shard_path TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (sha256, shard_index),
    FOREIGN KEY (sha256) REFERENCES blobs(sha256) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS project_apply_runs (
    project_id INTEGER PRIMARY KEY,
    apply_count INTEGER NOT NULL DEFAULT 0,
    last_applied_at INTEGER NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);
";

/// Schema v4 — hibernation status + daily digest notification deduplication.
const MIGRATION_V4_SQL: &str = "
CREATE TABLE IF NOT EXISTS project_hibernation (
    project_id INTEGER PRIMARY KEY,
    hibernated_at INTEGER NOT NULL,
    manifest_id TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS daemon_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    sent_at INTEGER NOT NULL,
    summary TEXT NOT NULL
);
";
