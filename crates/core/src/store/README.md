# AI-Cleaner Content-Addressable Store (`store/`)

## Why Blobs Are Ordinary Writable Files (Do NOT Mark Read-Only)

**DO NOT `chmod 0444` blobs on POSIX and DO NOT set `FILE_ATTRIBUTE_READONLY` on Windows.**

On both POSIX filesystems (ext4, XFS, APFS, btrfs) and Windows NTFS, file permission bits and the Windows read-only attribute live on the **inode / MFT record**, not on individual directory entries. Because every deduplicated project's `node_modules` file is a hard link to the same underlying store inode:

1. Marking a store blob read-only marks **every project file sharing that inode** read-only.
2. Standard workflows immediately break with `EPERM` / Access Denied:
   - `npm ci` (which deletes and recreates `node_modules`) fails with `EPERM` on Windows when attempting to unlink or overwrite read-only files.
   - `rimraf` / `Remove-Item` / `rd /s` fail or prompt on read-only files.
   - `patch-package` and `npm rebuild` fail when patching or replacing files in `node_modules`.
3. Immutability in AI-Cleaner is a **policy enforced by cryptographic verification and repair**, not by filesystem permission bits:
   - Store blobs carry ordinary writable permissions.
   - `ai-cleaner verify` re-hashes linked files and store blobs against their recorded BLAKE3 digests to detect any external write/drift.
   - `ai-cleaner verify --repair` re-fetches drifted packages from local npm cache or the upstream registry using recorded `blob_origins` provenance and re-links cleanly.

## Layout Per Filesystem

Store roots are resolved dynamically per real OS filesystem identity (`device_hex`, including btrfs subvolume ID), on the **same filesystem** as the projects they serve, and never at a drive or filesystem root:

- Windows: `%ProgramData%\AI-Cleaner\store\<fs_id>\` (or same-volume `<mount>\AI-Cleaner\store\<fs_id>\` for secondary volumes)
- Linux: `$XDG_DATA_HOME/ai-cleaner/store/<fs_id>/`
- macOS: `~/Library/Application Support/AI-Cleaner/store/<fs_id>/`

Inside `<fs_id>/`:
- `blobs/<blake3[0:2]>/<blake3>` — primary master blob (shard 0)
- `blobs/<blake3>.<shard_index>` — NTFS link-count overflow shards (fresh copy with distinct inode once real `NumberOfLinks` reaches 1000)
- `blobs/.tmp/<uuid>` — staging directory for atomic copy + fsync + BLAKE3 verify + rename
- `quarantine/<project_id>/<ts>/` — same-filesystem rename quarantine
- `journal.log` — append-only JSON-lines write-ahead journal with group commit & compaction
- `meta.db` — SQLite metadata store (`blobs`, `store_shards`, `quarantine`, `prune_manifests`)
