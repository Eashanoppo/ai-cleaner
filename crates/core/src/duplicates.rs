//! Duplicate project detection with real Git root-commit SHA (`gix`),
//! normalized non-Git tree hashing, same-inode exclusion, and package-manager
//! store-backed awareness.
//!
//! Safety Constitution S1/S9:
//! - Strictly read-only (`#![forbid(unsafe_code)]`).
//! - Never reports two paths sharing `(fs_id, inode)` as duplicates.
//! - Computes every reclaimable byte figure on **allocated** bytes, counting
//!   each distinct inode at most once.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::long_path::{strip_extended_prefix, to_extended_path};
use crate::metrics::{self, InodeKey};

/// Streaming read buffer size (1 MiB) for normalized tree BLAKE3 hashing.
const STREAM_BUF_BYTES: usize = 1024 * 1024;

/// Default minimum content similarity (0-100) for surfacing fuzzy non-Git duplicates.
pub const DEFAULT_MIN_FUZZY_SIMILARITY: u8 = 50;

/// Directories ignored when computing a normalized non-Git project tree hash.
pub const IGNORED_TREE_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".turbo",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".cache",
    "coverage",
    "Library",
    "Temp",
    "Obj",
    "Logs",
    "Builds",
    "vendor",
    ".gradle",
    ".vs",
    ".idea",
];

/// Classification of how a project's package manager stores dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreBackedInfo {
    pub project_root: PathBuf,
    pub package_manager: String,
    pub reason: String,
}

/// An exact Git clone group sharing the same real root-commit SHA read via `gix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCloneGroup {
    /// Sorted, comma-joined real root-commit SHA(s) read from Git objects via `gix`.
    pub root_commit_sha: String,
    /// Tiebreak remote URL (credentials stripped) when shared across members.
    pub remote_url_tiebreak: Option<String>,
    /// Absolute project root paths belonging to this clone group.
    pub paths: Vec<PathBuf>,
    /// Distinct non-shared allocated bytes across extra copies in this group.
    pub reclaimable_allocated_bytes: u64,
    /// Count of paths within this group that shared `(fs_id, inode)` and were excluded.
    pub already_shared_paths: u64,
    /// `true` when members reside on different drives/filesystems (cannot be hard-linked; deletion decision only).
    #[serde(default)]
    pub spans_multiple_drives: bool,
    /// Drive/mount label for each corresponding member in `paths`.
    #[serde(default)]
    pub drive_labels: Vec<String>,
}

/// A fuzzy or exact non-Git duplicate pair/group identified from normalized tree hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzyDuplicateMatch {
    /// First project root path (canonical order).
    pub path_a: PathBuf,
    /// Second project root path (canonical order).
    pub path_b: PathBuf,
    /// Normalized tree hash of `path_a` (BLAKE3 over sorted `(rel_path, size, blake3)`).
    pub tree_hash_a: String,
    /// Normalized tree hash of `path_b`.
    pub tree_hash_b: String,
    /// Content similarity percentage `0..=100` computed from real `(rel_path, size, blake3)` overlap.
    pub similarity: u8,
    /// Number of matching normalized file entries.
    pub matching_files: usize,
    /// Total distinct normalized file entries across both trees.
    pub union_files: usize,
    /// Reclaimable allocated bytes (computed strictly on allocated bytes, excluding shared inodes).
    pub reclaimable_allocated_bytes: u64,
    /// Count of candidate file pairs sharing `(fs_id, inode)` that were excluded.
    pub already_shared_paths: u64,
    /// `true` when `path_a` and `path_b` reside on different drives/filesystems.
    #[serde(default)]
    pub spans_multiple_drives: bool,
    /// Drive/mount labels for `path_a` and `path_b`.
    #[serde(default)]
    pub drive_labels: Vec<String>,
}

/// Complete read-only duplicate detection report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateReport {
    /// Exact Git clones grouped by real root-commit SHA (via `gix`).
    pub exact_git_clones: Vec<GitCloneGroup>,
    /// Fuzzy non-Git duplicate pairs with real content similarity `0..=100`.
    pub fuzzy_duplicates: Vec<FuzzyDuplicateMatch>,
    /// Total count of paths excluded because they share `(fs_id, inode)` with another candidate.
    pub already_shared_paths: u64,
    /// Projects whose package manager already stores packages out of tree
    /// (`pnpm`, Yarn Berry, `bun`).
    pub already_store_backed: Vec<StoreBackedInfo>,
    /// Total unique reclaimable allocated bytes across duplicate groups.
    pub total_reclaimable_allocated_bytes: u64,
}

impl DuplicateReport {
    /// Total number of duplicate groups/pairs surfaced (excluding already-shared inodes).
    pub fn duplicate_count(&self) -> usize {
        self.exact_git_clones.len() + self.fuzzy_duplicates.len()
    }
}

/// Input descriptor for duplicate analysis.
#[derive(Debug, Clone)]
pub struct DuplicateCandidate {
    pub root_path: PathBuf,
    pub is_git: bool,
    pub package_manager: Option<String>,
    pub remote_url_sanitized: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct TreeEntryDigest {
    rel_path: String,
    size: u64,
    blake3: String,
}

#[derive(Debug, Clone)]
struct NormalizedTree {
    root_path: PathBuf,
    root_inode: Option<InodeKey>,
    tree_hash: String,
    entries: BTreeSet<TreeEntryDigest>,
    file_inodes: HashMap<String, (Option<InodeKey>, u64)>,
}

/// Detect exact Git clones (same root-commit SHA via `gix`), same-inode exclusions,
/// and store-backed package managers without running slow full-tree fuzzy hashing across
/// multi-GB non-Git workspaces (ideal for fast UI GitHub Radar rendering).
pub fn detect_exact_git_duplicates(candidates: &[DuplicateCandidate]) -> DuplicateReport {
    detect_duplicates_inner(candidates, DEFAULT_MIN_FUZZY_SIMILARITY, false)
}

/// Detect exact Git clones, fuzzy non-Git duplicates, same-inode exclusions, and
/// store-backed package managers across `candidates`.
pub fn detect_duplicates(
    candidates: &[DuplicateCandidate],
    min_fuzzy_similarity: u8,
) -> DuplicateReport {
    detect_duplicates_inner(candidates, min_fuzzy_similarity, true)
}

fn detect_duplicates_inner(
    candidates: &[DuplicateCandidate],
    min_fuzzy_similarity: u8,
    include_fuzzy_non_git: bool,
) -> DuplicateReport {
    let mut report = DuplicateReport::default();

    // Separate store-backed projects first so they are explicitly reported and never
    // treated as having reclaimable node_modules.
    for cand in candidates {
        if let Some(info) =
            detect_store_backed_project(&cand.root_path, cand.package_manager.as_deref())
        {
            report.already_store_backed.push(info);
        }
    }

    // 1. Exact Git clones grouped by real root-commit SHA read via `gix`.
    type GitGroupKey = (String, String);
    type GitGroupEntry = (PathBuf, Option<String>);
    let mut git_groups: BTreeMap<GitGroupKey, Vec<GitGroupEntry>> = BTreeMap::new();
    let mut non_git_paths: Vec<PathBuf> = Vec::new();

    for cand in candidates {
        if !cand.root_path.is_dir() {
            continue;
        }
        if cand.is_git {
            if let Some(root_sha) = read_git_root_commit_sha(&cand.root_path) {
                let tiebreak = cand
                    .remote_url_sanitized
                    .clone()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                git_groups
                    .entry((root_sha, tiebreak))
                    .or_default()
                    .push((cand.root_path.clone(), cand.remote_url_sanitized.clone()));
            }
        } else {
            non_git_paths.push(cand.root_path.clone());
        }
    }

    // Deduplicate git groups: first by root_commit_sha, keeping remote URL as tiebreak.
    let mut by_root_sha: BTreeMap<String, Vec<(PathBuf, Option<String>)>> = BTreeMap::new();
    for ((sha, _tiebreak), mut members) in git_groups {
        by_root_sha.entry(sha).or_default().append(&mut members);
    }

    for (root_sha, mut members) in by_root_sha {
        members.sort_by(|a, b| a.0.cmp(&b.0));
        members.dedup_by(|a, b| a.0 == b.0);
        if members.len() < 2 {
            continue;
        }

        // Exclude paths sharing the exact same root directory inode (e.g., symlinked/bind aliases).
        let mut distinct_members: Vec<(PathBuf, Option<String>)> = Vec::new();
        let mut seen_root_inodes: HashSet<InodeKey> = HashSet::new();
        let mut group_shared: u64 = 0;

        for (p, remote) in members {
            match InodeKey::from_path(&p) {
                Some(ref key) if !seen_root_inodes.insert(key.clone()) => {
                    group_shared = group_shared.saturating_add(1);
                }
                _ => {
                    distinct_members.push((p, remote));
                }
            }
        }

        report.already_shared_paths = report.already_shared_paths.saturating_add(group_shared);
        if distinct_members.len() < 2 {
            continue;
        }

        let (reclaimable, file_shared) = measure_duplicate_trees_reclaimable_allocated(
            &distinct_members
                .iter()
                .map(|(p, _)| p.clone())
                .collect::<Vec<_>>(),
        );
        report.already_shared_paths = report.already_shared_paths.saturating_add(file_shared);
        let total_shared = group_shared.saturating_add(file_shared);

        // If every file across the clones shares the same inode, they are already shared — not duplicates.
        if reclaimable == 0 && file_shared > 0 {
            continue;
        }

        let tiebreak_url = distinct_members
            .iter()
            .filter_map(|(_, u)| u.clone())
            .next();

        report.total_reclaimable_allocated_bytes = report
            .total_reclaimable_allocated_bytes
            .saturating_add(reclaimable);

        let member_paths: Vec<PathBuf> = distinct_members.into_iter().map(|(p, _)| p).collect();
        let (spans_multiple_drives, drive_labels) = check_paths_drive_locality(&member_paths);

        report.exact_git_clones.push(GitCloneGroup {
            root_commit_sha: root_sha,
            remote_url_tiebreak: tiebreak_url,
            paths: member_paths,
            reclaimable_allocated_bytes: reclaimable,
            already_shared_paths: total_shared,
            spans_multiple_drives,
            drive_labels,
        });
    }

    // 2. Fuzzy non-Git duplicates via normalized tree hash (when requested).
    if include_fuzzy_non_git {
        non_git_paths.sort();
        non_git_paths.dedup();
        let trees: Vec<NormalizedTree> = non_git_paths
            .iter()
            .filter_map(|p| compute_normalized_tree(p))
            .collect();

        for i in 0..trees.len() {
            for j in (i + 1)..trees.len() {
                let a = &trees[i];
                let b = &trees[j];

                // Same-inode root directory pairs are already shared — never duplicates.
                if let (Some(ka), Some(kb)) = (&a.root_inode, &b.root_inode) {
                    if ka == kb {
                        report.already_shared_paths = report.already_shared_paths.saturating_add(1);
                        continue;
                    }
                }

                if a.entries.is_empty() && b.entries.is_empty() {
                    continue;
                }

                let matching = a.entries.intersection(&b.entries).count();
                let union = a.entries.union(&b.entries).count();
                if union == 0 {
                    continue;
                }

                let similarity = if a.tree_hash == b.tree_hash {
                    100u8
                } else {
                    (((matching as f64) / (union as f64)) * 100.0)
                        .round()
                        .clamp(0.0, 100.0) as u8
                };

                if similarity < min_fuzzy_similarity {
                    continue;
                }

                // Exclude file pairs that share the same (fs_id, inode) from reclaimable bytes.
                let mut reclaimable: u64 = 0;
                let mut shared_pairs: u64 = 0;
                for entry in a.entries.intersection(&b.entries) {
                    let info_a = a.file_inodes.get(&entry.rel_path);
                    let info_b = b.file_inodes.get(&entry.rel_path);
                    if let (Some((inode_a, alloc_a)), Some((inode_b, alloc_b))) = (info_a, info_b) {
                        if inode_a.is_some() && inode_a == inode_b {
                            shared_pairs = shared_pairs.saturating_add(1);
                        } else {
                            reclaimable = reclaimable.saturating_add((*alloc_a).min(*alloc_b));
                        }
                    }
                }

                report.already_shared_paths =
                    report.already_shared_paths.saturating_add(shared_pairs);

                // If all matching files share identical inodes, exclude the pair as already shared.
                if matching > 0 && shared_pairs == matching as u64 {
                    continue;
                }

                let (path_a, path_b, tree_hash_a, tree_hash_b) = if a.root_path <= b.root_path {
                    (
                        a.root_path.clone(),
                        b.root_path.clone(),
                        a.tree_hash.clone(),
                        b.tree_hash.clone(),
                    )
                } else {
                    (
                        b.root_path.clone(),
                        a.root_path.clone(),
                        b.tree_hash.clone(),
                        a.tree_hash.clone(),
                    )
                };

                report.total_reclaimable_allocated_bytes = report
                    .total_reclaimable_allocated_bytes
                    .saturating_add(reclaimable);

                let (spans_multiple_drives, drive_labels) =
                    check_paths_drive_locality(&[path_a.clone(), path_b.clone()]);

                report.fuzzy_duplicates.push(FuzzyDuplicateMatch {
                    path_a,
                    path_b,
                    tree_hash_a,
                    tree_hash_b,
                    similarity,
                    matching_files: matching,
                    union_files: union,
                    reclaimable_allocated_bytes: reclaimable,
                    already_shared_paths: shared_pairs,
                    spans_multiple_drives,
                    drive_labels,
                });
            }
        }
    }

    report
        .already_store_backed
        .sort_by(|a, b| a.project_root.cmp(&b.project_root));
    report
        .exact_git_clones
        .sort_by(|a, b| a.root_commit_sha.cmp(&b.root_commit_sha));
    report.fuzzy_duplicates.sort_by(|a, b| {
        b.similarity
            .cmp(&a.similarity)
            .then_with(|| a.path_a.cmp(&b.path_a))
            .then_with(|| a.path_b.cmp(&b.path_b))
    });

    report
}

/// Detect whether two arbitrary file paths share the same `(fs_id, inode)`.
pub fn share_same_inode(a: &Path, b: &Path) -> bool {
    match (InodeKey::from_path(a), InodeKey::from_path(b)) {
        (Some(ka), Some(kb)) => ka == kb,
        _ => false,
    }
}

/// Read the real root-commit SHA(s) from a Git repository using `gix`.
/// Returns `None` if the directory is not a valid Git repo or has an unborn HEAD (no commits).
pub fn read_git_root_commit_sha(repo_path: &Path) -> Option<String> {
    let ext = to_extended_path(repo_path);
    let repo = gix::open(&ext).ok()?;
    let head = repo.head().ok()?;
    let head_id = head.id()?;

    let mut stack = vec![head_id.detach()];
    let mut visited: HashSet<gix::ObjectId> = HashSet::new();
    let mut roots: BTreeSet<String> = BTreeSet::new();

    while let Some(oid) = stack.pop() {
        if !visited.insert(oid) {
            continue;
        }
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let parents: Vec<gix::ObjectId> = commit.parent_ids().map(|id| id.detach()).collect();
        if parents.is_empty() {
            roots.insert(oid.to_hex().to_string());
        } else {
            for parent_id in parents {
                if !visited.contains(&parent_id) {
                    stack.push(parent_id);
                }
            }
        }
    }

    if roots.is_empty() {
        None
    } else {
        Some(roots.into_iter().collect::<Vec<_>>().join(","))
    }
}

/// Determine whether a project already stores packages out-of-tree (`pnpm`, Yarn Berry, `bun`).
pub fn detect_store_backed_project(
    project_root: &Path,
    known_pm: Option<&str>,
) -> Option<StoreBackedInfo> {
    let ext = to_extended_path(project_root);

    if known_pm == Some("pnpm") || ext.join("pnpm-lock.yaml").is_file() {
        return Some(StoreBackedInfo {
            project_root: strip_extended_prefix(project_root),
            package_manager: "pnpm".to_string(),
            reason: "already store-backed (pnpm content-addressable store)".to_string(),
        });
    }

    if known_pm == Some("bun") || ext.join("bun.lock").is_file() || ext.join("bun.lockb").is_file()
    {
        return Some(StoreBackedInfo {
            project_root: strip_extended_prefix(project_root),
            package_manager: "bun".to_string(),
            reason: "already store-backed (Bun global cache/store)".to_string(),
        });
    }

    if is_yarn_berry_project(&ext) {
        return Some(StoreBackedInfo {
            project_root: strip_extended_prefix(project_root),
            package_manager: "yarn-berry".to_string(),
            reason: "already store-backed (Yarn Berry PnP / global cache)".to_string(),
        });
    }

    None
}

/// Detect Yarn Berry (v2+) projects via `.yarnrc.yml`, `.pnp.cjs`/`.pnp.mjs`,
/// `.yarn/cache`, or `yarn.lock` containing the `__metadata:` header.
fn is_yarn_berry_project(ext_root: &Path) -> bool {
    if ext_root.join(".yarnrc.yml").is_file()
        || ext_root.join(".pnp.cjs").is_file()
        || ext_root.join(".pnp.mjs").is_file()
        || ext_root.join(".yarn").join("cache").is_dir()
    {
        return true;
    }
    let yarn_lock = ext_root.join("yarn.lock");
    if let Ok(mut file) = File::open(&yarn_lock) {
        let mut buf = [0u8; 512];
        if let Ok(n) = file.read(&mut buf) {
            let head = String::from_utf8_lossy(&buf[..n]);
            if head.contains("__metadata:") {
                return true;
            }
        }
    }
    false
}

/// Compute a normalized BLAKE3 tree hash over `root`, ignoring `IGNORED_TREE_DIRS`.
/// Returns `None` if the directory cannot be walked.
fn compute_normalized_tree(root: &Path) -> Option<NormalizedTree> {
    let ext_root = to_extended_path(root);
    if !ext_root.is_dir() {
        return None;
    }

    let root_inode = InodeKey::from_path(&ext_root);
    let mut entries: BTreeSet<TreeEntryDigest> = BTreeSet::new();
    let mut file_inodes: HashMap<String, (Option<InodeKey>, u64)> = HashMap::new();

    let walker = WalkDir::new(&ext_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if IGNORED_TREE_DIRS
                    .iter()
                    .any(|ign| name.eq_ignore_ascii_case(ign))
                {
                    return false;
                }
            }
            true
        });

    for entry in walker.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(rel) = p.strip_prefix(&ext_root) else {
            continue;
        };
        let rel_norm = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        let Ok(digest) = blake3_file_streaming(p) else {
            continue;
        };

        let size = meta.len();
        let (_, alloc, inode) = metrics::measure_file_space(p).unwrap_or((size, size, None));

        file_inodes.insert(rel_norm.clone(), (inode, alloc));
        entries.insert(TreeEntryDigest {
            rel_path: rel_norm,
            size,
            blake3: digest,
        });
    }

    let mut tree_hasher = blake3::Hasher::new();
    for e in &entries {
        tree_hasher.update(e.rel_path.as_bytes());
        tree_hasher.update(b"\0");
        tree_hasher.update(&e.size.to_le_bytes());
        tree_hasher.update(b"\0");
        tree_hasher.update(e.blake3.as_bytes());
        tree_hasher.update(b"\n");
    }

    Some(NormalizedTree {
        root_path: strip_extended_prefix(root),
        root_inode,
        tree_hash: tree_hasher.finalize().to_hex().to_string(),
        entries,
        file_inodes,
    })
}

fn measure_duplicate_trees_reclaimable_allocated(roots: &[PathBuf]) -> (u64, u64) {
    if roots.len() < 2 {
        return (0, 0);
    }

    // Track per-relative-path candidates across trees so same-inode pairs are excluded
    // and only genuinely distinct allocated bytes beyond 1 copy are counted reclaimable.
    let mut by_rel_path: HashMap<String, Vec<(Option<InodeKey>, u64)>> = HashMap::new();

    for root in roots {
        let ext_root = to_extended_path(root);
        let walker = WalkDir::new(&ext_root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    if name.eq_ignore_ascii_case(".git") {
                        return false;
                    }
                }
                true
            });

        for entry in walker.flatten() {
            let p = entry.path();
            let Some((_app, alloc, inode)) = metrics::measure_file_space(p) else {
                continue;
            };
            let Ok(rel) = p.strip_prefix(&ext_root) else {
                continue;
            };
            let rel_norm = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join("/");
            by_rel_path
                .entry(rel_norm)
                .or_default()
                .push((inode, alloc));
        }
    }

    let mut reclaimable_total: u64 = 0;
    let mut shared_total: u64 = 0;
    for candidates in by_rel_path.values() {
        let (recl, shared) = metrics::compute_reclaimable_allocated(candidates);
        reclaimable_total = reclaimable_total.saturating_add(recl);
        shared_total = shared_total.saturating_add(shared);
    }

    (reclaimable_total, shared_total)
}

fn blake3_file_streaming(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Helper: estimate reclaimable allocated bytes across `node_modules` directories
/// of non-store-backed projects ONLY. Same-inode hard links are excluded and
/// reported separately as `already_shared_paths`.
pub fn estimate_reclaimable_npm_allocated(
    project_roots: &[(PathBuf, Option<String>)],
) -> (u64, u64, usize) {
    type SizeNameKey = (u64, String);
    type SizeNameEntry = (PathBuf, Option<InodeKey>, u64);
    let mut by_size_name: HashMap<SizeNameKey, Vec<SizeNameEntry>> = HashMap::new();
    let mut store_backed_count: usize = 0;

    for (root, pm) in project_roots {
        if detect_store_backed_project(root, pm.as_deref()).is_some() {
            store_backed_count += 1;
            continue;
        }
        let nm = to_extended_path(root).join("node_modules");
        if !nm.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&nm).follow_links(false).into_iter().flatten() {
            let p = entry.path();
            let Some((apparent, alloc, inode)) = metrics::measure_file_space(p) else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_string();
            by_size_name
                .entry((apparent, name))
                .or_default()
                .push((p.to_path_buf(), inode, alloc));
        }
    }

    let mut reclaimable_total: u64 = 0;
    let mut already_shared_paths: u64 = 0;

    for ((_size, _name), candidates) in by_size_name {
        if candidates.len() < 2 {
            continue;
        }

        // First collapse candidates sharing (fs_id, inode) without re-hashing identical inodes.
        let mut distinct_inodes: HashSet<InodeKey> = HashSet::new();
        let mut unique_for_hash: Vec<(PathBuf, Option<InodeKey>, u64)> = Vec::new();
        for (p, inode, alloc) in candidates {
            match &inode {
                Some(key) if !distinct_inodes.insert(key.clone()) => {
                    already_shared_paths = already_shared_paths.saturating_add(1);
                }
                _ => {
                    unique_for_hash.push((p, inode, alloc));
                }
            }
        }

        if unique_for_hash.len() < 2 {
            continue;
        }

        // Hash only distinct inodes that share (size, basename).
        let mut by_digest: HashMap<String, Vec<(Option<InodeKey>, u64)>> = HashMap::new();
        for (p, inode, alloc) in unique_for_hash {
            if let Ok(digest) = blake3_file_streaming(&p) {
                by_digest.entry(digest).or_default().push((inode, alloc));
            }
        }

        for group in by_digest.values() {
            let (recl, shared) = metrics::compute_reclaimable_allocated(group);
            reclaimable_total = reclaimable_total.saturating_add(recl);
            already_shared_paths = already_shared_paths.saturating_add(shared);
        }
    }

    (reclaimable_total, already_shared_paths, store_backed_count)
}

fn check_paths_drive_locality(paths: &[PathBuf]) -> (bool, Vec<String>) {
    let mut devices = HashSet::new();
    let mut labels = Vec::with_capacity(paths.len());
    for p in paths {
        match crate::fs_identity::inspect_path(p) {
            Ok(info) => {
                devices.insert(info.device_hex);
                labels.push(format!("{} ({})", info.mount_point.display(), info.fs_kind));
            }
            Err(_) => {
                let fallback = p
                    .components()
                    .next()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                devices.insert(fallback.clone());
                labels.push(fallback);
            }
        }
    }
    (devices.len() > 1, labels)
}
