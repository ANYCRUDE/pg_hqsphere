//! Unified storage manifest (`~/.cache/hq-sphere/manifest.json`) tracking all cached
//! compact `HQS3` SimHash CSR-MIH indexes, active folder selection, and legacy/orphaned files.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use hq_core::simhash::fnv1a_64;

/// Current JSON schema version of `manifest.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Type of cached search index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheIndexKind {
    Fast,
}

impl std::fmt::Display for CacheIndexKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fast => write!(f, "hqs3"),
        }
    }
}

/// Metadata for a single cached directory index stored under `~/.cache/hq-sphere/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedIndexEntry {
    pub kind: CacheIndexKind,
    /// Binary format magic (`HQS3`).
    pub format: String,
    pub source_path: String,
    pub cache_file: String,
    pub doc_count: usize,
    pub chunk_count: usize,
    pub size_bytes: u64,
    pub updated_unix: u64,
}

/// Top-level manifest stored at `~/.cache/hq-sphere/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageManifest {
    pub schema_version: u32,
    pub cache_dir: String,
    pub active_fast: Option<String>,
    pub indexes: Vec<CachedIndexEntry>,
}

/// Untracked, corrupted, or legacy-format file discovered during a cache audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheOrphan {
    pub path: String,
    pub size_bytes: u64,
    pub reason: String,
}

/// Full diagnostic snapshot of the local HQ-Sphere storage directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheAuditReport {
    pub manifest_path: String,
    pub cache_dir: String,
    pub tracked_indexes: Vec<CachedIndexEntry>,
    pub orphans: Vec<CacheOrphan>,
    pub total_index_bytes: u64,
    pub total_orphan_bytes: u64,
}

/// Summary returned after pruning cache files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub files_removed: usize,
    pub bytes_freed: u64,
}

/// Default HQ-Sphere cache root directory (`~/.cache/hq-sphere`).
pub fn default_cache_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".cache").join("hq-sphere"))
}

/// Path to `manifest.json` inside `cache_dir`.
pub fn manifest_path_in(cache_dir: &Path) -> PathBuf {
    cache_dir.join("manifest.json")
}

/// Deterministic `.hqs` cache filename for a canonical directory path.
pub fn fast_cache_file_in(cache_dir: &Path, canonical: &Path) -> PathBuf {
    let key = fnv1a_64(canonical.to_string_lossy().as_bytes());
    cache_dir.join(format!("idx_{key:016x}.hqs"))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Reads `(doc_count, chunk_count, common_source_dir)` from the header of a valid `HQS3` file.
fn inspect_hqs3_header(path: &Path) -> Option<(usize, usize, Option<String>)> {
    let mut f = File::open(path).ok()?;
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).ok()?;
    if &magic != b"HQS3" {
        return None;
    }

    let mut u32_buf = [0u8; 4];
    f.read_exact(&mut u32_buf).ok()?;
    let doc_count = u32::from_le_bytes(u32_buf) as usize;

    let mut common: Option<PathBuf> = None;
    for _ in 0..doc_count {
        f.read_exact(&mut u32_buf).ok()?;
        let len = u32::from_le_bytes(u32_buf) as usize;
        if len > 65_536 {
            return None;
        }
        let mut sbuf = vec![0u8; len];
        f.read_exact(&mut sbuf).ok()?;
        let p_str = String::from_utf8(sbuf).ok()?;
        let parent = Path::new(&p_str)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&p_str));
        common = Some(match common {
            None => parent,
            Some(prev) => common_path_prefix(&prev, &parent),
        });
    }

    f.read_exact(&mut u32_buf).ok()?;
    let chunk_count = u32::from_le_bytes(u32_buf) as usize;
    let inferred = common.map(|p| p.display().to_string());
    Some((doc_count, chunk_count, inferred))
}

fn common_path_prefix(a: &Path, b: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            out.push(ca.as_os_str());
        } else {
            break;
        }
    }
    out
}

/// Reads the first 4–8 magic bytes of a cache file to identify its binary format.
pub fn sniff_magic(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut buf = [0u8; 8];
    let n = f.read(&mut buf).ok()?;
    if n >= 8 && &buf[..8] == b"HQSRAG01" {
        return Some("HQSRAG01".to_string());
    }
    if n >= 8 && &buf[..8] == b"HQSIDX01" {
        return Some("HQSIDX01".to_string());
    }
    if n >= 4 && (&buf[..4] == b"HQS3" || &buf[..4] == b"HQS2" || &buf[..4] == b"HQS1") {
        return Some(String::from_utf8_lossy(&buf[..4]).into_owned());
    }
    None
}

impl StorageManifest {
    /// Creates an empty manifest rooted at `cache_dir`.
    pub fn empty(cache_dir: &Path) -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            cache_dir: cache_dir.display().to_string(),
            active_fast: None,
            indexes: Vec::new(),
        }
    }

    /// Loads `manifest.json` from `cache_dir`, migrating legacy `last.json` if needed.
    pub fn load_from(cache_dir: &Path) -> Self {
        let mpath = manifest_path_in(cache_dir);
        if let Ok(bytes) = fs::read(&mpath) {
            if let Ok(mut parsed) = serde_json::from_slice::<Self>(&bytes) {
                parsed
                    .indexes
                    .retain(|e| Path::new(&e.cache_file).is_file());
                return parsed;
            }
        }

        let mut manifest = Self::empty(cache_dir);
        #[derive(Deserialize)]
        struct LegacyLast {
            source_path: String,
            cache_path: String,
        }
        let lp = cache_dir.join("last.json");
        if let Ok(raw) = fs::read(&lp) {
            if let Ok(leg) = serde_json::from_slice::<LegacyLast>(&raw) {
                let cp = Path::new(&leg.cache_path);
                if cp.is_file() && sniff_magic(cp).as_deref() == Some("HQS3") {
                    let size_bytes = fs::metadata(cp).map(|m| m.len()).unwrap_or(0);
                    let (doc_count, chunk_count, _) =
                        inspect_hqs3_header(cp).unwrap_or((0, 0, None));
                    manifest.upsert_index(CachedIndexEntry {
                        kind: CacheIndexKind::Fast,
                        format: "HQS3".to_string(),
                        source_path: leg.source_path,
                        cache_file: leg.cache_path,
                        doc_count,
                        chunk_count,
                        size_bytes,
                        updated_unix: now_unix(),
                    });
                }
            }
        }
        manifest
    }

    /// Atomically writes `manifest.json` (pretty-printed) inside `cache_dir`.
    pub fn save_to(&self, cache_dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(cache_dir)?;
        let dest = manifest_path_in(cache_dir);
        let tmp = cache_dir.join("manifest.json.tmp");
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &dest)?;
        Ok(())
    }

    /// Inserts or updates a cached index entry and marks it as active.
    pub fn upsert_index(&mut self, entry: CachedIndexEntry) {
        self.active_fast = Some(entry.source_path.clone());
        if let Some(existing) = self
            .indexes
            .iter_mut()
            .find(|e| e.kind == entry.kind && e.cache_file == entry.cache_file)
        {
            *existing = entry;
        } else {
            self.indexes.push(entry);
        }
        self.indexes
            .sort_by_key(|entry| std::cmp::Reverse(entry.updated_unix));
    }

    /// Looks up the active entry for `kind`, falling back to the newest entry of that kind.
    pub fn active_entry(&self, kind: CacheIndexKind) -> Option<&CachedIndexEntry> {
        if let Some(src) = self.active_fast.as_deref() {
            if let Some(e) = self.indexes.iter().find(|e| {
                e.kind == kind && e.source_path == src && Path::new(&e.cache_file).is_file()
            }) {
                return Some(e);
            }
        }
        self.indexes
            .iter()
            .find(|e| e.kind == kind && Path::new(&e.cache_file).is_file())
    }
}

/// Audits `cache_dir` and returns tracked `HQS3` indexes alongside orphaned/legacy files.
pub fn audit_cache_in(cache_dir: &Path) -> CacheAuditReport {
    let manifest = StorageManifest::load_from(cache_dir);
    let mut tracked_files = std::collections::HashSet::new();
    let mut tracked_indexes = Vec::new();
    let mut total_index_bytes = 0u64;

    for mut entry in manifest.indexes {
        let p = Path::new(&entry.cache_file);
        if !p.is_file() {
            continue;
        }
        if let Ok(meta) = fs::metadata(p) {
            entry.size_bytes = meta.len();
        }
        total_index_bytes += entry.size_bytes;
        tracked_files.insert(entry.cache_file.clone());
        tracked_indexes.push(entry);
    }

    let mut orphans = Vec::new();
    let mut total_orphan_bytes = 0u64;

    if let Ok(rd) = fs::read_dir(cache_dir) {
        let mut items: Vec<_> = rd.filter_map(Result::ok).collect();
        items.sort_by_key(|e| e.file_name());

        for item in items {
            let p = item.path();
            if !p.is_file() {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "manifest.json" | "last.json" | "last_rag.json") {
                continue;
            }
            let p_str = p.display().to_string();
            if tracked_files.contains(&p_str) {
                continue;
            }
            let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            match sniff_magic(&p).as_deref() {
                Some("HQS3") => {
                    if let Some((doc_count, chunk_count, inferred_root)) = inspect_hqs3_header(&p) {
                        let updated_unix = fs::metadata(&p)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        total_index_bytes += size_bytes;
                        tracked_files.insert(p_str.clone());
                        tracked_indexes.push(CachedIndexEntry {
                            kind: CacheIndexKind::Fast,
                            format: "HQS3".to_string(),
                            source_path: inferred_root.unwrap_or_else(|| "(inferred)".to_string()),
                            cache_file: p_str,
                            doc_count,
                            chunk_count,
                            size_bytes,
                            updated_unix,
                        });
                        continue;
                    }
                    total_orphan_bytes += size_bytes;
                    orphans.push(CacheOrphan {
                        path: p_str,
                        size_bytes,
                        reason: "corrupted HQS3 cache file".to_string(),
                    });
                }
                Some("HQS2") => {
                    total_orphan_bytes += size_bytes;
                    orphans.push(CacheOrphan {
                        path: p_str,
                        size_bytes,
                        reason: "legacy HQS2 index (superseded by compact HQS3)".to_string(),
                    });
                }
                Some("HQSIDX01") => {
                    total_orphan_bytes += size_bytes;
                    orphans.push(CacheOrphan {
                        path: p_str,
                        size_bytes,
                        reason: "legacy v1 index (superseded by HQS3)".to_string(),
                    });
                }
                Some("HQSRAG01") => {
                    total_orphan_bytes += size_bytes;
                    orphans.push(CacheOrphan {
                        path: p_str,
                        size_bytes,
                        reason: "deprecated experimental RAG cache (removed from core)".to_string(),
                    });
                }
                _ => {
                    total_orphan_bytes += size_bytes;
                    orphans.push(CacheOrphan {
                        path: p_str,
                        size_bytes,
                        reason: "untracked/temporary cache file".to_string(),
                    });
                }
            }
        }
    }

    CacheAuditReport {
        manifest_path: manifest_path_in(cache_dir).display().to_string(),
        cache_dir: cache_dir.display().to_string(),
        tracked_indexes,
        orphans,
        total_index_bytes,
        total_orphan_bytes,
    }
}

/// Removes orphaned/legacy cache files from `cache_dir`.
///
/// When `remove_all_indexes` is `true`, also clears all tracked `.hqs` indexes.
pub fn prune_cache_in(cache_dir: &Path, remove_all_indexes: bool) -> std::io::Result<PruneReport> {
    let audit = audit_cache_in(cache_dir);
    let mut report = PruneReport::default();

    for orphan in &audit.orphans {
        if fs::remove_file(&orphan.path).is_ok() {
            report.files_removed += 1;
            report.bytes_freed += orphan.size_bytes;
        }
    }

    for legacy in ["last.json", "last_rag.json"] {
        let lp = cache_dir.join(legacy);
        if lp.is_file() {
            let sz = fs::metadata(&lp).map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&lp).is_ok() {
                report.files_removed += 1;
                report.bytes_freed += sz;
            }
        }
    }

    let mut manifest = StorageManifest::load_from(cache_dir);
    for entry in &audit.tracked_indexes {
        if !manifest
            .indexes
            .iter()
            .any(|e| e.cache_file == entry.cache_file)
        {
            manifest.indexes.push(entry.clone());
        }
    }
    if remove_all_indexes {
        for entry in &manifest.indexes {
            if fs::remove_file(&entry.cache_file).is_ok() {
                report.files_removed += 1;
                report.bytes_freed += entry.size_bytes;
            }
        }
        manifest.indexes.clear();
        manifest.active_fast = None;
    }

    if cache_dir.is_dir() {
        manifest.save_to(cache_dir)?;
    }

    Ok(report)
}

/// Records an indexed directory into the default `~/.cache/hq-sphere/manifest.json`.
pub fn record_cached_index(
    kind: CacheIndexKind,
    format: &str,
    source_path: &Path,
    cache_file: &Path,
    doc_count: usize,
    chunk_count: usize,
) {
    let Some(dir) = default_cache_dir() else {
        return;
    };
    let size_bytes = fs::metadata(cache_file).map(|m| m.len()).unwrap_or(0);
    let mut manifest = StorageManifest::load_from(&dir);
    manifest.upsert_index(CachedIndexEntry {
        kind,
        format: format.to_string(),
        source_path: source_path.display().to_string(),
        cache_file: cache_file.display().to_string(),
        doc_count,
        chunk_count,
        size_bytes,
        updated_unix: now_unix(),
    });
    let _ = manifest.save_to(&dir);
}
