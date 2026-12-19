//! Unified storage manifest (`~/.cache/hq-sphere/manifest.json`) tracking all cached
//! compact `HQS3` SimHash CSR-MIH indexes, active folder selection, and legacy/orphaned files.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use hq_core::simhash::fnv1a_64;

mod cache;
use cache::inspect_hqs3_header;
pub use cache::{audit_cache_in, prune_cache_in, sniff_magic};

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
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::atomic_write::replace(&dest, |file| file.write_all(&bytes))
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
