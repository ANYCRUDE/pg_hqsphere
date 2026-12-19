use super::{
    manifest_path_in, CacheAuditReport, CacheIndexKind, CacheOrphan, CachedIndexEntry, PruneReport,
    StorageManifest,
};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Reads `(doc_count, chunk_count, common_source_dir)` from the header of a valid `HQS3` file.
pub(super) fn inspect_hqs3_header(path: &Path) -> Option<(usize, usize, Option<String>)> {
    let mut common: Option<PathBuf> = None;
    let (_, doc_count, chunk_count) = crate::search::read_index_header(path, |p_str| {
        let parent = Path::new(&p_str)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&p_str));
        common = Some(match common.take() {
            None => parent,
            Some(prev) => common_path_prefix(&prev, &parent),
        });
        Ok(())
    })
    .ok()?;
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
            // Never convert a lossy display name back to a path for deletion.
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !item.file_type().is_ok_and(|t| t.is_file()) || reserved_cache_name(name) {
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

fn reserved_cache_name(name: &str) -> bool {
    matches!(name, "manifest.json" | "last.json" | "last_rag.json")
        || (name.starts_with(".hqs-") && name.ends_with(".tmp"))
}

/// Removes orphaned/legacy cache files from `cache_dir`.
///
/// With all indexes selected, forget external references but only remove
/// regular files immediately inside the requested cache directory.
pub fn prune_cache_in(cache_dir: &Path, remove_all_indexes: bool) -> std::io::Result<PruneReport> {
    let audit = audit_cache_in(cache_dir);
    let mut report = PruneReport::default();

    let mut remove = |path: &Path| -> std::io::Result<()> {
        if path.parent() != Some(cache_dir) || path.to_str().is_none() {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        if meta.is_file() {
            fs::remove_file(path)?;
            report.files_removed += 1;
            report.bytes_freed += meta.len();
        }
        Ok(())
    };
    for orphan in &audit.orphans {
        remove(Path::new(&orphan.path))?;
    }
    for legacy in ["last.json", "last_rag.json"] {
        remove(&cache_dir.join(legacy))?;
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
            let path = Path::new(&entry.cache_file);
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| !reserved_cache_name(name))
            {
                remove(path)?;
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
