use crate::args::CacheAction;
use crate::output::fmt_bytes;
use hq_artifact::{
    audit_cache_in, default_cache_dir, manifest_path_in, prune_cache_in, LocalSearchIndex,
};
use hq_core::simhash_64;
use std::fs;
use std::path::Path;
use std::time::Instant;

pub(crate) fn cmd_index(dir: &Path, out: &Path) -> Result<(), String> {
    let started = Instant::now();
    let mut index = LocalSearchIndex::new();
    let stats = index
        .index_directory(dir)
        .map_err(|e| format!("failed to index '{}': {e}", dir.display()))?;
    index
        .save(out)
        .map_err(|e| format!("failed to save index '{}': {e}", out.display()))?;
    let elapsed = started.elapsed();
    let out_size = fs::metadata(out).map(|m| m.len()).unwrap_or(0);

    outln!("Indexed directory: {}", dir.display())?;
    outln!(
        "Files indexed:     {} (skipped: {})",
        stats.files_indexed,
        stats.files_skipped
    )?;
    outln!(
        "Chunks indexed:    {} across {} MIH substring buckets (4 x 16-bit tables)",
        stats.chunks_indexed,
        index.bucket_count()
    )?;
    outln!(
        "Saved index:       {} ({} bytes) in {:.2?}",
        out.display(),
        out_size,
        elapsed
    )?;
    Ok(())
}

pub(crate) fn cmd_search(
    index_path: &Path,
    query: &str,
    max_k: u32,
    top: usize,
    ext: Option<&str>,
) -> Result<(), String> {
    if top == 0 {
        return Err("--top must be at least 1".to_string());
    }
    if query.trim().is_empty() {
        return Err("search query must not be empty".to_string());
    }
    let t_load = Instant::now();
    let index = LocalSearchIndex::load(index_path)
        .map_err(|e| format!("failed to load index '{}': {e}", index_path.display()))?;
    let load_time = t_load.elapsed();

    let query_hash = simhash_64(query);
    let t_search = Instant::now();
    let (results, stats) = index.search_filtered(query, max_k, top, ext);
    let search_time = t_search.elapsed();

    outln!(
        "Index:  {} ({} docs, {} chunks) | loaded in {:.2?}",
        index_path.display(),
        index.doc_count(),
        index.chunk_count(),
        load_time
    )?;
    outln!(
        "Query:  \"{}\" | simhash=0x{:016x} | max_k={}",
        query,
        query_hash,
        max_k
    )?;
    outln!(
        "Search: {:.2?} | mode={} | lookups={} | checked {}/{} chunks (pruned {:.2}%)",
        search_time,
        if stats.used_fallback {
            "linear-fallback"
        } else {
            "MIH"
        },
        stats.table_lookups,
        stats.candidates_checked,
        stats.total_items,
        stats.pruned_ratio() * 100.0
    )?;

    if results.is_empty() {
        outln!("\nNo matches found within Hamming distance <= {max_k}. Try increasing --max-k.")?;
        return Ok(());
    }

    outln!()?;
    for (rank, r) in results.iter().enumerate() {
        outln!(
            "#{:<2} [d_H={:>2}] {} (offset {})",
            rank + 1,
            r.distance,
            r.path,
            r.chunk_offset
        )?;
        if r.snippet.is_empty() {
            outln!("    [preview unavailable or stale, re-index the source]")?;
        } else {
            outln!("    {}", r.snippet)?;
        }
    }

    Ok(())
}

pub(crate) fn cmd_cache(action: Option<CacheAction>) -> Result<(), String> {
    let dir =
        default_cache_dir().ok_or_else(|| "HOME environment variable is not set".to_string())?;
    match action.unwrap_or(CacheAction::Status) {
        CacheAction::Path => {
            outln!("{}", manifest_path_in(&dir).display())?;
            Ok(())
        }
        CacheAction::Prune { all } => {
            let report = prune_cache_in(&dir, all)
                .map_err(|e| format!("failed to prune cache '{}': {e}", dir.display()))?;
            outln!(
                "Pruned {} file(s), freed {}.",
                report.files_removed,
                fmt_bytes(report.bytes_freed)
            )?;
            Ok(())
        }
        CacheAction::Status => {
            let audit = audit_cache_in(&dir);
            outln!("HQ-Sphere Storage & Manifest")?;
            outln!("  Cache dir: {}", audit.cache_dir)?;
            outln!("  Manifest:  {}", audit.manifest_path)?;
            outln!()?;

            if audit.tracked_indexes.is_empty() {
                outln!("Tracked cached indexes: none")?;
            } else {
                outln!(
                    "Tracked cached indexes ({}, total {}):",
                    audit.tracked_indexes.len(),
                    fmt_bytes(audit.total_index_bytes)
                )?;
                outln!(
                    "  {:<5}  {:<9}  {:>7}  {:>9}  {:>9}  SOURCE PATH",
                    "KIND",
                    "FORMAT",
                    "DOCS",
                    "CHUNKS",
                    "SIZE"
                )?;
                outln!("  {}", "-".repeat(86))?;
                for e in &audit.tracked_indexes {
                    outln!(
                        "  {:<5}  {:<9}  {:>7}  {:>9}  {:>9}  {}",
                        e.kind.to_string(),
                        e.format,
                        e.doc_count,
                        e.chunk_count,
                        fmt_bytes(e.size_bytes),
                        e.source_path
                    )?;
                }
            }

            if !audit.orphans.is_empty() {
                outln!()?;
                outln!(
                    "Orphaned / legacy files ({}, total {}):",
                    audit.orphans.len(),
                    fmt_bytes(audit.total_orphan_bytes)
                )?;
                for o in &audit.orphans {
                    let name = Path::new(&o.path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&o.path);
                    outln!(
                        "  - {:<32} {:>9}  ({})",
                        name,
                        fmt_bytes(o.size_bytes),
                        o.reason
                    )?;
                }
                outln!(
                    "  Tip: run `hqs cache prune` to free {}.",
                    fmt_bytes(audit.total_orphan_bytes)
                )?;
            }
            Ok(())
        }
    }
}
