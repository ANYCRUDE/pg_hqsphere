//! Local desktop search engine (`hq_search`) built on SimHash + [`MultiIndexHamming`].
//!
//! Uses compact `HQS3` binary format (16 bytes per indexed chunk: `u64` SimHash +
//! `DocRef { doc_id: u32, chunk_offset: u32 }`) and reads snippets lazily from disk
//! only for the returned Top-N matches. Each chunk needs 16 bytes plus shared metadata.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::extract::{extract_text_from_file, file_extension_lower};
use hq_core::mih::{MihQueryStats, MultiIndexHamming};
use hq_core::simhash::simhash_64;
use hq_core::stream::HQStreamAnalyzer;

mod chunk;
mod crawl;
mod storage;
pub use chunk::{chunk_text, format_snippet, read_snippet_from_disk};
use chunk::{regular_source, slice_snippet_from_str};
pub use crawl::{collect_supported_files, should_skip_dir};
pub(crate) use storage::read_index_header;

/// Default target chunk size in Unicode characters (~512 chars).
pub const DEFAULT_CHUNK_CHARS: usize = 512;

/// Default overlap between consecutive chunks in Unicode characters (~128 chars).
pub const DEFAULT_OVERLAP_CHARS: usize = 128;

/// Reference to a chunk inside an indexed document (Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DocRef {
    /// Document index into `LocalSearchIndex::docs`.
    pub doc_id: u32,
    /// Byte offset of the chunk start inside the source file (or extracted text).
    pub chunk_offset: u32,
}

/// Statistics returned after indexing a directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndexStats {
    pub files_indexed: usize,
    pub files_skipped: usize,
    pub chunks_indexed: usize,
    /// Number of indexed files grouped by lowercase extension (e.g. `docx`, `pdf`, `md`).
    pub ext_counts: BTreeMap<String, usize>,
}

/// Ranked search result returned by [`LocalSearchIndex::search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub doc_id: u32,
    pub path: String,
    pub chunk_offset: u32,
    pub distance: u32,
    pub simhash: u64,
    pub snippet: String,
}

/// Compact SimHash + Flat CSR Multi-Index Hashing (`MultiIndexHamming<DocRef>`) search index
/// supporting recursive directory crawling, `.docx`/`.pdf`/`.rtf` extraction, lazy snippet loading,
/// and compact `.hqs` v3 (`HQS3`) disk persistence (~16 bytes per chunk).
#[derive(Debug, Clone)]
pub struct LocalSearchIndex {
    docs: Vec<String>,
    mih: MultiIndexHamming<DocRef>,
    /// Optional fallback text store ONLY for synthetic in-memory docs not backed by disk files.
    mem_texts: HashMap<u32, String>,
    chunk_chars: usize,
    overlap_chars: usize,
    // Newly indexed documents are appended in order. HQS3 also permits
    // externally produced records in arbitrary order.
    entries_sorted: bool,
}

impl Default for LocalSearchIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalSearchIndex {
    /// Creates an empty search index with default chunking parameters.
    pub fn new() -> Self {
        Self::with_config(DEFAULT_CHUNK_CHARS, DEFAULT_OVERLAP_CHARS)
    }

    /// Creates an empty search index with custom chunking parameters.
    pub fn with_config(chunk_chars: usize, overlap_chars: usize) -> Self {
        Self {
            docs: Vec::new(),
            mih: MultiIndexHamming::new(),
            mem_texts: HashMap::new(),
            chunk_chars,
            overlap_chars,
            entries_sorted: true,
        }
    }

    /// Number of indexed documents.
    #[inline]
    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Total number of indexed chunks stored in the Multi-Index Hashing engine.
    #[inline]
    pub fn chunk_count(&self) -> usize {
        self.mih.len()
    }

    /// Total number of occupied 16-bit buckets across the 4 CSR MIH substring tables.
    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.mih.table_bucket_counts().into_iter().sum()
    }

    /// Read-only access to the underlying [`MultiIndexHamming`] index.
    #[inline]
    pub fn mih(&self) -> &MultiIndexHamming<DocRef> {
        &self.mih
    }

    /// Rebuilds the internal CSR MIH tables after incremental [`Self::index_text`] calls.
    #[inline]
    pub fn rebuild_mih(&mut self) {
        self.mih.rebuild();
    }

    /// Returns the stored path label for `doc_id`, if valid.
    #[inline]
    pub fn doc_path(&self, doc_id: u32) -> Option<&str> {
        self.docs.get(doc_id as usize).map(String::as_str)
    }

    /// Read-only access to all indexed document paths.
    #[inline]
    pub fn docs(&self) -> &[String] {
        &self.docs
    }

    /// Returns `true` if `path` is present among indexed documents.
    pub fn contains_doc_path(&self, path: &str) -> bool {
        self.docs.iter().any(|p| p == path)
    }

    /// Computes a breakdown of indexed document counts by lowercase extension.
    pub fn ext_counts(&self) -> BTreeMap<String, usize> {
        let mut map = BTreeMap::new();
        for doc in &self.docs {
            let ext = file_extension_lower(Path::new(doc));
            let key = if ext.is_empty() {
                "other".to_string()
            } else {
                ext
            };
            *map.entry(key).or_insert(0) += 1;
        }
        map
    }

    /// Returns a preview only if the source chunk still matches its indexed
    /// offset and SimHash. This is a freshness check, not byte authentication.
    pub fn snippet_for(&self, doc_ref: DocRef) -> String {
        let entries = self.mih.entries();
        let found = if self.entries_sorted {
            // Lower bound preserves the first match even for duplicate references.
            let key = (doc_ref.doc_id, doc_ref.chunk_offset);
            let pos = entries.partition_point(|(_, r)| (r.doc_id, r.chunk_offset) < key);
            entries.get(pos).filter(|(_, r)| *r == doc_ref)
        } else {
            entries.iter().find(|(_, r)| *r == doc_ref)
        };
        found
            .map(|(hash, _)| self.matched_snippet(doc_ref, *hash))
            .unwrap_or_default()
    }

    fn matched_snippet(&self, doc_ref: DocRef, hash: u64) -> String {
        if let Some(mem) = self.mem_texts.get(&doc_ref.doc_id) {
            return slice_snippet_from_str(mem, doc_ref.chunk_offset as usize);
        }
        let Some(text) = self.doc_path(doc_ref.doc_id).and_then(|path| {
            chunk::preview_source(Path::new(path), doc_ref.chunk_offset, self.chunk_chars)
        }) else {
            return String::new();
        };
        // Check and display the same buffer. HQS3 has neither a file digest
        // nor custom chunk sizes, so an unverifiable preview stays empty.
        let preview = chunk::chunk_slices(&text, self.chunk_chars, self.overlap_chars)
            .take_while(|(offset, _)| *offset <= doc_ref.chunk_offset)
            .find(|(offset, chunk)| *offset == doc_ref.chunk_offset && simhash_64(chunk) == hash)
            .map(|(_, chunk)| format_snippet(chunk));
        preview.unwrap_or_default()
    }

    /// Returns the full text of `doc_id` from in-memory synthetic storage or by reading/extracting
    /// the backing file on disk (used by small-corpus lexical fallback).
    pub fn text_for_doc(&self, doc_id: u32) -> Option<String> {
        if let Some(mem) = self.mem_texts.get(&doc_id) {
            return Some(mem.clone());
        }
        let path = Path::new(self.doc_path(doc_id)?);
        if !regular_source(path) {
            return None;
        }
        let analyzer = HQStreamAnalyzer::default();
        extract_text_from_file(path, &analyzer)
    }

    /// Indexes a single document given its path label and UTF-8 text content.
    ///
    /// Returns the number of chunks inserted.
    ///
    /// # Panics
    /// Exceeding the HQS3 document or chunk count limit panics before any
    /// part of the document is inserted.
    pub fn index_text(&mut self, path_label: impl Into<String>, text: &str) -> usize {
        self.index_text_bounded(path_label, text, u32::MAX as usize)
    }

    fn index_text_bounded(
        &mut self,
        path_label: impl Into<String>,
        text: &str,
        limit: usize,
    ) -> usize {
        let chunks = chunk_text(text, self.chunk_chars, self.overlap_chars);
        if chunks.is_empty() {
            return 0;
        }

        // Preflight the whole document before assigning a label or caching text.
        assert!(self.docs.len() < limit, "too many HQS3 documents");
        assert!(
            chunks.len() <= limit.saturating_sub(self.mih.len()),
            "too many MIH entries"
        );
        let label = path_label.into();
        let doc_id = self.docs.len() as u32;
        if !Path::new(&label).is_file() {
            self.mem_texts.insert(doc_id, text.to_string());
        }
        self.docs.push(label);

        let mut inserted = 0usize;
        for (chunk_offset, chunk) in chunks {
            let hash = simhash_64(chunk);
            self.mih.insert(
                hash,
                DocRef {
                    doc_id,
                    chunk_offset,
                },
            );
            inserted += 1;
        }
        inserted
    }

    /// Searches the index for the `top` closest distinct documents within Hamming distance `<= max_k`.
    pub fn search(
        &self,
        query: &str,
        max_k: u32,
        top: usize,
    ) -> (Vec<SearchResult>, MihQueryStats) {
        self.search_filtered(query, max_k, top, None)
    }

    /// Like [`Self::search`], optionally filtering results to a single lowercase extension
    /// (e.g., `Some("docx")` or `Some(".pdf")`).
    pub fn search_filtered(
        &self,
        query: &str,
        max_k: u32,
        top: usize,
        ext_filter: Option<&str>,
    ) -> (Vec<SearchResult>, MihQueryStats) {
        if top == 0 || query.trim().is_empty() {
            return (
                Vec::new(),
                MihQueryStats {
                    total_items: self.mih.len(),
                    used_fallback: false,
                    table_lookups: 0,
                    candidates_checked: 0,
                    matches_found: 0,
                },
            );
        }

        let query_hash = simhash_64(query);
        let (matches, stats) = self.mih.query_with_keys_and_stats(query_hash, max_k);
        let norm_ext = ext_filter
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty());

        let mut seen_docs = HashSet::new();
        let mut seen_paths = HashSet::new();
        let mut results = Vec::with_capacity(top.min(matches.len()));

        for (simhash, &doc_ref, distance) in matches {
            let path = match self.docs.get(doc_ref.doc_id as usize) {
                Some(p) => p,
                None => continue,
            };
            if let Some(ref want_ext) = norm_ext {
                if file_extension_lower(Path::new(path)) != *want_ext {
                    continue;
                }
            }
            if !seen_docs.insert(doc_ref.doc_id) || !seen_paths.insert(path.as_str()) {
                continue;
            }

            let snippet = self.matched_snippet(doc_ref, simhash);
            results.push(SearchResult {
                doc_id: doc_ref.doc_id,
                path: path.clone(),
                chunk_offset: doc_ref.chunk_offset,
                distance,
                simhash,
                snippet,
            });

            if results.len() >= top {
                break;
            }
        }

        (results, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn over_limit_document_leaves_no_partial_chunks_or_cached_text() {
        let mut index = LocalSearchIndex::with_config(32, 0);
        assert_eq!(index.index_text_bounded("before", "word", 2), 1);
        let chunks = index.mih.entries().to_vec();
        let cached = index.mem_texts.clone();
        let text = "abc ".repeat(16);
        assert_eq!(chunk_text(&text, 32, 0).len(), 2);
        let rejected = catch_unwind(AssertUnwindSafe(|| {
            index.index_text_bounded("next", &text, 2)
        }));
        assert!(rejected.is_err());
        assert_eq!(index.docs, ["before"]);
        assert_eq!(index.mem_texts, cached);
        assert_eq!(index.mih.entries(), chunks);
        assert_eq!(index.index_text_bounded("fits", "ok", 2), 1);
        index.rebuild_mih();
        assert_eq!(index.mih.entries()[1].1.doc_id, 1);
        assert_eq!(index.mem_texts[&1], "ok");
        assert!(catch_unwind(AssertUnwindSafe(|| {
            index.index_text_bounded("overflow", "x", 2)
        }))
        .is_err());
        assert_eq!(index.docs, ["before", "fits"]);
        assert_eq!(index.chunk_count(), 2);
    }
}
