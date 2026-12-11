//! Local desktop search engine (`hq_search`) built on SimHash + [`MultiIndexHamming`].
//!
//! Uses compact `HQS3` binary format (16 bytes per indexed chunk: `u64` SimHash +
//! `DocRef { doc_id: u32, chunk_offset: u32 }`) and reads snippets lazily from disk
//! only for the returned Top-N matches, shrinking multi-million-chunk `.hqs` files by >10x.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::extract::{extract_text_from_file, file_extension_lower, is_supported_extension};
use hq_core::mih::{MihQueryStats, MultiIndexHamming};
use hq_core::simhash::simhash_64;
use hq_core::stream::HQStreamAnalyzer;

/// Binary file magic for compact v3 MIH [`LocalSearchIndex`] archives (`.hqs`).
const INDEX_MAGIC_V3: &[u8; 4] = b"HQS3";

/// Legacy magic prefixes detected for clear migration errors.
const LEGACY_MAGIC_V1_PREFIX: &[u8; 4] = b"HQSI";
const LEGACY_MAGIC_V2: &[u8; 4] = b"HQS2";

/// Default target chunk size in Unicode characters (~512 chars).
pub const DEFAULT_CHUNK_CHARS: usize = 512;

/// Default overlap between consecutive chunks in Unicode characters (~128 chars).
pub const DEFAULT_OVERLAP_CHARS: usize = 128;

/// Maximum snippet preview length returned per search hit (in characters).
const MAX_SNIPPET_CHARS: usize = 180;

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

/// Splits UTF-8 text into overlapping chunks of `(byte_offset, chunk_slice)`.
///
/// Breaks cleanly on whitespace boundaries when possible and never splits
/// inside a multi-byte UTF-8 codepoint.
pub fn chunk_text(text: &str, chunk_chars: usize, overlap_chars: usize) -> Vec<(u32, &str)> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let chunk_chars = chunk_chars.max(32);
    let overlap_chars = overlap_chars.min(chunk_chars / 2);
    let step_chars = (chunk_chars - overlap_chars).max(1);

    let char_offsets: Vec<usize> = text.char_indices().map(|(idx, _)| idx).collect();
    let total_chars = char_offsets.len();

    if total_chars <= chunk_chars {
        return vec![(0, trimmed)];
    }

    let mut chunks = Vec::new();
    let mut start_ci = 0usize;

    while start_ci < total_chars {
        let mut end_ci = (start_ci + chunk_chars).min(total_chars);

        // Snap end boundary backward slightly to whitespace if we're not at EOF.
        if end_ci < total_chars {
            let search_floor = start_ci + (chunk_chars * 3 / 4);
            let mut snap = end_ci;
            while snap > search_floor {
                let byte_idx = char_offsets[snap];
                if text[byte_idx..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
                {
                    end_ci = snap;
                    break;
                }
                snap -= 1;
            }
        }

        let start_byte = char_offsets[start_ci];
        let end_byte = if end_ci < total_chars {
            char_offsets[end_ci]
        } else {
            text.len()
        };

        let slice = text[start_byte..end_byte].trim();
        if !slice.is_empty() {
            chunks.push((start_byte as u32, slice));
        }

        if end_ci >= total_chars {
            break;
        }
        start_ci = (start_ci + step_chars).min(total_chars);
    }

    chunks
}

/// Formats a chunk slice into a single-line bounded preview snippet.
pub fn format_snippet(chunk: &str) -> String {
    let cleaned = chunk.trim_start_matches('\u{FFFD}');
    let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (i, ch) in collapsed.chars().enumerate() {
        if i >= MAX_SNIPPET_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Lazily reads a bounded preview snippet for `(path, chunk_offset)` from disk.
pub fn read_snippet_from_disk(path: &Path, chunk_offset: u32) -> String {
    let ext = file_extension_lower(path);
    if matches!(ext.as_str(), "docx" | "pdf" | "rtf" | "doc") {
        let analyzer = HQStreamAnalyzer::default();
        if let Some(full_text) = extract_text_from_file(path, &analyzer) {
            return slice_snippet_from_str(&full_text, chunk_offset as usize);
        }
        return String::new();
    }

    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    if file.seek(SeekFrom::Start(chunk_offset as u64)).is_err() {
        return String::new();
    }
    let mut buf = [0u8; 768];
    let n = match file.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return String::new(),
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    format_snippet(&text)
}

fn slice_snippet_from_str(text: &str, byte_offset: usize) -> String {
    let mut start = byte_offset.min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 768).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    format_snippet(&text[start..end])
}

/// Directories skipped during recursive crawling (VCS, caches, build trees, virtualenvs, macOS bundles).
pub fn should_skip_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name.starts_with('.') {
        return true;
    }
    if matches!(
        name,
        "target"
            | "node_modules"
            | "venv"
            | "env"
            | "site-packages"
            | "dist-packages"
            | "__pycache__"
            | "Library"
            | "Applications"
            | "Movies"
            | "Music"
            | "Pictures"
            | "Public"
            | "Pods"
            | "DerivedData"
            | "CMakeFiles"
            | "_build"
            | "deps"
            | "dist"
            | "build"
            | "vendor"
            | "third_party"
            | "bower_components"
            | "coverage"
            | "zig-cache"
            | "zig-out"
            | "elm-stuff"
    ) {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "app"
                    | "bundle"
                    | "framework"
                    | "kext"
                    | "plugin"
                    | "xcodeproj"
                    | "xcworkspace"
                    | "photoslibrary"
            )
        })
}

/// Fast recursive directory prescan collecting all candidate files with supported extensions
/// (skipping VCS, build, cache, and virtualenv directories via [`should_skip_dir`]).
pub fn collect_supported_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_supported_files_rec(dir, &mut out);
    out
}

fn collect_supported_files_rec(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = read_dir.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if !should_skip_dir(&path) {
                collect_supported_files_rec(&path, out);
            }
            continue;
        }
        if ft.is_file() && is_supported_extension(&path) {
            out.push(path);
        }
    }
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

    /// Resolves a snippet for `doc_ref` from in-memory fallback text or lazily from disk.
    pub fn snippet_for(&self, doc_ref: DocRef) -> String {
        if let Some(mem) = self.mem_texts.get(&doc_ref.doc_id) {
            return slice_snippet_from_str(mem, doc_ref.chunk_offset as usize);
        }
        if let Some(path) = self.doc_path(doc_ref.doc_id) {
            return read_snippet_from_disk(Path::new(path), doc_ref.chunk_offset);
        }
        String::new()
    }

    /// Returns the full text of `doc_id` from in-memory synthetic storage or by reading/extracting
    /// the backing file on disk (used by small-corpus lexical fallback).
    pub fn text_for_doc(&self, doc_id: u32) -> Option<String> {
        if let Some(mem) = self.mem_texts.get(&doc_id) {
            return Some(mem.clone());
        }
        let path = Path::new(self.doc_path(doc_id)?);
        let analyzer = HQStreamAnalyzer::default();
        extract_text_from_file(path, &analyzer)
    }

    /// Indexes a single document given its path label and UTF-8 text content.
    ///
    /// Returns the number of chunks inserted.
    pub fn index_text(&mut self, path_label: impl Into<String>, text: &str) -> usize {
        let chunks = chunk_text(text, self.chunk_chars, self.overlap_chars);
        if chunks.is_empty() {
            return 0;
        }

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

    /// Recursively crawls `dir`, extracts text from supported plain-text and rich documents
    /// (`.docx`, `.pdf`, `.rtf`, `.md`, `.txt`, source code), and builds the CSR MIH index.
    pub fn index_directory(&mut self, dir: &Path) -> io::Result<IndexStats> {
        let mut noop = |_: usize, _: usize, _: &str| {};
        self.index_directory_with_progress(dir, &mut noop)
    }

    /// Like [`Self::index_directory`], invoking `on_progress(files_indexed, chunks_indexed, current_file)`
    /// as files are crawled so interactive UIs can display live progress.
    pub fn index_directory_with_progress<F>(
        &mut self,
        dir: &Path,
        on_progress: &mut F,
    ) -> io::Result<IndexStats>
    where
        F: FnMut(usize, usize, &str),
    {
        let never = AtomicBool::new(false);
        self.index_directory_cancellable(dir, &never, on_progress)
    }

    /// Like [`Self::index_directory_with_progress`], stopping cleanly with `ErrorKind::Interrupted`
    /// if `cancel` is set to `true`.
    pub fn index_directory_cancellable<F>(
        &mut self,
        dir: &Path,
        cancel: &AtomicBool,
        on_progress: &mut F,
    ) -> io::Result<IndexStats>
    where
        F: FnMut(usize, usize, &str),
    {
        let analyzer = HQStreamAnalyzer::default();
        let mut stats = IndexStats::default();
        self.crawl_dir(dir, &analyzer, cancel, &mut stats, on_progress)?;
        self.mih.rebuild();
        Ok(stats)
    }

    fn crawl_dir<F>(
        &mut self,
        dir: &Path,
        analyzer: &HQStreamAnalyzer,
        cancel: &AtomicBool,
        stats: &mut IndexStats,
        on_progress: &mut F,
    ) -> io::Result<()>
    where
        F: FnMut(usize, usize, &str),
    {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return Ok(());
        };
        let mut entries: Vec<_> = read_dir.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "indexing cancelled by user",
                ));
            }
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };

            if file_type.is_dir() {
                if !should_skip_dir(&path) {
                    self.crawl_dir(&path, analyzer, cancel, stats, on_progress)?;
                }
                continue;
            }

            if !file_type.is_file() || !is_supported_extension(&path) {
                stats.files_skipped += 1;
                continue;
            }

            let Some(text) = extract_text_from_file(&path, analyzer) else {
                stats.files_skipped += 1;
                continue;
            };

            let label = path.display().to_string();
            let chunks_added = self.index_text(label, &text);
            if chunks_added > 0 {
                stats.files_indexed += 1;
                stats.chunks_indexed += chunks_added;
                let ext = file_extension_lower(&path);
                *stats.ext_counts.entry(ext).or_insert(0) += 1;
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    on_progress(stats.files_indexed, stats.chunks_indexed, name);
                }
            } else {
                stats.files_skipped += 1;
            }
        }

        Ok(())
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
        let query_hash = simhash_64(query);
        let (matches, stats) = self.mih.query_with_keys_and_stats(query_hash, max_k);
        let norm_ext = ext_filter
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty());

        let mut seen_docs = HashSet::new();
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
            if !seen_docs.insert(doc_ref.doc_id) {
                continue;
            }

            let snippet = self.snippet_for(doc_ref);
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

    /// Saves the index to disk in the compact `.hqs` v3 (`HQS3`) format (16 bytes per chunk).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let file = File::create(path)?;
        let mut w = BufWriter::with_capacity(256 * 1024, file);

        w.write_all(INDEX_MAGIC_V3)?;

        let doc_count = u32::try_from(self.docs.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many documents"))?;
        w.write_all(&doc_count.to_le_bytes())?;
        for doc in &self.docs {
            let b = doc.as_bytes();
            let len = u32::try_from(b.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "path too long"))?;
            w.write_all(&len.to_le_bytes())?;
            w.write_all(b)?;
        }

        let entry_count = u32::try_from(self.mih.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many entries"))?;
        w.write_all(&entry_count.to_le_bytes())?;

        for &(hash, doc_ref) in self.mih.entries() {
            let mut rec = [0u8; 16];
            rec[0..8].copy_from_slice(&hash.to_le_bytes());
            rec[8..12].copy_from_slice(&doc_ref.doc_id.to_le_bytes());
            rec[12..16].copy_from_slice(&doc_ref.chunk_offset.to_le_bytes());
            w.write_all(&rec)?;
        }

        w.flush()
    }

    /// Loads a compact `.hqs` v3 (`HQS3`) search index from disk.
    ///
    /// Returns a clear migration error if a legacy v1 (`HQSIDX01`) or v2 (`HQS2`) file is provided.
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let mut r = BufReader::with_capacity(256 * 1024, file);

        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic == LEGACY_MAGIC_V1_PREFIX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy v1 index format (HQSIDX01) is not compatible with compact v3 (HQS3); please rebuild with `hqs index`",
            ));
        }
        if &magic == LEGACY_MAGIC_V2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy v2 index format (HQS2) is superseded by compact v3 (HQS3); please rebuild with `hqs index` or click Re-index",
            ));
        }
        if &magic != INDEX_MAGIC_V3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid HQ-Search index magic header: expected {:?}, got {:?}",
                    INDEX_MAGIC_V3, magic
                ),
            ));
        }

        let doc_count = read_u32(&mut r)? as usize;
        let mut docs = Vec::with_capacity(doc_count);
        for _ in 0..doc_count {
            docs.push(read_string(&mut r)?);
        }

        let entry_count = read_u32(&mut r)? as usize;
        let mut items = Vec::with_capacity(entry_count);

        let mut rec = [0u8; 16];
        for _ in 0..entry_count {
            r.read_exact(&mut rec)?;
            let hash = u64::from_le_bytes(rec[0..8].try_into().expect("8 bytes"));
            let doc_id = u32::from_le_bytes(rec[8..12].try_into().expect("4 bytes"));
            let chunk_offset = u32::from_le_bytes(rec[12..16].try_into().expect("4 bytes"));
            items.push((
                hash,
                DocRef {
                    doc_id,
                    chunk_offset,
                },
            ));
        }

        let mut mih = MultiIndexHamming::with_capacity(entry_count);
        mih.insert_batch(items);

        Ok(Self {
            docs,
            mih,
            mem_texts: HashMap::new(),
            chunk_chars: DEFAULT_CHUNK_CHARS,
            overlap_chars: DEFAULT_OVERLAP_CHARS,
        })
    }
}

fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_string<R: Read>(r: &mut R) -> io::Result<String> {
    let len = read_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
