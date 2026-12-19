use super::{IndexStats, LocalSearchIndex};
use crate::extract::{file_extension_lower, is_supported_extension};
use hq_core::stream::HQStreamAnalyzer;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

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

impl LocalSearchIndex {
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
        let canonical_dir = fs::canonicalize(dir)?;
        let analyzer = HQStreamAnalyzer::default();
        let mut stats = IndexStats::default();
        self.crawl_dir(&canonical_dir, &analyzer, cancel, &mut stats, on_progress)?;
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
        let mut entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "indexing cancelled by user",
                ));
            }
            let path = entry.path();
            let file_type = entry.file_type()?;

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

            let Some(text) = crate::extract::try_extract_text(&path, analyzer)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?
            else {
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
}
