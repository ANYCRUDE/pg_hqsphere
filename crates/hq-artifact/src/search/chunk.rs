use crate::extract::{
    extract_text_from_file, file_extension_lower, is_binary_or_garbage, is_supported_extension,
    MAX_INDEX_FILE_BYTES,
};
use hq_core::stream::HQStreamAnalyzer;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Maximum snippet preview length returned per search hit (in characters).
const MAX_SNIPPET_CHARS: usize = 180;

/// Splits UTF-8 text into overlapping chunks of `(byte_offset, chunk_slice)`.
///
/// Breaks cleanly on whitespace boundaries when possible, never splits inside a
/// multi-byte UTF-8 codepoint, and guarantees every non-whitespace character is
/// covered by at least one chunk (including when `overlap_chars == 0`).
pub fn chunk_text(text: &str, chunk_chars: usize, overlap_chars: usize) -> Vec<(u32, &str)> {
    chunk_slices(text, chunk_chars, overlap_chars).collect()
}

/// Keep only byte cursors, even when validating the last hit of a large document.
/// Advance by Unicode scalars and rewind from the actual whitespace cut.
pub(super) fn chunk_slices(
    text: &str,
    width: usize,
    overlap: usize,
) -> impl Iterator<Item = (u32, &str)> {
    let width = width.max(32);
    let overlap = overlap.min(width / 2);
    let mut start = 0;
    std::iter::from_fn(move || {
        while start < text.len() {
            let tail = &text[start..];
            let mut chars = tail.chars();
            let mut end = tail.len();
            if width < end && chars.nth(width - 1).is_some() && !chars.as_str().is_empty() {
                end -= chars.as_str().len();
                // Include the character just beyond the cut. The lower bound
                // (floor(3 * width / 4)) is exclusive, as in the HQS3 writer.
                let next = chars.next().unwrap();
                if !next.is_whitespace() {
                    let back = width.div_ceil(4) - 1;
                    if let Some((i, _)) = tail[..end]
                        .char_indices()
                        .rev()
                        .take(back)
                        .find(|(_, c)| c.is_whitespace())
                    {
                        end = i;
                    }
                }
            }
            let raw = &tail[..end];
            let left = raw.trim_start();
            let offset = start + raw.len() - left.len();
            if end == tail.len() {
                start = text.len();
            } else if overlap == 0 {
                start += end;
            } else {
                // end is past 3/4 of the window, overlap is at most half.
                start += raw.char_indices().rev().nth(overlap - 1).unwrap().0;
            }
            let fragment = left.trim_end();
            if !fragment.is_empty() {
                return Some((offset as u32, fragment));
            }
        }
        None
    })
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

pub(super) fn regular_source(path: &Path) -> bool {
    path.is_absolute() && path.symlink_metadata().is_ok_and(|m| m.is_file())
}

/// Reads the current contents at an absolute path, without an index key.
/// For an indexed preview use [`super::LocalSearchIndex::snippet_for`] instead.
///
/// Relative paths are refused so a saved index never reads an unrelated file from
/// an arbitrary current working directory.
pub fn read_snippet_from_disk(path: &Path, chunk_offset: u32) -> String {
    if !regular_source(path) {
        return String::new();
    }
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
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    if !meta.is_file() || (chunk_offset as u64) >= meta.len() {
        return String::new();
    }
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

pub(super) fn slice_snippet_from_str(text: &str, byte_offset: usize) -> String {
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

/// HQS3 has no boundary checkpoints. A whitespace change far before the hit
/// can shift every following chunk, so replay from byte zero. We only need
/// the prefix through the requested start plus one full window and lookahead.
pub(super) fn preview_source(path: &Path, offset: u32, width: usize) -> Option<String> {
    if !regular_source(path) || !is_supported_extension(path) {
        return None;
    }
    let analyzer = HQStreamAnalyzer::default();
    if matches!(
        file_extension_lower(path).as_str(),
        "docx" | "pdf" | "rtf" | "doc"
    ) {
        return extract_text_from_file(path, &analyzer);
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_INDEX_FILE_BYTES || u64::from(offset) >= meta.len() {
        return None;
    }

    // Each Unicode scalar occupies at most four bytes. Clamp before
    // arithmetic, including for with_config(usize::MAX, ...).
    let len = meta.len() as usize;
    let window = width.max(32).min(len);
    let end = len.min((offset as usize + 4 * (window + 1)).max(4096));
    let mut buf = vec![0; end];
    file.read_exact(&mut buf).ok()?;
    let text = match String::from_utf8(buf) {
        Ok(text) => text,
        Err(err) if end < len && err.utf8_error().error_len().is_none() => {
            // A multibyte character straddles the artificial prefix boundary.
            let n = err.utf8_error().valid_up_to();
            let mut bytes = err.into_bytes();
            bytes.truncate(n);
            String::from_utf8(bytes).ok()?
        }
        Err(_) => return None,
    };
    (!is_binary_or_garbage(text.as_bytes(), &analyzer)).then_some(text)
}
