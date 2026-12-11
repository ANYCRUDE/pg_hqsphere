//! Document text extractors for plain text/code, `.docx`, `.pdf`, and `.rtf`/`.doc`.

use std::fs;
use std::io::{Cursor, Read};
use std::panic::catch_unwind;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

use zip::ZipArchive;

use hq_core::stream::{HQStreamAnalyzer, SegmentType};

/// Skip individual files larger than 25 MiB during directory indexing.
pub const MAX_INDEX_FILE_BYTES: u64 = 25 * 1024 * 1024;

/// Plain UTF-8 text, source code, and config extensions.
const PLAIN_TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "rs", "py", "json", "log", "toml", "csv", "yaml", "yml", "xml", "html", "htm",
    "js", "ts", "tsx", "jsx", "css", "sql", "sh", "ini", "conf", "c", "h", "cpp", "hpp", "go",
    "java", "swift",
];

/// Rich document extensions requiring structured text extraction.
const RICH_DOC_EXTENSIONS: &[&str] = &["docx", "pdf", "rtf", "doc"];

/// Returns the lowercase file extension (or empty string if none).
pub fn file_extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

/// Returns `true` if `path` has a supported plain-text or rich-document extension.
pub fn is_supported_extension(path: &Path) -> bool {
    let ext = file_extension_lower(path);
    PLAIN_TEXT_EXTENSIONS.contains(&ext.as_str()) || RICH_DOC_EXTENSIONS.contains(&ext.as_str())
}

/// Extracts searchable UTF-8 text from a file (`.txt`, `.md`, `.rs`, ..., `.docx`, `.pdf`, `.rtf`, `.doc`).
///
/// Returns `None` if the file is unsupported, oversized, unreadable, binary garbage, or contains no text.
pub fn extract_text_from_file(path: &Path, analyzer: &HQStreamAnalyzer) -> Option<String> {
    let ext = file_extension_lower(path);
    if !PLAIN_TEXT_EXTENSIONS.contains(&ext.as_str())
        && !RICH_DOC_EXTENSIONS.contains(&ext.as_str())
    {
        return None;
    }

    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_INDEX_FILE_BYTES {
        return None;
    }

    match ext.as_str() {
        "docx" => {
            let bytes = fs::read(path).ok()?;
            extract_docx_bytes(&bytes)
        }
        "pdf" => {
            let bytes = fs::read(path).ok()?;
            extract_pdf_bytes(&bytes)
        }
        "rtf" | "doc" => extract_rtf_or_doc(path, &ext),
        _ => {
            let bytes = fs::read(path).ok()?;
            if is_binary_or_garbage(&bytes, analyzer) {
                return None;
            }
            let text = String::from_utf8(bytes).ok()?;
            if text.trim().is_empty() {
                None
            } else {
                Some(text)
            }
        }
    }
}

/// Uses UTF-8 validation and [`HQStreamAnalyzer`] to reject binary/zero-padded files.
fn is_binary_or_garbage(bytes: &[u8], analyzer: &HQStreamAnalyzer) -> bool {
    if bytes.is_empty() || bytes.contains(&0) {
        return true;
    }
    if std::str::from_utf8(bytes).is_err() {
        return true;
    }
    let sample_len = bytes.len().min(4096);
    let report = analyzer.scan_bytes(&bytes[..sample_len]);
    !report.segments.is_empty()
        && report
            .segments
            .iter()
            .all(|seg| seg.kind == SegmentType::ZeroPadding)
}

/// Extracts plain text from an in-memory `.docx` (OOXML ZIP archive) without external binaries.
pub fn extract_docx_bytes(bytes: &[u8]) -> Option<String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).ok()?;

    // Collect `word/document.xml` first, followed by any headers/footers.
    let mut xml_names: Vec<String> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index(i) {
            let name = entry.name().to_string();
            if name == "word/document.xml"
                || (name.starts_with("word/header") && name.ends_with(".xml"))
                || (name.starts_with("word/footer") && name.ends_with(".xml"))
            {
                xml_names.push(name);
            }
        }
    }
    xml_names.sort_by(|a, b| {
        let a_main = a == "word/document.xml";
        let b_main = b == "word/document.xml";
        b_main.cmp(&a_main).then_with(|| a.cmp(b))
    });

    let mut combined = String::new();
    for name in xml_names {
        if let Ok(mut entry) = archive.by_name(&name) {
            let mut xml = String::new();
            if entry.read_to_string(&mut xml).is_ok() {
                let text = strip_docx_xml(&xml);
                if !text.trim().is_empty() {
                    if !combined.is_empty() {
                        combined.push('\n');
                    }
                    combined.push_str(&text);
                }
            }
        }
    }

    if combined.trim().is_empty() {
        None
    } else {
        Some(combined)
    }
}

/// Converts WordprocessingML (`word/document.xml`) into readable UTF-8 text.
fn strip_docx_xml(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len() / 4);
    let mut chars = xml.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '<' {
            let mut tag = String::new();
            for tc in chars.by_ref() {
                if tc == '>' {
                    break;
                }
                tag.push(tc);
            }
            let tag_trimmed = tag.trim();
            if tag_trimmed == "/w:p"
                || tag_trimmed == "/w:tr"
                || tag_trimmed.starts_with("w:br")
                || tag_trimmed.starts_with("w:cr")
            {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            } else if tag_trimmed.starts_with("w:tab") || tag_trimmed == "/w:tc" {
                out.push(' ');
            }
        } else if ch == '&' {
            let mut entity = String::new();
            let mut closed = false;
            for ec in chars.by_ref() {
                if ec == ';' {
                    closed = true;
                    break;
                }
                if entity.len() > 10 {
                    break;
                }
                entity.push(ec);
            }
            if closed {
                match entity.as_str() {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    "nbsp" => out.push(' '),
                    s if s.starts_with("#x") || s.starts_with("#X") => {
                        if let Ok(code) = u32::from_str_radix(&s[2..], 16) {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                            }
                        }
                    }
                    s if s.starts_with('#') => {
                        if let Ok(code) = s[1..].parse::<u32>() {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                            }
                        }
                    }
                    _ => {
                        out.push('&');
                        out.push_str(&entity);
                        out.push(';');
                    }
                }
            } else {
                out.push('&');
                out.push_str(&entity);
            }
        } else {
            out.push(ch);
        }
    }

    out
}

/// Extracts plain text from an in-memory `.pdf` using `pdf-extract`, wrapped in `catch_unwind`
/// so malformed or encrypted PDFs never crash indexing.
pub fn extract_pdf_bytes(bytes: &[u8]) -> Option<String> {
    let result = catch_unwind(|| pdf_extract::extract_text_from_mem(bytes));
    match result {
        Ok(Ok(text)) if !text.trim().is_empty() => Some(text),
        _ => None,
    }
}

/// Extracts text from `.rtf` and legacy `.doc` files (using macOS `textutil` when available,
/// with a lightweight pure-Rust fallback for `.rtf`).
fn extract_rtf_or_doc(path: &Path, ext: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("textutil")
            .args(["-convert", "txt", "-stdout"])
            .arg(path)
            .output()
        {
            if output.status.success() {
                if let Ok(text) = String::from_utf8(output.stdout) {
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
            }
        }
    }

    if ext == "rtf" {
        let raw = fs::read_to_string(path).ok()?;
        let stripped = strip_rtf_basic(&raw);
        if !stripped.trim().is_empty() {
            return Some(stripped);
        }
    }
    None
}

fn strip_rtf_basic(rtf: &str) -> String {
    let mut out = String::new();
    let mut chars = rtf.chars().peekable();
    let mut depth = 0i32;

    while let Some(ch) = chars.next() {
        match ch {
            '{' => depth += 1,
            '}' => depth = (depth - 1).max(0),
            '\\' => {
                if let Some(&next) = chars.peek() {
                    if next == '\\' || next == '{' || next == '}' {
                        out.push(next);
                        chars.next();
                    } else if next == '\'' {
                        chars.next();
                        let _ = chars.next();
                        let _ = chars.next();
                    } else {
                        let mut word = String::new();
                        while let Some(&c) = chars.peek() {
                            if c.is_ascii_alphanumeric() || c == '-' {
                                word.push(c);
                                chars.next();
                            } else {
                                if c == ' ' {
                                    chars.next();
                                }
                                break;
                            }
                        }
                        if word == "par" || word == "line" {
                            out.push('\n');
                        }
                    }
                }
            }
            '\r' | '\n' => {}
            _ if depth <= 1 => out.push(ch),
            _ => {}
        }
    }
    out
}
