use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hq_core::parallel::process_bytes_parallel;
use hq_core::stream::HQStreamAnalyzer;
use hq_core::HQFingerprint;
use hq_stego::{scan_media_bytes, MediaFormat};
use rayon::prelude::*;

use super::{
    Snapshot, SnapshotEntry, SnapshotOptions, FLAG_FLAT_SYNTHETIC, FLAG_LSB_APPLICABLE,
    FLAG_LSB_SUSPICIOUS, FLAG_SKIPPED_LARGE, HQSNAP_VERSION,
};

/// Default directories skipped during recursive directory snapshots.
const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
];

fn empty_fingerprint_bytes() -> [u8; 56] {
    HQFingerprint::new([0.0; 9], [1.0, 0.0, 0.0, 0.0]).to_bytes()
}

fn media_format_to_u8(fmt: MediaFormat) -> u8 {
    match fmt {
        MediaFormat::Unknown => 0,
        MediaFormat::Png => 1,
        MediaFormat::WebpLossless => 2,
        MediaFormat::WebpLossy => 3,
        MediaFormat::Bmp => 4,
        MediaFormat::WavPcm => 5,
        MediaFormat::Jpeg => 6,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn collect_files(
    root: &Path,
    dir: &Path,
    opts: &SnapshotOptions,
    out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if opts.skip_default_dirs {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if DEFAULT_SKIP_DIRS.contains(&name) {
                        continue;
                    }
                }
            }
            collect_files(root, &path, opts, out)?;
        } else if ft.is_file() {
            if opts.skip_default_dirs
                && path.file_name().and_then(|n| n.to_str()) == Some(".DS_Store")
            {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_str, path));
            }
        }
    }
    Ok(())
}

fn modified_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn analyze_single_file(
    rel_path: String,
    abs_path: &Path,
    opts: &SnapshotOptions,
) -> io::Result<SnapshotEntry> {
    // Oversized files need no read permission. Recheck the opened file so a
    // replacement between the size check and open cannot bypass the limit.
    let skipped = |meta: &fs::Metadata| -> io::Result<Option<SnapshotEntry>> {
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular file",
            ));
        }
        let size_bytes = meta.len();
        if size_bytes > opts.max_file_bytes {
            return Ok(Some(SnapshotEntry {
                rel_path: rel_path.to_owned(),
                size_bytes,
                mtime_unix: modified_secs(meta),
                fingerprint: empty_fingerprint_bytes(),
                content_sha256: None,
                noise_ratio: 0.0,
                anomaly_count: 0,
                first_anomaly_offset: 0,
                first_anomaly_len: 0,
                media_format: 0,
                media_width: 0,
                media_height: 0,
                trailing_bytes: 0,
                rs_payload_est: 0.0,
                media_flags: FLAG_SKIPPED_LARGE,
            }));
        }

        Ok(None)
    };
    if let Some(entry) = skipped(&fs::symlink_metadata(abs_path)?)? {
        return Ok(entry);
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(abs_path)?;
    let meta = file.metadata()?;
    if let Some(entry) = skipped(&meta)? {
        return Ok(entry);
    }
    let size_bytes = meta.len();
    let mtime_unix = modified_secs(&meta);

    // Bound concurrent growth. All analyses, including the digest, use this one read.
    let mut bytes = Vec::new();
    (&mut file)
        .take(size_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() as u64 != size_bytes
        || after.len() != size_bytes
        || meta.modified().ok() != after.modified().ok()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file changed during snapshot",
        ));
    }
    let fp = process_bytes_parallel(&bytes);
    let analyzer = HQStreamAnalyzer::new(opts.stream_window_words);
    let scan = analyzer.scan_summary_bytes(&bytes);

    let media = scan_media_bytes(&bytes);
    let mut media_flags = 0u8;
    if media.lsb_applicable {
        media_flags |= FLAG_LSB_APPLICABLE;
    }
    if media.is_flat_synthetic {
        media_flags |= FLAG_FLAT_SYNTHETIC;
    }
    if media.lsb_suspicious {
        media_flags |= FLAG_LSB_SUSPICIOUS;
    }

    Ok(SnapshotEntry {
        rel_path,
        size_bytes: bytes.len() as u64,
        mtime_unix,
        fingerprint: fp.to_bytes(),
        content_sha256: Some(Sha256::digest(&bytes).into()),
        noise_ratio: scan.noise_ratio as f32,
        anomaly_count: scan.anomaly_count.min(u32::MAX as usize) as u32,
        first_anomaly_offset: scan.first_anomaly_offset.unwrap_or(0),
        first_anomaly_len: scan.first_anomaly_len,
        media_format: media_format_to_u8(media.format),
        media_width: media.width,
        media_height: media.height,
        trailing_bytes: media.trailing_bytes,
        rs_payload_est: media.rs_payload_est as f32,
        media_flags,
    })
}

/// Builds a deterministic, parallel [`Snapshot`] of every file under `dir`.
pub fn build_snapshot(dir: &Path, opts: &SnapshotOptions) -> io::Result<Snapshot> {
    build_snapshot_excluding(dir, opts, None)
}

fn existing_regular_file(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(fs::canonicalize(path)?)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Builds a snapshot without including an existing output file in the tree.
pub fn build_snapshot_excluding(
    dir: &Path,
    opts: &SnapshotOptions,
    output: Option<&Path>,
) -> io::Result<Snapshot> {
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a directory", dir.display()),
        ));
    }

    let mut files = Vec::new();
    collect_files(dir, dir, opts, &mut files)?;
    let canonical = fs::canonicalize(dir)?;
    if let Some(path) = output {
        if let Some(dest) = existing_regular_file(path)? {
            if let Ok(relative) = dest.strip_prefix(&canonical) {
                let excluded = dir.join(relative);
                files.retain(|(_, abs)| *abs != excluded);
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    if files.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "duplicate snapshot path",
        ));
    }

    let mut entries: Vec<SnapshotEntry> = files
        .into_par_iter()
        .map(|(rel, abs)| {
            analyze_single_file(rel, &abs, opts)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", abs.display())))
        })
        .collect::<io::Result<_>>()?;
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let total_bytes = entries.iter().map(|e| e.size_bytes).sum();
    let root_label = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("snapshot")
        .to_string();

    Ok(Snapshot {
        version: HQSNAP_VERSION,
        created_unix: now_unix(),
        root_label,
        total_bytes,
        entries,
    })
}
