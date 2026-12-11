//! Portable binary directory integrity snapshots (`.hqsnap`), supply-chain audit,
//! algebraic structural diffing, SARIF 2.1.0 reporting, and PostgreSQL export.
//!
//! A `.hqsnap` file (`HQSNAP01`) captures every file in a directory tree in ~100 bytes
//! per entry: relative path, byte length, modification timestamp, 56-byte `HQS1`
//! harmonic/quaternion fingerprint, `O(1)` streaming entropy X-Ray summary, and
//! 6-format media LSB/EOF steganalysis verdict — protected by an IEEE CRC32 footer.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::parallel::process_bytes_parallel;
use crate::steganalysis::{scan_media_bytes, MediaFormat};
use crate::stream::HQStreamAnalyzer;
use crate::HQFingerprint;

/// Magic header for the portable binary snapshot format (`HQSNAP01`).
pub const HQSNAP_MAGIC: &[u8; 8] = b"HQSNAP01";

/// Binary format revision.
pub const HQSNAP_VERSION: u32 = 1;

/// Default maximum single-file size read into memory for media/fingerprint analysis (64 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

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

/// Bit flags stored in `SnapshotEntry::media_flags`.
const FLAG_LSB_APPLICABLE: u8 = 1 << 0;
const FLAG_FLAT_SYNTHETIC: u8 = 1 << 1;
const FLAG_LSB_SUSPICIOUS: u8 = 1 << 2;
const FLAG_SKIPPED_LARGE: u8 = 1 << 3;

/// Options controlling directory traversal for [`build_snapshot`].
#[derive(Debug, Clone)]
pub struct SnapshotOptions {
    /// Skip files larger than this limit (default: 64 MiB).
    pub max_file_bytes: u64,
    /// Skip common VCS/build directories (`.git`, `target`, `node_modules`, etc.).
    pub skip_default_dirs: bool,
    /// Sliding window in 64-bit words for `HQStreamAnalyzer` (default: 32 words = 256 B).
    pub stream_window_words: usize,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            skip_default_dirs: true,
            stream_window_words: 32,
        }
    }
}

mod serde_fp_hex {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 56], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::hex_encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 56], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: String = serde::Deserialize::deserialize(deserializer)?;
        if s.len() != 112 {
            return Err(de::Error::custom(format!(
                "expected 112 hex chars for 56-byte HQS1 fingerprint, got {}",
                s.len()
            )));
        }
        let mut out = [0u8; 56];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| de::Error::custom("invalid hex in HQS1 fingerprint"))?;
        }
        Ok(out)
    }
}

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

/// Compact per-file structural & security record stored inside a `.hqsnap` archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotEntry {
    /// POSIX-normalized relative path from the snapshot root (`/` separators).
    pub rel_path: String,
    /// File length in bytes.
    pub size_bytes: u64,
    /// Last modification time as seconds since Unix epoch (`0` if unavailable).
    pub mtime_unix: u64,
    /// 56-byte `HQS1` harmonic + quaternion fingerprint (hex-encoded in JSON).
    #[serde(with = "serde_fp_hex")]
    pub fingerprint: [u8; 56],
    /// High-entropy noise share in `[0.0, 1.0]` from `HQStreamAnalyzer`.
    pub noise_ratio: f32,
    /// Number of embedded non-noise anomalies detected inside high-entropy data.
    pub anomaly_count: u32,
    /// Byte offset of the first embedded anomaly (`0` if none).
    pub first_anomaly_offset: u64,
    /// Byte length of the first embedded anomaly (`0` if none).
    pub first_anomaly_len: u64,
    /// Detected media container format code (`0` = non-media / unknown).
    pub media_format: u8,
    /// Image width in pixels or WAV sample rate in Hz (`0` for non-media).
    pub media_width: u32,
    /// Image height in pixels or WAV channel count (`0` for non-media).
    pub media_height: u32,
    /// Unexpected trailing bytes appended after container EOF (`0` if clean/non-media).
    pub trailing_bytes: u64,
    /// RS steganalysis payload estimate in `[0.0, 1.0]`.
    pub rs_payload_est: f32,
    /// Packed boolean status bits (`FLAG_*`).
    pub media_flags: u8,
}

impl SnapshotEntry {
    /// Decodes the embedded 56-byte `HQS1` fingerprint.
    pub fn decoded_fingerprint(&self) -> Option<HQFingerprint> {
        HQFingerprint::from_bytes(&self.fingerprint).ok()
    }

    /// Returns the detected [`MediaFormat`].
    pub fn format_enum(&self) -> MediaFormat {
        match self.media_format {
            1 => MediaFormat::Png,
            2 => MediaFormat::WebpLossless,
            3 => MediaFormat::WebpLossy,
            4 => MediaFormat::Bmp,
            5 => MediaFormat::WavPcm,
            6 => MediaFormat::Jpeg,
            _ => MediaFormat::Unknown,
        }
    }

    /// True if spatial/PCM LSB steganalysis applies to this file.
    #[inline]
    pub fn lsb_applicable(&self) -> bool {
        (self.media_flags & FLAG_LSB_APPLICABLE) != 0
    }

    /// True if the image was flagged as a flat synthetic UI image.
    #[inline]
    pub fn is_flat_synthetic(&self) -> bool {
        (self.media_flags & FLAG_FLAT_SYNTHETIC) != 0
    }

    /// True if spatial/PCM LSB steganography was flagged as suspicious.
    #[inline]
    pub fn lsb_suspicious(&self) -> bool {
        (self.media_flags & FLAG_LSB_SUSPICIOUS) != 0
    }

    /// True if the file exceeded `max_file_bytes` and content analysis was skipped.
    #[inline]
    pub fn skipped_large(&self) -> bool {
        (self.media_flags & FLAG_SKIPPED_LARGE) != 0
    }

    /// True if any high-confidence security anomaly was detected on this entry.
    ///
    /// Recognized media containers (`media_format != 0`) are judged by `hq_scan_media`
    /// (`trailing_bytes` and `lsb_suspicious`) so standard container headers (`IHDR`, EXIF, RIFF)
    /// are never false-flagged as raw stream anomalies.
    #[inline]
    pub fn has_security_alert(&self) -> bool {
        if self.media_format != 0 {
            self.trailing_bytes >= 16 || self.lsb_suspicious()
        } else {
            self.anomaly_count > 0
        }
    }
}

/// Complete portable directory snapshot (`.hqsnap`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    /// Binary format revision (`HQSNAP_VERSION`).
    pub version: u32,
    /// UTC creation timestamp (seconds since Unix epoch).
    pub created_unix: u64,
    /// Human-readable label (directory basename).
    pub root_label: String,
    /// Total bytes across all snapshotted files.
    pub total_bytes: u64,
    /// Deterministically path-sorted file entries.
    pub entries: Vec<SnapshotEntry>,
}

/// Severity level for [`AuditFinding`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational signal.
    Info,
    /// Medium-severity structural signal worth reviewing.
    Medium,
    /// High-confidence steganography, EOF trailer, or embedded payload anomaly.
    High,
}

impl Severity {
    /// SARIF 2.1.0 level string (`error`, `warning`, `note`).
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Info => "note",
        }
    }
}

/// Specific category of a security finding discovered by [`audit_snapshot`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Spatial or PCM LSB steganography detected in PNG, WebP VP8L, BMP, or WAV.
    LsbSteganography,
    /// Unexpected trailing payload appended after container EOF (`IEND`, `FF D9`, `RIFF`, BMP).
    EofTrailingPayload,
    /// Structured/plaintext anomaly embedded inside high-entropy encrypted/compressed data.
    EmbeddedBlobAnomaly,
    /// Unexpected high-entropy content inside a typically text/source extension.
    UnexpectedEncryptedSource,
}

impl FindingKind {
    /// Stable SARIF rule identifier.
    pub fn rule_id(self) -> &'static str {
        match self {
            FindingKind::LsbSteganography => "HQ001",
            FindingKind::EofTrailingPayload => "HQ002",
            FindingKind::EmbeddedBlobAnomaly => "HQ003",
            FindingKind::UnexpectedEncryptedSource => "HQ004",
        }
    }
}

/// Single security finding emitted by [`audit_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditFinding {
    /// SARIF rule identifier (`HQ001`..`HQ004`).
    pub rule_id: String,
    /// Category of finding.
    pub kind: FindingKind,
    /// Severity level.
    pub severity: Severity,
    /// Relative path inside the snapshot.
    pub rel_path: String,
    /// Human-readable technical explanation with exact metrics.
    pub message: String,
}

/// Aggregated audit report produced by [`audit_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReport {
    /// Label of the audited snapshot/directory.
    pub root_label: String,
    /// Total files evaluated.
    pub files_scanned: usize,
    /// Total bytes evaluated.
    pub total_bytes: u64,
    /// Count of files skipped due to size limit.
    pub files_skipped: usize,
    /// Count of `High` severity findings.
    pub high_count: usize,
    /// Count of `Medium` severity findings.
    pub medium_count: usize,
    /// Detailed findings sorted by severity (High first), then path.
    pub findings: Vec<AuditFinding>,
}

/// Algebraic classification of a file change between two snapshots.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    /// File exists only in the new snapshot.
    Added,
    /// File existed in the old snapshot and was deleted.
    Removed,
    /// Identical structure (`d_inv < 1e-3`, `d_full < 1e-3`) but quaternion rotated (`delta_theta >= 1.0°`) — block swap/reordering!
    BlockReordered,
    /// Invariant band energies match (`d_inv < 1e-3`) while full harmonics shifted (`d_full >= 0.05`) — bitwise XOR inversion / obfuscation!
    XorObfuscated,
    /// File was clean in baseline and now triggers a security alert (LSB, EOF trailer, or embedded anomaly).
    NewSecurityAlert,
    /// Standard content modification.
    Modified,
}

/// Single entry inside [`SnapshotDiff`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffEntry {
    /// Relative path inside the snapshot.
    pub rel_path: String,
    /// Algebraic / security change classification.
    pub kind: DiffKind,
    /// Old byte size (`None` if added).
    pub old_size: Option<u64>,
    /// New byte size (`None` if removed).
    pub new_size: Option<u64>,
    /// Full harmonic distance (`d_full`), if both fingerprints exist.
    pub d_full: Option<f32>,
    /// XOR/rotation-invariant harmonic energy distance (`d_inv`), if both fingerprints exist.
    pub d_inv: Option<f32>,
    /// Quaternion angular divergence in degrees (`delta_theta`), if both fingerprints exist.
    pub delta_theta_deg: Option<f32>,
    /// Short human-readable summary of what changed.
    pub detail: String,
}

/// Structured comparison between two `.hqsnap` snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnapshotDiff {
    /// Baseline snapshot label.
    pub old_label: String,
    /// Target snapshot label.
    pub new_label: String,
    /// Number of unchanged files.
    pub unchanged_count: usize,
    /// Number of added files.
    pub added_count: usize,
    /// Number of removed files.
    pub removed_count: usize,
    /// Number of modified/reordered/obfuscated/alerted files.
    pub changed_count: usize,
    /// Number of newly introduced security alerts (including added files with alerts).
    pub new_security_alerts: usize,
    /// Detailed diff entries.
    pub changes: Vec<DiffEntry>,
}

/// Computes standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`, zero external crates).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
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
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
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
            collect_files(root, &path, opts, out);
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
}

fn analyze_single_file(rel_path: String, abs_path: &Path, opts: &SnapshotOptions) -> SnapshotEntry {
    let meta = fs::metadata(abs_path).ok();
    let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime_unix = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if size_bytes > opts.max_file_bytes {
        return SnapshotEntry {
            rel_path,
            size_bytes,
            mtime_unix,
            fingerprint: empty_fingerprint_bytes(),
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
        };
    }

    let bytes = match fs::read(abs_path) {
        Ok(b) => b,
        Err(_) => {
            return SnapshotEntry {
                rel_path,
                size_bytes,
                mtime_unix,
                fingerprint: empty_fingerprint_bytes(),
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
            };
        }
    };

    let fp = process_bytes_parallel(&bytes);
    let analyzer = HQStreamAnalyzer::new(opts.stream_window_words);
    let scan = analyzer.scan_bytes(&bytes);
    let anomalies = scan.anomalies();
    let (first_anomaly_offset, first_anomaly_len) = anomalies
        .first()
        .map(|s| (s.start_byte, s.len()))
        .unwrap_or((0, 0));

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

    SnapshotEntry {
        rel_path,
        size_bytes: bytes.len() as u64,
        mtime_unix,
        fingerprint: fp.to_bytes(),
        noise_ratio: scan.noise_ratio() as f32,
        anomaly_count: anomalies.len().min(u32::MAX as usize) as u32,
        first_anomaly_offset,
        first_anomaly_len,
        media_format: media_format_to_u8(media.format),
        media_width: media.width,
        media_height: media.height,
        trailing_bytes: media.trailing_bytes,
        rs_payload_est: media.rs_payload_est as f32,
        media_flags,
    }
}

/// Builds a deterministic, parallel [`Snapshot`] of every file under `dir`.
pub fn build_snapshot(dir: &Path, opts: &SnapshotOptions) -> io::Result<Snapshot> {
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a directory", dir.display()),
        ));
    }

    let mut files = Vec::new();
    collect_files(dir, dir, opts, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries: Vec<SnapshotEntry> = files
        .into_par_iter()
        .map(|(rel, abs)| analyze_single_file(rel, &abs, opts))
        .collect();
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let total_bytes = entries.iter().map(|e| e.size_bytes).sum();
    let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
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

/// Serializes a [`Snapshot`] to the compact binary `HQSNAP01` format with an IEEE CRC32 footer.
pub fn encode_snapshot(snap: &Snapshot) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + snap.entries.len() * 128);
    buf.extend_from_slice(HQSNAP_MAGIC);
    buf.extend_from_slice(&snap.version.to_le_bytes());
    buf.extend_from_slice(&snap.created_unix.to_le_bytes());
    buf.extend_from_slice(&snap.total_bytes.to_le_bytes());

    let label_bytes = snap.root_label.as_bytes();
    buf.extend_from_slice(&(label_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(label_bytes);

    buf.extend_from_slice(&(snap.entries.len() as u32).to_le_bytes());

    for e in &snap.entries {
        let p = e.rel_path.as_bytes();
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p);
        buf.extend_from_slice(&e.size_bytes.to_le_bytes());
        buf.extend_from_slice(&e.mtime_unix.to_le_bytes());
        buf.extend_from_slice(&e.fingerprint);
        buf.extend_from_slice(&e.noise_ratio.to_le_bytes());
        buf.extend_from_slice(&e.anomaly_count.to_le_bytes());
        buf.extend_from_slice(&e.first_anomaly_offset.to_le_bytes());
        buf.extend_from_slice(&e.first_anomaly_len.to_le_bytes());
        buf.push(e.media_format);
        buf.push(e.media_flags);
        buf.extend_from_slice(&e.media_width.to_le_bytes());
        buf.extend_from_slice(&e.media_height.to_le_bytes());
        buf.extend_from_slice(&e.trailing_bytes.to_le_bytes());
        buf.extend_from_slice(&e.rs_payload_est.to_le_bytes());
    }

    let crc = crc32_ieee(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

/// Decodes and CRC32-verifies a binary `HQSNAP01` snapshot buffer.
pub fn decode_snapshot(data: &[u8]) -> io::Result<Snapshot> {
    if data.len() < 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot truncated (shorter than header + CRC32)",
        ));
    }
    let payload_len = data.len() - 4;
    let payload = &data[..payload_len];
    let expected_crc = u32::from_le_bytes([
        data[payload_len],
        data[payload_len + 1],
        data[payload_len + 2],
        data[payload_len + 3],
    ]);
    let actual_crc = crc32_ieee(payload);
    if actual_crc != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            ),
        ));
    }

    let mut pos = 0usize;
    let read_exact = |pos: &mut usize, n: usize| -> io::Result<&[u8]> {
        if *pos + n > payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while decoding HQSNAP01",
            ));
        }
        let s = &payload[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    if read_exact(&mut pos, 8)? != HQSNAP_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HQSNAP01 magic header",
        ));
    }
    let version = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
    if version != HQSNAP_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HQSNAP version {version} (expected {HQSNAP_VERSION})"),
        ));
    }
    let created_unix = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
    let total_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());

    let label_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
    let root_label = String::from_utf8(read_exact(&mut pos, label_len)?.to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let count = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
    let mut entries = Vec::with_capacity(count);

    for _ in 0..count {
        let p_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
        let rel_path = String::from_utf8(read_exact(&mut pos, p_len)?.to_vec())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let size_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let mtime_unix = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let fingerprint: [u8; 56] = read_exact(&mut pos, 56)?.try_into().unwrap();
        let noise_ratio = f32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let anomaly_count = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let first_anomaly_offset = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let first_anomaly_len = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let media_format = read_exact(&mut pos, 1)?[0];
        let media_flags = read_exact(&mut pos, 1)?[0];
        let media_width = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let media_height = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());
        let trailing_bytes = u64::from_le_bytes(read_exact(&mut pos, 8)?.try_into().unwrap());
        let rs_payload_est = f32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap());

        entries.push(SnapshotEntry {
            rel_path,
            size_bytes,
            mtime_unix,
            fingerprint,
            noise_ratio,
            anomaly_count,
            first_anomaly_offset,
            first_anomaly_len,
            media_format,
            media_width,
            media_height,
            trailing_bytes,
            rs_payload_est,
            media_flags,
        });
    }

    Ok(Snapshot {
        version,
        created_unix,
        root_label,
        total_bytes,
        entries,
    })
}

/// Writes a [`Snapshot`] to disk in binary `HQSNAP01` format.
pub fn save_snapshot(snap: &Snapshot, out_path: &Path) -> io::Result<usize> {
    let encoded = encode_snapshot(snap);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut f = File::create(out_path)?;
    f.write_all(&encoded)?;
    Ok(encoded.len())
}

/// Reads and verifies a binary `HQSNAP01` snapshot from disk.
pub fn load_snapshot(path: &Path) -> io::Result<Snapshot> {
    let mut data = Vec::new();
    File::open(path)?.read_to_end(&mut data)?;
    decode_snapshot(&data)
}

fn is_typically_source_extension(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "rs" | "py"
                | "js"
                | "ts"
                | "tsx"
                | "jsx"
                | "go"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "java"
                | "rb"
                | "php"
                | "sh"
                | "sql"
                | "md"
                | "txt"
                | "toml"
                | "yaml"
                | "yml"
                | "json"
                | "xml"
                | "html"
                | "css"
        )
    )
}

/// Audits every entry in a [`Snapshot`] for steganography, EOF trailers, embedded
/// plaintext anomalies inside encrypted blobs, and unexpected encrypted source files.
pub fn audit_snapshot(snap: &Snapshot) -> AuditReport {
    let mut findings = Vec::new();
    let mut files_skipped = 0usize;

    for e in &snap.entries {
        if e.skipped_large() {
            files_skipped += 1;
            continue;
        }

        if e.lsb_suspicious() {
            findings.push(AuditFinding {
                rule_id: FindingKind::LsbSteganography.rule_id().to_string(),
                kind: FindingKind::LsbSteganography,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "Spatial/PCM LSB steganography signature in {} (RS payload est = {:.2}%)",
                    e.format_enum(),
                    e.rs_payload_est * 100.0
                ),
            });
        }

        if e.trailing_bytes >= 16 {
            findings.push(AuditFinding {
                rule_id: FindingKind::EofTrailingPayload.rule_id().to_string(),
                kind: FindingKind::EofTrailingPayload,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "{} unexpected trailing bytes appended after {} container EOF",
                    e.trailing_bytes,
                    e.format_enum()
                ),
            });
        }

        if e.media_format == 0 && e.anomaly_count > 0 {
            findings.push(AuditFinding {
                rule_id: FindingKind::EmbeddedBlobAnomaly.rule_id().to_string(),
                kind: FindingKind::EmbeddedBlobAnomaly,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "{} structured/plaintext anomaly(s) embedded inside {:.1}% high-entropy blob (first at offset {} len {} B)",
                    e.anomaly_count,
                    e.noise_ratio * 100.0,
                    e.first_anomaly_offset,
                    e.first_anomaly_len
                ),
            });
        }

        if e.size_bytes >= 4096
            && e.noise_ratio >= 0.90
            && e.media_format == 0
            && is_typically_source_extension(&e.rel_path)
        {
            findings.push(AuditFinding {
                rule_id: FindingKind::UnexpectedEncryptedSource.rule_id().to_string(),
                kind: FindingKind::UnexpectedEncryptedSource,
                severity: Severity::Medium,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "Source/text extension contains {:.1}% high-entropy encrypted/compressed data ({} B)",
                    e.noise_ratio * 100.0,
                    e.size_bytes
                ),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    AuditReport {
        root_label: snap.root_label.clone(),
        files_scanned: snap.entries.len(),
        total_bytes: snap.total_bytes,
        files_skipped,
        high_count,
        medium_count,
        findings,
    }
}

/// Renders an [`AuditReport`] as a valid **SARIF 2.1.0** JSON document ready for
/// GitHub Code Scanning / Security tab ingestion.
pub fn audit_report_to_sarif(report: &AuditReport) -> serde_json::Value {
    let rules = serde_json::json!([
        {
            "id": "HQ001",
            "name": "LsbSteganography",
            "shortDescription": { "text": "Spatial/PCM LSB steganography signature detected" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ002",
            "name": "EofTrailingPayload",
            "shortDescription": { "text": "Unexpected trailing payload appended after media container EOF" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ003",
            "name": "EmbeddedBlobAnomaly",
            "shortDescription": { "text": "Structured/plaintext payload embedded inside high-entropy blob" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ004",
            "name": "UnexpectedEncryptedSource",
            "shortDescription": { "text": "Source or text file contains unexpected high-entropy encrypted data" },
            "defaultConfiguration": { "level": "warning" }
        }
    ]);

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": f.rel_path }
                        }
                    }
                ]
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HQ-Sphere Audit",
                        "informationUri": "https://github.com/ANYCRUDE/pg_hqsphere",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}

/// Computes an algebraic structural & security diff between `old` and `new` snapshots.
pub fn diff_snapshots(old: &Snapshot, new: &Snapshot) -> SnapshotDiff {
    let old_map: BTreeMap<&str, &SnapshotEntry> = old
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();
    let new_map: BTreeMap<&str, &SnapshotEntry> = new
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), e))
        .collect();

    let mut unchanged_count = 0usize;
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut changed_count = 0usize;
    let mut new_security_alerts = 0usize;
    let mut changes = Vec::new();

    for (path, old_e) in &old_map {
        if !new_map.contains_key(path) {
            removed_count += 1;
            changes.push(DiffEntry {
                rel_path: (*path).to_string(),
                kind: DiffKind::Removed,
                old_size: Some(old_e.size_bytes),
                new_size: None,
                d_full: None,
                d_inv: None,
                delta_theta_deg: None,
                detail: format!("removed ({} B)", old_e.size_bytes),
            });
        }
    }

    for (path, new_e) in &new_map {
        match old_map.get(path) {
            None => {
                added_count += 1;
                let has_alert = new_e.has_security_alert();
                if has_alert {
                    new_security_alerts += 1;
                }
                let detail = if has_alert {
                    format!(
                        "added ({} B) WITH SECURITY ALERT (anomalies={}, trailing={} B, lsb={})",
                        new_e.size_bytes,
                        new_e.anomaly_count,
                        new_e.trailing_bytes,
                        new_e.lsb_suspicious()
                    )
                } else {
                    format!("added ({} B)", new_e.size_bytes)
                };
                changes.push(DiffEntry {
                    rel_path: (*path).to_string(),
                    kind: if has_alert {
                        DiffKind::NewSecurityAlert
                    } else {
                        DiffKind::Added
                    },
                    old_size: None,
                    new_size: Some(new_e.size_bytes),
                    d_full: None,
                    d_inv: None,
                    delta_theta_deg: None,
                    detail,
                });
            }
            Some(old_e) => {
                let fp_same = old_e.fingerprint == new_e.fingerprint;
                let meta_same = old_e.size_bytes == new_e.size_bytes
                    && old_e.anomaly_count == new_e.anomaly_count
                    && old_e.trailing_bytes == new_e.trailing_bytes
                    && old_e.lsb_suspicious() == new_e.lsb_suspicious();

                if fp_same && meta_same {
                    unchanged_count += 1;
                    continue;
                }

                changed_count += 1;
                let (d_full, d_inv, delta_theta) =
                    match (old_e.decoded_fingerprint(), new_e.decoded_fingerprint()) {
                        (Some(a), Some(b)) => (
                            Some(a.d_full(&b)),
                            Some(a.d_inv(&b)),
                            Some(a.delta_theta(&b)),
                        ),
                        _ => (None, None, None),
                    };

                let df = d_full.unwrap_or(0.0);
                let di = d_inv.unwrap_or(0.0);
                let dt = delta_theta.unwrap_or(0.0);

                let new_alert = !old_e.has_security_alert() && new_e.has_security_alert();
                if new_alert {
                    new_security_alerts += 1;
                }

                let (kind, detail) = if new_alert {
                    (
                        DiffKind::NewSecurityAlert,
                        format!(
                            "NEW SECURITY ALERT: anomalies={} trailing={}B lsb={} (d_full={df:.4}, d_inv={di:.4}, d_theta={dt:.2} deg)",
                            new_e.anomaly_count,
                            new_e.trailing_bytes,
                            new_e.lsb_suspicious()
                        ),
                    )
                } else if di < 1e-3 && df >= 0.05 {
                    (
                        DiffKind::XorObfuscated,
                        format!(
                            "XOR / bitwise inversion signature: invariant energies match (d_inv={di:.6}) while full harmonics shifted (d_full={df:.4})"
                        ),
                    )
                } else if di < 1e-3 && df < 1e-3 && dt >= 1.0 {
                    (
                        DiffKind::BlockReordered,
                        format!(
                            "block reordering / swap detected: identical harmonic distribution (d_full={df:.6}) with quaternion rotation {dt:.2} deg"
                        ),
                    )
                } else {
                    (
                        DiffKind::Modified,
                        format!(
                            "modified ({} B -> {} B, d_full={df:.4}, d_inv={di:.4}, d_theta={dt:.2} deg)",
                            old_e.size_bytes, new_e.size_bytes
                        ),
                    )
                };

                changes.push(DiffEntry {
                    rel_path: (*path).to_string(),
                    kind,
                    old_size: Some(old_e.size_bytes),
                    new_size: Some(new_e.size_bytes),
                    d_full,
                    d_inv,
                    delta_theta_deg: delta_theta,
                    detail,
                });
            }
        }
    }

    changes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    SnapshotDiff {
        old_label: old.root_label.clone(),
        new_label: new.root_label.clone(),
        unchanged_count,
        added_count,
        removed_count,
        changed_count,
        new_security_alerts,
        changes,
    }
}

/// Exports a [`Snapshot`] as newline-delimited JSON (`JSONL`), one file entry per line.
pub fn export_snapshot_jsonl(snap: &Snapshot) -> io::Result<String> {
    let mut out = String::new();
    for e in &snap.entries {
        let line = serde_json::to_string(e)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

fn sql_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Exports a [`Snapshot`] as ready-to-run PostgreSQL SQL (`CREATE TABLE IF NOT EXISTS` +
/// `INSERT` statements) directly compatible with `pg_hqsphere`'s `hq_d_inv`, `hq_delta_theta`,
/// and `hq_energies` functions.
pub fn export_snapshot_pg_sql(snap: &Snapshot, table_name: &str) -> String {
    let safe_table: String = table_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let table = if safe_table.is_empty() {
        "hq_snapshots"
    } else {
        safe_table.as_str()
    };

    let mut out = String::new();
    out.push_str("-- Generated by hqs export --format sql (compatible with pg_hqsphere)\n");
    out.push_str("CREATE EXTENSION IF NOT EXISTS pg_hqsphere;\n");
    out.push_str(&format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n\
         \x20   id bigserial PRIMARY KEY,\n\
         \x20   snapshot_label text NOT NULL,\n\
         \x20   created_unix bigint NOT NULL,\n\
         \x20   rel_path text NOT NULL,\n\
         \x20   size_bytes bigint NOT NULL,\n\
         \x20   mtime_unix bigint NOT NULL,\n\
         \x20   fingerprint bytea NOT NULL,\n\
         \x20   noise_ratio real NOT NULL,\n\
         \x20   anomaly_count integer NOT NULL,\n\
         \x20   media_format text NOT NULL,\n\
         \x20   trailing_bytes bigint NOT NULL,\n\
         \x20   rs_payload_est real NOT NULL,\n\
         \x20   lsb_suspicious boolean NOT NULL\n\
         );\n\n"
    ));

    out.push_str("BEGIN;\n");
    for e in &snap.entries {
        out.push_str(&format!(
            "INSERT INTO {table} (snapshot_label, created_unix, rel_path, size_bytes, mtime_unix, fingerprint, noise_ratio, anomaly_count, media_format, trailing_bytes, rs_payload_est, lsb_suspicious) VALUES ({}, {}, {}, {}, {}, decode('{}', 'hex'), {:.6}, {}, {}, {}, {:.6}, {});\n",
            sql_quote(&snap.root_label),
            snap.created_unix,
            sql_quote(&e.rel_path),
            e.size_bytes,
            e.mtime_unix,
            hex_encode(&e.fingerprint),
            e.noise_ratio,
            e.anomaly_count,
            sql_quote(&e.format_enum().to_string()),
            e.trailing_bytes,
            e.rs_payload_est,
            e.lsb_suspicious(),
        ));
    }
    out.push_str("COMMIT;\n");
    out
}
