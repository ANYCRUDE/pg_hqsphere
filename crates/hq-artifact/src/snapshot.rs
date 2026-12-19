//! Portable binary directory snapshots (`.hqsnap`), supply-chain audit,
//! algebraic structural diffing, SARIF 2.1.0 reporting, and PostgreSQL export.
//!
//! `HQSNAP02` adds 32 SHA-256 bytes to each entry. `HQSNAP01` uses 122 bytes plus the UTF-8 path length
//! per entry: relative path, byte length, modification timestamp, 56-byte `HQS1`
//! structural fingerprint, scanner summary and media flags. Size-skipped entries carry
//! placeholders instead of measurements. CRC32 detects accidental damage. Neither CRC32
//! nor a structural match authenticates the contents of a file.

use hq_core::HQFingerprint;
use hq_stego::MediaFormat;
use serde::{Deserialize, Serialize};

pub use crate::codec::crc32_ieee;
use crate::codec::serde_fp_hex;

mod audit;
mod codec;
mod collect;
mod diff;
mod export;

pub use audit::{
    audit_report_to_sarif, audit_snapshot, AuditFinding, AuditReport, FindingKind, Severity,
};
pub use codec::{
    decode_snapshot, encode_snapshot, load_snapshot, save_snapshot, try_encode_snapshot,
};
pub use collect::{build_snapshot, build_snapshot_excluding};
pub use diff::{diff_snapshots, DiffEntry, DiffKind, SnapshotDiff};
pub use export::{
    export_snapshot_jsonl, export_snapshot_pg_sql, export_snapshot_pg_sql_with_sha256,
};

/// Magic header for the portable binary snapshot format (`HQSNAP01`).
pub const HQSNAP_V1_MAGIC: &[u8; 8] = b"HQSNAP01";
/// Current snapshot magic. V2 carries a SHA-256 digest after each analyzed record.
pub const HQSNAP_MAGIC: &[u8; 8] = b"HQSNAP02";

/// Binary format revision.
pub const HQSNAP_VERSION: u32 = 2;

/// Default maximum single-file size read into memory for media/fingerprint analysis (64 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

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
    /// SHA-256 of the source bytes. Absent in v1 and for skipped files.
    #[serde(
        default,
        with = "crate::codec::optional_sha256",
        skip_serializing_if = "Option::is_none"
    )]
    pub content_sha256: Option<[u8; 32]>,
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
        if self.skipped_large() {
            return false;
        }
        self.lsb_suspicious()
            || self.trailing_bytes >= 16
            || (self.media_format == 0 && self.anomaly_count > 0)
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

impl Snapshot {
    /// Explicitly discard digests for readers that only understand HQSNAP01.
    pub fn into_legacy(mut self) -> Self {
        self.version = 1;
        for entry in &mut self.entries {
            entry.content_sha256 = None;
        }
        self
    }
}
