//! Append-only fixed-record streaming telemetry log (`.hqlog`, `HQSLOG01`) and real-time
//! stream/traffic anomaly watcher (`watch_reader`).
//!
//! Each analyzed stream window is stored as an exact **96-byte** Little-Endian record with a
//! per-record IEEE 802.3 CRC32 checksum at offset `16 + idx * 96` (start of record).
//! A fixed watch window uses bounded space. [`read_stream_log`] retains the complete record list.

use crate::codec::{crc32_ieee, serde_fp_hex};
use hq_core::simhash::fnv1a_64;
use serde::{Deserialize, Serialize};
use std::io;

mod export;
mod storage;
mod watch;
pub use export::{export_stream_log_jsonl, export_stream_log_pg_sql};
pub use storage::{read_stream_log, StreamLogWriter};
pub use watch::{try_watch_reader, watch_reader, WatchSummary};

/// 8-byte magic header for `.hqlog` streaming telemetry archives.
pub const HQSLOG_MAGIC: &[u8; 8] = b"HQSLOG01";

/// Binary revision of `.hqlog`.
pub const HQSLOG_VERSION: u32 = 1;

/// Exact header size in bytes (`8` magic + `4` version + `4` record_size).
pub const HQSLOG_HEADER_SIZE: usize = 16;

/// Exact fixed record size in bytes (`92` payload + `4` IEEE CRC32).
pub const HQSLOG_RECORD_SIZE: usize = 96;

/// Default stream chunk size for `watch_reader` (`64 KiB`).
pub const DEFAULT_WATCH_CHUNK_BYTES: usize = 64 * 1024;

/// Alert flag: embedded plaintext/structured anomaly detected inside a high-entropy chunk.
pub const ALERT_EMBEDDED_ANOMALY: u32 = 1 << 0;
/// Alert flag: sudden transition from low-entropy stream (`< 0.40`) to high-entropy encrypted/compressed burst (`>= 0.90`).
pub const ALERT_ENCRYPTION_BURST: u32 = 1 << 1;
/// Alert flag: sharp structural divergence vs previous window (`d_inv >= 0.010` or `d_full >= 0.06`).
pub const ALERT_STRUCTURAL_SHIFT: u32 = 1 << 2;

/// Computes a deterministic 32-bit FNV-1a source identifier tag from a stream name.
#[inline]
pub fn source_tag_u32(source_name: &str) -> u32 {
    let h = fnv1a_64(source_name.as_bytes());
    (h as u32) ^ ((h >> 32) as u32)
}

/// One fixed-size (96-byte on disk) telemetry record inside a `.hqlog` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StreamLogRecord {
    /// UTC timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
    /// Starting byte offset of this chunk within the observed stream.
    pub stream_offset: u64,
    /// Byte length of this analyzed chunk.
    pub chunk_len: u32,
    /// 32-bit deterministic source hash tag ([`source_tag_u32`]).
    pub source_hash: u32,
    /// 56-byte `HQS1` harmonic + quaternion fingerprint of this chunk.
    #[serde(with = "serde_fp_hex")]
    pub fingerprint: [u8; 56],
    /// High-entropy noise ratio in `[0.0, 1.0]`.
    pub noise_ratio: f32,
    /// Embedded non-noise anomaly count inside high-entropy data.
    pub anomaly_count: u32,
    /// Bitmask of `ALERT_*` flags.
    pub alert_flags: u32,
}

impl StreamLogRecord {
    /// Serializes this record into an exact 96-byte Little-Endian frame with trailing IEEE CRC32.
    pub fn to_bytes(&self) -> [u8; HQSLOG_RECORD_SIZE] {
        let mut out = [0u8; HQSLOG_RECORD_SIZE];
        out[0..8].copy_from_slice(&self.timestamp_ms.to_le_bytes());
        out[8..16].copy_from_slice(&self.stream_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.chunk_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.source_hash.to_le_bytes());
        out[24..80].copy_from_slice(&self.fingerprint);
        out[80..84].copy_from_slice(&self.noise_ratio.to_le_bytes());
        out[84..88].copy_from_slice(&self.anomaly_count.to_le_bytes());
        out[88..92].copy_from_slice(&self.alert_flags.to_le_bytes());
        let crc = crc32_ieee(&out[0..92]);
        out[92..96].copy_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes and CRC32-verifies a 96-byte frame.
    pub fn from_bytes(raw: &[u8; HQSLOG_RECORD_SIZE]) -> io::Result<Self> {
        let expected_crc = u32::from_le_bytes(raw[92..96].try_into().unwrap());
        let actual_crc = crc32_ieee(&raw[0..92]);
        if actual_crc != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "HQSLOG01 record CRC32 mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
                ),
            ));
        }

        let mut fingerprint = [0u8; 56];
        fingerprint.copy_from_slice(&raw[24..80]);

        Ok(Self {
            timestamp_ms: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            stream_offset: u64::from_le_bytes(raw[8..16].try_into().unwrap()),
            chunk_len: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            source_hash: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            fingerprint,
            noise_ratio: f32::from_le_bytes(raw[80..84].try_into().unwrap()),
            anomaly_count: u32::from_le_bytes(raw[84..88].try_into().unwrap()),
            alert_flags: u32::from_le_bytes(raw[88..92].try_into().unwrap()),
        })
    }

    /// True if any high-priority alert flag (`EMBEDDED_ANOMALY` or `ENCRYPTION_BURST`) is set.
    #[inline]
    pub fn has_high_alert(&self) -> bool {
        (self.alert_flags & (ALERT_EMBEDDED_ANOMALY | ALERT_ENCRYPTION_BURST)) != 0
    }

    /// True if any alert flag is set.
    #[inline]
    pub fn has_any_alert(&self) -> bool {
        self.alert_flags != 0
    }

    /// Human-readable comma-separated alert label string.
    pub fn alert_labels(&self) -> String {
        let mut labels = Vec::new();
        if (self.alert_flags & ALERT_EMBEDDED_ANOMALY) != 0 {
            labels.push("EMBEDDED_ANOMALY");
        }
        if (self.alert_flags & ALERT_ENCRYPTION_BURST) != 0 {
            labels.push("ENCRYPTION_BURST");
        }
        if (self.alert_flags & ALERT_STRUCTURAL_SHIFT) != 0 {
            labels.push("STRUCTURAL_SHIFT");
        }
        if labels.is_empty() {
            "OK".to_string()
        } else {
            labels.join(",")
        }
    }
}
