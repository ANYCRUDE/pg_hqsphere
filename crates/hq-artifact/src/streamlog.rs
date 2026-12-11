//! Append-only fixed-record streaming telemetry log (`.hqlog`, `HQSLOG01`) and real-time
//! stream/traffic anomaly watcher (`watch_reader`).
//!
//! Each analyzed stream window is stored as an exact **96-byte** Little-Endian record with a
//! per-record IEEE 802.3 CRC32 checksum (`1,000,000` windows = `96 MB` on disk, `O(1)` RAM,
//! `O(1)` random-access offset `16 + idx * 96`, crash-safe append-only).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hq_core::parallel::process_bytes_parallel;
use hq_core::simhash::fnv1a_64;
use hq_core::stream::HQStreamAnalyzer;
use hq_core::HQFingerprint;
use serde::{Deserialize, Serialize};

use crate::snapshot::crc32_ieee;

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
            return Err(de::Error::custom("expected 112 hex chars for HQS1"));
        }
        let mut out = [0u8; 56];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| de::Error::custom("invalid hex in HQS1"))?;
        }
        Ok(out)
    }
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

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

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

/// Append-only writer for `.hqlog` (`HQSLOG01`) files.
pub struct StreamLogWriter {
    file: File,
    records_written: u64,
}

impl StreamLogWriter {
    /// Opens an existing `.hqlog` file for appending (verifying its header), or creates a new one.
    pub fn open_append(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;

        let len = file.metadata()?.len();
        if len == 0 {
            let mut hdr = [0u8; HQSLOG_HEADER_SIZE];
            hdr[0..8].copy_from_slice(HQSLOG_MAGIC);
            hdr[8..12].copy_from_slice(&HQSLOG_VERSION.to_le_bytes());
            hdr[12..16].copy_from_slice(&(HQSLOG_RECORD_SIZE as u32).to_le_bytes());
            file.write_all(&hdr)?;
            file.flush()?;
        } else {
            file.seek(SeekFrom::Start(0))?;
            let mut hdr = [0u8; HQSLOG_HEADER_SIZE];
            file.read_exact(&mut hdr)?;
            verify_header(&hdr)?;
            file.seek(SeekFrom::End(0))?;
        }

        Ok(Self {
            file,
            records_written: 0,
        })
    }

    /// Appends one CRC32-protected 96-byte record to the log file.
    pub fn append(&mut self, record: &StreamLogRecord) -> io::Result<()> {
        let raw = record.to_bytes();
        self.file.write_all(&raw)?;
        self.records_written += 1;
        Ok(())
    }

    /// Flushes buffered writes to the OS.
    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    /// Number of records appended by this writer instance.
    pub fn records_written(&self) -> u64 {
        self.records_written
    }
}

fn verify_header(hdr: &[u8; HQSLOG_HEADER_SIZE]) -> io::Result<()> {
    if &hdr[0..8] != HQSLOG_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HQSLOG01 magic header",
        ));
    }
    let ver = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    if ver != HQSLOG_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HQSLOG version {ver} (expected {HQSLOG_VERSION})"),
        ));
    }
    let rec_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if rec_size != HQSLOG_RECORD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported HQSLOG record size {rec_size} (expected {HQSLOG_RECORD_SIZE})"),
        ));
    }
    Ok(())
}

/// Reads and CRC32-verifies all complete records from a `.hqlog` file.
pub fn read_stream_log(path: &Path) -> io::Result<Vec<StreamLogRecord>> {
    let mut data = Vec::new();
    File::open(path)?.read_to_end(&mut data)?;
    if data.len() < HQSLOG_HEADER_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HQSLOG01 file shorter than 16-byte header",
        ));
    }
    let hdr: [u8; HQSLOG_HEADER_SIZE] = data[0..HQSLOG_HEADER_SIZE].try_into().unwrap();
    verify_header(&hdr)?;

    let body = &data[HQSLOG_HEADER_SIZE..];
    let (frames, _partial_tail) = body.as_chunks::<HQSLOG_RECORD_SIZE>();
    let mut records = Vec::with_capacity(frames.len());
    for frame in frames {
        records.push(StreamLogRecord::from_bytes(frame)?);
    }
    Ok(records)
}

/// Summary returned after watching a stream to EOF.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchSummary {
    /// Stream source label.
    pub source: String,
    /// Total bytes read across all windows.
    pub total_bytes: u64,
    /// Total windows analyzed.
    pub windows_analyzed: u64,
    /// Count of windows with embedded plaintext-in-noise anomalies.
    pub embedded_anomaly_windows: u64,
    /// Count of windows triggering an encryption burst alert.
    pub encryption_burst_windows: u64,
    /// Count of windows triggering a structural shift alert.
    pub structural_shift_windows: u64,
}

/// Watches any byte stream (`stdin`, pipe, file, socket dump) in fixed-size windows,
/// detects embedded anomalies, encryption bursts, and sharp structural shifts in `O(1)` RAM,
/// optionally appending each 96-byte record to a `.hqlog` file and invoking `on_record`.
pub fn watch_reader<R, F>(
    mut reader: R,
    source_name: &str,
    chunk_bytes: usize,
    mut writer: Option<&mut StreamLogWriter>,
    mut on_record: F,
) -> io::Result<WatchSummary>
where
    R: Read,
    F: FnMut(&StreamLogRecord),
{
    let chunk_size = chunk_bytes.max(1024);
    let source_hash = source_tag_u32(source_name);
    let analyzer = HQStreamAnalyzer::default();

    let mut buf = vec![0u8; chunk_size];
    let mut stream_offset = 0u64;
    let mut windows_analyzed = 0u64;
    let mut embedded_anomaly_windows = 0u64;
    let mut encryption_burst_windows = 0u64;
    let mut structural_shift_windows = 0u64;

    let mut prev_fp: Option<HQFingerprint> = None;
    let mut prev_noise: Option<f32> = None;

    loop {
        let mut filled = 0usize;
        while filled < chunk_size {
            let n = reader.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }

        let slice = &buf[..filled];
        let fp = process_bytes_parallel(slice);
        let scan = analyzer.scan_bytes(slice);
        let noise = scan.noise_ratio() as f32;
        let anomalies = scan.anomalies().len().min(u32::MAX as usize) as u32;

        let mut alert_flags = 0u32;
        if anomalies > 0 {
            alert_flags |= ALERT_EMBEDDED_ANOMALY;
            embedded_anomaly_windows += 1;
        }
        if let Some(pn) = prev_noise {
            if pn < 0.40 && noise >= 0.90 && filled >= 4096 {
                alert_flags |= ALERT_ENCRYPTION_BURST;
                encryption_burst_windows += 1;
            }
        }
        if let Some(ref pfp) = prev_fp {
            if (pfp.d_inv(&fp) >= 0.010 || pfp.d_full(&fp) >= 0.06) && filled >= 4096 {
                alert_flags |= ALERT_STRUCTURAL_SHIFT;
                structural_shift_windows += 1;
            }
        }

        let record = StreamLogRecord {
            timestamp_ms: now_unix_ms(),
            stream_offset,
            chunk_len: filled as u32,
            source_hash,
            fingerprint: fp.to_bytes(),
            noise_ratio: noise,
            anomaly_count: anomalies,
            alert_flags,
        };

        if let Some(w) = writer.as_deref_mut() {
            w.append(&record)?;
        }
        on_record(&record);

        prev_fp = Some(fp);
        prev_noise = Some(noise);
        stream_offset += filled as u64;
        windows_analyzed += 1;
    }

    if let Some(w) = writer {
        w.flush()?;
    }

    Ok(WatchSummary {
        source: source_name.to_string(),
        total_bytes: stream_offset,
        windows_analyzed,
        embedded_anomaly_windows,
        encryption_burst_windows,
        structural_shift_windows,
    })
}

/// Exports `.hqlog` records as newline-delimited JSON (`JSONL`).
pub fn export_stream_log_jsonl(records: &[StreamLogRecord]) -> io::Result<String> {
    let mut out = String::new();
    for r in records {
        let line =
            serde_json::to_string(r).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Exports `.hqlog` records as ready-to-run PostgreSQL SQL (`CREATE TABLE` + `INSERT`)
/// compatible with `pg_hqsphere`'s `hq_d_inv`, `hq_delta_theta`, and `hq_energies`.
pub fn export_stream_log_pg_sql(records: &[StreamLogRecord], table_name: &str) -> String {
    let safe_table: String = table_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let table = if safe_table.is_empty() {
        "hq_stream_logs"
    } else {
        safe_table.as_str()
    };

    let mut out = String::new();
    out.push_str("-- Generated by hqs export --format sql (HQSLOG01 -> pg_hqsphere)\n");
    out.push_str("CREATE EXTENSION IF NOT EXISTS pg_hqsphere;\n");
    out.push_str(&format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n\
         \x20   id bigserial PRIMARY KEY,\n\
         \x20   timestamp_ms bigint NOT NULL,\n\
         \x20   stream_offset bigint NOT NULL,\n\
         \x20   chunk_len integer NOT NULL,\n\
         \x20   source_hash integer NOT NULL,\n\
         \x20   fingerprint bytea NOT NULL,\n\
         \x20   noise_ratio real NOT NULL,\n\
         \x20   anomaly_count integer NOT NULL,\n\
         \x20   alert_flags integer NOT NULL,\n\
         \x20   alert_labels text NOT NULL\n\
         );\n\n"
    ));

    out.push_str("BEGIN;\n");
    for r in records {
        out.push_str(&format!(
            "INSERT INTO {table} (timestamp_ms, stream_offset, chunk_len, source_hash, fingerprint, noise_ratio, anomaly_count, alert_flags, alert_labels) VALUES ({}, {}, {}, {}, decode('{}', 'hex'), {:.6}, {}, {}, '{}');\n",
            r.timestamp_ms,
            r.stream_offset,
            r.chunk_len,
            r.source_hash as i32,
            hex_encode(&r.fingerprint),
            r.noise_ratio,
            r.anomaly_count,
            r.alert_flags as i32,
            r.alert_labels(),
        ));
    }
    out.push_str("COMMIT;\n");
    out
}
