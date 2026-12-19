use hq_core::parallel::process_bytes_parallel;
use hq_core::stream::HQStreamAnalyzer;
use hq_core::HQFingerprint;
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    source_tag_u32, StreamLogRecord, StreamLogWriter, ALERT_EMBEDDED_ANOMALY,
    ALERT_ENCRYPTION_BURST, ALERT_STRUCTURAL_SHIFT, DEFAULT_WATCH_CHUNK_BYTES,
};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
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
/// flags statistical changes with memory proportional to the window size,
/// optionally appending each 96-byte record to a `.hqlog` file and invoking `on_record`.
pub fn watch_reader<R, F>(
    reader: R,
    source_name: &str,
    chunk_bytes: usize,
    writer: Option<&mut StreamLogWriter>,
    mut on_record: F,
) -> io::Result<WatchSummary>
where
    R: Read,
    F: FnMut(&StreamLogRecord),
{
    try_watch_reader(reader, source_name, chunk_bytes, writer, |record| {
        on_record(record);
        Ok(())
    })
}

/// Like [`watch_reader`], stopping on the first callback error. A record passed
/// to the callback has already been appended if a writer was provided.
pub fn try_watch_reader<R, F>(
    mut reader: R,
    source_name: &str,
    chunk_bytes: usize,
    mut writer: Option<&mut StreamLogWriter>,
    mut on_record: F,
) -> io::Result<WatchSummary>
where
    R: Read,
    F: FnMut(&StreamLogRecord) -> io::Result<()>,
{
    if u32::try_from(chunk_bytes).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "window exceeds the HQSLOG01 u32 chunk length",
        ));
    }
    let chunk_size = chunk_bytes.max(1024);
    let source_hash = source_tag_u32(source_name);
    let analyzer = HQStreamAnalyzer::default();

    let mut buf = Vec::with_capacity(chunk_size.min(DEFAULT_WATCH_CHUNK_BYTES));
    let mut stream_offset = 0u64;
    let mut windows_analyzed = 0u64;
    let mut embedded_anomaly_windows = 0u64;
    let mut encryption_burst_windows = 0u64;
    let mut structural_shift_windows = 0u64;

    let mut prev_fp: Option<HQFingerprint> = None;
    let mut prev_noise: Option<f32> = None;

    loop {
        buf.clear();
        let filled = reader
            .by_ref()
            .take(chunk_size as u64)
            .read_to_end(&mut buf)?;
        if filled == 0 {
            break;
        }

        let slice = &buf[..filled];
        let fp = process_bytes_parallel(slice);
        let scan = analyzer.scan_summary_bytes(slice);
        let noise = scan.noise_ratio as f32;
        let anomalies = scan.anomaly_count.min(u32::MAX as usize) as u32;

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
        on_record(&record)?;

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
