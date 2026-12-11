use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hq_artifact::{
    export_stream_log_jsonl, export_stream_log_pg_sql, read_stream_log, watch_reader,
    StreamLogWriter, ALERT_EMBEDDED_ANOMALY, ALERT_ENCRYPTION_BURST, ALERT_STRUCTURAL_SHIFT,
    HQSLOG_HEADER_SIZE, HQSLOG_RECORD_SIZE,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let (chunks, rem) = buf.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }
}

fn temp_log_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "hqs_log_{tag}_{nanos}_{}.hqlog",
        std::process::id()
    ))
}

#[test]
fn test_watch_reader_detects_encryption_burst_embedded_anomaly_and_appends_hqlog() {
    let log_path = temp_log_path("watch");
    let chunk = 64 * 1024;
    let mut rng = SplitMix64::new(0x1065_CAFE_BEEF);

    // Window 0: clean multilingual UTF-8 / JSON log stream
    let mut w0 = Vec::with_capacity(chunk);
    while w0.len() < chunk {
        w0.extend_from_slice(
            "{\"ts\":\"2026-12-11T23:00:00Z\",\"msg\":\"Нормальный трафик приложения ok\"}\n"
                .as_bytes(),
        );
    }
    w0.truncate(chunk);

    // Window 1: sudden high-entropy encrypted burst (ransomware / exfiltration)
    let mut w1 = vec![0u8; chunk];
    rng.fill_bytes(&mut w1);

    // Window 2: high-entropy stream with 256 B hidden ASCII payload inside
    let mut w2 = vec![0u8; chunk];
    rng.fill_bytes(&mut w2);
    let secret = b"EXFIL_STEGANOGRAPHY_SECRET_KEY_0123456789_ABCDEFGHIJKLMNOPQRSTUV".repeat(4);
    w2[32768..32768 + secret.len()].copy_from_slice(&secret);

    let mut stream = Vec::with_capacity(chunk * 3);
    stream.extend_from_slice(&w0);
    stream.extend_from_slice(&w1);
    stream.extend_from_slice(&w2);

    let mut writer = StreamLogWriter::open_append(&log_path).unwrap();
    let mut seen = Vec::new();
    let summary = watch_reader(
        Cursor::new(&stream),
        "eth0",
        chunk,
        Some(&mut writer),
        |rec| seen.push(rec.clone()),
    )
    .unwrap();

    assert_eq!(summary.windows_analyzed, 3);
    assert_eq!(summary.total_bytes, (chunk * 3) as u64);
    assert_eq!(summary.encryption_burst_windows, 1);
    assert_eq!(summary.embedded_anomaly_windows, 1);
    assert!(summary.structural_shift_windows >= 1);

    assert_eq!(seen[0].alert_flags, 0);
    assert_ne!(seen[1].alert_flags & ALERT_ENCRYPTION_BURST, 0);
    assert_ne!(seen[1].alert_flags & ALERT_STRUCTURAL_SHIFT, 0);
    assert_ne!(seen[2].alert_flags & ALERT_EMBEDDED_ANOMALY, 0);

    // Verify exact file size = 16 + 3 * 96 bytes
    let meta_len = fs::metadata(&log_path).unwrap().len() as usize;
    assert_eq!(meta_len, HQSLOG_HEADER_SIZE + 3 * HQSLOG_RECORD_SIZE);

    // Re-open in append mode and append 1 more clean window
    let mut writer2 = StreamLogWriter::open_append(&log_path).unwrap();
    let _ = watch_reader(Cursor::new(&w0), "eth0", chunk, Some(&mut writer2), |_| {}).unwrap();

    let records = read_stream_log(&log_path).unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(records[0..3], seen[0..3]);

    // Crash-safety: append 17 partial bytes (simulating power loss mid-write) -> still reads 4 valid records
    {
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(&[0xAA; 17]).unwrap();
    }
    let after_crash = read_stream_log(&log_path).unwrap();
    assert_eq!(after_crash.len(), 4);

    // Verify JSONL & PostgreSQL SQL export
    let jsonl = export_stream_log_jsonl(&after_crash).unwrap();
    assert_eq!(jsonl.lines().count(), 4);
    let sql = export_stream_log_pg_sql(&after_crash, "traffic_telemetry");
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS traffic_telemetry"));
    assert!(sql.contains("ENCRYPTION_BURST"));
    assert!(sql.contains("EMBEDDED_ANOMALY"));

    // Flip 1 bit in record #1 -> CRC32 must detect corruption
    let mut corrupted = fs::read(&log_path).unwrap();
    corrupted[HQSLOG_HEADER_SIZE + 10] ^= 0x01;
    fs::write(&log_path, corrupted).unwrap();
    let err = read_stream_log(&log_path).unwrap_err();
    assert!(
        err.to_string().contains("CRC32"),
        "expected CRC32 mismatch error, got: {err}"
    );

    let _ = fs::remove_file(&log_path);
}
