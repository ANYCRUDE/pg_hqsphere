use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hq_artifact::{
    audit_report_to_sarif, audit_snapshot, build_snapshot, decode_snapshot, diff_snapshots,
    encode_snapshot, export_snapshot_jsonl, export_snapshot_pg_sql, load_snapshot, save_snapshot,
    DiffKind, FindingKind, Severity, SnapshotOptions,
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

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hqs_snap_{tag}_{nanos}_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_photo_rgb(w: usize, h: usize) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(w * h * 3);
    for y in 0..h {
        for x in 0..w {
            let r = (125.0
                + 50.0 * (x as f64 / 13.0).sin() * (y as f64 / 15.0).cos()
                + 14.0 * ((x + y) as f64 / 7.0).sin())
            .clamp(10.0, 245.0)
            .round() as u8;
            let g = (115.0
                + 48.0 * (x as f64 / 17.0).cos() * (y as f64 / 12.0).sin()
                + 12.0 * ((x as f64 - y as f64) / 9.0).cos())
            .clamp(10.0, 245.0)
            .round() as u8;
            let b = (130.0
                + 45.0 * ((x as f64 * 1.1 + y as f64 * 0.7) / 14.0).sin()
                + 10.0 * (y as f64 / 6.0).sin())
            .clamp(10.0, 245.0)
            .round() as u8;
            rgb.push(r);
            rgb.push(g);
            rgb.push(b);
        }
    }
    rgb
}

fn encode_png_rgb(rgb: &[u8], w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(Cursor::new(&mut out), w, h);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        writer.write_image_data(rgb).unwrap();
    }
    out
}

fn minimal_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x20, 0x00, 0x40, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0x34, 0x56, 0x78, 0xFF,
        0xD9,
    ]
}

#[test]
fn test_hqsnap_roundtrip_and_crc32_tamper_detection() {
    let dir = temp_dir("roundtrip");
    fs::write(dir.join("hello.rs"), "fn main() { println!(\"ok\"); }\n").unwrap();
    fs::write(
        dir.join("readme_ru.md"),
        "Проверка UTF-8 и сохранения снимка HQSNAP01.\n".repeat(40),
    )
    .unwrap();

    let snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    assert_eq!(snap.entries.len(), 2);

    let snap_path = dir.join("out.hqsnap");
    let written = save_snapshot(&snap, &snap_path).unwrap();
    assert!(written > 100);

    let loaded = load_snapshot(&snap_path).unwrap();
    assert_eq!(snap, loaded);

    // Flip 1 bit in encoded snapshot -> CRC32 must reject it
    let mut raw = encode_snapshot(&snap);
    raw[20] ^= 0x01;
    let err = decode_snapshot(&raw).unwrap_err();
    assert!(
        err.to_string().contains("CRC32"),
        "expected CRC32 mismatch error, got: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_snapshot_audit_catches_supply_chain_threats_and_exports_sarif_and_sql() {
    let dir = temp_dir("audit");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("assets")).unwrap();
    fs::create_dir_all(dir.join("firmware")).unwrap();

    // Clean files (must produce 0 false positives)
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n".repeat(120),
    )
    .unwrap();
    fs::write(
        dir.join("src/i18n_ru.txt"),
        "Многоязычный текст без ложных тревог UTF-8: привет мир,こんにちは,مرحبا.\n".repeat(80),
    )
    .unwrap();
    let clean_rgb = make_photo_rgb(128, 128);
    fs::write(
        dir.join("assets/clean_photo.png"),
        encode_png_rgb(&clean_rgb, 128, 128),
    )
    .unwrap();

    // Threat 1 (HQ001): 35% random LSB stego inside PNG
    let mut stego_rgb = clean_rgb.clone();
    let mut rng = SplitMix64::new(0x57E6_0123);
    for px in &mut stego_rgb {
        if (rng.next_u64() % 100) < 35 {
            let bit = (rng.next_u64() & 1) as u8;
            *px = (*px & 0xFE) | bit;
        }
    }
    fs::write(
        dir.join("assets/logo_stego.png"),
        encode_png_rgb(&stego_rgb, 128, 128),
    )
    .unwrap();

    // Threat 2 (HQ002): JPEG with 256 B appended after FF D9
    let mut jpg = minimal_jpeg();
    jpg.extend_from_slice(&b"HIDDEN_EXFIL_TRAILER_PAYLOAD_012".repeat(8));
    fs::write(dir.join("assets/banner_trailer.jpg"), jpg).unwrap();

    // Threat 3 (HQ003): 256 B ASCII secret inside 128 KiB high-entropy noise
    let mut blob = vec![0u8; 128 * 1024];
    rng.fill_bytes(&mut blob);
    let secret = b"SECRET_SUPPLY_CHAIN_BACKDOOR_TOKEN_0123456789_ABCDEFGHIJKLMNOPQR".repeat(4);
    blob[65536..65536 + secret.len()].copy_from_slice(&secret);
    fs::write(dir.join("firmware/blob_stego.bin"), blob).unwrap();

    // Threat 4 (HQ004): 16 KiB pure random encrypted payload masquerading as `.rs` source
    let mut cipher_rs = vec![0u8; 16 * 1024];
    rng.fill_bytes(&mut cipher_rs);
    fs::write(dir.join("src/hidden_cipher.rs"), cipher_rs).unwrap();

    let snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    let report = audit_snapshot(&snap);

    assert_eq!(report.files_scanned, 7);
    assert_eq!(
        report.high_count, 3,
        "expected 3 High findings (LSB, EOF, Embedded), got: {:?}",
        report.findings
    );
    assert_eq!(
        report.medium_count, 1,
        "expected 1 Medium finding (encrypted .rs), got: {:?}",
        report.findings
    );

    let has = |path: &str, kind: FindingKind, sev: Severity| {
        report
            .findings
            .iter()
            .any(|f| f.rel_path == path && f.kind == kind && f.severity == sev)
    };
    assert!(has(
        "assets/logo_stego.png",
        FindingKind::LsbSteganography,
        Severity::High
    ));
    assert!(has(
        "assets/banner_trailer.jpg",
        FindingKind::EofTrailingPayload,
        Severity::High
    ));
    assert!(has(
        "firmware/blob_stego.bin",
        FindingKind::EmbeddedBlobAnomaly,
        Severity::High
    ));
    assert!(has(
        "src/hidden_cipher.rs",
        FindingKind::UnexpectedEncryptedSource,
        Severity::Medium
    ));

    // Verify SARIF 2.1.0 output
    let sarif = audit_report_to_sarif(&report);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 4);

    // Verify JSONL & PostgreSQL SQL exports
    let jsonl = export_snapshot_jsonl(&snap).unwrap();
    assert_eq!(jsonl.lines().count(), 7);
    let sql = export_snapshot_pg_sql(&snap, "release_audit");
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS release_audit"));
    assert!(sql.contains("decode('48515331")); // "HQS1" magic in hex

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_snapshot_diff_detects_xor_block_reorder_and_new_alerts() {
    let dir_v1 = temp_dir("diff_v1");
    let dir_v2 = temp_dir("diff_v2");

    // 1. Unchanged file
    let clean_src = "fn stable() -> u64 { 42 }\n".repeat(50);
    fs::write(dir_v1.join("stable.rs"), &clean_src).unwrap();
    fs::write(dir_v2.join("stable.rs"), &clean_src).unwrap();

    // 2. Removed & Added files
    fs::write(dir_v1.join("legacy.txt"), "old release note\n").unwrap();
    fs::write(dir_v2.join("new_feature.txt"), "new release note\n").unwrap();

    // 3. XOR-obfuscated binary
    let mut fw_xor = vec![0u8; 32 * 1024];
    for (i, b) in fw_xor.iter_mut().enumerate() {
        *b = ((i * 29 + 11) % 128) as u8;
    }
    let fw_xor_inv: Vec<u8> = fw_xor.iter().map(|b| !b).collect();
    fs::write(dir_v1.join("fw_xor.bin"), &fw_xor).unwrap();
    fs::write(dir_v2.join("fw_xor.bin"), &fw_xor_inv).unwrap();

    // 4. Block-reordered binary (two distinct asymmetric sections swapped)
    let mut sec_a = Vec::with_capacity(12_000);
    while sec_a.len() < 12_000 {
        sec_a.extend_from_slice(b"ELF_TEXT_SECTION_BLOCK_ORDER_TEST_0123456789\n");
    }
    sec_a.truncate(12_000);
    let mut sec_b = vec![0u8; 20_000];
    let mut rng_swap = SplitMix64::new(0xB10C_5AA9);
    rng_swap.fill_bytes(&mut sec_b);

    let mut fw_swap = Vec::with_capacity(sec_a.len() + sec_b.len());
    fw_swap.extend_from_slice(&sec_a);
    fw_swap.extend_from_slice(&sec_b);

    let mut fw_swapped = Vec::with_capacity(sec_a.len() + sec_b.len());
    fw_swapped.extend_from_slice(&sec_b);
    fw_swapped.extend_from_slice(&sec_a);
    fs::write(dir_v1.join("fw_swap.bin"), &fw_swap).unwrap();
    fs::write(dir_v2.join("fw_swap.bin"), &fw_swapped).unwrap();

    // 5. Media file clean in v1 -> EOF trailer injected in v2
    let jpg_clean = minimal_jpeg();
    let mut jpg_dirty = jpg_clean.clone();
    jpg_dirty.extend_from_slice(&b"BACKDOOR_PAYLOAD".repeat(12));
    fs::write(dir_v1.join("avatar.jpg"), &jpg_clean).unwrap();
    fs::write(dir_v2.join("avatar.jpg"), &jpg_dirty).unwrap();

    let s1 = build_snapshot(&dir_v1, &SnapshotOptions::default()).unwrap();
    let s2 = build_snapshot(&dir_v2, &SnapshotOptions::default()).unwrap();
    let diff = diff_snapshots(&s1, &s2);

    assert_eq!(diff.unchanged_count, 1);
    assert_eq!(diff.added_count, 1);
    assert_eq!(diff.removed_count, 1);
    assert_eq!(diff.new_security_alerts, 1);

    let find = |p: &str| diff.changes.iter().find(|c| c.rel_path == p).unwrap();
    assert_eq!(find("legacy.txt").kind, DiffKind::Removed);
    assert_eq!(find("new_feature.txt").kind, DiffKind::Added);
    assert_eq!(find("fw_xor.bin").kind, DiffKind::XorObfuscated);
    assert_eq!(find("fw_swap.bin").kind, DiffKind::BlockReordered);
    assert_eq!(find("avatar.jpg").kind, DiffKind::NewSecurityAlert);

    let _ = fs::remove_dir_all(&dir_v1);
    let _ = fs::remove_dir_all(&dir_v2);
}
