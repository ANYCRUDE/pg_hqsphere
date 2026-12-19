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

#[test]
fn test_audit_distinguishes_analyzed_vs_skipped_in_report_and_sarif() {
    let dir = temp_dir("audit_partial");
    fs::write(dir.join("clean.txt"), "regular text file\n").unwrap();
    let huge = fs::File::create(dir.join("huge.bin")).unwrap();
    huge.set_len(64 * 1024 * 1024 + 1).unwrap();

    let snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    let report = audit_snapshot(&snap);

    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.files_total, 2);
    assert_eq!(report.files_skipped, 1);
    assert_eq!(report.skipped_files, vec!["huge.bin"]);
    assert!(!report.complete);
    assert_eq!(report.analyzed_bytes, 18);
    assert!(report.total_bytes > 64 * 1024 * 1024);

    let sarif = audit_report_to_sarif(&report);
    assert_eq!(sarif["runs"][0]["properties"]["filesScanned"], 1);
    assert_eq!(sarif["runs"][0]["properties"]["filesSkipped"], 1);
    assert_eq!(sarif["runs"][0]["properties"]["complete"], false);
    let notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0]["message"]["text"]
        .as_str()
        .unwrap()
        .contains("huge.bin"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_diff_unanalyzed_alert_transitions_and_structural_contract() {
    let dir1 = temp_dir("diff_contract_1");
    let dir2 = temp_dir("diff_contract_2");

    // 1. Two different >64 MiB files of identical size must be Unanalyzed, never unchanged.
    for (dir, byte) in [(&dir1, b'A'), (&dir2, b'D')] {
        let mut f = fs::File::create(dir.join("big.bin")).unwrap();
        use std::io::{Seek, SeekFrom, Write};
        f.seek(SeekFrom::Start(64 * 1024 * 1024)).unwrap();
        f.write_all(&[byte]).unwrap();
    }

    // 2. Same-size modified file.
    fs::write(dir1.join("same_size.txt"), "hello world 1111").unwrap();
    fs::write(dir2.join("same_size.txt"), "ZZZZZ XXXXX 9999").unwrap();

    // 3. Single-byte A vs D share identical HQS1 -> structural match only, not byte-verified.
    fs::write(dir1.join("one.txt"), b"A").unwrap();
    fs::write(dir2.join("one.txt"), b"D").unwrap();

    // 4. One side skipped, other analyzed (via custom max_file_bytes).
    fs::write(dir1.join("toggle.bin"), vec![0x42u8; 2048]).unwrap();
    fs::write(dir2.join("toggle.bin"), vec![0x42u8; 2048]).unwrap();

    let s1 = build_snapshot(
        &dir1,
        &SnapshotOptions {
            max_file_bytes: 1024,
            ..Default::default()
        },
    )
    .unwrap();
    let s2 = build_snapshot(&dir2, &SnapshotOptions::default()).unwrap();
    let v2 = diff_snapshots(&s1, &s2);
    assert_eq!(v2.integrity_mode, "sha256");
    assert_eq!(v2.unchanged_count, 0);
    assert_eq!(v2.structural_match_count, 1);
    assert_eq!(v2.unanalyzed_count, 2);
    assert!(v2
        .changes
        .iter()
        .any(|e| e.rel_path == "one.txt" && e.kind == DiffKind::Modified));
    let s1 = s1.into_legacy();
    let s2 = s2.into_legacy();
    let diff = diff_snapshots(&s1, &s2);

    assert_eq!(diff.integrity_mode, "structural_hqs1");
    assert_eq!(diff.byte_verified_unchanged_count, 0);
    assert_eq!(diff.structural_match_count, 1); // only one.txt structurally matches
    assert_eq!(diff.unchanged_count, 1);
    assert_eq!(diff.unanalyzed_count, 2); // big.bin (both skipped) + toggle.bin (old skipped)

    let find = |p: &str| diff.changes.iter().find(|c| c.rel_path == p).unwrap();
    assert_eq!(find("big.bin").kind, DiffKind::Unanalyzed);
    assert!(find("big.bin").d_full.is_none());
    assert_eq!(find("toggle.bin").kind, DiffKind::Unanalyzed);
    assert_eq!(find("same_size.txt").kind, DiffKind::Modified);

    // 5. Alert transitions: existing EOF trailer + newly added LSB stego must still count as NewSecurityAlert.
    let mut s_old = s2.clone();
    let mut s_new = s2.clone();
    let mut e_old = s_old.entries[0].clone();
    e_old.rel_path = "media.png".to_string();
    e_old.media_format = 1; // PNG
    e_old.trailing_bytes = 64; // already has HQ002
    e_old.media_flags = 1; // LSB applicable, not suspicious
    let mut e_new = e_old.clone();
    e_new.media_flags = 1 | 4; // now ALSO LSB suspicious (HQ001)

    // 6. Alert kind change: HQ004 (Medium encrypted .rs) -> HQ003 (High embedded anomaly).
    let mut med_old = s_old.entries[0].clone();
    med_old.rel_path = "payload.rs".to_string();
    med_old.size_bytes = 8192;
    med_old.noise_ratio = 0.98;
    med_old.media_format = 0;
    med_old.media_flags = 0;
    med_old.anomaly_count = 0;
    let mut med_new = med_old.clone();
    med_new.anomaly_count = 1;

    s_old.entries = vec![e_old, med_old];
    s_new.entries = vec![e_new, med_new];
    let alert_diff = diff_snapshots(&s_old, &s_new);
    assert_eq!(alert_diff.new_security_alerts, 2);
    assert!(alert_diff
        .changes
        .iter()
        .all(|c| c.kind == DiffKind::NewSecurityAlert));

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn sarif_locations_encode_paths_but_audit_names_stay_literal() {
    let dir = temp_dir("uri");
    fs::create_dir_all(dir.join("assets")).unwrap();
    let name = "assets/x #100%Ж.jpg";
    let mut jpg = minimal_jpeg();
    jpg.extend_from_slice(&[0; 16]);
    fs::write(dir.join(name), jpg).unwrap();
    fs::File::create(dir.join("skip #1.dat"))
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    let report = audit_snapshot(&snap);
    assert_eq!(report.findings[0].rel_path, name);
    let sarif = audit_report_to_sarif(&report);
    let run = &sarif["runs"][0];
    let finding = &run["results"][0]["locations"][0]["physicalLocation"];
    let note = &run["invocations"][0]["toolExecutionNotifications"][0]["locations"][0];
    assert_eq!(
        finding["artifactLocation"]["uri"],
        "assets/x%20%23100%25%D0%96.jpg"
    );
    assert_eq!(
        note["physicalLocation"]["artifactLocation"]["uri"],
        "skip%20%231.dat"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn entry_alerts_match_audit_even_without_a_recognized_container() {
    let dir = temp_dir("alert_metadata");
    fs::write(dir.join("payload"), [0; 16]).unwrap();
    let mut snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    snap.entries[0].trailing_bytes = 16;
    assert_eq!(audit_snapshot(&snap).high_count, 1);
    assert!(snap.entries[0].has_security_alert());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sha256_catches_structural_collisions_and_handles_legacy_pairs() {
    let dir = temp_dir("sha256");
    let build = |content: &[u8]| {
        fs::write(dir.join("x"), content).unwrap();
        let snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
        let bytes = encode_snapshot(&snap);
        assert_eq!(&bytes[..8], b"HQSNAP02");
        let decoded = decode_snapshot(&bytes).unwrap();
        assert_eq!(decoded, snap);
        decoded
    };
    let a = build(b"A");
    let d = build(b"D");
    assert_eq!(a.entries[0].fingerprint, d.entries[0].fingerprint);
    assert_ne!(a.entries[0].content_sha256, d.entries[0].content_sha256);
    let hash = "559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd";
    let line = export_snapshot_jsonl(&a).unwrap();
    assert!(line.contains(hash));
    assert_eq!(
        serde_json::from_str::<hq_artifact::SnapshotEntry>(&line).unwrap(),
        a.entries[0]
    );
    assert!(hq_artifact::export_snapshot_pg_sql_with_sha256(&a, "snap").contains(hash));
    assert!(!export_snapshot_pg_sql(&a, "snap").contains("content_sha256"));
    let empty = build(b"");
    assert!(export_snapshot_jsonl(&empty)
        .unwrap()
        .contains("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    for (b, verified) in [(&a, 1), (&d, 0)] {
        let x = diff_snapshots(&a, b);
        assert_eq!(x.structural_match_count, 1);
        assert_eq!(x.byte_verified_unchanged_count, verified);
        assert_eq!(x.unchanged_count, verified);
        assert_eq!(x.changed_count, 1 - verified);
        assert_eq!(x.new_security_alerts, 0);
    }
    let old = a.clone().into_legacy();
    let v1 = encode_snapshot(&old);
    assert_eq!(&v1[..8], b"HQSNAP01");
    assert_eq!(encode_snapshot(&a).len(), v1.len() + 32);
    assert_eq!(old, decode_snapshot(&v1).unwrap());
    assert!(!export_snapshot_jsonl(&old)
        .unwrap()
        .contains("content_sha256"));
    for x in [diff_snapshots(&old, &d), diff_snapshots(&d, &old)] {
        assert_eq!(x.integrity_mode, "mixed_hqs1");
        assert_eq!(x.structural_match_count, 1);
        assert_eq!(x.unchanged_count, 0);
        assert_eq!(x.byte_verified_unchanged_count, 0);
    }
    let x = diff_snapshots(&old, &d.into_legacy());
    assert_eq!(x.unchanged_count, 1);
    assert_eq!(x.byte_verified_unchanged_count, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v2_rejects_bad_records_even_with_recomputed_crc() {
    use hq_artifact::{crc32_ieee, try_encode_snapshot};
    let dir = temp_dir("invalid-v2");
    fs::write(dir.join("x"), b"x").unwrap();
    let mut snap = build_snapshot(
        &dir,
        &SnapshotOptions {
            max_file_bytes: 0,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(snap.entries[0].content_sha256, None);
    let mut bytes = encode_snapshot(&snap);
    assert_eq!(decode_snapshot(&bytes).unwrap(), snap);
    bytes.truncate(bytes.len() - 4);
    let bad = |mut b: Vec<u8>| {
        b.extend_from_slice(&crc32_ieee(&b).to_le_bytes());
        assert!(decode_snapshot(&b).is_err());
    };
    let mut corrupt = bytes.clone();
    corrupt[7] = b'1';
    bad(corrupt);
    let mut corrupt = bytes.clone();
    corrupt[8] = 1;
    bad(corrupt);
    let mut corrupt = bytes.clone();
    corrupt.push(0);
    bad(corrupt);
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() = 1;
    bad(corrupt);
    for n in 1..=32 {
        bad(bytes[..bytes.len() - n].to_vec())
    }
    snap.entries[0].content_sha256 = Some([1; 32]);
    assert!(try_encode_snapshot(&snap).is_err());
    snap.entries[0].content_sha256 = None;
    snap.entries.push(snap.entries[0].clone());
    assert!(try_encode_snapshot(&snap).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hqsnap02_rejects_invalid_measurements_even_with_valid_crc() {
    let dir = temp_dir("fields");
    fs::write(dir.join("x"), b"A").unwrap();
    let mut snap = build_snapshot(&dir, &SnapshotOptions::default()).unwrap();
    let bytes = encode_snapshot(&snap);
    // One record, fixed fields after path, then digest and CRC.
    let end = bytes.len() - 4;
    let fields = end - 32 - 118;
    for (offset, value) in [
        (16, *b"BAD!"),
        (20, f32::INFINITY.to_le_bytes()),
        (20, 1e25_f32.to_le_bytes()),
        (68, f32::NAN.to_le_bytes()),
        (72, f32::NAN.to_le_bytes()),
        (72, 1.1_f32.to_le_bytes()),
        (114, f32::NEG_INFINITY.to_le_bytes()),
    ] {
        let mut bad = bytes.clone();
        bad[fields + offset..fields + offset + 4].copy_from_slice(&value);
        let crc = hq_artifact::crc32_ieee(&bad[..end]);
        bad[end..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            decode_snapshot(&bad).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
    snap.entries[0].noise_ratio = f32::NAN;
    assert!(hq_artifact::try_encode_snapshot(&snap).is_err());
    fs::remove_dir_all(dir).unwrap();
}
