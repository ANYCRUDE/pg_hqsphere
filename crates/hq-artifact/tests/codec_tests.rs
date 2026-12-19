//! Fixtures captured before the module split. Timestamps are fixed, and the
//! HQS3 path is relative so no host-specific directories enter the archive.
use std::fs;
use std::path::{Path, PathBuf};

use hq_artifact::{
    audit_report_to_sarif, audit_snapshot, crc32_ieee, decode_snapshot, encode_snapshot,
    export_snapshot_jsonl, export_snapshot_pg_sql, export_stream_log_jsonl,
    export_stream_log_pg_sql, read_stream_log, LocalSearchIndex, SnapshotEntry, StreamLogRecord,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn existing_binary_and_export_fixtures_are_byte_stable() {
    let bytes = include_bytes!("fixtures/snapshot.dat");
    let snap = decode_snapshot(bytes).unwrap();
    assert_eq!(
        snap.entries[0].fingerprint,
        *include_bytes!("fixtures/fingerprint.dat")
    );
    assert_eq!(encode_snapshot(&snap), bytes);
    assert_eq!(
        export_snapshot_jsonl(&snap).unwrap(),
        include_str!("fixtures/snapshot.jsonl")
    );
    assert_eq!(
        export_snapshot_pg_sql(&snap, "hq_snapshots"),
        include_str!("fixtures/snapshot.sql")
    );
    let audit = audit_snapshot(&snap);
    assert_eq!(
        serde_json::to_string_pretty(&audit).unwrap(),
        include_str!("fixtures/audit.json").trim_end()
    );
    assert_eq!(
        serde_json::to_string_pretty(&audit_report_to_sarif(&audit)).unwrap(),
        include_str!("fixtures/audit.sarif").trim_end()
    );

    let records = read_stream_log(&fixture("log.dat")).unwrap();
    assert_eq!(
        records[0].to_bytes(),
        include_bytes!("fixtures/log.dat")[16..]
    );
    assert_eq!(
        export_stream_log_jsonl(&records).unwrap(),
        include_str!("fixtures/log.jsonl")
    );
    assert_eq!(
        export_stream_log_pg_sql(&records, "hq_stream_logs"),
        include_str!("fixtures/log.sql")
    );

    let index = LocalSearchIndex::load(&fixture("index.dat")).unwrap();
    assert_eq!(index.search("Hello, мир!", 0, 1).0.len(), 1);
    let root = std::env::temp_dir().join(format!("hqs_codec_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let out = root.join("copy.hqs");
    index.save(&out).unwrap();
    assert_eq!(fs::read(out).unwrap(), include_bytes!("fixtures/index.dat"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_hex_and_unicode_return_errors_in_both_json_codecs() {
    for bad in [
        "x".repeat(112),
        "a".repeat(109) + "界",
        "a".repeat(111),
        "+1".repeat(56),
    ] {
        let mut entry: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/snapshot.jsonl")).unwrap();
        entry["fingerprint"] = bad.clone().into();
        assert!(serde_json::from_value::<SnapshotEntry>(entry).is_err());
        let mut record: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/log.jsonl")).unwrap();
        record["fingerprint"] = bad.into();
        assert!(serde_json::from_value::<StreamLogRecord>(record).is_err());
    }
}

#[test]
fn reject_inconsistent_snapshot_and_index_lengths() {
    let mut bytes = include_bytes!("fixtures/snapshot.dat").to_vec();
    bytes.truncate(bytes.len() - 4);
    bytes.push(0);
    bytes.extend_from_slice(&crc32_ieee(&bytes).to_le_bytes());
    assert!(decode_snapshot(&bytes).is_err());

    let root = std::env::temp_dir().join(format!("hqs_invalid_{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let file = root.join("bad.hqs");
    let original = include_bytes!("fixtures/index.dat");
    for i in [4, 8, 20] {
        let mut index = original.to_vec();
        index[i..i + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&file, index).unwrap();
        assert!(LocalSearchIndex::load(&file).is_err());
    }
    for n in 0..original.len() {
        fs::write(&file, &original[..n]).unwrap();
        assert!(LocalSearchIndex::load(&file).is_err());
    }
    let mut index = original.to_vec();
    index[32..36].copy_from_slice(&1u32.to_le_bytes());
    fs::write(&file, &index).unwrap();
    assert!(LocalSearchIndex::load(&file).is_err());
    let mut snap = include_bytes!("fixtures/snapshot.dat").to_vec();
    snap.truncate(snap.len() - 4);
    snap[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    snap.extend_from_slice(&crc32_ieee(&snap).to_le_bytes());
    assert!(decode_snapshot(&snap).is_err());
    fs::remove_dir_all(root).unwrap();
}
