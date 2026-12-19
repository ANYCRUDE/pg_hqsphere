use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hq_artifact::{
    audit_cache_in, fast_cache_file_in, manifest_path_in, prune_cache_in, CacheIndexKind,
    CachedIndexEntry, StorageManifest,
};

fn make_temp_cache(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hq_manifest_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp cache dir");
    dir
}

#[test]
fn test_manifest_roundtrip_audit_and_prune() {
    let cache = make_temp_cache("roundtrip");
    let src_dir = cache.join("my_docs");
    fs::create_dir_all(&src_dir).expect("create src dir");

    let fast_file = fast_cache_file_in(&cache, &src_dir);
    let legacy_hqs2 = cache.join("idx_deadbeef00000001.hqs");

    fs::write(&fast_file, b"HQS3\x00\x00\x00\x00\x00\x00\x00\x00").expect("write hqs3");
    fs::write(&legacy_hqs2, b"HQS2legacy_payload_bytes").expect("write hqs2");

    let mut m = StorageManifest::empty(&cache);
    m.upsert_index(CachedIndexEntry {
        kind: CacheIndexKind::Fast,
        format: "HQS3".to_string(),
        source_path: src_dir.display().to_string(),
        cache_file: fast_file.display().to_string(),
        doc_count: 10,
        chunk_count: 120,
        size_bytes: 12,
        updated_unix: 1000,
    });
    m.save_to(&cache).expect("save manifest.json");
    assert!(manifest_path_in(&cache).is_file());

    let loaded = StorageManifest::load_from(&cache);
    assert_eq!(loaded.indexes.len(), 1);
    assert_eq!(
        loaded
            .active_entry(CacheIndexKind::Fast)
            .map(|e| e.format.as_str()),
        Some("HQS3")
    );

    let audit = audit_cache_in(&cache);
    assert_eq!(audit.tracked_indexes.len(), 1);
    assert_eq!(audit.orphans.len(), 1);
    assert!(audit.orphans[0].reason.contains("HQS2"));

    // Prune orphans only: legacy HQS2 removed, tracked HQS3 preserved
    let pruned = prune_cache_in(&cache, false).expect("prune orphans");
    assert_eq!(pruned.files_removed, 1);
    assert!(!legacy_hqs2.exists());
    assert!(fast_file.is_file());

    // Prune all tracked indexes too
    let pruned_all = prune_cache_in(&cache, true).expect("prune all");
    assert_eq!(pruned_all.files_removed, 1);
    assert!(!fast_file.exists());
    assert!(StorageManifest::load_from(&cache).indexes.is_empty());

    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn test_manifest_migrates_legacy_last_json() {
    let cache = make_temp_cache("migrate");
    let hqs_file = cache.join("idx_1111222233334444.hqs");
    fs::write(&hqs_file, b"HQS3\x00\x00\x00\x00\x00\x00\x00\x00").expect("write hqs3");
    let legacy_json = format!(
        r#"{{"source_path":"/tmp/sample","cache_path":"{}"}}"#,
        hqs_file.display()
    );
    fs::write(cache.join("last.json"), legacy_json).expect("write last.json");

    let loaded = StorageManifest::load_from(&cache);
    assert_eq!(loaded.indexes.len(), 1);
    assert_eq!(loaded.indexes[0].kind, CacheIndexKind::Fast);
    assert_eq!(loaded.indexes[0].source_path, "/tmp/sample");

    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn saving_a_manifest_does_not_reuse_an_existing_temp_file() {
    let root = make_temp_cache("atomic");
    let tmp = root.join("manifest.json.tmp");
    fs::write(&tmp, b"user data").unwrap();
    let manifest = StorageManifest::empty(&root);
    manifest.save_to(&root).unwrap();
    assert_eq!(fs::read(&tmp).unwrap(), b"user data");
    assert!(manifest_path_in(&root).is_file());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn prune_all_forgets_external_references_without_removing_the_files() {
    let root = make_temp_cache("prune");
    let cache = root.join("cache");
    let external = root.join("external.hqs");
    fs::write(&external, include_bytes!("fixtures/index.dat")).unwrap();
    let mut manifest = StorageManifest::empty(&cache);
    manifest.upsert_index(CachedIndexEntry {
        kind: CacheIndexKind::Fast,
        format: "HQS3".into(),
        source_path: "sample".into(),
        cache_file: external.display().to_string(),
        doc_count: 1,
        chunk_count: 1,
        size_bytes: 40,
        updated_unix: 1000,
    });
    manifest.save_to(&cache).unwrap();
    let active = cache.join(".hqs-123-0.tmp");
    fs::write(&active, b"pending write").unwrap();
    assert_eq!(prune_cache_in(&cache, true).unwrap().files_removed, 0);
    assert_eq!(
        fs::read(&external).unwrap(),
        include_bytes!("fixtures/index.dat")
    );
    assert!(active.exists());
    assert!(StorageManifest::load_from(&cache).indexes.is_empty());
    fs::remove_dir_all(&root).unwrap();
}
