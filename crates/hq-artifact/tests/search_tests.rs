use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use hq_artifact::{chunk_text, LocalSearchIndex};
use hq_core::{hamming_distance, simhash_64, MultiIndexHamming};

/// Acceptance test 1: SimHash stability.
///
/// Similar phrases (1-2 words changed or a typo) yield a much smaller Hamming distance
/// (`d_H < 12`) than unrelated phrases (`d_H ≈ 32`).
#[test]
fn test_simhash_stability() {
    let base = "Harmonic quaternion sphere engine for fast binary analysis and fuzzy hashing";
    let one_word_diff =
        "Harmonic quaternion sphere engine for rapid binary analysis and fuzzy hashing";
    let typo = "Harmonic quaternon sphere engine for fast binary analysis and fuzzy hashing";
    let unrelated = "Fresh sourdough bread recipe with olive oil rosemary sea salt and warm water";

    let h_base = simhash_64(base);
    let h_word = simhash_64(one_word_diff);
    let h_typo = simhash_64(typo);
    let h_unrelated = simhash_64(unrelated);

    let d_word = hamming_distance(h_base, h_word);
    let d_typo = hamming_distance(h_base, h_typo);
    let d_unrelated = hamming_distance(h_base, h_unrelated);

    assert!(
        d_word < 12,
        "expected 1-word diff distance < 12, got {d_word}"
    );
    assert!(d_typo < 12, "expected typo distance < 12, got {d_typo}");
    assert!(
        (20..=44).contains(&d_unrelated),
        "expected unrelated phrases distance near 32, got {d_unrelated}"
    );
    assert!(d_word < d_unrelated && d_typo < d_unrelated);

    // Cyrillic UTF-8 stability check
    let ru_base = "Локальная поисковая система на базе сферического индекса в Rust";
    let ru_similar = "Локальная поисковая система на основе сферического индекса на Rust";
    let ru_unrelated = "Рецепт домашнего борща со свеклой капустой картофелем и сметаной";

    let d_ru_sim = hamming_distance(simhash_64(ru_base), simhash_64(ru_similar));
    let d_ru_unrel = hamming_distance(simhash_64(ru_base), simhash_64(ru_unrelated));

    assert!(
        d_ru_sim < 12,
        "expected similar Russian phrases distance < 12, got {d_ru_sim}"
    );
    assert!(
        d_ru_unrel > 20,
        "expected unrelated Russian phrases distance > 20, got {d_ru_unrel}"
    );
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hq_sphere_{}_{}_{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Acceptance test 2: End-to-End local search across 100 multi-topic files in a temp directory,
/// including disk save/load round-trip — target file must land in Top-3.
#[test]
fn test_e2e_100_files_directory_search() {
    let root = make_temp_dir("search_e2e");
    let docs_dir = root.join("corpus");
    fs::create_dir_all(&docs_dir).expect("create corpus dir");

    let domains = [
        (
            "astronomy",
            "telescope galaxy supernova nebula asteroid constellation orbital redshift",
        ),
        (
            "botany",
            "photosynthesis chlorophyll botanical greenhouse fern orchid root pollen",
        ),
        (
            "culinary",
            "sourdough fermentation espresso pastry saffron risotto broth skillet",
        ),
        (
            "geology",
            "tectonic volcano basalt granite sediment earthquake magma mineral",
        ),
        (
            "marine",
            "coral reef dolphin whale abyssal plankton tide submarine",
        ),
        (
            "music",
            "symphony cello violin counterpoint harmonic cadence soprano oboe",
        ),
        (
            "aviation",
            "airfoil turbine cockpit fuselage altimeter runway autopilot radar",
        ),
        (
            "architecture",
            "cathedral concrete cantilever dome atrium blueprint facade column",
        ),
        (
            "finance",
            "portfolio dividend bond treasury ledger inflation equity yield",
        ),
        (
            "medicine",
            "cardiology vaccine synapse enzyme antibody diagnosis therapy tissue",
        ),
    ];

    let modifiers = [
        "handbook overview fundamentals guide reference manual study",
        "laboratory experiment measurement calibration protocol report",
        "historical archive chronicle expedition discovery timeline",
        "modern innovation engineering automation optimization design",
        "regional fieldwork survey statistics catalog inventory",
        "advanced seminar symposium lecture monograph treatise",
        "practical workshop checklist troubleshooting maintenance",
        "comparative benchmark evaluation simulation modeling",
        "regulatory compliance safety inspection certification",
        "interactive tutorial curriculum syllabus glossary",
    ];

    // Create 100 distinct topical files (file_00..file_99), with a unique standout target at #42
    for i in 0..100usize {
        let (domain_name, domain_words) = domains[i % domains.len()];
        let mod_words = modifiers[i / domains.len()];

        let content = if i == 42 {
            "Quantum cryptography lattice postquantum key exchange protocol in Rust using harmonic quaternion sphere SIMD acceleration and POPCNT projection for zero false negative LSH search".to_string()
        } else {
            format!(
                "Document #{i:02} topic {domain_name}: {domain_words}. Section notes: {mod_words}. Unique marker batch_{i:02}_tag_{domain_name}."
            )
        };

        let file_path = docs_dir.join(format!("doc_{i:02}_{domain_name}.txt"));
        fs::write(&file_path, content).expect("write corpus file");
    }

    // Also drop a binary garbage file to ensure crawler filters it out cleanly
    fs::write(
        docs_dir.join("binary_blob.bin"),
        [0x00, 0xFF, 0x13, 0x37, 0x00],
    )
    .expect("write bin");
    fs::write(docs_dir.join("corrupt.txt"), [0xFF, 0xFE, 0x00, 0x80, 0xC3]).expect("write corrupt");

    let mut index = LocalSearchIndex::new();
    let stats = index
        .index_directory(&docs_dir)
        .expect("index_directory should succeed");

    assert_eq!(stats.files_indexed, 100, "expected 100 text files indexed");
    assert_eq!(stats.files_skipped, 2, "expected 2 binary files skipped");
    assert_eq!(index.doc_count(), 100);

    // Save to disk and reload to verify full serialization round-trip
    let index_path = root.join("index.hqs");
    index.save(&index_path).expect("save index");
    let loaded = LocalSearchIndex::load(&index_path).expect("load index");
    assert_eq!(loaded.doc_count(), index.doc_count());
    assert_eq!(loaded.chunk_count(), index.chunk_count());

    // Query for target file #42 with keywords and a slight paraphrase
    let query = "Quantum cryptography lattice postquantum key exchange protocol in Rust using harmonic quaternion sphere SIMD POPCNT";
    let (results, q_stats) = loaded.search(query, 16, 3);

    assert!(
        !results.is_empty(),
        "expected matches for target query (checked {} candidates)",
        q_stats.candidates_checked
    );
    assert!(
        results.iter().any(|r| r.path.contains("doc_42_")),
        "expected target doc_42 in Top-3 results, got: {results:#?}"
    );
    assert!(
        results[0].path.contains("doc_42_"),
        "expected doc_42 at rank #1, got: {results:#?}"
    );

    // Cleanup temp directory
    let _ = fs::remove_dir_all(&root);
}

/// Verifies UTF-8 safe overlapping chunking on multi-byte Cyrillic text.
#[test]
fn test_chunk_text_utf8_cyrillic() {
    let sentence = "Сферический индекс HQ-Sphere выполняет мгновенный поиск похожих документов. ";
    let long_text = sentence.repeat(25);
    let chunks = chunk_text(&long_text, 200, 50);

    assert!(chunks.len() >= 5, "expected multiple overlapping chunks");
    for (offset, chunk) in &chunks {
        assert!((*offset as usize) < long_text.len());
        assert!(!chunk.is_empty());
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn flip_k_bits(base: u64, k: u32, rng: &mut SplitMix64) -> u64 {
    let mut mask = 0u64;
    while mask.count_ones() < k {
        let bit = (rng.next_u64() % 64) as u32;
        mask |= 1u64 << bit;
    }
    base ^ mask
}

/// MIH acceptance test: on 50,000 random `u64` + 20 synthetic neighbors,
/// `MultiIndexHamming` matches brute-force 100% for `max_k = 4, 8, 12, 15` (0% False Negatives),
/// and falls back cleanly at `max_k = 16`.
#[test]
fn test_mih_zero_false_negatives_50k() {
    const N_RANDOM: usize = 50_000;
    let mut rng = SplitMix64::new(0x0050_0000_AAAA_BBBB);
    let query = rng.next_u64();

    let mut dataset: Vec<(u64, usize)> = Vec::with_capacity(N_RANDOM + 20);
    for id in 0..N_RANDOM {
        dataset.push((rng.next_u64(), id));
    }

    // Plant 20 synthetic neighbors distributed across k = 1..=16 (including boundary values 4, 8, 12, 15, 16)
    let planted_ks = [
        1u32, 2, 3, 4, 4, 5, 7, 8, 8, 9, 10, 11, 12, 12, 13, 14, 15, 15, 16, 16,
    ];
    for (i, &k) in planted_ks.iter().enumerate() {
        let neighbor = flip_k_bits(query, k, &mut rng);
        dataset.push((neighbor, N_RANDOM + i));
    }

    let mut mih = MultiIndexHamming::<usize>::new();
    mih.insert_batch(dataset.iter().copied());
    assert_eq!(mih.len(), N_RANDOM + 20);

    for max_k in [4u32, 8, 12, 15, 16] {
        let (mih_raw, stats) = mih.query_with_stats(query, max_k);
        assert_eq!(stats.used_fallback, max_k >= 16);

        let mut mih_results: Vec<(usize, u32)> =
            mih_raw.into_iter().map(|(&id, d)| (id, d)).collect();
        mih_results.sort_unstable();

        let mut brute_results: Vec<(usize, u32)> = dataset
            .iter()
            .filter_map(|&(key, id)| {
                let d = (key ^ query).count_ones();
                (d <= max_k).then_some((id, d))
            })
            .collect();
        brute_results.sort_unstable();

        assert!(
            !brute_results.is_empty(),
            "expected synthetic neighbors at max_k = {max_k}"
        );
        assert_eq!(
            mih_results, brute_results,
            "MIH mismatch against brute-force at max_k = {max_k}"
        );

        if max_k <= 15 {
            assert!(
                stats.pruned_ratio() > 0.90,
                "expected >90% pruning at max_k = {max_k} on 50k items, got {:.2}%",
                stats.pruned_ratio() * 100.0
            );
        }
    }
}

/// Verifies clear migration errors when loading legacy v1 (`HQSIDX01`) or v2 (`HQS2`) `.hqs` files,
/// and verifies compact v3 (`HQS3`) disk footprint + extension filtering (`search_filtered`).
#[test]
fn test_legacy_index_errors_and_hqs3_compact_format() {
    let root = make_temp_dir("legacy_and_v3");

    let legacy_v1 = root.join("old_v1.hqs");
    fs::write(&legacy_v1, b"HQSIDX01\x00\x00\x00\x00").expect("write fake v1");
    let err1 = LocalSearchIndex::load(&legacy_v1)
        .expect_err("v1 index should fail to load")
        .to_string();
    assert!(
        err1.contains("HQSIDX01") && err1.contains("HQS3"),
        "expected helpful migration error mentioning HQSIDX01 and HQS3, got: {err1}"
    );

    let legacy_v2 = root.join("old_v2.hqs");
    fs::write(&legacy_v2, b"HQS2\x00\x00\x00\x00").expect("write fake v2");
    let err2 = LocalSearchIndex::load(&legacy_v2)
        .expect_err("v2 index should fail to load")
        .to_string();
    assert!(
        err2.contains("HQS2") && err2.contains("HQS3"),
        "expected helpful migration error mentioning HQS2 and HQS3, got: {err2}"
    );

    // Verify compact HQS3 size (16 bytes/chunk, no embedded snippets) + search_filtered + lazy disk snippet
    let docs_dir = root.join("docs");
    fs::create_dir_all(&docs_dir).expect("create docs");
    let shared = "Harmonic quaternion sphere projection with POPCNT and flat CSR multi index hashing for fast local search";
    fs::write(docs_dir.join("notes.md"), shared).expect("write md");
    fs::write(docs_dir.join("code.rs"), shared).expect("write rs");

    let mut idx = LocalSearchIndex::new();
    idx.index_directory(&docs_dir).expect("index docs");
    let v3_path = root.join("compact.hqs");
    idx.save(&v3_path).expect("save v3");

    let bytes = fs::metadata(&v3_path).expect("metadata").len();
    // 4 (magic) + 4 (doc_count) + 2*(4 + path_len) + 4 (entry_count) + 2*16 = ~200 bytes (no snippet text!)
    assert!(
        bytes < 400,
        "expected compact HQS3 archive < 400 bytes, got {bytes}"
    );

    let loaded = LocalSearchIndex::load(&v3_path).expect("reload v3");
    let (md_only, _) = loaded.search_filtered(shared, 15, 5, Some("md"));
    assert_eq!(md_only.len(), 1);
    assert!(md_only[0].path.ends_with("notes.md"));
    assert!(
        md_only[0].snippet.contains("Harmonic quaternion sphere"),
        "expected lazy snippet loaded from disk, got: {:?}",
        md_only[0].snippet
    );

    let (rs_only, _) = loaded.search_filtered(shared, 15, 5, Some(".RS"));
    assert_eq!(rs_only.len(), 1);
    assert!(rs_only[0].path.ends_with("code.rs"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_docx_extraction_and_directory_indexing() {
    use hq_artifact::extract::extract_docx_bytes;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        zip.start_file("word/document.xml", opts)
            .expect("start document.xml");
        let full_xml = concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
            r#"<w:p><w:r><w:t>Договор аренды помещения &amp; соглашение 2026</w:t></w:r></w:p>"#,
            r#"<w:p><w:r><w:t>Harmonic Quaternion Sphere document search</w:t></w:r></w:p>"#,
            r#"</w:body></w:document>"#
        );
        zip.write_all(full_xml.as_bytes()).expect("write xml");
        zip.finish().expect("finish zip");
    }
    let docx_bytes = cursor.into_inner();

    let extracted = extract_docx_bytes(&docx_bytes).expect("extract docx text");
    assert!(extracted.contains("Договор аренды помещения & соглашение 2026"));
    assert!(extracted.contains("Harmonic Quaternion Sphere"));

    let root = make_temp_dir("docx_index");
    fs::write(root.join("contract.docx"), &docx_bytes).expect("write docx");

    let mut idx = LocalSearchIndex::new();
    let stats = idx.index_directory(&root).expect("index docx dir");
    assert_eq!(stats.files_indexed, 1);
    assert_eq!(stats.ext_counts.get("docx"), Some(&1));

    let (hits, _) = idx.search_filtered(
        "Договор аренды помещения соглашение 2026 Harmonic Quaternion Sphere",
        15,
        5,
        Some("docx"),
    );
    assert!(!hits.is_empty());
    assert!(hits[0].path.ends_with("contract.docx"));

    let _ = fs::remove_dir_all(&root);
}
