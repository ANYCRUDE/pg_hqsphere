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

#[test]
fn test_chunk_text_covers_all_non_whitespace_without_drops() {
    // Known regression case from review: `secret` was previously dropped at overlap = 0.
    let known = "0123456789012345678901234 secretmoreletters";
    let chunks = chunk_text(known, 32, 0);
    assert!(
        chunks.iter().any(|(_, c)| c.contains("secret")),
        "expected 'secret' to be covered in chunks, got: {chunks:?}"
    );

    let cases: &[(&str, usize, usize)] = &[
        (known, 32, 0),
        ("   leading whitespace short text", 32, 0),
        (&"a".repeat(200), 32, 0),
        (&"a".repeat(200), 32, 16),
        (&"word ".repeat(300), 512, 128),
        (&"word ".repeat(300), 32, 0),
        (
            "Кириллица и 中文字符 и 🚀🔥✨ эмодзи вперемешку с длиннымсловомбезпробеловдляпроверкиграниц и пробелами",
            32,
            0,
        ),
        (
            "Кириллица и 中文字符 и 🚀🔥✨ эмодзи вперемешку с длиннымсловомбезпробеловдляпроверкиграниц и пробелами",
            48,
            12,
        ),
        ("01234567890123456789012345678901 23456789012345678901234567890123", 32, 0),
    ];

    for &(text, size, overlap) in cases {
        let out = chunk_text(text, size, overlap);
        assert!(!out.is_empty(), "expected non-empty chunks for {text:?}");
        let mut covered = vec![false; text.len()];
        for &(offset, slice) in &out {
            let start = offset as usize;
            let end = start + slice.len();
            assert_eq!(
                &text[start..end],
                slice,
                "chunk offset mismatch for size={size} overlap={overlap}"
            );
            for b in &mut covered[start..end] {
                *b = true;
            }
        }
        for (idx, ch) in text.char_indices() {
            if !ch.is_whitespace() {
                assert!(
                    covered[idx],
                    "dropped char {ch:?} at byte {idx} for size={size} overlap={overlap}: chunks={out:?}"
                );
            }
        }
    }
}

#[test]
fn test_search_edge_cases_top_zero_empty_query_dups_and_relative_paths() {
    let root = make_temp_dir("search_edges");
    let docs = root.join("docs");
    let moved_dir = root.join("moved");
    fs::create_dir_all(&docs).unwrap();
    fs::create_dir_all(&moved_dir).unwrap();

    let text = "Deterministic harmonic quaternion search edge case document";
    let file_path = docs.join("doc.txt");
    fs::write(&file_path, text).unwrap();

    let mut idx = LocalSearchIndex::new();
    idx.index_directory(&docs).unwrap();
    // Indexing twice must not produce duplicate hits for the same path.
    idx.index_directory(&docs).unwrap();

    let index_path = moved_dir.join("moved.hqs");
    idx.save(&index_path).unwrap();
    let loaded = LocalSearchIndex::load(&index_path).unwrap();

    // Stored path is canonical absolute, so moving the index still resolves the real snippet.
    let (hits, _) = loaded.search(text, 0, 10);
    assert_eq!(hits.len(), 1);
    assert!(PathBuf::from(&hits[0].path).is_absolute());
    assert!(hits[0].snippet.contains("Deterministic harmonic"));

    // `--top 0` and empty/whitespace queries must return zero hits.
    assert!(loaded.search(text, 15, 0).0.is_empty());
    assert!(loaded.search("", 15, 10).0.is_empty());
    assert!(loaded.search("   \t\n ", 15, 10).0.is_empty());

    // Deleted source file degrades gracefully (hit remains, snippet empty).
    fs::remove_file(&file_path).unwrap();
    let (after_del, _) = loaded.search(text, 0, 10);
    assert_eq!(after_del.len(), 1);
    assert!(after_del[0].snippet.is_empty());

    // Legacy relative path stored in HQS3 must never read from CWD.
    let mut rel_idx = LocalSearchIndex::new();
    rel_idx.index_text("docs/a.txt", text);
    rel_idx.rebuild_mih();
    let rel_path = root.join("rel.hqs");
    rel_idx.save(&rel_path).unwrap();
    let reloaded_rel = LocalSearchIndex::load(&rel_path).unwrap();
    let (rel_hits, _) = reloaded_rel.search(text, 0, 5);
    assert_eq!(rel_hits.len(), 1);
    assert!(
        rel_hits[0].snippet.is_empty(),
        "relative path in loaded HQS3 must not read from disk, got {:?}",
        rel_hits[0].snippet
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mismatched_or_redirected_sources_have_no_preview() {
    let root = make_temp_dir("stale");
    let doc = root.join("source.txt");
    let text = "Привет, search. ".repeat(70);
    fs::write(&doc, &text).unwrap();
    let mut index = LocalSearchIndex::new();
    index.index_directory(&root).unwrap();
    let doc_ref = index.mih().entries().last().unwrap().1;
    assert!(doc_ref.chunk_offset > 0);
    assert!(!index.snippet_for(doc_ref).is_empty());
    fs::write(&doc, "private ".repeat(384)).unwrap();
    assert!(index.snippet_for(doc_ref).is_empty());
    #[cfg(unix)]
    {
        fs::remove_file(&doc).unwrap();
        fs::write(root.join("other.txt"), &text).unwrap();
        std::os::unix::fs::symlink(root.join("other.txt"), &doc).unwrap();
        assert!(index.snippet_for(doc_ref).is_empty());
        assert!(index.text_for_doc(doc_ref.doc_id).is_none());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn hqs3_batch_boundaries_preserve_entry_order_on_small_stacks() {
    let dir = make_temp_dir("batch");
    let path = dir.join("records.hqs");
    let label = dir.join("test.txt");
    let text = "alpha beta";
    fs::write(&label, text).unwrap();
    let label = label.to_str().unwrap().as_bytes();
    for (count, unsorted) in [(4095u32, false), (4096, false), (4097, false), (4097, true)] {
        let mut bytes = b"HQS3".to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend((label.len() as u32).to_le_bytes());
        bytes.extend(label);
        bytes.extend(count.to_le_bytes());
        for i in 0..count {
            let offset = if i == 0 || i == 1 || (unsorted && i == count - 1) {
                0
            } else {
                i
            };
            let hash = if i == 0 {
                simhash_64(text)
            } else {
                u64::from(i)
            };
            bytes.extend(hash.to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(offset.to_le_bytes());
        }
        fs::write(&path, &bytes).unwrap();
        let input = path.clone();
        let idx = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || LocalSearchIndex::load(&input).unwrap())
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(idx.chunk_count(), count as usize);
        assert_eq!(
            idx.snippet_for(hq_artifact::DocRef {
                doc_id: 0,
                chunk_offset: 0
            }),
            text
        );
        assert_eq!(
            idx.snippet_for(hq_artifact::DocRef {
                doc_id: 0,
                chunk_offset: 1
            }),
            ""
        );
        idx.save(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        bytes.pop();
        fs::write(&path, &bytes).unwrap();
        assert!(LocalSearchIndex::load(&path).is_err());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mih_owned_entries_keep_allocation_and_support_inserts() {
    let entries: Vec<_> = (0..4097u64).map(|i| (i, i)).collect();
    let allocation = entries.as_ptr();
    let mut idx = MultiIndexHamming::try_from_entries(entries).unwrap();
    assert_eq!(idx.entries().as_ptr(), allocation);
    idx.insert_batch([(0, 10000)]);
    assert_eq!(idx.query_hamming(0, 0).len(), 2);
    assert!(MultiIndexHamming::<u64>::try_from_entries(Vec::new())
        .unwrap()
        .is_empty());
}

#[test]
fn disk_previews_replay_chunk_boundaries_with_custom_sizes() {
    let dir = make_temp_dir("preview_bounds");
    let file = dir.join("unicode.txt");
    let text = format!(
        "{}\u{2003}{}",
        "я😀 ".repeat(731),
        "東京 café alpha β ".repeat(205)
    );
    fs::write(&file, &text).unwrap();
    for (size, overlap) in [(32, 0), (63, 12), (512, 128), (usize::MAX, 0)] {
        let mut idx = LocalSearchIndex::with_config(size, overlap);
        idx.index_text(file.to_string_lossy(), &text);
        let chunks = chunk_text(&text, size, overlap);
        for (offset, chunk) in chunks.iter().step_by(7) {
            let doc = hq_artifact::DocRef {
                doc_id: 0,
                chunk_offset: *offset,
            };
            assert_eq!(
                idx.snippet_for(doc),
                hq_artifact::search::format_snippet(chunk)
            );
        }
    }
    let mut idx = LocalSearchIndex::with_config(32, 0);
    let suffix = "b".repeat(20);
    let prefix = "a".repeat(28);
    let original = format!("{prefix} {suffix}");
    fs::write(&file, &original).unwrap();
    idx.index_text(file.to_string_lossy(), &original);
    let doc = hq_artifact::DocRef {
        doc_id: 0,
        chunk_offset: 29,
    };
    assert_eq!(idx.snippet_for(doc), suffix);
    fs::write(&file, format!("{prefix}x{suffix}")).unwrap();
    assert!(idx.snippet_for(doc).is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn prefix_preview_and_full_index_have_different_read_boundaries() {
    use hq_artifact::extract::extract_text_from_file;
    let dir = make_temp_dir("preview_prefix");
    let file = dir.join("sample.txt");
    let original = "a".repeat(512) + &"b".repeat(5000);
    fs::write(&file, &original).unwrap();
    let mut idx = LocalSearchIndex::new();
    idx.index_text(file.to_string_lossy(), &original);
    let q = "a".repeat(512);
    let expected = hq_artifact::search::format_snippet(&q);
    for byte in [0, 0xff] {
        let mut data = original.as_bytes().to_vec();
        *data.last_mut().unwrap() = byte;
        fs::write(&file, data).unwrap();
        let (hits, _) = idx.search(&q, 0, 1);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].chunk_offset, 0);
        assert_eq!(hits[0].snippet, expected);
        assert!(extract_text_from_file(&file, &hq_core::HQStreamAnalyzer::default()).is_none());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn streaming_chunks_preserve_hqs3_offsets_and_unicode_boundaries() {
    // Independent character-index oracle for the original HQS3 window rules.
    fn reference(s: &str, width: usize, overlap: usize) -> Vec<(u32, &str)> {
        let w = width.max(32);
        let skip = overlap.min(w / 2);
        let chars: Vec<_> = s.char_indices().collect();
        let mut result = Vec::new();
        let mut start = 0;
        while start < chars.len() {
            let mut end = start.saturating_add(w).min(chars.len());
            if end < chars.len() {
                if let Some(cut) = (start + w * 3 / 4 + 1..=end)
                    .rev()
                    .find(|&i| chars[i].1.is_whitespace())
                {
                    end = cut;
                }
            }
            let (a, b) = (chars[start].0, chars.get(end).map_or(s.len(), |x| x.0));
            let fragment = s[a..b].trim();
            if !fragment.is_empty() {
                result.push(((b - s[a..b].trim_start().len()) as u32, fragment));
            }
            if end == chars.len() {
                break;
            }
            start = end - skip;
        }
        result
    }
    let mut seed = 123_u32;
    let alphabet = [
        'a', 'я', '界', '🦀', 'é', '\n', '\t', '\u{2003}', ' ', '\u{301}',
    ];
    let varied: String = (0..4100)
        .map(|_| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            alphabet[(seed as usize >> 8) % alphabet.len()]
        })
        .collect();
    for text in [
        varied,
        "Ж".repeat(2113),
        "🌎 ".repeat(1025),
        " ".repeat(600) + "文",
        "a".repeat(97) + " " + &"x".repeat(400),
    ] {
        for width in [0, 32, 33, 34, 35, 64, 129, 512, usize::MAX] {
            for overlap in [0, 1, 16, 32, 128, usize::MAX] {
                assert_eq!(
                    chunk_text(&text, width, overlap),
                    reference(&text, width, overlap)
                );
            }
        }
    }
}
