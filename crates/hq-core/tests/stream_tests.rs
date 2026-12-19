use std::io::Cursor;

use hq_core::{HQEngine, HQStreamAnalyzer, SegmentType, DEFAULT_WINDOW_SIZE};

/// Deterministic SplitMix64 PRNG for reproducible high-entropy test buffers.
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

fn make_ascii_block(len: usize) -> Vec<u8> {
    let pattern = b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG! HQ-SPHERE STREAM!! ";
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let take = (len - out.len()).min(pattern.len());
        out.extend_from_slice(&pattern[..take]);
    }
    out
}

/// Acceptance test 1: 256 bytes of ASCII embedded inside 1 MB of random noise at offset 524_288
/// must be reliably detected as `AsciiText`, and trigger the `> 80% noise` anomaly flag.
#[test]
fn test_detect_embedded_ascii_in_1mb_noise() {
    const TOTAL_LEN: usize = 1024 * 1024;
    const OFFSET: usize = 524_288;
    const PAYLOAD_LEN: usize = 256;

    let mut rng = SplitMix64::new(0xA1B2_C3D4_E5F6_0718);
    let mut buf = vec![0u8; TOTAL_LEN];
    rng.fill_bytes(&mut buf);

    let ascii_payload = make_ascii_block(PAYLOAD_LEN);
    buf[OFFSET..OFFSET + PAYLOAD_LEN].copy_from_slice(&ascii_payload);

    let analyzer = HQStreamAnalyzer::new(DEFAULT_WINDOW_SIZE);
    let report = analyzer
        .scan_reader(Cursor::new(&buf))
        .expect("scan_reader should succeed");

    assert_eq!(report.total_bytes, TOTAL_LEN as u64);
    assert!(
        report.noise_ratio() > 0.80,
        "expected >80% noise ratio, got {:.2}%",
        report.noise_ratio() * 100.0
    );
    assert!(
        report.has_anomaly(),
        "expected anomaly flag when ASCII is embedded inside >80% noise"
    );

    let ascii_segments: Vec<_> = report
        .segments
        .iter()
        .filter(|s| s.kind == SegmentType::AsciiText)
        .collect();

    assert!(
        !ascii_segments.is_empty(),
        "expected at least one AsciiText segment at offset {}",
        OFFSET
    );
    assert!(
        ascii_segments
            .iter()
            .any(|s| s.start_byte <= OFFSET as u64 && s.end_byte >= (OFFSET + PAYLOAD_LEN) as u64),
        "expected an AsciiText segment covering {}..{}, got {:?}",
        OFFSET,
        OFFSET + PAYLOAD_LEN,
        ascii_segments
    );
}

/// Acceptance test 2: Concatenation `[4KB zeros] + [4KB ASCII] + [4KB noise]`
/// produces exactly 3 expected merged segments.
#[test]
fn test_merge_three_distinct_segments() {
    const CHUNK_LEN: usize = 4096;

    let mut buf = Vec::with_capacity(CHUNK_LEN * 3);
    buf.extend(std::iter::repeat_n(0u8, CHUNK_LEN));
    buf.extend_from_slice(&make_ascii_block(CHUNK_LEN));

    let mut noise = vec![0u8; CHUNK_LEN];
    let mut rng = SplitMix64::new(0x0000_0000_0000_002A);
    rng.fill_bytes(&mut noise);
    buf.extend_from_slice(&noise);

    let analyzer = HQStreamAnalyzer::new(DEFAULT_WINDOW_SIZE);
    let report = analyzer
        .scan_reader(Cursor::new(&buf))
        .expect("scan_reader should succeed");

    assert_eq!(report.total_bytes, (CHUNK_LEN * 3) as u64);
    assert_eq!(
        report.segments.len(),
        3,
        "expected exactly 3 merged segments, got: {:#?}",
        report.segments
    );

    assert_eq!(report.segments[0].kind, SegmentType::ZeroPadding);
    assert_eq!(report.segments[0].start_byte, 0);
    assert_eq!(report.segments[0].end_byte, CHUNK_LEN as u64);

    assert_eq!(report.segments[1].kind, SegmentType::AsciiText);
    assert_eq!(report.segments[1].start_byte, CHUNK_LEN as u64);
    assert_eq!(report.segments[1].end_byte, (CHUNK_LEN * 2) as u64);

    assert_eq!(report.segments[2].kind, SegmentType::EncryptedOrCompressed);
    assert_eq!(report.segments[2].start_byte, (CHUNK_LEN * 2) as u64);
    assert_eq!(report.segments[2].end_byte, (CHUNK_LEN * 3) as u64);
}

/// Verifies that `HQEngine::process_reader` produces bit-identical fingerprints to `process_bytes`.
#[test]
fn test_process_reader_matches_process_bytes() {
    let data = make_ascii_block(131_077); // > 64KB buffer and non-multiple of 8
    let fp_mem = HQEngine::process_bytes(&data);
    let (fp_stream, len) = HQEngine::process_reader(Cursor::new(&data)).expect("read should work");

    assert_eq!(len, data.len() as u64);
    assert_eq!(fp_mem, fp_stream);
}

/// Verifies short streams (< 1 window) and empty streams do not panic.
#[test]
fn test_short_and_empty_streams() {
    let analyzer = HQStreamAnalyzer::default();

    let empty = analyzer.scan_bytes(&[]);
    assert_eq!(empty.total_bytes, 0);
    assert!(empty.segments.is_empty());
    assert!(!empty.has_anomaly());

    let short = analyzer.scan_bytes(&[0u8; 40]);
    assert_eq!(short.total_bytes, 40);
    assert_eq!(short.segments.len(), 1);
    assert_eq!(short.segments[0].kind, SegmentType::ZeroPadding);
    assert_eq!(short.segments[0].start_byte, 0);
    assert_eq!(short.segments[0].end_byte, 40);
}

/// Regression test 1 (`exp/utf8-dipole-gate`): 8 KB of Russian UTF-8 text with Markdown
/// must NOT be misclassified as `EncryptedOrCompressed` (`noise_ratio < 5%`).
#[test]
fn test_utf8_cyrillic_not_classified_as_noise() {
    let paragraph = "\
## Сферический анализ потоков HQ-Sphere\n\
\n\
Движок HQ-Sphere проецирует 64-битные блоки бинарного потока в 4-мерную гиперсферу \
с использованием аппаратной инструкции `POPCNT`. Кириллические тексты в кодировке UTF-8 \
сохраняют устойчивый отрицательный сдвиг по оси плотности единиц `w` и дипольную энергию `E1`, \
на порядок превышающую уровень случайного шума и сжатых архивов.\n\n";

    let mut buf = Vec::with_capacity(8192 + paragraph.len());
    while buf.len() < 8192 {
        buf.extend_from_slice(paragraph.as_bytes());
    }
    buf.truncate(8192);

    let analyzer = HQStreamAnalyzer::default();
    let report = analyzer
        .scan_reader(Cursor::new(&buf))
        .expect("scan_reader should succeed");

    assert!(
        report.noise_ratio() < 0.05,
        "expected < 5% EncryptedOrCompressed for Russian UTF-8 text, got {:.2}% (segments: {:#?})",
        report.noise_ratio() * 100.0,
        report.segments
    );
    assert!(
        report
            .segments
            .iter()
            .any(|s| s.kind == SegmentType::Utf8OrDenseText),
        "expected Utf8OrDenseText segments in Russian UTF-8 text, got: {:#?}",
        report.segments
    );
}

/// Regression test 2 (`exp/utf8-dipole-gate`): 8 KB of `Cargo.lock`-style dense lowercase ASCII
/// + SHA-256 hex checksums must have `< 10%` `EncryptedOrCompressed`.
#[test]
fn test_cargo_lock_style_not_classified_as_noise() {
    let mut text = String::with_capacity(9000);
    let mut i = 0u64;
    while text.len() < 8192 {
        use std::fmt::Write as _;
        let _ = write!(
            text,
            "[[package]]\n\
             name = \"hq-crate-{i:03}\"\n\
             version = \"1.{}.{}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"{i:016x}a3f19c8e7b4d2051f6e8a9c0123456789abcdef012345678\"\n\n",
            i % 10,
            i % 7
        );
        i += 1;
    }
    let bytes = &text.as_bytes()[..8192];

    let analyzer = HQStreamAnalyzer::default();
    let report = analyzer
        .scan_reader(Cursor::new(bytes))
        .expect("scan_reader should succeed");

    assert!(
        report.noise_ratio() < 0.10,
        "expected < 10% EncryptedOrCompressed for Cargo.lock-style text, got {:.2}% (segments: {:#?})",
        report.noise_ratio() * 100.0,
        report.segments
    );
    assert!(
        report
            .segments
            .iter()
            .any(|s| s.kind == SegmentType::Utf8OrDenseText),
        "expected Utf8OrDenseText segments in Cargo.lock-style text, got: {:#?}",
        report.segments
    );
}

/// Regression test 3: Multilingual UTF-8 (Cyrillic, CJK, Japanese, Korean, Arabic, Greek,
/// German, French, Polish, Czech, Spanish, Turkish, Vietnamese, Emoji) and UTF-16LE must
/// NOT be misclassified as `EncryptedOrCompressed` (`noise_ratio < 5%`).
#[test]
fn test_multilingual_utf8_and_utf16_not_classified_as_noise() {
    let cases: &[(&str, Vec<u8>)] = &[
        (
            "UTF-8 Russian",
            "Инженерный движок HQ-Sphere выполняет потоковый рентген энтропии в O(1) памяти. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Chinese (CJK)",
            "高性能二进制指纹与精确汉明距离索引引擎在数据库中实现零漏报检索与实时隐写检测。"
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Japanese",
            "高速なバイナリ指紋生成と正確なハミング距離インデックスによりゼロ誤検知を実現します。"
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Korean",
            "고속 바이너리 지문 생성과 정확한 해밍 거리 인덱스를 통해 데이터베이스 내부에서 즉시 검색합니다. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Arabic",
            "محرك عالي السرعة لفهرسة البصمات الثنائية والبحث الدقيق بمسافة هامينغ داخل قواعد البيانات بدون أخطاء. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Greek",
            "Υψηλής ταχύτητας μηχανή ανάλυσης δυαδικών δεδομένων και ακριβούς ευρετηρίασης Hamming. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 German/French",
            "Überprüfung strukturierter Binärdaten mit höchster Präzision, naïve résumé façade, für große Datenbanken. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Polish",
            "Szybkie indeksowanie binarnych odcisków palców w bazie danych PostgreSQL z zerową liczbą pominięć. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Czech",
            "Rychlé indexování binárních otisků a přesné vyhledávání Hammingovy vzdálenosti v databázi PostgreSQL. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Spanish",
            "Programación rápida de índices exactos en español con ñ, á, é, í, ó, ú y búsqueda sin pérdidas. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Turkish",
            "PostgreSQL içinde sıfır yanlış negatif ile yüksek hızlı ikili parmak izi ve kesin Hamming mesafesi araması. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-8 Vietnamese",
            "Chỉ mục khoảng cách Hamming chính xác không bỏ sót kết quả và phân tích tệp nhị phân tốc độ cao. "
                .repeat(120)
                .into_bytes(),
        ),
        (
            "UTF-16LE Cyrillic",
            "Инженерный движок HQ-Sphere выполняет потоковый рентген энтропии в O(1) памяти. "
                .repeat(120)
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
        ),
    ];

    let analyzer = HQStreamAnalyzer::default();
    for (label, bytes) in cases {
        let report = analyzer.scan_bytes(bytes);
        assert!(
            report.noise_ratio() < 0.05,
            "expected < 5% noise for {label}, got {:.2}% (segments: {:#?})",
            report.noise_ratio() * 100.0,
            report.segments
        );
    }
}

#[test]
fn all_scan_modes_match_across_window_and_read_boundaries() {
    use std::io::{self, Read};
    struct Short<'a> {
        bytes: &'a [u8],
        max_read: usize,
        interrupt: bool,
    }
    impl Read for Short<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(self.max_read);
            self.bytes.read(&mut buf[..n])
        }
    }

    let mut data = vec![0; 65543];
    SplitMix64::new(2345).fill_bytes(&mut data);
    data[6000..7000].fill(b'A');
    data[8192..8255].fill(0);
    let mut found = false;
    for win in [0, 3, 7, 32, 33, 128] {
        let analyzer = HQStreamAnalyzer::new(win);
        for len in [
            0, 1, 7, 8, 9, 23, 24, 25, 127, 128, 129, 255, 256, 257, 511, 513, 8500, 65543,
        ] {
            let bytes = &data[..len];
            let full = analyzer.scan_bytes(bytes);
            let anomalies = full.anomalies();
            found |= !anomalies.is_empty();
            let expected = analyzer.scan_summary_bytes(bytes);
            assert_eq!(expected.total_bytes, len as u64);
            assert_eq!(expected.window_size, analyzer.window_size());
            assert_eq!(expected.noise_ratio, full.noise_ratio());
            assert_eq!(expected.segment_count, full.segments.len());
            assert_eq!(
                expected.classified_bytes,
                full.segments.iter().map(|s| s.len()).sum::<u64>()
            );
            assert_eq!(expected.anomaly_count, anomalies.len());
            assert_eq!(
                expected.first_anomaly_offset,
                anomalies.first().map(|seg| seg.start_byte)
            );
            assert_eq!(
                expected.first_anomaly_len,
                anomalies.first().map_or(0, |seg| seg.len())
            );
            for max_read in [1, 7, 13, 129, 4097] {
                let reader = Short {
                    bytes,
                    max_read,
                    interrupt: true,
                };
                let mut segments = Vec::new();
                let actual = analyzer
                    .scan_with_segments(reader, |seg| segments.push(seg))
                    .unwrap();
                assert_eq!(actual, expected);
                assert_eq!(segments, full.segments);
                assert!(segments
                    .iter()
                    .all(|s| s.start_byte < s.end_byte && s.end_byte <= len as u64));
            }
        }
    }
    assert!(found);
}

#[test]
fn overlap_is_counted_per_merged_span_and_summaries_are_bounded() {
    let input = [[0; 256], [b'A'; 256]].concat().repeat(10_000);
    let summary = HQStreamAnalyzer::default()
        .scan_summary(input.as_slice())
        .unwrap();
    assert_eq!(summary.total_bytes, 5_120_000);
    assert_eq!(summary.segment_count, 20_000);
    assert_eq!(summary.classified_bytes, 7_679_872);
    assert_eq!(summary.noise_ratio, 0.0);
    assert_eq!(summary.anomaly_count, 0);
    let short = HQStreamAnalyzer::new(usize::MAX).scan_summary_bytes(b"tiny");
    assert_eq!((short.total_bytes, short.classified_bytes), (4, 4));
}

#[test]
fn segments_arrive_before_eof_and_io_errors_are_preserved() {
    use std::io::{self, Read};
    struct Failing(bool);
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            self.0 = true;
            for (i, b) in buf.chunks_mut(256).enumerate() {
                b.fill(if i % 2 == 0 { 0 } else { b'A' });
            }
            Ok(buf.len())
        }
    }
    let mut emitted = 0;
    let result = HQStreamAnalyzer::default().scan_with_segments(Failing(false), |_| emitted += 1);
    assert!(emitted > 0);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn compact_windows_match_independent_projection_and_turning_angles() {
    let mut rng = SplitMix64::new(0x2441);
    let mut words = vec![0, 0, u64::MAX, u64::MAX, 1, 1 << 63];
    words.extend((0..1018).map(|_| rng.next_u64()));
    let points: Vec<_> = words
        .iter()
        .map(|&word| {
            let p = hq_core::project_u64(word);
            let diff = |mask: u64| {
                ((word & mask).count_ones() as f32 - (word & !mask).count_ones() as f32) / 32.0
            };
            assert_eq!(p.w, (word.count_ones() as f32 - 32.0) / 32.0);
            assert_eq!(p.x, diff(0xffff_ffff_0000_0000u64));
            assert_eq!(p.y, diff(0x5555_5555_5555_5555));
            assert_eq!(p.z, diff(0x00ff_00ff_00ff_00ff));
            p
        })
        .collect();
    for n in [3, 4, 5, 7, 31, 32, 63, 1024] {
        let window = &points[..n];
        let mut sum = 0.0;
        let mut count = 0;
        for triple in window.windows(3) {
            let delta = |a: hq_core::HQPoint, b: hq_core::HQPoint| {
                [a.w - b.w, a.x - b.x, a.y - b.y, a.z - b.z].map(f64::from)
            };
            let u = delta(triple[1], triple[0]);
            let v = delta(triple[2], triple[1]);
            let dot =
                |a: [f64; 4], b: [f64; 4]| a.into_iter().zip(b).map(|(x, y)| x * y).sum::<f64>();
            let len = dot(u, u).sqrt() * dot(v, v).sqrt();
            if len > 0.0 {
                sum += (dot(u, v) / len).clamp(-1.0, 1.0);
                count += 1;
            }
        }
        let expected = HQStreamAnalyzer::analyze_window(window);
        assert_eq!(
            expected.mean_cos_theta.to_bits(),
            ((sum / f64::from(count.max(1))) as f32).to_bits()
        );
        let bytes: Vec<_> = words[..n].iter().flat_map(|w| w.to_le_bytes()).collect();
        let report = HQStreamAnalyzer::new(n).scan_bytes(&bytes);
        assert_eq!(report.segments.len(), 1);
        assert_eq!(report.segments[0].metrics, expected);
    }
}
