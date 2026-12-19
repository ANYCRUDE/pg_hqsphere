use std::collections::{HashMap, HashSet};

use hq_core::HQ_FINGERPRINT_SIZE;
use hq_sphere::{
    hq_fingerprint_bytes, hq_fingerprint_d_full, hq_fingerprint_d_inv, hq_fingerprint_delta_theta,
    hq_fingerprint_energies, hq_hamming_u64, hq_mih_probe_count, hq_mih_probes,
    hq_mih_probes_tight, hq_mih_tight_probe_count, hq_mih_tokens, hq_scan_media, hq_scan_summary,
    hq_simhash_utf8, HQMediaStegoC, HQScanSummaryC,
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
    }
}

#[test]
fn ffi_fingerprint_xor_invariance_and_swap_detection() {
    let mut data = vec![0u8; 64 * 1024];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i * 31 + 17) % 128) as u8;
    }
    let inverted: Vec<u8> = data.iter().map(|b| !b).collect();
    let mut swapped = data.clone();
    let half = swapped.len() / 2;
    let (left, _right) = swapped.split_at_mut(half);
    // Make left and right asymmetric first, then swap
    for b in left.iter_mut() {
        *b = b.wrapping_add(5);
    }
    let orig_asym = swapped.clone();
    let mut swapped_asym = Vec::with_capacity(orig_asym.len());
    swapped_asym.extend_from_slice(&orig_asym[half..]);
    swapped_asym.extend_from_slice(&orig_asym[..half]);

    let mut fp_seq = [0u8; HQ_FINGERPRINT_SIZE];
    let mut fp_par = [0u8; HQ_FINGERPRINT_SIZE];
    let mut fp_inv = [0u8; HQ_FINGERPRINT_SIZE];
    let mut fp_orig = [0u8; HQ_FINGERPRINT_SIZE];
    let mut fp_swap = [0u8; HQ_FINGERPRINT_SIZE];

    unsafe {
        assert_eq!(
            hq_fingerprint_bytes(data.as_ptr(), data.len(), 0, fp_seq.as_mut_ptr()),
            0
        );
        assert_eq!(
            hq_fingerprint_bytes(data.as_ptr(), data.len(), 1, fp_par.as_mut_ptr()),
            0
        );
        assert_eq!(
            hq_fingerprint_bytes(inverted.as_ptr(), inverted.len(), 0, fp_inv.as_mut_ptr()),
            0
        );
        assert_eq!(
            hq_fingerprint_bytes(orig_asym.as_ptr(), orig_asym.len(), 0, fp_orig.as_mut_ptr()),
            0
        );
        assert_eq!(
            hq_fingerprint_bytes(
                swapped_asym.as_ptr(),
                swapped_asym.len(),
                0,
                fp_swap.as_mut_ptr()
            ),
            0
        );

        // Sequential and parallel must be virtually identical
        assert!(hq_fingerprint_d_full(fp_seq.as_ptr(), fp_par.as_ptr()) < 1e-5);
        assert!(hq_fingerprint_delta_theta(fp_seq.as_ptr(), fp_par.as_ptr()) < 1e-3);

        // Bitwise inversion: d_inv must remain ~0 while d_full > 0
        let d_inv = hq_fingerprint_d_inv(fp_seq.as_ptr(), fp_inv.as_ptr());
        let d_full = hq_fingerprint_d_full(fp_seq.as_ptr(), fp_inv.as_ptr());
        assert!(d_inv < 1e-5, "expected d_inv ~ 0, got {d_inv}");
        assert!(d_full > 0.05, "expected d_full > 0.05, got {d_full}");

        // Block swap: harmonics unchanged, quaternion delta_theta detects reordering
        let d_swap = hq_fingerprint_d_full(fp_orig.as_ptr(), fp_swap.as_ptr());
        let theta_swap = hq_fingerprint_delta_theta(fp_orig.as_ptr(), fp_swap.as_ptr());
        assert!(d_swap < 1e-5, "harmonics should match on block swap");
        assert!(
            theta_swap > 0.01,
            "quaternion delta_theta must detect block reordering, got {theta_swap}"
        );

        // Energies extraction
        let (mut c0, mut e0, mut e1, mut e2) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
        assert_eq!(
            hq_fingerprint_energies(fp_seq.as_ptr(), &mut c0, &mut e0, &mut e1, &mut e2),
            0
        );
        assert!(c0 > 0.0 && e0 > 0.0);

        // Invalid header & null safety
        let bad = [0u8; HQ_FINGERPRINT_SIZE];
        assert!(hq_fingerprint_d_full(bad.as_ptr(), fp_seq.as_ptr()) < 0.0);
        assert!(hq_fingerprint_d_inv(std::ptr::null(), fp_seq.as_ptr()) < 0.0);
        assert!(hq_fingerprint_delta_theta(bad.as_ptr(), bad.as_ptr()) < 0.0);
        assert_eq!(
            hq_fingerprint_energies(bad.as_ptr(), &mut c0, &mut e0, &mut e1, &mut e2),
            -1
        );
        assert_eq!(
            hq_fingerprint_bytes(std::ptr::null(), 10, 0, fp_seq.as_mut_ptr()),
            -1
        );
        assert_eq!(
            hq_fingerprint_bytes(std::ptr::null(), 0, 0, fp_seq.as_mut_ptr()),
            0
        );
    }
}

#[test]
fn ffi_scan_summary_noise_utf8_and_stego() {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);

    // 1. Pure high-entropy noise: noise_ratio > 0.99, 0 false anomalies
    let mut noise = vec![0u8; 256 * 1024];
    rng.fill_bytes(&mut noise);
    let mut summary = HQScanSummaryC::default();
    unsafe {
        assert_eq!(
            hq_scan_summary(noise.as_ptr(), noise.len(), 0, &mut summary),
            0
        );
    }
    assert!(
        summary.noise_ratio > 0.99,
        "expected pure noise > 0.99, got {}",
        summary.noise_ratio
    );
    assert_eq!(summary.anomaly_count, 0);
    assert_eq!(summary.first_anomaly_offset, -1);

    // 2. Steganography: 256 bytes of ASCII hidden inside 256 KiB of noise at 128 KiB
    let mut stego = noise.clone();
    let secret = b"SECRET_PAYLOAD_KEY=BEGIN_PRIVATE_KEY_ABCDEFGHIJKLMNOPQRSTUVWXYZ_";
    let offset = 128 * 1024;
    for i in 0..256 {
        stego[offset + i] = secret[i % secret.len()];
    }
    unsafe {
        assert_eq!(
            hq_scan_summary(stego.as_ptr(), stego.len(), 0, &mut summary),
            0
        );
    }
    assert!(summary.anomaly_count >= 1, "expected stego anomaly, got 0");
    assert!(
        (summary.first_anomaly_offset - offset as i64).abs() <= 512,
        "expected anomaly near {offset}, got {}",
        summary.first_anomaly_offset
    );

    // 3. UTF-8 Cyrillic text: dipole gate must keep noise_ratio == 0
    let cyr = "Инженерный движок HQ-Sphere выполняет потоковый рентген энтропии в O(1) памяти без ложных срабатываний на кириллице UTF-8.\n"
        .repeat(120);
    unsafe {
        assert_eq!(
            hq_scan_summary(cyr.as_ptr(), cyr.len(), 32, &mut summary),
            0
        );
    }
    assert!(
        summary.noise_ratio < 0.05,
        "expected Cyrillic noise_ratio < 0.05, got {}",
        summary.noise_ratio
    );
}

#[test]
fn ffi_simhash_and_hamming() {
    let a = "PostgreSQL exact Hamming index for perceptual hashes and binary deduplication";
    let b = "PostgreSQL exact Hamming index for perceptual hashes and binary deduplication!";
    let c = "Рецепт борща со сметаной и чесночными пампушками на выходные";
    unsafe {
        let ha = hq_simhash_utf8(a.as_ptr(), a.len());
        let hb = hq_simhash_utf8(b.as_ptr(), b.len());
        let hc = hq_simhash_utf8(c.as_ptr(), c.len());
        assert_eq!(hq_hamming_u64(ha, ha), 0);
        assert!(hq_hamming_u64(ha, hb) <= 4);
        assert!(hq_hamming_u64(ha, hc) > 16);
    }
}

#[test]
fn ffi_mih_gin_tokens_zero_false_negatives() {
    let mut rng = XorShift64(0xCAFE_BABE_1234_5678);
    let query = rng.next_u64();

    // Generate 20,000 random keys + 16 planted neighbors at exact distances 0..=15
    let mut keys = Vec::with_capacity(20_016);
    for _ in 0..20_000 {
        keys.push(rng.next_u64());
    }
    for k in 0..=15u32 {
        let mut neighbor = query;
        for bit in 0..k {
            // Spread flipped bits across all 4 16-bit blocks (worst case for Pigeonhole!)
            let pos = (bit % 4) * 16 + (bit / 4) * 3;
            neighbor ^= 1u64 << pos;
        }
        assert_eq!(hq_hamming_u64(query, neighbor), k);
        keys.push(neighbor);
    }

    // Build an in-memory inverted index identical to PostgreSQL GIN on hq_mih_tokens(key)
    let mut gin: HashMap<i32, Vec<usize>> = HashMap::new();
    for (idx, &k) in keys.iter().enumerate() {
        let mut tokens = [0i32; 4];
        unsafe {
            assert_eq!(hq_mih_tokens(k, tokens.as_mut_ptr()), 0);
        }
        for t in tokens {
            gin.entry(t).or_default().push(idx);
        }
    }

    assert_eq!(hq_mih_probe_count(0), 4);
    assert_eq!(hq_mih_probe_count(3), 4);
    assert_eq!(hq_mih_probe_count(4), 68);
    assert_eq!(hq_mih_probe_count(7), 68);
    assert_eq!(hq_mih_probe_count(8), 548);
    assert_eq!(hq_mih_probe_count(11), 548);
    assert_eq!(hq_mih_probe_count(12), 2788);
    assert_eq!(hq_mih_probe_count(15), 2788);
    assert_eq!(hq_mih_probe_count(16), 0);

    let tight_counts = [
        1, 2, 3, 4, 20, 36, 52, 68, 188, 308, 428, 548, 1108, 1668, 2228, 2788,
    ];
    for max_k in 0u32..16 {
        for tight in [false, true] {
            let count = if tight {
                hq_mih_tight_probe_count(max_k)
            } else {
                hq_mih_probe_count(max_k)
            };
            let expected = if tight {
                tight_counts[max_k as usize]
            } else {
                [4, 68, 548, 2788][max_k as usize / 4]
            };
            assert_eq!(count, expected);
            let mut probes = vec![0i32; count];
            let generate = if tight {
                hq_mih_probes_tight
            } else {
                hq_mih_probes
            };
            let written = unsafe { generate(query, max_k, probes.as_mut_ptr(), probes.len()) };
            assert_eq!(written, count);

            // GIN overlap (`&&`) candidate collection + exact Hamming filter
            let mut candidates = HashSet::new();
            for p in &probes {
                if let Some(postings) = gin.get(p) {
                    candidates.extend(postings.iter().copied());
                }
            }
            let gin_hits: HashSet<usize> = candidates
                .into_iter()
                .filter(|&idx| (keys[idx] ^ query).count_ones() <= max_k)
                .collect();

            // Exact brute-force truth
            let truth: HashSet<usize> = keys
                .iter()
                .enumerate()
                .filter_map(|(idx, &k)| ((k ^ query).count_ones() <= max_k).then_some(idx))
                .collect();

            assert_eq!(
                gin_hits, truth,
                "MIH GIN tokens must have 0% False Negatives at max_k={max_k}"
            );
            assert!(truth.len() >= (max_k as usize + 1));
        }
    }
    // Small capacity / invalid max_k safety
    let mut tiny = [0i32; 2];
    unsafe {
        assert_eq!(hq_mih_probes(query, 3, tiny.as_mut_ptr(), tiny.len()), 0);
        assert_eq!(hq_mih_probes(query, 16, tiny.as_mut_ptr(), tiny.len()), 0);
        assert_eq!(hq_mih_tokens(query, std::ptr::null_mut()), -1);
        assert_eq!(hq_mih_tight_probe_count(u32::MAX), 0);
        assert_eq!(hq_mih_probes_tight(query, 0, std::ptr::null_mut(), 1), 0);
        assert_eq!(hq_mih_probes_tight(query, 16, tiny.as_mut_ptr(), 2), 0);
        assert_eq!(hq_mih_probes_tight(query, 2, tiny.as_mut_ptr(), 2), 0);
        assert_eq!(tiny, [0, 0]);
    }
}

#[test]
fn ffi_scan_media_png_lsb_and_jpeg_trailer() {
    use std::io::Cursor;

    // 1. Minimal JPEG + 128 B trailing payload
    let mut jpg = vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x20, 0x00, 0x40, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12, 0x34, 0x56, 0x78, 0xFF,
        0xD9,
    ];
    jpg.extend_from_slice(&[b'Z'; 128]);
    let mut rep = HQMediaStegoC::default();
    unsafe {
        assert_eq!(hq_scan_media(jpg.as_ptr(), jpg.len(), &mut rep), 0);
    }
    assert_eq!(rep.format_code, 6); // jpeg
    assert_eq!((rep.width, rep.height), (64, 32));
    assert_eq!(rep.trailing_bytes, 128);
    assert_eq!(rep.lsb_applicable, 0);

    // 2. 128x128 RGB PNG with 35% random LSB embedded
    let (w, h) = (128u32, 128u32);
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    let mut rng = XorShift64(0xCAFE_1234_5678_9ABC);
    for y in 0..h {
        for x in 0..w {
            let r = (125.0 + 50.0 * (x as f64 / 13.0).sin() * (y as f64 / 15.0).cos())
                .clamp(10.0, 245.0)
                .round() as u8;
            let g = (115.0 + 48.0 * (x as f64 / 17.0).cos() * (y as f64 / 12.0).sin())
                .clamp(10.0, 245.0)
                .round() as u8;
            let b = (130.0 + 45.0 * ((x + y) as f64 / 14.0).sin())
                .clamp(10.0, 245.0)
                .round() as u8;
            for mut ch in [r, g, b] {
                if (rng.next_u64() % 100) < 35 {
                    ch = (ch & 0xFE) | ((rng.next_u64() & 1) as u8);
                }
                rgb.push(ch);
            }
        }
    }
    let mut png_bytes = Vec::new();
    {
        let mut enc = png::Encoder::new(Cursor::new(&mut png_bytes), w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&rgb).unwrap();
    }
    let mut rep_png = HQMediaStegoC::default();
    unsafe {
        assert_eq!(
            hq_scan_media(png_bytes.as_ptr(), png_bytes.len(), &mut rep_png),
            0
        );
    }
    assert_eq!(rep_png.format_code, 1); // png
    assert_eq!(rep_png.lsb_suspicious, 1);
    assert!(rep_png.rs_payload_est > 0.15);
}

#[test]
fn ffi_summary_matches_full_rust_scan_including_partial_words() {
    let mut bytes = [[0; 256], [b'A'; 256]].concat().repeat(30);
    bytes.extend_from_slice(b"tail!");
    for window in [0, 3, 31, 32, 65, u32::MAX] {
        let size = if window == 0 {
            hq_core::DEFAULT_WINDOW_SIZE
        } else {
            window as usize
        };
        let full = hq_core::HQStreamAnalyzer::new(size).scan_bytes(&bytes);
        let mut out = HQScanSummaryC::default();
        // SAFETY: both buffers are live and correctly sized throughout the call.
        let code = unsafe { hq_scan_summary(bytes.as_ptr(), bytes.len(), window, &mut out) };
        assert_eq!(code, 0);
        assert_eq!(out.noise_ratio, full.noise_ratio());
        assert_eq!(out.segment_count as usize, full.segments.len());
        assert_eq!(out.anomaly_count as usize, full.anomalies().len());
        assert_eq!(
            out.first_anomaly_offset,
            full.anomalies().first().map_or(-1, |s| s.start_byte as i64)
        );
        assert_eq!(
            out.first_anomaly_len,
            full.anomalies().first().map_or(0, |s| s.len() as i64)
        );
    }
}

#[test]
fn invalid_input_lengths_fail_before_reading_or_modifying_output() {
    let byte = 0u8;
    let mut out = [0x5a; 56];
    let mut summary = HQScanSummaryC::default();
    let mut media = HQMediaStegoC::default();
    // SAFETY: an absent non-empty input or an unrepresentable length is
    // rejected before dereferencing the input. Output buffers are valid.
    unsafe {
        for (ptr, len) in [(std::ptr::null(), 1), (&byte as *const u8, usize::MAX)] {
            assert_eq!(hq_fingerprint_bytes(ptr, len, 0, out.as_mut_ptr()), -1);
            assert_eq!(hq_scan_summary(ptr, len, 32, &mut summary), -1);
            assert_eq!(hq_scan_media(ptr, len, &mut media), -1);
            assert_eq!(hq_simhash_utf8(ptr, len), 0);
            assert_eq!(out, [0x5a; 56]);
        }
        assert_eq!(
            hq_fingerprint_bytes(std::ptr::null(), 0, 0, out.as_mut_ptr()),
            0
        );
        assert_eq!(out, hq_core::HQEngine::process_bytes(&[]).to_bytes());
    }
}
