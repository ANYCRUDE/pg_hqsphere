use hq_sphere::{
    process_bytes_fast_seq, process_bytes_parallel, process_chunk, process_words_parallel,
    HQEngine, PARALLEL_CHUNK_BYTES,
};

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

/// Acceptance test 1: On a 10 MB + 5 bytes buffer, parallel processing matches
/// sequential processing within `d_full < 1e-4` and `delta_theta < 0.05°`.
#[test]
fn test_10mb_plus_5_bytes_equivalence() {
    const LEN: usize = 10 * 1024 * 1024 + 5;
    let mut rng = SplitMix64::new(0x0010_0005_ABCD_EF01);
    let mut buf = vec![0u8; LEN];
    rng.fill_bytes(&mut buf);

    let fp_seq = HQEngine::process_bytes(&buf);
    let fp_fast = process_bytes_fast_seq(&buf);
    let fp_par = process_bytes_parallel(&buf);

    let d_full_par = fp_seq.d_full(&fp_par);
    let d_theta_par = fp_seq.delta_theta(&fp_par);

    assert!(
        d_full_par < 1e-4,
        "expected d_full(seq, par) < 1e-4, got {d_full_par}"
    );
    assert!(
        d_theta_par < 0.05,
        "expected delta_theta(seq, par) < 0.05 deg, got {d_theta_par}"
    );

    assert!(
        fp_fast.d_full(&fp_par) < 1e-6,
        "fast_seq and parallel should agree to < 1e-6, got {}",
        fp_fast.d_full(&fp_par)
    );
    assert!(
        fp_fast.delta_theta(&fp_par) < 1e-3,
        "fast_seq and parallel quaternion should agree to < 1e-3 deg, got {}",
        fp_fast.delta_theta(&fp_par)
    );
}

/// Acceptance test 2: Correct behavior on empty buffer, 3 bytes, and 8 bytes.
#[test]
fn test_small_buffers_empty_3_and_8_bytes() {
    let cases: &[&[u8]] = &[
        &[],
        &[0x41, 0x42, 0x43],
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
    ];

    for &data in cases {
        let fp_seq = HQEngine::process_bytes(data);
        let fp_par = process_bytes_parallel(data);
        let fp_fast = process_bytes_fast_seq(data);

        assert!(
            fp_seq.d_full(&fp_par) < 1e-6,
            "d_full mismatch on len={}: {}",
            data.len(),
            fp_seq.d_full(&fp_par)
        );
        assert!(
            fp_seq.delta_theta(&fp_par) < 1e-3,
            "delta_theta mismatch on len={}: {}",
            data.len(),
            fp_seq.delta_theta(&fp_par)
        );
        assert!(fp_seq.d_full(&fp_fast) < 1e-6);
        assert!(fp_seq.delta_theta(&fp_fast) < 1e-3);
    }
}

/// Verifies chunk-boundary sizes around 512 KB and branchless `r4d == 0.0` word handling.
#[test]
fn test_chunk_boundaries_and_zero_radius_words() {
    // Mix normal words with exact center words (r4d == 0.0) and zero/max poles
    let mut words = Vec::with_capacity(200);
    let mut rng = SplitMix64::new(0x0042_0042_0042_0042);
    for i in 0..200 {
        let w = match i % 7 {
            0 => 0x55AA_AA55_AA55_55AA, // r4d == 0.0
            1 => 0x0000_0000_0000_0000, // w = -1
            2 => 0xFFFF_FFFF_FFFF_FFFF, // w = +1
            _ => rng.next_u64(),
        };
        words.push(w);
    }

    let fp_seq = HQEngine::process_words(&words);
    let fp_chunk = process_chunk(&words).finalize();
    let fp_par = process_words_parallel(&words);

    assert!(fp_seq.d_full(&fp_chunk) < 1e-5);
    assert!(fp_seq.delta_theta(&fp_chunk) < 1e-2);
    assert!(fp_seq.d_full(&fp_par) < 1e-5);
    assert!(fp_seq.delta_theta(&fp_par) < 1e-2);

    // Sizes straddling PARALLEL_CHUNK_BYTES (512 KB)
    for len in [
        PARALLEL_CHUNK_BYTES - 3,
        PARALLEL_CHUNK_BYTES,
        PARALLEL_CHUNK_BYTES + 1,
        PARALLEL_CHUNK_BYTES + 7,
    ] {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let a = HQEngine::process_bytes(&buf);
        let b = process_bytes_parallel(&buf);
        assert!(a.d_full(&b) < 1e-4, "d_full mismatch at len={len}");
        assert!(
            a.delta_theta(&b) < 0.05,
            "delta_theta mismatch at len={len}"
        );
    }
}
