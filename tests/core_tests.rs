use std::mem::size_of;

use hq_sphere::{
    project_u64, FingerprintError, HQEngine, HQFingerprint, HQ_FINGERPRINT_SIZE, HQ_MAGIC,
};

/// Deterministic SplitMix64 PRNG so tests are reproducible and require no external crates.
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

fn words_to_le_bytes(words: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for &w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes
}

/// Acceptance test 1: Control points on the 4D hypersphere poles.
#[test]
fn test_control_points() {
    let eps = 1e-6;

    // 0x0 -> w = -1, r3d = 1
    let p_zero = project_u64(0x0);
    assert!((p_zero.w - (-1.0)).abs() < eps);
    assert!(p_zero.x.abs() < eps);
    assert!(p_zero.y.abs() < eps);
    assert!(p_zero.z.abs() < eps);
    assert!((p_zero.r3d - 1.0).abs() < eps);
    assert!((p_zero.r4d - 1.0).abs() < eps);

    // 0xFFFF_FFFF_0000_0000 -> x = 1, r3d = 1
    let p_west = project_u64(0xFFFF_FFFF_0000_0000);
    assert!(p_west.w.abs() < eps);
    assert!((p_west.x - 1.0).abs() < eps);
    assert!(p_west.y.abs() < eps);
    assert!(p_west.z.abs() < eps);
    assert!((p_west.r3d - 1.0).abs() < eps);
    assert!((p_west.r4d - 1.0).abs() < eps);

    // 0x5555_5555_5555_5555 -> y = 1, r3d = 1
    let p_alpha = project_u64(0x5555_5555_5555_5555);
    assert!(p_alpha.w.abs() < eps);
    assert!(p_alpha.x.abs() < eps);
    assert!((p_alpha.y - 1.0).abs() < eps);
    assert!(p_alpha.z.abs() < eps);
    assert!((p_alpha.r3d - 1.0).abs() < eps);
    assert!((p_alpha.r4d - 1.0).abs() < eps);

    // Additional poles: z-axis and center point (r4d = 0)
    let p_z = project_u64(0x00FF_00FF_00FF_00FF);
    assert!(p_z.r3d.abs() < eps);
    assert!((p_z.z - 1.0).abs() < eps);
    assert!((p_z.r4d - 1.0).abs() < eps);

    let p_center = project_u64(0x55AA_AA55_AA55_55AA);
    assert!(p_center.r3d.abs() < eps);
    assert!(p_center.r4d.abs() < eps);
}

/// Acceptance test 2: Noise calibration on 100k uniformly random `u64` words.
///
/// Mathematical note (Jensen's inequality for concave `sqrt`):
/// Under the exact formulas in Sections 2.2-2.3, each axis `(w, x, y)` has
/// mean 0 and variance `1/64` (`sigma = 0.125`), so:
/// - `RMS(r3d) = sqrt(E[r3d^2]) = sqrt(3)/8 ≈ 0.2165` (matches spec's `0.216` / `[0.205, 0.225]`)
/// - `c0 = mean(r3d) = E[r3d] ≈ sqrt(8/pi)/8 ≈ 0.1995` (discrete 64-bit ≈ `0.1998`).
#[test]
fn test_noise_calibration() {
    const N: usize = 100_000;
    let mut rng = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
    let words: Vec<u64> = (0..N).map(|_| rng.next_u64()).collect();
    let bytes = words_to_le_bytes(&words);

    let fp = HQEngine::process_bytes(&bytes);
    let e = fp.energies();

    // Verify exact mean(r3d) around theoretical E[r3d] ≈ 0.1998
    assert!(
        (0.195..=0.205).contains(&fp.c0()),
        "expected c0 = mean(r3d) in [0.195, 0.205], got {}",
        fp.c0()
    );

    // Verify RMS(r3d) around theoretical sqrt(3)/8 ≈ 0.2165
    let mean_r3d_sq: f64 = words
        .iter()
        .map(|&n| {
            let r = project_u64(n).r3d as f64;
            r * r
        })
        .sum::<f64>()
        / (N as f64);
    let rms_r3d = mean_r3d_sq.sqrt() as f32;
    assert!(
        (0.205..=0.225).contains(&rms_r3d),
        "expected RMS(r3d) in [0.205, 0.225], got {}",
        rms_r3d
    );

    // Dipole energy must collapse near zero for uniform noise
    assert!(e.e1 < 0.002, "expected E1 < 0.002, got {}", e.e1);
}

/// Acceptance test 3: ASCII pattern exhibits positive Alpha dipole (`dy > 0.20`) and negative `dw`.
#[test]
fn test_ascii_pattern() {
    let sample = b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG. HQ-SPHERE ASCII PATTERN TEST! ";
    let mut data = Vec::with_capacity(sample.len() * 64);
    for _ in 0..64 {
        data.extend_from_slice(sample);
    }

    let fp = HQEngine::process_bytes(&data);
    assert!(
        fp.dy() > 0.20,
        "expected dy > 0.20 for ASCII pattern, got {}",
        fp.dy()
    );
    assert!(
        fp.dw() < 0.0,
        "expected dw < 0.0 for ASCII pattern, got {}",
        fp.dw()
    );
}

/// Acceptance test 4: Invariance of band energies `(E0, E1, E2)` under bitwise inversion (`~N`).
#[test]
fn test_bitwise_inversion_invariance() {
    let mut rng = SplitMix64::new(0x1234_5678_9ABC_DEF0);
    let mut data = Vec::with_capacity(8 * 512);
    data.extend_from_slice(&b"HQ-SPHERE INVARIANCE CHECK 0123456789ABCDEF ".repeat(32));
    for _ in 0..256 {
        data.extend_from_slice(&rng.next_u64().to_le_bytes());
    }
    // Trim to exact 8-byte boundary so bitwise inversion affects all 64-bit words uniformly.
    data.truncate(data.len() - (data.len() % 8));
    let inverted: Vec<u8> = data.iter().map(|&b| !b).collect();

    let fp_orig = HQEngine::process_bytes(&data);
    let fp_inv = HQEngine::process_bytes(&inverted);

    let d_inv = fp_orig.d_inv(&fp_inv);
    assert!(
        d_inv < 1e-5,
        "expected d_inv < 1e-5 under ~N, got {}",
        d_inv
    );

    // Dipole should invert sign under ~N
    assert!((fp_orig.dx() + fp_inv.dx()).abs() < 1e-5);
    assert!((fp_orig.dy() + fp_inv.dy()).abs() < 1e-5);
    assert!((fp_orig.dw() + fp_inv.dw()).abs() < 1e-5);
}

/// Acceptance test 5: Swapping two adjacent blocks keeps harmonics identical (`d_full < 1e-5`)
/// while significantly rotating the accumulated quaternion (`delta_theta > 10.0°`).
#[test]
fn test_adjacent_block_swap() {
    let mut rng = SplitMix64::new(0xCAFE_BABE_0000_0001);
    let mut words: Vec<u64> = (0..1_000).map(|_| rng.next_u64()).collect();
    let bytes_a = words_to_le_bytes(&words);

    words.swap(500, 501);
    let bytes_b = words_to_le_bytes(&words);

    let fp_a = HQEngine::process_bytes(&bytes_a);
    let fp_b = HQEngine::process_bytes(&bytes_b);

    let d_full = fp_a.d_full(&fp_b);
    let d_theta = fp_a.delta_theta(&fp_b);

    assert!(
        d_full < 1e-5,
        "expected d_full < 1e-5 after swapping two blocks, got {}",
        d_full
    );
    assert!(
        d_theta > 10.0,
        "expected delta_theta > 10.0 deg after swapping two blocks, got {}",
        d_theta
    );
}

/// Verifies the 56-byte binary layout and canonical serialization round-trip of `HQFingerprint`.
#[test]
fn test_fingerprint_size_and_roundtrip() {
    assert_eq!(size_of::<HQFingerprint>(), HQ_FINGERPRINT_SIZE);
    assert_eq!(HQ_FINGERPRINT_SIZE, 56);

    let fp = HQEngine::process_bytes(b"HQ-Sphere fingerprint serialization test!");
    assert_eq!(fp.magic, HQ_MAGIC);

    let raw = fp.to_bytes();
    assert_eq!(raw.len(), 56);
    assert_eq!(&raw[0..4], &HQ_MAGIC);

    let decoded = HQFingerprint::from_bytes(&raw).expect("valid fingerprint should decode");
    assert_eq!(fp, decoded);

    let mut bad = raw;
    bad[0] = b'X';
    assert_eq!(
        HQFingerprint::from_bytes(&bad),
        Err(FingerprintError::InvalidMagic(*b"XQS1"))
    );
}

/// Verifies framing edge cases: empty input, 3-byte tail padding, and exact 8-byte blocks.
#[test]
fn test_framing_edge_cases() {
    let fp_empty = HQEngine::process_bytes(&[]);
    assert_eq!(fp_empty.harmonics, [0.0; 9]);
    assert_eq!(fp_empty.quaternion, [1.0, 0.0, 0.0, 0.0]);

    let fp_three = HQEngine::process_bytes(&[0x41, 0x42, 0x43]);
    let fp_padded = HQEngine::process_bytes(&[0x41, 0x42, 0x43, 0, 0, 0, 0, 0]);
    assert_eq!(fp_three, fp_padded);

    let word = 0x0123_4567_89AB_CDEFu64;
    let fp_bytes = HQEngine::process_bytes(&word.to_le_bytes());
    let fp_words = HQEngine::process_words(&[word]);
    assert_eq!(fp_bytes, fp_words);
}

/// Verifies that inserting `0x0000_0000_0000_0000` alignment blocks leaves quaternion orientation invariant.
#[test]
fn test_zero_padding_quaternion_invariance() {
    let mut rng = SplitMix64::new(0x0BAD_F00D_1337_4242);
    let base: Vec<u64> = (0..128).map(|_| rng.next_u64()).collect();
    let mut with_zeros = base.clone();
    with_zeros.extend_from_slice(&[0u64; 17]);

    let fp_base = HQEngine::process_words(&base);
    let fp_padded = HQEngine::process_words(&with_zeros);

    let d_theta = fp_base.delta_theta(&fp_padded);
    assert!(
        d_theta < 1e-3,
        "expected zero-padding to preserve quaternion orientation, got delta_theta = {}",
        d_theta
    );
}
