use hq_sphere::{SphericalLSHIndex, DEFAULT_CELL_SIZE};

/// Deterministic SplitMix64 PRNG for reproducible tests.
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

/// Flips `k` distinct bit positions in `base` using deterministic PRNG draws.
fn flip_k_bits(base: u64, k: u32, rng: &mut SplitMix64) -> u64 {
    let mut mask = 0u64;
    while mask.count_ones() < k {
        let bit = (rng.next_u64() % 64) as u32;
        mask |= 1u64 << bit;
    }
    base ^ mask
}

/// Acceptance test 1: On 50k random `u64` + 20 synthetic neighbors (`k = 1, 2, 3`),
/// `query_hamming` matches brute-force 100% (0% False Negatives, 0% False Positives).
#[test]
fn test_zero_false_negatives_50k_exact_match() {
    const N_RANDOM: usize = 50_000;
    let mut rng = SplitMix64::new(0x0005_0000_BEEF_CAFE);

    let query = rng.next_u64();

    let mut dataset: Vec<(u64, usize)> = Vec::with_capacity(N_RANDOM + 20);
    for id in 0..N_RANDOM {
        dataset.push((rng.next_u64(), id));
    }

    // Add 20 synthetic neighbors with Hamming distances k = 1, 2, 3
    for i in 0..20usize {
        let k = (i % 3) as u32 + 1;
        let neighbor = flip_k_bits(query, k, &mut rng);
        dataset.push((neighbor, N_RANDOM + i));
    }

    let mut index = SphericalLSHIndex::<usize>::new();
    index.insert_batch(dataset.iter().copied());
    assert_eq!(index.len(), N_RANDOM + 20);
    assert_eq!(index.cell_size(), DEFAULT_CELL_SIZE);

    for max_k in [1u32, 2, 3] {
        let mut lsh_results: Vec<(u64, u32, usize)> = index
            .query_hamming(query, max_k)
            .into_iter()
            .map(|m| (m.key, m.distance, *m.payload))
            .collect();
        lsh_results.sort_unstable();

        let mut brute_results: Vec<(u64, u32, usize)> = dataset
            .iter()
            .filter_map(|&(key, id)| {
                let d = (key ^ query).count_ones();
                (d <= max_k).then_some((key, d, id))
            })
            .collect();
        brute_results.sort_unstable();

        assert!(
            !brute_results.is_empty(),
            "expected synthetic neighbors for max_k = {max_k}"
        );
        assert_eq!(
            lsh_results, brute_results,
            "LSH mismatch against brute-force at max_k = {max_k}"
        );
    }
}

/// Acceptance test 2: On 100k random elements with `max_k = 2`,
/// more than 90% of the index is pruned (`candidates_checked < 10%`).
#[test]
fn test_pruning_exceeds_90_percent_at_k2_on_100k() {
    const N: usize = 100_000;
    const NUM_QUERIES: usize = 50;

    let mut rng = SplitMix64::new(0x0010_0000_1234_5678);
    let mut index = SphericalLSHIndex::<()>::new();
    index.insert_batch((0..N).map(|_| (rng.next_u64(), ())));

    let mut total_checked = 0usize;
    for _ in 0..NUM_QUERIES {
        let q = rng.next_u64();
        let (_matches, stats) = index.query_with_stats(q, 2);
        assert_eq!(stats.total_items, N);
        total_checked += stats.candidates_checked;
    }

    let avg_checked_ratio = (total_checked as f64) / ((N * NUM_QUERIES) as f64);
    assert!(
        avg_checked_ratio < 0.10,
        "expected average candidates_checked < 10%, got {:.2}%",
        avg_checked_ratio * 100.0
    );
}

/// Verifies boundary pole keys (`0x0`, `u64::MAX`, `0x5555...`) and generic payload types.
#[test]
fn test_boundary_poles_and_generic_payload() {
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct DocRef {
        doc_id: u32,
        chunk_offset: u32,
    }

    let mut index = SphericalLSHIndex::<DocRef>::new();
    let poles = [
        0x0000_0000_0000_0000u64,
        0xFFFF_FFFF_FFFF_FFFFu64,
        0xFFFF_FFFF_0000_0000u64,
        0x5555_5555_5555_5555u64,
        0x00FF_00FF_00FF_00FFu64,
    ];

    for (i, &p) in poles.iter().enumerate() {
        index.insert(
            p,
            DocRef {
                doc_id: i as u32,
                chunk_offset: 0,
            },
        );
        // Also insert a 1-bit and 2-bit neighbor of each extreme pole
        index.insert(
            p ^ 1,
            DocRef {
                doc_id: i as u32,
                chunk_offset: 1,
            },
        );
        index.insert(
            p ^ 0b101,
            DocRef {
                doc_id: i as u32,
                chunk_offset: 2,
            },
        );
    }

    for (i, &p) in poles.iter().enumerate() {
        let matches = index.query_hamming(p, 2);
        assert_eq!(matches.len(), 3, "pole {i} should match exact + k=1 + k=2");
        assert_eq!(matches[0].distance, 0);
        assert_eq!(matches[0].payload.doc_id, i as u32);
        assert_eq!(matches[1].distance, 1);
        assert_eq!(matches[2].distance, 2);
    }
}
