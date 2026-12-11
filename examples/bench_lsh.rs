//! Benchmark comparing `SphericalLSHIndex` against brute-force linear scan on 1,000,000 `u64` keys.
//!
//! Run in release mode:
//! `cargo run --release --example bench_lsh`

use std::hint::black_box;
use std::time::Instant;

use hq_sphere::SphericalLSHIndex;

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

fn main() {
    const N: usize = 1_000_000;
    const NUM_QUERIES: usize = 200;

    let mut rng = SplitMix64::new(0x000B_E4C4_1540_0001);

    println!("Generating {N} random u64 keys + planted neighbors...");
    let mut data: Vec<u64> = (0..N).map(|_| rng.next_u64()).collect();
    let queries: Vec<u64> = (0..NUM_QUERIES).map(|_| rng.next_u64()).collect();

    // Plant 1 neighbor per query at k=1,2,3 so every query finds hits
    for (i, &q) in queries.iter().enumerate() {
        let k = (i % 3) as u32 + 1;
        data[i] = flip_k_bits(q, k, &mut rng);
    }

    let t_build = Instant::now();
    let mut index = SphericalLSHIndex::<()>::new();
    index.insert_batch(data.iter().copied().map(|v| (v, ())));
    let build_time = t_build.elapsed();

    println!(
        "Built SphericalLSHIndex ({} items, {} buckets, cell_size={}) in {:.2?}",
        index.len(),
        index.bucket_count(),
        index.cell_size(),
        build_time
    );
    println!();
    println!(
        "{:<5}  {:>12}  {:>12}  {:>9}  {:>10}  {:>10}  {:>8}",
        "max_k", "Brute/query", "LSH/query", "Speedup", "Checked%", "Pruned%", "Verified"
    );
    println!("{}", "-".repeat(78));

    for max_k in [1u32, 2, 3] {
        // Brute-force linear scan benchmark
        let t_brute = Instant::now();
        let mut brute_total_matches = 0usize;
        for &q in &queries {
            let mut count = 0usize;
            for &cand in &data {
                if (cand ^ q).count_ones() <= max_k {
                    count += 1;
                }
            }
            brute_total_matches += black_box(count);
        }
        let brute_elapsed = t_brute.elapsed();

        // LSH index benchmark
        let t_lsh = Instant::now();
        let mut lsh_total_matches = 0usize;
        let mut total_checked = 0usize;
        for &q in &queries {
            let (matches, stats) = index.query_with_stats(q, max_k);
            lsh_total_matches += black_box(matches.len());
            total_checked += stats.candidates_checked;
        }
        let lsh_elapsed = t_lsh.elapsed();

        let brute_us = brute_elapsed.as_secs_f64() * 1e6 / (NUM_QUERIES as f64);
        let lsh_us = lsh_elapsed.as_secs_f64() * 1e6 / (NUM_QUERIES as f64);
        let speedup = brute_elapsed.as_secs_f64() / lsh_elapsed.as_secs_f64();
        let checked_pct = (total_checked as f64) / ((N * NUM_QUERIES) as f64) * 100.0;
        let pruned_pct = 100.0 - checked_pct;
        let exact = brute_total_matches == lsh_total_matches;

        println!(
            "k={:<3}  {:>9.1} us  {:>9.1} us  {:>8.2}x  {:>9.2}%  {:>9.2}%  {:>8}",
            max_k,
            brute_us,
            lsh_us,
            speedup,
            checked_pct,
            pruned_pct,
            if exact { "100% OK" } else { "MISMATCH" }
        );
        assert!(
            exact,
            "false negative/positive detected at max_k={max_k}: brute={brute_total_matches}, lsh={lsh_total_matches}"
        );
    }
}
