//! Benchmark comparing `MultiIndexHamming` (4 x 16-bit MIH) against brute-force linear scan
//! on 100,000 `u64` keys at large Hamming radii `max_k = 8, 12, 15`.
//!
//! Run in release mode:
//! `cargo run --release --example bench_mih`

use std::hint::black_box;
use std::time::Instant;

use hq_sphere::MultiIndexHamming;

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

fn run_bench(n: usize, num_queries: usize, seed: u64) {
    let mut rng = SplitMix64::new(seed);

    println!("=== Dataset: {n} random u64 keys + planted neighbors (k = 8, 12, 15) ===");
    let mut data: Vec<u64> = (0..n).map(|_| rng.next_u64()).collect();
    let queries: Vec<u64> = (0..num_queries).map(|_| rng.next_u64()).collect();

    for (i, &q) in queries.iter().enumerate() {
        let k = match i % 3 {
            0 => 8,
            1 => 12,
            _ => 15,
        };
        data[i] = flip_k_bits(q, k, &mut rng);
    }

    let t_build = Instant::now();
    let mut mih = MultiIndexHamming::<u32>::with_capacity(n);
    mih.insert_batch(data.iter().copied().enumerate().map(|(i, k)| (k, i as u32)));
    let build_time = t_build.elapsed();

    println!(
        "Built MultiIndexHamming ({} items, table buckets={:?}) in {:.2?}",
        mih.len(),
        mih.table_bucket_counts(),
        build_time
    );
    println!(
        "{:<6}  {:>12}  {:>12}  {:>9}  {:>9}  {:>10}  {:>10}  {:>8}",
        "max_k",
        "Brute/query",
        "MIH/query",
        "Speedup",
        "Lookups",
        "Checked%",
        "Pruned%",
        "Verified"
    );
    println!("{}", "-".repeat(90));

    for max_k in [8u32, 12, 15] {
        let t_brute = Instant::now();
        let mut brute_total = 0usize;
        for &q in &queries {
            let mut count = 0usize;
            for &cand in &data {
                if (cand ^ q).count_ones() <= max_k {
                    count += 1;
                }
            }
            brute_total += black_box(count);
        }
        let brute_elapsed = t_brute.elapsed();

        let t_mih = Instant::now();
        let mut mih_total = 0usize;
        let mut total_checked = 0usize;
        let mut total_lookups = 0usize;
        for &q in &queries {
            let (matches, stats) = mih.query_with_stats(q, max_k);
            mih_total += black_box(matches.len());
            total_checked += stats.candidates_checked;
            total_lookups += stats.table_lookups;
        }
        let mih_elapsed = t_mih.elapsed();

        let brute_us = brute_elapsed.as_secs_f64() * 1e6 / (num_queries as f64);
        let mih_us = mih_elapsed.as_secs_f64() * 1e6 / (num_queries as f64);
        let speedup = brute_elapsed.as_secs_f64() / mih_elapsed.as_secs_f64();
        let avg_lookups = total_lookups / num_queries;
        let checked_pct = (total_checked as f64) / ((n * num_queries) as f64) * 100.0;
        let pruned_pct = 100.0 - checked_pct;
        let exact = brute_total == mih_total;

        println!(
            "k={:<4}  {:>9.1} us  {:>9.1} us  {:>8.2}x  {:>9}  {:>9.2}%  {:>9.2}%  {:>8}",
            max_k,
            brute_us,
            mih_us,
            speedup,
            avg_lookups,
            checked_pct,
            pruned_pct,
            if exact { "100% OK" } else { "MISMATCH" }
        );
        assert!(
            exact,
            "MIH mismatch at max_k={max_k}: brute={brute_total}, mih={mih_total}"
        );
    }
    println!();
}

fn main() {
    run_bench(100_000, 200, 0x000B_E4C4_2026_0005);
    run_bench(1_000_000, 100, 0x000B_E4C4_2026_0010);
}
