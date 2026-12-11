//! Throughput benchmark on a 256 MB buffer in RAM comparing sequential vs `rayon` parallel kernels.
//!
//! Run with native CPU instructions:
//! `RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_throughput`

use std::hint::black_box;
use std::time::Instant;

use hq_sphere::{process_bytes_fast_seq, process_bytes_parallel, HQEngine};

fn main() {
    const SIZE_BYTES: usize = 256 * 1024 * 1024; // 256 MiB
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const GB: f64 = 1_000_000_000.0;

    let threads = rayon::current_num_threads();
    println!("Allocating and filling 256 MiB ({SIZE_BYTES} bytes) in RAM...");

    // Fill with non-trivial pseudo-random byte pattern using fast xorshift64
    let mut buf = vec![0u8; SIZE_BYTES];
    let mut state: u64 = 0x256B_E4C4_CAFE_BABE;
    for chunk in buf.as_chunks_mut::<8>().0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *chunk = state.to_le_bytes();
    }

    // Warm up rayon thread pool & memory pages
    let _ = black_box(process_bytes_parallel(&buf[..4 * 1024 * 1024]));

    // 1. Baseline Stage-1 sequential engine
    let t_base = Instant::now();
    let fp_base = black_box(HQEngine::process_bytes(&buf));
    let dur_base = t_base.elapsed();

    // 2. Stage-4 SIMD-friendly single-thread kernel
    let t_fast_seq = Instant::now();
    let fp_fast_seq = black_box(process_bytes_fast_seq(&buf));
    let dur_fast_seq = t_fast_seq.elapsed();

    // 3. Stage-4 rayon multi-threaded parallel kernel (average of 3 runs)
    const PAR_RUNS: usize = 3;
    let t_par = Instant::now();
    let mut fp_par = fp_base;
    for _ in 0..PAR_RUNS {
        fp_par = black_box(process_bytes_parallel(&buf));
    }
    let dur_par = t_par.elapsed() / (PAR_RUNS as u32);

    let base_gb_s = (SIZE_BYTES as f64 / GB) / dur_base.as_secs_f64();
    let fast_seq_gb_s = (SIZE_BYTES as f64 / GB) / dur_fast_seq.as_secs_f64();
    let par_gb_s = (SIZE_BYTES as f64 / GB) / dur_par.as_secs_f64();
    let par_gib_s = (SIZE_BYTES as f64 / GIB) / dur_par.as_secs_f64();

    let speedup_vs_base = dur_base.as_secs_f64() / dur_par.as_secs_f64();
    let speedup_vs_fast_seq = dur_fast_seq.as_secs_f64() / dur_par.as_secs_f64();

    let d_full = fp_base.d_full(&fp_par);
    let d_theta = fp_base.delta_theta(&fp_par);

    println!();
    println!("HQ-Sphere Throughput Benchmark (256 MiB in RAM, {threads} rayon threads)");
    println!("{}", "=".repeat(74));
    println!(
        "Baseline sequential (HQEngine):      {:>8.2} ms  |  {:>6.2} GB/s",
        dur_base.as_secs_f64() * 1e3,
        base_gb_s
    );
    println!(
        "SIMD-friendly single-thread:         {:>8.2} ms  |  {:>6.2} GB/s",
        dur_fast_seq.as_secs_f64() * 1e3,
        fast_seq_gb_s
    );
    println!(
        "Parallel rayon ({threads} threads):        {:>8.2} ms  |  {:>6.2} GB/s ({:.2} GiB/s)",
        dur_par.as_secs_f64() * 1e3,
        par_gb_s,
        par_gib_s
    );
    println!("{}", "-".repeat(74));
    println!("Speedup vs baseline sequential:      {speedup_vs_base:.2}x");
    println!("Speedup vs fast single-thread:       {speedup_vs_fast_seq:.2}x");
    println!("Accuracy check (baseline vs par):    d_full = {d_full:.2e}, delta_theta = {d_theta:.5} deg");

    assert!(d_full < 1e-4, "d_full too large: {d_full}");
    assert!(d_theta < 0.05, "delta_theta too large: {d_theta}");
    assert!(
        fp_fast_seq.d_full(&fp_par) < 1e-6,
        "fast_seq vs par mismatch"
    );
}
