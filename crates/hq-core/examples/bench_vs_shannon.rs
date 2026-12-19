//! Reproducible benchmark comparing HQ-Sphere (`HQStreamAnalyzer` + `process_bytes_parallel`)
//! against a classic 256-byte sliding-window Shannon Entropy scanner (`H >= 6.8 bits/byte`).
//!
//! Run with:
//! `RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_vs_shannon`

use std::time::Instant;

use hq_core::{process_bytes_parallel, HQStreamAnalyzer, SegmentType};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn fill_noise(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64(seed);
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        buf.extend_from_slice(&rng.next_u64().to_le_bytes());
    }
    buf.truncate(len);
    buf
}

fn fill_cyrillic(len: usize) -> Vec<u8> {
    let sample = "# Спецификация HQ-Sphere\n\
        Потоковый бинарный анализатор с контекстным дипольным затвором отличает плотный UTF-8 текст \
        на кириллице от зашифрованного шума за O(1) памяти без таблиц и гистограмм.\n";
    let mut buf = Vec::with_capacity(len);
    while buf.len() < len {
        buf.extend_from_slice(sample.as_bytes());
    }
    buf.truncate(len);
    buf
}

fn fill_cargo_lock_style(len: usize) -> Vec<u8> {
    let mut rng = SplitMix64(0xCAFE_BABE_1234_5678);
    let mut buf = Vec::with_capacity(len);
    let mut i = 0usize;
    while buf.len() < len {
        let a = rng.next_u64();
        let b = rng.next_u64();
        let c = rng.next_u64();
        let d = rng.next_u64();
        let entry = format!(
            "[[package]]\nname = \"crate_{i:04}\"\nversion = \"1.{}.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{a:016x}{b:016x}{c:016x}{d:016x}\"\n\n",
            i % 20
        );
        buf.extend_from_slice(entry.as_bytes());
        i += 1;
    }
    buf.truncate(len);
    buf
}

/// Classic 256-byte sliding-window Shannon entropy scanner (128-byte step, 256-bin histogram).
/// Returns `(noise_ratio, non_noise_windows_inside_stream)`.
fn shannon_scan(data: &[u8], threshold_bits: f64) -> (f64, usize) {
    const WIN: usize = 256;
    const STEP: usize = 128;
    if data.len() < WIN {
        return (0.0, 0);
    }
    let mut total_win = 0usize;
    let mut noise_win = 0usize;
    let mut off = 0usize;
    while off + WIN <= data.len() {
        let mut counts = [0u16; 256];
        for &b in &data[off..off + WIN] {
            counts[b as usize] += 1;
        }
        let mut h = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / (WIN as f64);
                h -= p * p.log2();
            }
        }
        total_win += 1;
        if h >= threshold_bits {
            noise_win += 1;
        }
        off += STEP;
    }
    (
        (noise_win as f64) / (total_win.max(1) as f64),
        total_win - noise_win,
    )
}

fn bench_workload(name: &str, data: &[u8]) {
    let mb = data.len() as f64 / (1024.0 * 1024.0);
    let analyzer = HQStreamAnalyzer::default();

    let t_hq = Instant::now();
    let report = analyzer.scan_bytes(data);
    let hq_secs = t_hq.elapsed().as_secs_f64();
    let hq_mbs = mb / hq_secs;
    let hq_noise_pct = report.noise_ratio() * 100.0;
    let hq_anomalies = report.anomalies().len();

    let t_sh = Instant::now();
    let (sh_noise, sh_non_noise) = shannon_scan(data, 6.8);
    let sh_secs = t_sh.elapsed().as_secs_f64();
    let sh_mbs = mb / sh_secs;
    let sh_noise_pct = sh_noise * 100.0;

    let speedup = sh_secs / hq_secs;
    println!(
        "{:<26} | {:>6.1} MiB/s ({:>5.1}% noise bytes, anom={}) | {:>6.1} MiB/s ({:>5.1}% noise windows, non={:<4}) | {:>5.2}x",
        name, hq_mbs, hq_noise_pct, hq_anomalies, sh_mbs, sh_noise_pct, sh_non_noise, speedup
    );
}

fn main() {
    println!("HQ-Sphere vs Shannon recomputed per 256 B window, stride 128 B, 256 bins (H >= 6.8 bits/B)");
    println!("{}", "=".repeat(110));
    println!(
        "{:<26} | {:<36} | {:<38} | Speedup",
        "Workload", "HQ-Sphere Stream (full report)", "Shannon Entropy (256-bin hist)"
    );
    println!("{}", "-".repeat(110));

    let noise_8mb = fill_noise(8 * 1024 * 1024, 0x0102_0304_0506_0708);
    // Warm up CPU frequency scaling before timed benchmarks
    let _ = HQStreamAnalyzer::default().scan_bytes(&noise_8mb[..256 * 1024]);
    let _ = shannon_scan(&noise_8mb[..256 * 1024], 6.8);

    bench_workload("Pure Noise (8 MiB)", &noise_8mb);

    let mut stego_8mb = noise_8mb.clone();
    let secret = b"SECRET_ADMIN_KEY=HQ_SPHERE_DETECTION_PROOF_256B_PAYLOAD_MARKER!!".repeat(4);
    let insert_at = 4 * 1024 * 1024;
    stego_8mb[insert_at..insert_at + 256].copy_from_slice(&secret[..256]);
    bench_workload("Stego 256B in 8 MiB Noise", &stego_8mb);

    let cyrillic_2mb = fill_cyrillic(2 * 1024 * 1024);
    bench_workload("UTF-8 Cyrillic (2 MiB)", &cyrillic_2mb);

    let lock_2mb = fill_cargo_lock_style(2 * 1024 * 1024);
    bench_workload("Cargo.lock + Hex (2 MiB)", &lock_2mb);

    let report = HQStreamAnalyzer::default().scan_bytes(&stego_8mb);
    let start = insert_at as u64;
    let end = start + 256;
    let ranges: Vec<_> = report
        .segments
        .iter()
        .filter(|s| s.kind == SegmentType::AsciiText)
        .map(|s| (s.start_byte, s.end_byte))
        .collect();
    let mut counts = [0; 3];
    for &(a, b) in &ranges {
        for (i, ok) in localization(a, b, start, end).into_iter().enumerate() {
            counts[i] += usize::from(ok);
        }
    }
    println!(
        "true=[{start},{end}) ASCII={ranges:?} signals={} intersect={} cover={} exact={}",
        ranges.len(),
        counts[0],
        counts[1],
        counts[2]
    );

    // Parallel 56-byte structural fingerprint throughput on 64 MiB
    let fp_buf = fill_noise(64 * 1024 * 1024, 0xDEAD_BEEF_CAFE_0001);
    let t_fp = Instant::now();
    let fp = process_bytes_parallel(&fp_buf);
    let fp_secs = t_fp.elapsed().as_secs_f64();
    let fp_gbs = (fp_buf.len() as f64 / 1e9) / fp_secs;
    println!(
        "HQEngine parallel 56B fingerprint (64 MiB): {:.2} GB/s (c0={:.4}, E1={:.6})",
        fp_gbs,
        fp.c0(),
        fp.energies().e1
    );
}

fn localization(a: u64, b: u64, s: u64, e: u64) -> [bool; 3] {
    [a < e && b > s, a <= s && b >= e, a == s && b == e]
}

#[test]
fn half_open_intervals() {
    assert_eq!(localization(0, 128, 128, 384), [false; 3]);
    assert_eq!(localization(384, 512, 128, 384), [false; 3]);
    assert_eq!(localization(0, 384, 128, 384), [true, true, false]);
    assert_eq!(localization(128, 384, 128, 384), [true; 3]);
}
