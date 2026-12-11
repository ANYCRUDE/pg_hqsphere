//! `hqs` — CLI utility for HQ-Sphere binary structural fingerprinting, streaming X-Ray,
//! zero-false-negative SimHash CSR-MIH search, and storage manifest management.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use hq_sphere::{
    audit_cache_in, default_cache_dir, manifest_path_in, process_bytes_parallel, prune_cache_in,
    scan_media_bytes, simhash_64, HQEngine, HQFingerprint, HQStreamAnalyzer, LocalSearchIndex,
    MediaFormat, DEFAULT_WINDOW_SIZE,
};

const HELP_AFTER_TEXT: &str = "\
STORAGE & MANIFEST (~/.cache/hq-sphere/):
  manifest.json        Unified registry of cached HQS3 directory indexes (paths, counts, sizes)
  idx_<fnv1a>.hqs      Compact SimHash CSR-MIH indexes (HQS3, ~16 B/chunk, lazy disk snippets)

PRIVACY:
  .hqs archives never store document text — only file paths, byte offsets, and 64-bit SimHash
  keys. Snippets are read directly from disk on demand.

EXAMPLES:
  hqs fingerprint --parallel large.bin             # 56-byte harmonic + quaternion fingerprint (7+ GB/s)
  hqs compare --parallel file_a.bin file_b.bin     # Structural (d_inv) & order (delta_theta) diff
  hqs scan suspicious.bin                          # Streaming X-Ray: segments, dipole gate & anomalies
  hqs index ~/Code --out code.hqs                  # Build compact HQS3 SimHash CSR-MIH index
  hqs search code.hqs \"POPCNT projection\" --ext rs # Exact 0% FN Hamming search filtered by extension
  hqs cache status                                 # Inspect manifest.json, cached folders & legacy files
  hqs cache prune                                  # Remove orphaned/legacy cache files";

#[derive(Parser, Debug)]
#[command(
    name = "hqs",
    version,
    about = "HQ-Sphere: 7+ GB/s binary structural fingerprinting, streaming X-Ray & 0% FN SimHash search",
    long_about = "HQ-Sphere (Harmonic Quaternion Sphere)\n\n\
        High-speed local binary intelligence & search engine in a single zero-daemon binary:\n  \
        1. Binary X-Ray & Fingerprinting  (fingerprint, compare, scan)\n  \
        2. Compact SimHash CSR-MIH Search (index, search)\n  \
        3. Cache & Manifest Registry      (cache)",
    after_help = HELP_AFTER_TEXT,
    after_long_help = HELP_AFTER_TEXT,
)]
struct Cli {
    /// Use multi-threaded rayon parallel engine (512 KB chunks) for fingerprinting/compare.
    #[arg(long, global = true)]
    parallel: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum CacheAction {
    /// Show manifest location, cached HQS3 folders, and orphaned/legacy files.
    Status,
    /// Remove orphaned or legacy-format cache files (use --all to clear tracked indexes too).
    Prune {
        /// Also delete all tracked `.hqs` indexes.
        #[arg(long)]
        all: bool,
    },
    /// Print the path to `manifest.json`.
    Path,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Compute the 56-byte Harmonic Quaternion fingerprint of a file.
    Fingerprint {
        /// Path to the input file.
        file: PathBuf,
    },
    /// Compare two files using harmonic distances (d_full, d_inv) and quaternion angle (delta_theta).
    Compare {
        /// Path to the first file.
        file_a: PathBuf,
        /// Path to the second file.
        file_b: PathBuf,
    },
    /// Stream-scan a file into classified structural segments using a sliding window.
    Scan {
        /// Path to the input file.
        file: PathBuf,
        /// Sliding window size in 64-bit words (default: 32 words = 256 bytes).
        #[arg(long, default_value_t = DEFAULT_WINDOW_SIZE)]
        window: usize,
        /// Also run multi-format media LSB steganalysis & EOF trailer check (PNG, WebP, BMP, WAV, JPEG).
        #[arg(long)]
        media: bool,
    },
    /// Recursively index text & document files into a compact HQS3 SimHash CSR-MIH index (`.hqs`).
    Index {
        /// Directory to crawl and index.
        dir: PathBuf,
        /// Output index file path (e.g. `index.hqs`).
        #[arg(long, default_value = "index.hqs")]
        out: PathBuf,
    },
    /// Query a saved `.hqs` index for the closest matching documents/chunks (0% False Negatives).
    Search {
        /// Path to the saved `.hqs` index file.
        index: PathBuf,
        /// Search query text.
        query: String,
        /// Maximum Hamming distance radius (default: 12).
        #[arg(long, default_value_t = 12)]
        max_k: u32,
        /// Maximum number of top results to display (default: 10).
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Optional lowercase extension filter (e.g. `docx`, `pdf`, `md`, `rs`).
        #[arg(long)]
        ext: Option<String>,
    },
    /// Inspect or prune local cache storage and `~/.cache/hq-sphere/manifest.json`.
    Cache {
        #[command(subcommand)]
        action: Option<CacheAction>,
    },
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn compute_fingerprint(path: &Path, parallel: bool) -> Result<(HQFingerprint, u64), String> {
    if parallel {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let len = bytes.len() as u64;
        Ok((process_bytes_parallel(&bytes), len))
    } else {
        let file =
            File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
        HQEngine::process_reader(file)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))
    }
}

fn cmd_fingerprint(path: &Path, parallel: bool) -> Result<(), String> {
    let (fp, total_bytes) = compute_fingerprint(path, parallel)?;
    let e = fp.energies();
    let q = fp.quadrupole();
    let quat = fp.quaternion;
    let raw = fp.to_bytes();

    println!(
        "File:       {} ({} bytes, mode={})",
        path.display(),
        total_bytes,
        if parallel { "parallel" } else { "sequential" }
    );
    println!("Magic:      {}", String::from_utf8_lossy(&fp.magic));
    println!("Monopole:   c0 = {:.6}", fp.c0());
    println!(
        "Dipole:     dx = {:+.6}, dy = {:+.6}, dw = {:+.6}",
        fp.dx(),
        fp.dy(),
        fp.dw()
    );
    println!(
        "Quadrupole: q1 = {:+.6}, q2 = {:+.6}, q3 = {:+.6}, q4 = {:+.6}, q5 = {:+.6}",
        q[0], q[1], q[2], q[3], q[4]
    );
    println!(
        "Energies:   E0 = {:.6}, E1 = {:.6}, E2 = {:.6}",
        e.e0, e.e1, e.e2
    );
    println!(
        "Quaternion: [{:+.6}, {:+.6}, {:+.6}, {:+.6}]",
        quat[0], quat[1], quat[2], quat[3]
    );
    println!("Hex (56B):  {}", to_hex(&raw));
    Ok(())
}

fn cmd_compare(path_a: &Path, path_b: &Path, parallel: bool) -> Result<(), String> {
    let (fp_a, size_a) = compute_fingerprint(path_a, parallel)?;
    let (fp_b, size_b) = compute_fingerprint(path_b, parallel)?;

    println!("File A:      {} ({} bytes)", path_a.display(), size_a);
    println!("File B:      {} ({} bytes)", path_b.display(), size_b);
    println!("d_full:      {:.6}", fp_a.d_full(&fp_b));
    println!("d_inv:       {:.6}", fp_a.d_inv(&fp_b));
    println!("delta_theta: {:.4} deg", fp_a.delta_theta(&fp_b));
    Ok(())
}

fn cmd_scan(path: &Path, window: usize, media: bool) -> Result<(), String> {
    if media {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let rep = scan_media_bytes(&bytes);
        println!("Media Scan: {} ({} bytes)", path.display(), bytes.len());
        println!("  Format:            {}", rep.format);
        if rep.format == MediaFormat::WavPcm {
            println!("  Sample rate / ch:  {} Hz / {} ch", rep.width, rep.height);
        } else if rep.width > 0 && rep.height > 0 {
            println!("  Dimensions:        {}x{}", rep.width, rep.height);
        }
        println!("  Trailing bytes:    {}", rep.trailing_bytes);
        println!("  LSB applicable:    {}", rep.lsb_applicable);
        if rep.lsb_applicable {
            println!("  Flat synthetic:    {}", rep.is_flat_synthetic);
            println!("  Chi2 seq prob:     {:.4}", rep.chi2_seq_prob);
            println!("  RS payload est:    {:.2}%", rep.rs_payload_est * 100.0);
            println!("  LSB suspicious:    {}", rep.lsb_suspicious);
        }
        if rep.trailing_bytes >= 16 {
            println!(
                "  [!] ALERT: {} unexpected trailing bytes appended after container EOF!",
                rep.trailing_bytes
            );
        }
        if rep.lsb_suspicious {
            println!("  [!] ALERT: Spatial/PCM LSB steganography signature detected!");
        }
        return Ok(());
    }

    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let analyzer = HQStreamAnalyzer::new(window);
    let report = analyzer
        .scan_reader(file)
        .map_err(|e| format!("failed to scan '{}': {e}", path.display()))?;

    let noise_pct = report.noise_ratio() * 100.0;
    println!(
        "Scan: {} ({} bytes) | window={} words ({} B), step={} words ({} B)",
        path.display(),
        report.total_bytes,
        analyzer.window_size(),
        analyzer.window_size() * 8,
        analyzer.step_size(),
        analyzer.step_size() * 8
    );
    println!(
        "Segments: {} | Encrypted/Noise share: {:.2}%",
        report.segments.len(),
        noise_pct
    );
    println!(
        "{:>10}  {:>10}  {:>10}  {:<22}  {:>7}  {:>7}  {:>7}  {:>8}  {:>8}",
        "START", "END", "LENGTH", "TYPE", "r3d", "mean_y", "mean_w", "e1", "cos_th"
    );
    println!("{}", "-".repeat(104));

    for seg in &report.segments {
        println!(
            "{:>10}  {:>10}  {:>10}  {:<22}  {:>7.4}  {:>+7.4}  {:>+7.4}  {:>8.5}  {:>+8.4}",
            seg.start_byte,
            seg.end_byte,
            seg.len(),
            seg.kind.to_string(),
            seg.metrics.mean_r3d,
            seg.metrics.mean_y,
            seg.metrics.mean_w,
            seg.metrics.window_e1,
            seg.metrics.mean_cos_theta
        );
    }

    let anomalies = report.anomalies();
    if !anomalies.is_empty() {
        println!();
        println!(
            "WARNING [ANOMALY]: Detected {} non-noise segment(s) embedded inside {:.2}% high-entropy noise:",
            anomalies.len(),
            noise_pct
        );
        for seg in anomalies {
            println!(
                "  - {} at offset {}..{} ({} bytes, mean_w={:+.3}, mean_y={:+.3}, e1={:.5}, r3d={:.3})",
                seg.kind,
                seg.start_byte,
                seg.end_byte,
                seg.len(),
                seg.metrics.mean_w,
                seg.metrics.mean_y,
                seg.metrics.window_e1,
                seg.metrics.mean_r3d
            );
        }
    }

    Ok(())
}

fn cmd_index(dir: &Path, out: &Path) -> Result<(), String> {
    let started = Instant::now();
    let mut index = LocalSearchIndex::new();
    let stats = index
        .index_directory(dir)
        .map_err(|e| format!("failed to index '{}': {e}", dir.display()))?;
    index
        .save(out)
        .map_err(|e| format!("failed to save index '{}': {e}", out.display()))?;
    let elapsed = started.elapsed();
    let out_size = fs::metadata(out).map(|m| m.len()).unwrap_or(0);

    println!("Indexed directory: {}", dir.display());
    println!(
        "Files indexed:     {} (skipped: {})",
        stats.files_indexed, stats.files_skipped
    );
    println!(
        "Chunks indexed:    {} across {} MIH substring buckets (4 x 16-bit tables)",
        stats.chunks_indexed,
        index.bucket_count()
    );
    println!(
        "Saved index:       {} ({} bytes) in {:.2?}",
        out.display(),
        out_size,
        elapsed
    );
    Ok(())
}

fn cmd_search(
    index_path: &Path,
    query: &str,
    max_k: u32,
    top: usize,
    ext: Option<&str>,
) -> Result<(), String> {
    let t_load = Instant::now();
    let index = LocalSearchIndex::load(index_path)
        .map_err(|e| format!("failed to load index '{}': {e}", index_path.display()))?;
    let load_time = t_load.elapsed();

    let query_hash = simhash_64(query);
    let t_search = Instant::now();
    let (results, stats) = index.search_filtered(query, max_k, top, ext);
    let search_time = t_search.elapsed();

    println!(
        "Index:  {} ({} docs, {} chunks) | loaded in {:.2?}",
        index_path.display(),
        index.doc_count(),
        index.chunk_count(),
        load_time
    );
    println!(
        "Query:  \"{}\" | simhash=0x{:016x} | max_k={}",
        query, query_hash, max_k
    );
    println!(
        "Search: {:.2?} | mode={} | lookups={} | checked {}/{} chunks (pruned {:.2}%)",
        search_time,
        if stats.used_fallback {
            "linear-fallback"
        } else {
            "MIH"
        },
        stats.table_lookups,
        stats.candidates_checked,
        stats.total_items,
        stats.pruned_ratio() * 100.0
    );

    if results.is_empty() {
        println!("\nNo matches found within Hamming distance <= {max_k}. Try increasing --max-k.");
        return Ok(());
    }

    println!();
    for (rank, r) in results.iter().enumerate() {
        println!(
            "#{:<2} [d_H={:>2}] {} (offset {})",
            rank + 1,
            r.distance,
            r.path,
            r.chunk_offset
        );
        println!("    {}", r.snippet);
    }

    Ok(())
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn cmd_cache(action: Option<CacheAction>) -> Result<(), String> {
    let dir =
        default_cache_dir().ok_or_else(|| "HOME environment variable is not set".to_string())?;
    match action.unwrap_or(CacheAction::Status) {
        CacheAction::Path => {
            println!("{}", manifest_path_in(&dir).display());
            Ok(())
        }
        CacheAction::Prune { all } => {
            let report = prune_cache_in(&dir, all)
                .map_err(|e| format!("failed to prune cache '{}': {e}", dir.display()))?;
            println!(
                "Pruned {} file(s), freed {}.",
                report.files_removed,
                fmt_bytes(report.bytes_freed)
            );
            Ok(())
        }
        CacheAction::Status => {
            let audit = audit_cache_in(&dir);
            println!("HQ-Sphere Storage & Manifest");
            println!("  Cache dir: {}", audit.cache_dir);
            println!("  Manifest:  {}", audit.manifest_path);
            println!();

            if audit.tracked_indexes.is_empty() {
                println!("Tracked cached indexes: none");
            } else {
                println!(
                    "Tracked cached indexes ({}, total {}):",
                    audit.tracked_indexes.len(),
                    fmt_bytes(audit.total_index_bytes)
                );
                println!(
                    "  {:<5}  {:<9}  {:>7}  {:>9}  {:>9}  SOURCE PATH",
                    "KIND", "FORMAT", "DOCS", "CHUNKS", "SIZE"
                );
                println!("  {}", "-".repeat(86));
                for e in &audit.tracked_indexes {
                    println!(
                        "  {:<5}  {:<9}  {:>7}  {:>9}  {:>9}  {}",
                        e.kind.to_string(),
                        e.format,
                        e.doc_count,
                        e.chunk_count,
                        fmt_bytes(e.size_bytes),
                        e.source_path
                    );
                }
            }

            if !audit.orphans.is_empty() {
                println!();
                println!(
                    "Orphaned / legacy files ({}, total {}):",
                    audit.orphans.len(),
                    fmt_bytes(audit.total_orphan_bytes)
                );
                for o in &audit.orphans {
                    let name = Path::new(&o.path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&o.path);
                    println!(
                        "  - {:<32} {:>9}  ({})",
                        name,
                        fmt_bytes(o.size_bytes),
                        o.reason
                    );
                }
                println!(
                    "  Tip: run `hqs cache prune` to free {}.",
                    fmt_bytes(audit.total_orphan_bytes)
                );
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Fingerprint { file } => cmd_fingerprint(&file, cli.parallel),
        Commands::Compare { file_a, file_b } => cmd_compare(&file_a, &file_b, cli.parallel),
        Commands::Scan {
            file,
            window,
            media,
        } => cmd_scan(&file, window, media),
        Commands::Index { dir, out } => cmd_index(&dir, &out),
        Commands::Search {
            index,
            query,
            max_k,
            top,
            ext,
        } => cmd_search(&index, &query, max_k, top, ext.as_deref()),
        Commands::Cache { action } => cmd_cache(action),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
