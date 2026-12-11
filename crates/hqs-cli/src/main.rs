//! `hqs` — CLI utility for HQ-Sphere binary structural fingerprinting, streaming X-Ray,
//! zero-false-negative SimHash CSR-MIH search, and storage manifest management.

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use hq_artifact::{
    audit_cache_in, audit_report_to_sarif, audit_snapshot, build_snapshot, default_cache_dir,
    diff_snapshots, export_snapshot_jsonl, export_snapshot_pg_sql, export_stream_log_jsonl,
    export_stream_log_pg_sql, load_snapshot, manifest_path_in, prune_cache_in, read_stream_log,
    save_snapshot, watch_reader, DiffKind, LocalSearchIndex, Severity, SnapshotOptions,
    StreamLogWriter, HQSLOG_MAGIC, HQSNAP_MAGIC,
};
use hq_core::{
    process_bytes_parallel, simhash_64, HQEngine, HQFingerprint, HQStreamAnalyzer,
    DEFAULT_WINDOW_SIZE,
};
use hq_stego::{scan_media_bytes, MediaFormat};

const HELP_AFTER_TEXT: &str = "\
STORAGE & MANIFEST (~/.cache/hq-sphere/):
  manifest.json        Unified registry of cached HQS3 directory indexes (paths, counts, sizes)
  idx_<fnv1a>.hqs      Compact SimHash CSR-MIH indexes (HQS3, ~16 B/chunk, lazy disk snippets)

PRIVACY:
  .hqs & .hqsnap archives never store raw document/file text — only paths, sizes, 56-byte HQS1
  fingerprints, 64-bit SimHash keys, and compact anomaly telemetry.

EXAMPLES:
  hqs snapshot ./repo --out v1.hqsnap              # Compact CRC32-verified directory integrity snapshot
  hqs audit ./repo --sarif > hqs.sarif             # Supply-chain & stego audit (JSON / SARIF 2.1.0)
  hqs diff v1.hqsnap v2.hqsnap --strict            # Algebraic diff (XOR, block swaps, new stego alerts)
  hqs export v1.hqsnap --format sql | psql         # Ingest snapshot directly into PostgreSQL pg_hqsphere
  hqs fingerprint --parallel large.bin             # 56-byte harmonic + quaternion fingerprint (7+ GB/s)
  hqs scan --media photo.webp                      # Auto-detect LSB stego & EOF trailers (6 formats)
  hqs index ~/Code --out code.hqs                  # Build compact HQS3 SimHash CSR-MIH index";

#[derive(Parser, Debug)]
#[command(
    name = "hqs",
    version,
    about = "HQ-Sphere: 7+ GB/s binary fingerprinting, supply-chain snapshots/audit, media stego & 0% FN search",
    long_about = "HQ-Sphere (Harmonic Quaternion Sphere)\n\n\
        High-speed local binary intelligence & search engine in a single zero-daemon binary:\n  \
        1. Integrity Snapshots & Audit    (snapshot, audit, diff, export)\n  \
        2. Binary X-Ray & Media Stego     (fingerprint, compare, scan)\n  \
        3. Compact SimHash CSR-MIH Search (index, search)\n  \
        4. Cache & Manifest Registry      (cache)",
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

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ExportFormat {
    /// Newline-delimited JSON (one file entry per line).
    Jsonl,
    /// Ready-to-run PostgreSQL SQL (CREATE TABLE + INSERT for pg_hqsphere).
    Sql,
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
    /// Build a compact CRC32-verified `.hqsnap` integrity & stego snapshot of a directory tree.
    Snapshot {
        /// Directory to scan in parallel.
        dir: PathBuf,
        /// Output `.hqsnap` file path.
        #[arg(long, default_value = "snapshot.hqsnap")]
        out: PathBuf,
        /// Print summary as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Audit a directory or saved `.hqsnap` file for LSB stego, EOF trailers, and embedded anomalies.
    Audit {
        /// Directory path or `.hqsnap` archive path.
        target: PathBuf,
        /// Output structured JSON report.
        #[arg(long)]
        json: bool,
        /// Output SARIF 2.1.0 JSON for GitHub Code Scanning / CI security tabs.
        #[arg(long)]
        sarif: bool,
        /// Exit with code 2 if any High-severity findings are detected (for CI/CD gates).
        #[arg(long)]
        strict: bool,
    },
    /// Algebraic structural & security diff between two `.hqsnap` snapshots (XOR, block swaps, new alerts).
    Diff {
        /// Baseline `.hqsnap` snapshot.
        old: PathBuf,
        /// Target `.hqsnap` snapshot.
        new: PathBuf,
        /// Output structured JSON diff.
        #[arg(long)]
        json: bool,
        /// Exit with code 2 if any new security alerts were introduced.
        #[arg(long)]
        strict: bool,
    },
    /// Export a `.hqsnap` or `.hqlog` artifact to JSONL or ready-to-run PostgreSQL SQL (`pg_hqsphere`).
    Export {
        /// Path to the `.hqsnap` or `.hqlog` file (auto-detected by magic header).
        snapshot: PathBuf,
        /// Output format (`jsonl` or `sql`).
        #[arg(long, value_enum, default_value_t = ExportFormat::Jsonl)]
        format: ExportFormat,
        /// Target PostgreSQL table name (when `--format sql`).
        #[arg(long)]
        table: Option<String>,
    },
    /// Watch a live byte stream (stdin, pipe, or file) for encryption bursts, shifts & embedded anomalies.
    Watch {
        /// Optional input file/pipe path (omit or pass `-` to read from stdin).
        input: Option<PathBuf>,
        /// Optional append-only `.hqlog` file path (96 B/window, per-record CRC32).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Analysis window size in KiB (default: 64 KiB).
        #[arg(long, default_value_t = 64)]
        chunk_kb: usize,
        /// Source label hashed into `source_hash` (default: `stdin` or file name).
        #[arg(long)]
        source: Option<String>,
        /// Emit one JSON object per window (JSONL).
        #[arg(long)]
        jsonl: bool,
        /// Print only windows that triggered an alert.
        #[arg(long)]
        alerts_only: bool,
        /// Exit with code 2 if any high-priority alert (encryption burst or embedded anomaly) occurred.
        #[arg(long)]
        strict: bool,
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

fn cmd_snapshot(dir: &Path, out: &Path, json_out: bool) -> Result<ExitCode, String> {
    let started = Instant::now();
    let snap = build_snapshot(dir, &SnapshotOptions::default())
        .map_err(|e| format!("failed to snapshot '{}': {e}", dir.display()))?;
    let written = save_snapshot(&snap, out)
        .map_err(|e| format!("failed to write snapshot '{}': {e}", out.display()))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let alerts = snap
        .entries
        .iter()
        .filter(|e| e.has_security_alert())
        .count();

    if json_out {
        let payload = serde_json::json!({
            "root_label": snap.root_label,
            "files": snap.entries.len(),
            "total_bytes": snap.total_bytes,
            "snapshot_path": out.display().to_string(),
            "snapshot_bytes": written,
            "bytes_per_file": if snap.entries.is_empty() { 0.0 } else { written as f64 / snap.entries.len() as f64 },
            "security_alerts": alerts,
            "elapsed_ms": elapsed_ms,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Snapshot: {} ({} files, {})",
            dir.display(),
            snap.entries.len(),
            fmt_bytes(snap.total_bytes)
        );
        println!(
            "Output:   {} ({}, {:.1} B/file) in {:.1} ms",
            out.display(),
            fmt_bytes(written as u64),
            if snap.entries.is_empty() {
                0.0
            } else {
                written as f64 / snap.entries.len() as f64
            },
            elapsed_ms
        );
        if alerts > 0 {
            println!(
                "Alerts:   {} file(s) with security anomalies — run `hqs audit {}` for details.",
                alerts,
                out.display()
            );
        } else {
            println!("Alerts:   0 security anomalies detected.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_audit(
    target: &Path,
    json_out: bool,
    sarif_out: bool,
    strict: bool,
) -> Result<ExitCode, String> {
    let snap = if target.is_dir() {
        build_snapshot(target, &SnapshotOptions::default())
            .map_err(|e| format!("failed to scan directory '{}': {e}", target.display()))?
    } else {
        load_snapshot(target)
            .map_err(|e| format!("failed to load snapshot '{}': {e}", target.display()))?
    };

    let report = audit_snapshot(&snap);

    if sarif_out {
        let sarif = audit_report_to_sarif(&report);
        println!(
            "{}",
            serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?
        );
    } else if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Audit: {} ({} files, {}, {} skipped)",
            report.root_label,
            report.files_scanned,
            fmt_bytes(report.total_bytes),
            report.files_skipped
        );
        println!(
            "Findings: {} High, {} Medium",
            report.high_count, report.medium_count
        );
        if report.findings.is_empty() {
            println!("  [OK] No steganography, EOF trailer, or embedded payload anomalies found.");
        } else {
            println!("{}", "-".repeat(96));
            for f in &report.findings {
                let sev = match f.severity {
                    Severity::High => "HIGH  ",
                    Severity::Medium => "MEDIUM",
                    Severity::Info => "INFO  ",
                };
                println!("  [{sev}] {}  {} — {}", f.rule_id, f.rel_path, f.message);
            }
        }
    }

    if strict && report.high_count > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_diff(
    old_path: &Path,
    new_path: &Path,
    json_out: bool,
    strict: bool,
) -> Result<ExitCode, String> {
    let old_snap = load_snapshot(old_path)
        .map_err(|e| format!("failed to load baseline '{}': {e}", old_path.display()))?;
    let new_snap = load_snapshot(new_path)
        .map_err(|e| format!("failed to load target '{}': {e}", new_path.display()))?;
    let diff = diff_snapshots(&old_snap, &new_snap);

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&diff).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "Diff: {} -> {} | unchanged={} added={} removed={} changed={} new_alerts={}",
            diff.old_label,
            diff.new_label,
            diff.unchanged_count,
            diff.added_count,
            diff.removed_count,
            diff.changed_count,
            diff.new_security_alerts
        );
        if diff.changes.is_empty() {
            println!("  [OK] Snapshots are structurally identical.");
        } else {
            println!("{}", "-".repeat(96));
            for c in &diff.changes {
                let tag = match c.kind {
                    DiffKind::NewSecurityAlert => "ALERT  ",
                    DiffKind::XorObfuscated => "XOR_OBF",
                    DiffKind::BlockReordered => "REORDER",
                    DiffKind::Modified => "MOD    ",
                    DiffKind::Added => "ADD    ",
                    DiffKind::Removed => "DEL    ",
                };
                println!("  [{tag}] {} — {}", c.rel_path, c.detail);
            }
        }
    }

    if strict && diff.new_security_alerts > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_export(path: &Path, format: ExportFormat, table: Option<&str>) -> Result<ExitCode, String> {
    let mut magic = [0u8; 8];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|e| format!("failed to read header of '{}': {e}", path.display()))?;

    if &magic == HQSNAP_MAGIC {
        let snap = load_snapshot(path)
            .map_err(|e| format!("failed to load snapshot '{}': {e}", path.display()))?;
        match format {
            ExportFormat::Jsonl => {
                let text = export_snapshot_jsonl(&snap).map_err(|e| e.to_string())?;
                print!("{text}");
            }
            ExportFormat::Sql => {
                let sql = export_snapshot_pg_sql(&snap, table.unwrap_or("hq_snapshots"));
                print!("{sql}");
            }
        }
        Ok(ExitCode::SUCCESS)
    } else if &magic == HQSLOG_MAGIC {
        let records = read_stream_log(path)
            .map_err(|e| format!("failed to load stream log '{}': {e}", path.display()))?;
        match format {
            ExportFormat::Jsonl => {
                let text = export_stream_log_jsonl(&records).map_err(|e| e.to_string())?;
                print!("{text}");
            }
            ExportFormat::Sql => {
                let sql = export_stream_log_pg_sql(&records, table.unwrap_or("hq_stream_logs"));
                print!("{sql}");
            }
        }
        Ok(ExitCode::SUCCESS)
    } else {
        Err(format!(
            "unsupported artifact magic in '{}' (expected HQSNAP01 or HQSLOG01)",
            path.display()
        ))
    }
}

fn cmd_watch(
    input: Option<&Path>,
    out: Option<&Path>,
    chunk_kb: usize,
    source: Option<&str>,
    jsonl: bool,
    alerts_only: bool,
    strict: bool,
) -> Result<ExitCode, String> {
    let chunk_bytes = chunk_kb.max(1) * 1024;
    let use_stdin = match input {
        None => true,
        Some(p) => p == Path::new("-"),
    };
    let source_name = source.map(str::to_string).unwrap_or_else(|| {
        if use_stdin {
            "stdin".to_string()
        } else {
            input
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("stream")
                .to_string()
        }
    });

    let mut writer = match out {
        Some(p) => Some(
            StreamLogWriter::open_append(p)
                .map_err(|e| format!("failed to open stream log '{}': {e}", p.display()))?,
        ),
        None => None,
    };

    let reader: Box<dyn io::Read> = if use_stdin {
        Box::new(io::stdin().lock())
    } else {
        let p = input.expect("checked non-stdin path");
        Box::new(File::open(p).map_err(|e| format!("failed to open '{}': {e}", p.display()))?)
    };

    let summary = watch_reader(reader, &source_name, chunk_bytes, writer.as_mut(), |rec| {
        if alerts_only && !rec.has_any_alert() {
            return;
        }
        if jsonl {
            if let Ok(line) = serde_json::to_string(rec) {
                println!("{line}");
            }
        } else {
            println!(
                "off={:>10}  len={:>7}  noise={:>5.1}%  anom={:>2}  [{}]",
                rec.stream_offset,
                rec.chunk_len,
                rec.noise_ratio * 100.0,
                rec.anomaly_count,
                rec.alert_labels()
            );
        }
    })
    .map_err(|e| format!("watch failed: {e}"))?;

    if !jsonl {
        eprintln!(
            "Watch complete ({}): {} windows, {} | bursts={} embedded={} shifts={}",
            summary.source,
            summary.windows_analyzed,
            fmt_bytes(summary.total_bytes),
            summary.encryption_burst_windows,
            summary.embedded_anomaly_windows,
            summary.structural_shift_windows,
        );
    }

    if strict && (summary.encryption_burst_windows > 0 || summary.embedded_anomaly_windows > 0) {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result: Result<ExitCode, String> = match cli.command {
        Commands::Fingerprint { file } => {
            cmd_fingerprint(&file, cli.parallel).map(|()| ExitCode::SUCCESS)
        }
        Commands::Compare { file_a, file_b } => {
            cmd_compare(&file_a, &file_b, cli.parallel).map(|()| ExitCode::SUCCESS)
        }
        Commands::Scan {
            file,
            window,
            media,
        } => cmd_scan(&file, window, media).map(|()| ExitCode::SUCCESS),
        Commands::Index { dir, out } => cmd_index(&dir, &out).map(|()| ExitCode::SUCCESS),
        Commands::Search {
            index,
            query,
            max_k,
            top,
            ext,
        } => cmd_search(&index, &query, max_k, top, ext.as_deref()).map(|()| ExitCode::SUCCESS),
        Commands::Cache { action } => cmd_cache(action).map(|()| ExitCode::SUCCESS),
        Commands::Snapshot { dir, out, json } => cmd_snapshot(&dir, &out, json),
        Commands::Audit {
            target,
            json,
            sarif,
            strict,
        } => cmd_audit(&target, json, sarif, strict),
        Commands::Diff {
            old,
            new,
            json,
            strict,
        } => cmd_diff(&old, &new, json, strict),
        Commands::Export {
            snapshot,
            format,
            table,
        } => cmd_export(&snapshot, format, table.as_deref()),
        Commands::Watch {
            input,
            out,
            chunk_kb,
            source,
            jsonl,
            alerts_only,
            strict,
        } => cmd_watch(
            input.as_deref(),
            out.as_deref(),
            chunk_kb,
            source.as_deref(),
            jsonl,
            alerts_only,
            strict,
        ),
    };

    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
