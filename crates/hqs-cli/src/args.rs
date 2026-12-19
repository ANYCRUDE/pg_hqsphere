use clap::{Parser, Subcommand, ValueEnum};
use hq_core::DEFAULT_WINDOW_SIZE;
use std::path::PathBuf;

const HELP_AFTER_TEXT: &str = "\
STORAGE & MANIFEST (~/.cache/hq-sphere/):
  manifest.json        Unified registry of cached HQS3 directory indexes (paths, counts, sizes)
  idx_<fnv1a>.hqs      Compact SimHash CSR-MIH indexes (HQS3, ~16 B/chunk, lazy disk snippets)

LIMITS:
  Paths and metadata may be sensitive. CRC32 checks for damage. Matching HQS1 fingerprints
  do not prove byte equality. Search is exact within the radius on indexed SimHash keys only.
  Exit 1 indicates a usage or I/O error. Exit 2 indicates a finding in strict mode.

EXAMPLES:
  hqs snapshot ./repo --out v1.hqsnap              # Structural snapshot with CRC32
  hqs audit v1.hqsnap --sarif > hqs.sarif         # SARIF 2.1.0
  hqs diff v1.hqsnap v2.hqsnap --strict            # Fail on new high-severity alerts
  hqs export v1.hqsnap --format sql > import.sql   # Review before importing into PostgreSQL
  hqs fingerprint --parallel large.bin             # Floating-point rounding can vary
  hqs scan --summary large.bin                     # Bounded memory for a fixed window
  hqs scan --media photo.webp                      # VP8L supports LSB checks, VP8 only trailers
  hqs index ./repo --out code.hqs                  # Index eligible text documents";

#[derive(Parser, Debug)]
#[command(
    name = "hqs",
    version,
    about = "Local structural fingerprints, snapshots, anomaly reports and SimHash search",
    long_about = "HQ-Sphere (Harmonic Quaternion Sphere)\n\n\
        Local file analysis and search\n  \
        1. Structural Snapshots & Audit   (snapshot, audit, diff, export)\n  \
        2. File & Stream Analysis         (fingerprint, compare, scan, watch)\n  \
        3. Compact SimHash CSR-MIH Search (index, search)\n  \
        4. Cache & Manifest Registry      (cache)",
    after_help = HELP_AFTER_TEXT,
    after_long_help = HELP_AFTER_TEXT,
)]
pub(crate) struct Cli {
    /// Use Rayon for fingerprinting and comparison. Floating-point results can differ slightly.
    #[arg(long, global = true)]
    pub(crate) parallel: bool,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum ExportFormat {
    /// Newline-delimited JSON (one file entry per line).
    Jsonl,
    /// Ready-to-run PostgreSQL SQL (CREATE TABLE + INSERT for pg_hqsphere).
    Sql,
    /// PostgreSQL snapshot export with an extra nullable content_sha256 column.
    #[value(name = "sql-sha256")]
    SqlSha256,
}

#[derive(Subcommand, Debug)]
pub(crate) enum CacheAction {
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
pub(crate) enum Commands {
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
        /// Print counts, noise share and the first anomaly without storing segments.
        #[arg(long, conflicts_with = "media")]
        summary: bool,
        /// Check media trailers and supported LSB patterns. JPEG and lossy WebP support trailers only.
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
    /// Find documents by Hamming distance between indexed 64-bit SimHashes.
    /// Plain-text previews check the chunk boundary and key in the prefix read.
    /// A later NUL or invalid UTF-8 can still exclude the file on re-indexing.
    Search {
        /// Path to the saved `.hqs` index file.
        index: PathBuf,
        /// Search query text.
        query: String,
        /// Maximum Hamming radius (0..=64, linear scan from 16).
        #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u32).range(0..=64))]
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
    /// Build HQSNAP02 with SHA-256 and CRC32. Files over 64 MiB are recorded as skipped.
    Snapshot {
        /// Directory to scan in parallel.
        dir: PathBuf,
        /// Write HQSNAP01 without digests for older readers.
        #[arg(long)]
        legacy: bool,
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
        /// Exit 2 for high-severity findings. Skipped files alone produce a warning.
        #[arg(long)]
        strict: bool,
    },
    /// Compare structures, alerts and (for two HQSNAP02 snapshots) SHA-256.
    /// HQSNAP01 supports structural comparisons only. Mixed pairs never count
    /// as unchanged. Only new high alerts cause exit 2 with --strict.
    Diff {
        /// Baseline `.hqsnap` snapshot.
        old: PathBuf,
        /// Target `.hqsnap` snapshot.
        new: PathBuf,
        /// Output structured JSON diff.
        #[arg(long)]
        json: bool,
        /// Exit 2 on new high-severity alerts. Coverage gaps are reported separately.
        #[arg(long)]
        strict: bool,
    },
    /// Export a `.hqsnap` or `.hqlog` artifact to JSONL or ready-to-run PostgreSQL SQL (`pg_hqsphere`).
    Export {
        /// Path to the `.hqsnap` or `.hqlog` file (auto-detected by magic header).
        snapshot: PathBuf,
        /// Output format. sql-sha256 is available only for snapshots.
        #[arg(long, value_enum, default_value_t = ExportFormat::Jsonl)]
        format: ExportFormat,
        /// Target PostgreSQL table name for SQL export.
        #[arg(long)]
        table: Option<String>,
    },
    /// Watch stdin, a pipe or a file for statistical changes and embedded anomalies.
    Watch {
        /// Optional input file/pipe path (omit or pass `-` to read from stdin).
        input: Option<PathBuf>,
        /// Append-only `.hqlog` regular file (single writer, 96 B/window, CRC32).
        /// Use a separate output file. New Unix logs request mode 0600.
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
