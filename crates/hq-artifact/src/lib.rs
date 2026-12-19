//! HQ-Sphere portable binary artifacts (`.hqsnap`), supply-chain audit (JSON / SARIF 2.1.0),
//! algebraic structural diffing, PostgreSQL export, document extractors, and compact `HQS3`
//! SimHash CSR-MIH local search.

mod atomic_write;
mod codec;

pub use codec::fingerprint_hex;
pub mod extract;
pub mod manifest;
pub mod search;
pub mod snapshot;
pub mod streamlog;

pub use manifest::{
    audit_cache_in, default_cache_dir, fast_cache_file_in, manifest_path_in, prune_cache_in,
    record_cached_index, CacheAuditReport, CacheIndexKind, CacheOrphan, CachedIndexEntry,
    PruneReport, StorageManifest, MANIFEST_SCHEMA_VERSION,
};
pub use search::{
    chunk_text, collect_supported_files, format_snippet, read_snippet_from_disk, should_skip_dir,
    DocRef, IndexStats, LocalSearchIndex, SearchResult, DEFAULT_CHUNK_CHARS, DEFAULT_OVERLAP_CHARS,
};
pub use snapshot::{
    audit_report_to_sarif, audit_snapshot, build_snapshot, crc32_ieee, decode_snapshot,
    diff_snapshots, encode_snapshot, export_snapshot_jsonl, export_snapshot_pg_sql,
    export_snapshot_pg_sql_with_sha256, load_snapshot, save_snapshot, try_encode_snapshot,
    AuditFinding, AuditReport, DiffEntry, DiffKind, FindingKind, Severity, Snapshot, SnapshotDiff,
    SnapshotEntry, SnapshotOptions, HQSNAP_MAGIC, HQSNAP_V1_MAGIC, HQSNAP_VERSION,
};
pub use streamlog::{
    export_stream_log_jsonl, export_stream_log_pg_sql, read_stream_log, source_tag_u32,
    watch_reader, StreamLogRecord, StreamLogWriter, WatchSummary, ALERT_EMBEDDED_ANOMALY,
    ALERT_ENCRYPTION_BURST, ALERT_STRUCTURAL_SHIFT, DEFAULT_WATCH_CHUNK_BYTES, HQSLOG_HEADER_SIZE,
    HQSLOG_MAGIC, HQSLOG_RECORD_SIZE, HQSLOG_VERSION,
};
