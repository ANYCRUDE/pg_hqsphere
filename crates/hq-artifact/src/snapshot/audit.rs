use serde::{Deserialize, Serialize};
use std::path::Path;

use super::{Snapshot, SnapshotEntry};

/// Severity level for [`AuditFinding`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational signal.
    Info,
    /// Medium-severity structural signal worth reviewing.
    Medium,
    /// High-confidence steganography, EOF trailer, or embedded payload anomaly.
    High,
}

impl Severity {
    /// SARIF 2.1.0 level string (`error`, `warning`, `note`).
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Info => "note",
        }
    }
}

/// Specific category of a security finding discovered by [`audit_snapshot`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Spatial or PCM LSB steganography detected in PNG, WebP VP8L, BMP, or WAV.
    LsbSteganography,
    /// Unexpected trailing payload appended after container EOF (`IEND`, `FF D9`, `RIFF`, BMP).
    EofTrailingPayload,
    /// Structured/plaintext anomaly embedded inside high-entropy encrypted/compressed data.
    EmbeddedBlobAnomaly,
    /// Unexpected high-entropy content inside a typically text/source extension.
    UnexpectedEncryptedSource,
}

impl FindingKind {
    /// Stable SARIF rule identifier.
    pub fn rule_id(self) -> &'static str {
        match self {
            FindingKind::LsbSteganography => "HQ001",
            FindingKind::EofTrailingPayload => "HQ002",
            FindingKind::EmbeddedBlobAnomaly => "HQ003",
            FindingKind::UnexpectedEncryptedSource => "HQ004",
        }
    }
}

/// Single security finding emitted by [`audit_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditFinding {
    /// SARIF rule identifier (`HQ001`..`HQ004`).
    pub rule_id: String,
    /// Category of finding.
    pub kind: FindingKind,
    /// Severity level.
    pub severity: Severity,
    /// Relative path inside the snapshot.
    pub rel_path: String,
    /// Human-readable technical explanation with exact metrics.
    pub message: String,
}

/// Aggregated audit report produced by [`audit_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReport {
    /// Label of the audited snapshot/directory.
    pub root_label: String,
    /// Number of files whose contents were actually analyzed (excludes size-skipped files).
    pub files_scanned: usize,
    /// Total files recorded in the snapshot (`files_scanned + files_skipped`).
    #[serde(default)]
    pub files_total: usize,
    /// Total bytes across all entries in the snapshot.
    pub total_bytes: u64,
    /// Bytes across analyzed entries only (excludes size-skipped files).
    #[serde(default)]
    pub analyzed_bytes: u64,
    /// Count of files skipped due to size limit (`FLAG_SKIPPED_LARGE`).
    pub files_skipped: usize,
    /// Relative paths of files skipped due to size limit.
    #[serde(default)]
    pub skipped_files: Vec<String>,
    /// True when every recorded file in the snapshot was analyzed (`files_skipped == 0`).
    #[serde(default)]
    pub complete: bool,
    /// Count of `High` severity findings.
    pub high_count: usize,
    /// Count of `Medium` severity findings.
    pub medium_count: usize,
    /// Detailed findings sorted by severity (High first), then path.
    pub findings: Vec<AuditFinding>,
}

fn is_typically_source_extension(path: &str) -> bool {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "rs" | "py"
                | "js"
                | "ts"
                | "tsx"
                | "jsx"
                | "go"
                | "c"
                | "h"
                | "cpp"
                | "hpp"
                | "java"
                | "rb"
                | "php"
                | "sh"
                | "sql"
                | "md"
                | "txt"
                | "toml"
                | "yaml"
                | "yml"
                | "json"
                | "xml"
                | "html"
                | "css"
        )
    )
}

pub(super) fn has_unexpected_encrypted_source(e: &SnapshotEntry) -> bool {
    !e.skipped_large()
        && e.size_bytes >= 4096
        && e.noise_ratio >= 0.90
        && e.media_format == 0
        && is_typically_source_extension(&e.rel_path)
}

/// Audits every entry in a [`Snapshot`] for steganography, EOF trailers, embedded
/// plaintext anomalies inside encrypted blobs, and unexpected encrypted source files.
pub fn audit_snapshot(snap: &Snapshot) -> AuditReport {
    let mut findings = Vec::new();
    let mut files_skipped = 0usize;
    let mut skipped_files = Vec::new();
    let mut analyzed_bytes = 0u64;

    for e in &snap.entries {
        if e.skipped_large() {
            files_skipped += 1;
            skipped_files.push(e.rel_path.clone());
            continue;
        }
        analyzed_bytes = analyzed_bytes.saturating_add(e.size_bytes);

        if e.lsb_suspicious() {
            findings.push(AuditFinding {
                rule_id: FindingKind::LsbSteganography.rule_id().to_string(),
                kind: FindingKind::LsbSteganography,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "Spatial/PCM LSB steganography signature in {} (RS payload est = {:.2}%)",
                    e.format_enum(),
                    e.rs_payload_est * 100.0
                ),
            });
        }

        if e.trailing_bytes >= 16 {
            findings.push(AuditFinding {
                rule_id: FindingKind::EofTrailingPayload.rule_id().to_string(),
                kind: FindingKind::EofTrailingPayload,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "{} unexpected trailing bytes appended after {} container EOF",
                    e.trailing_bytes,
                    e.format_enum()
                ),
            });
        }

        if e.media_format == 0 && e.anomaly_count > 0 {
            findings.push(AuditFinding {
                rule_id: FindingKind::EmbeddedBlobAnomaly.rule_id().to_string(),
                kind: FindingKind::EmbeddedBlobAnomaly,
                severity: Severity::High,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "{} structured/plaintext anomaly(s) embedded inside {:.1}% high-entropy blob (first at offset {} len {} B)",
                    e.anomaly_count,
                    e.noise_ratio * 100.0,
                    e.first_anomaly_offset,
                    e.first_anomaly_len
                ),
            });
        }

        if has_unexpected_encrypted_source(e) {
            findings.push(AuditFinding {
                rule_id: FindingKind::UnexpectedEncryptedSource.rule_id().to_string(),
                kind: FindingKind::UnexpectedEncryptedSource,
                severity: Severity::Medium,
                rel_path: e.rel_path.clone(),
                message: format!(
                    "Source/text extension contains {:.1}% high-entropy encrypted/compressed data ({} B)",
                    e.noise_ratio * 100.0,
                    e.size_bytes
                ),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();

    let files_total = snap.entries.len();
    let files_scanned = files_total.saturating_sub(files_skipped);

    AuditReport {
        root_label: snap.root_label.clone(),
        files_scanned,
        files_total,
        total_bytes: snap.total_bytes,
        analyzed_bytes,
        files_skipped,
        skipped_files,
        complete: files_skipped == 0,
        high_count,
        medium_count,
        findings,
    }
}

// Encode the UTF-8 bytes as a relative URI. A literal '#' starts a fragment in SARIF.
fn artifact_uri(path: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut uri = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            uri.push('%');
            uri.push(char::from(HEX[(byte >> 4) as usize]));
            uri.push(char::from(HEX[(byte & 15) as usize]));
        }
    }
    uri
}

/// Renders an [`AuditReport`] as SARIF 2.1.0 with snapshot-relative location URIs.
pub fn audit_report_to_sarif(report: &AuditReport) -> serde_json::Value {
    let rules = serde_json::json!([
        {
            "id": "HQ001",
            "name": "LsbSteganography",
            "shortDescription": { "text": "Spatial/PCM LSB steganography signature detected" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ002",
            "name": "EofTrailingPayload",
            "shortDescription": { "text": "Unexpected trailing payload appended after media container EOF" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ003",
            "name": "EmbeddedBlobAnomaly",
            "shortDescription": { "text": "Structured/plaintext payload embedded inside high-entropy blob" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "HQ004",
            "name": "UnexpectedEncryptedSource",
            "shortDescription": { "text": "Source or text file contains unexpected high-entropy encrypted data" },
            "defaultConfiguration": { "level": "warning" }
        }
    ]);

    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": f.message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": artifact_uri(&f.rel_path) }
                        }
                    }
                ]
            })
        })
        .collect();

    let notifications: Vec<serde_json::Value> = report
        .skipped_files
        .iter()
        .map(|path| {
            serde_json::json!({
                "level": "warning",
                "message": {
                    "text": format!("Skipped file exceeded analysis size limit and was not audited: {path}")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": artifact_uri(path) }
                        }
                    }
                ]
            })
        })
        .collect();

    let mut invocation = serde_json::json!({
        "executionSuccessful": true,
    });
    if !notifications.is_empty() {
        invocation["toolExecutionNotifications"] = serde_json::Value::Array(notifications);
    }

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HQ-Sphere Audit",
                        "informationUri": "https://github.com/ANYCRUDE/pg_hqsphere",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules
                    }
                },
                "invocations": [invocation],
                "properties": {
                    "filesScanned": report.files_scanned,
                    "filesTotal": report.files_total,
                    "filesSkipped": report.files_skipped,
                    "complete": report.complete
                },
                "results": results
            }
        ]
    })
}
