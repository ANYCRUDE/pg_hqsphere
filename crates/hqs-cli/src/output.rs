use hq_artifact::{audit_report_to_sarif, AuditReport, DiffKind, Severity, SnapshotDiff};
use std::io;

pub(crate) fn stdout_error(e: io::Error) -> String {
    format!("failed to write stdout: {e}")
}

macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        writeln!(std::io::stdout().lock(), $($arg)*).map_err($crate::output::stdout_error)
    }};
}

pub(crate) fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn audit(report: &AuditReport, json_out: bool, sarif_out: bool) -> Result<(), String> {
    if sarif_out {
        let sarif = audit_report_to_sarif(report);
        outln!(
            "{}",
            serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?
        )?;
    } else if json_out {
        outln!(
            "{}",
            serde_json::to_string_pretty(report).map_err(|e| e.to_string())?
        )?;
    } else {
        outln!(
            "Audit: {} ({}/{} files analyzed, {} analyzed / {} total, {} skipped)",
            report.root_label,
            report.files_scanned,
            report.files_total,
            fmt_bytes(report.analyzed_bytes),
            fmt_bytes(report.total_bytes),
            report.files_skipped
        )?;
        outln!(
            "Findings: {} High, {} Medium",
            report.high_count,
            report.medium_count
        )?;
        if report.findings.is_empty() && report.files_skipped == 0 {
            outln!("  [OK] No steganography, EOF trailer, or embedded payload anomalies found.")?;
        } else if report.findings.is_empty() {
            outln!(
                "  [PARTIAL] No anomalies found in {} analyzed file(s), but {} file(s) exceeded the size limit and were NOT verified.",
                report.files_scanned, report.files_skipped
            )?;
        } else {
            outln!("{}", "-".repeat(96))?;
            for f in &report.findings {
                let sev = match f.severity {
                    Severity::High => "HIGH  ",
                    Severity::Medium => "MEDIUM",
                    Severity::Info => "INFO  ",
                };
                outln!("  [{sev}] {}  {} — {}", f.rule_id, f.rel_path, f.message)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn diff(diff: &SnapshotDiff, json_out: bool) -> Result<(), String> {
    if json_out {
        outln!(
            "{}",
            serde_json::to_string_pretty(diff).map_err(|e| e.to_string())?
        )?;
    } else {
        outln!(
            "Diff: {} -> {} | structural_match={} unanalyzed={} added={} removed={} changed={} new_alerts={} (mode={})",
            diff.old_label,
            diff.new_label,
            diff.structural_match_count,
            diff.unanalyzed_count,
            diff.added_count,
            diff.removed_count,
            diff.changed_count,
            diff.new_security_alerts,
            diff.integrity_mode
        )?;
        outln!(
            "  unchanged_count={} byte_verified_unchanged_count={}",
            diff.unchanged_count,
            diff.byte_verified_unchanged_count
        )?;
        match diff.integrity_mode.as_str() {
            "sha256" => outln!("  SHA-256 compares content against a trusted baseline. Structural matches can include changed files.")?,
            "mixed_hqs1" => outln!("  Mixed formats: structural matches only. No digest comparison is available.")?,
            _ => outln!("  HQSNAP01: unchanged_count is a structural alias. No digest comparison is available.")?,
        }
        if diff.changes.is_empty() {
            outln!("  No differences detected in the reported comparison mode.")?;
        } else {
            outln!("{}", "-".repeat(96))?;
            for c in &diff.changes {
                let tag = match c.kind {
                    DiffKind::NewSecurityAlert => "ALERT  ",
                    DiffKind::XorObfuscated => "XOR_OBF",
                    DiffKind::BlockReordered => "REORDER",
                    DiffKind::Modified => "MOD    ",
                    DiffKind::Added => "ADD    ",
                    DiffKind::Removed => "DEL    ",
                    DiffKind::Unanalyzed => "UNANAL ",
                };
                outln!("  [{tag}] {} — {}", c.rel_path, c.detail)?;
            }
        }
    }
    Ok(())
}
