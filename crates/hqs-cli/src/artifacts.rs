use crate::args::ExportFormat;
use crate::output::{self, fmt_bytes};
use hq_artifact::{
    audit_snapshot, build_snapshot, diff_snapshots, export_snapshot_jsonl, export_snapshot_pg_sql,
    export_stream_log_jsonl, export_stream_log_pg_sql, load_snapshot, read_stream_log,
    save_snapshot, SnapshotOptions, HQSLOG_MAGIC, HQSNAP_MAGIC,
};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

pub(crate) fn cmd_snapshot(
    dir: &Path,
    out: &Path,
    json_out: bool,
    legacy: bool,
) -> Result<ExitCode, String> {
    let started = Instant::now();
    let snap = hq_artifact::snapshot::build_snapshot_excluding(
        dir,
        &SnapshotOptions::default(),
        Some(out),
    )
    .map_err(|e| format!("failed to snapshot '{}': {e}", dir.display()))?;
    let snap = if legacy { snap.into_legacy() } else { snap };
    let written = save_snapshot(&snap, out)
        .map_err(|e| format!("failed to write snapshot '{}': {e}", out.display()))?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let alerts = snap
        .entries
        .iter()
        .filter(|e| e.has_security_alert())
        .count();

    let skipped = snap.entries.iter().filter(|e| e.skipped_large()).count();
    let analyzed = snap.entries.len() - skipped;
    if json_out {
        let payload = serde_json::json!({
            "snapshot_version": snap.version,
            "root_label": snap.root_label,
            "files": snap.entries.len(),
            "files_total": snap.entries.len(),
            "files_scanned": analyzed,
            "files_skipped": skipped,
            "complete": skipped == 0,
            "total_bytes": snap.total_bytes,
            "snapshot_path": out.display().to_string(),
            "snapshot_bytes": written,
            "bytes_per_file": if snap.entries.is_empty() { 0.0 } else { written as f64 / snap.entries.len() as f64 },
            "security_alerts": alerts,
            "elapsed_ms": elapsed_ms,
        });
        outln!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        )?;
    } else {
        outln!(
            "Snapshot: {} ({} files, {} analyzed, {} skipped, {})",
            dir.display(),
            snap.entries.len(),
            analyzed,
            skipped,
            fmt_bytes(snap.total_bytes)
        )?;
        outln!(
            "Output:   {} ({}, {:.1} B/file) in {:.1} ms",
            out.display(),
            fmt_bytes(written as u64),
            if snap.entries.is_empty() {
                0.0
            } else {
                written as f64 / snap.entries.len() as f64
            },
            elapsed_ms
        )?;
        if alerts > 0 {
            outln!(
                "Alerts:   {} file(s) with security anomalies — run `hqs audit {}` for details.",
                alerts,
                out.display()
            )?;
        } else {
            outln!("Alerts:   0 high-severity findings in analyzed files.")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn cmd_audit(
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

    output::audit(&report, json_out, sarif_out)?;
    if strict && report.files_skipped > 0 {
        eprintln!(
            "warning: audit incomplete — {} file(s) skipped (exceeded size limit)",
            report.files_skipped
        );
    }

    if strict && report.high_count > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub(crate) fn cmd_diff(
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

    output::diff(&diff, json_out)?;
    if strict && diff.new_security_alerts > 0 {
        Ok(ExitCode::from(2))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub(crate) fn cmd_export(
    path: &Path,
    format: ExportFormat,
    table: Option<&str>,
) -> Result<ExitCode, String> {
    let mut magic = [0u8; 8];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|e| format!("failed to read header of '{}': {e}", path.display()))?;

    let text = if &magic == HQSNAP_MAGIC || &magic == hq_artifact::HQSNAP_V1_MAGIC {
        let snap = load_snapshot(path)
            .map_err(|e| format!("failed to load snapshot '{}': {e}", path.display()))?;
        if matches!(format, ExportFormat::Sql | ExportFormat::SqlSha256)
            && snap.entries.iter().any(|entry| entry.skipped_large())
        {
            eprintln!("warning: skipped files have placeholder values in the SQL schema. Use JSONL media_flags for coverage.");
        }
        match format {
            ExportFormat::SqlSha256 => hq_artifact::export_snapshot_pg_sql_with_sha256(
                &snap,
                table.unwrap_or("hq_snapshots_sha256"),
            ),
            ExportFormat::Jsonl => export_snapshot_jsonl(&snap).map_err(|e| e.to_string())?,
            ExportFormat::Sql => export_snapshot_pg_sql(&snap, table.unwrap_or("hq_snapshots")),
        }
    } else if &magic == HQSLOG_MAGIC {
        let records = read_stream_log(path)
            .map_err(|e| format!("failed to load stream log '{}': {e}", path.display()))?;
        match format {
            ExportFormat::SqlSha256 => return Err("sql-sha256 requires a snapshot".into()),
            ExportFormat::Jsonl => export_stream_log_jsonl(&records).map_err(|e| e.to_string())?,
            ExportFormat::Sql => {
                export_stream_log_pg_sql(&records, table.unwrap_or("hq_stream_logs"))
            }
        }
    } else {
        return Err(format!(
            "unsupported artifact magic in '{}' (expected HQSNAP01, HQSNAP02 or HQSLOG01)",
            path.display()
        ));
    };
    io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .map_err(output::stdout_error)?;
    Ok(ExitCode::SUCCESS)
}
