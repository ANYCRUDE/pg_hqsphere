use crate::output::fmt_bytes;
use hq_artifact::StreamLogWriter;
#[cfg(unix)]
use std::fs;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

#[cfg(unix)]
fn check_watch_input(input: &fs::Metadata, out: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if input.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "watch input is a directory",
        ));
    }
    // A reader must never consume the records that it appends itself.
    if input.is_file() {
        match fs::symlink_metadata(out) {
            Ok(dest) if (dest.dev(), dest.ino()) == (input.dev(), input.ino()) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "watch input and log refer to the same file",
                ));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn cmd_watch(
    input: Option<&Path>,
    out: Option<&Path>,
    chunk_kb: usize,
    source: Option<&str>,
    jsonl: bool,
    alerts_only: bool,
    strict: bool,
) -> Result<ExitCode, String> {
    let chunk_bytes = chunk_kb
        .max(1)
        .checked_mul(1024)
        .filter(|&bytes| u32::try_from(bytes).is_ok())
        .ok_or("--chunk-kb exceeds the HQSLOG01 u32 chunk length")?;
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

    // Do not create a log or its parent before successfully opening the input.
    let reader: Box<dyn io::Read> = if use_stdin {
        #[cfg(unix)]
        if let Some(path) = out {
            use std::os::fd::AsFd;
            let metadata = io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .and_then(|fd| File::from(fd).metadata())
                .map_err(|e| format!("failed to inspect stdin: {e}"))?;
            check_watch_input(&metadata, path).map_err(|e| e.to_string())?;
        }
        Box::new(io::stdin().lock())
    } else {
        let p = input.expect("checked non-stdin path");
        let file = File::open(p).map_err(|e| format!("failed to open '{}': {e}", p.display()))?;
        let metadata = file
            .metadata()
            .map_err(|e| format!("failed to inspect '{}': {e}", p.display()))?;
        if metadata.is_dir() {
            return Err(format!("watch input '{}' is a directory", p.display()));
        }
        #[cfg(unix)]
        if let Some(path) = out {
            check_watch_input(&metadata, path).map_err(|e| e.to_string())?;
        }
        Box::new(file)
    };

    let mut writer = match out {
        Some(p) => Some(
            StreamLogWriter::open_append(p)
                .map_err(|e| format!("failed to open stream log '{}': {e}", p.display()))?,
        ),
        None => None,
    };

    let mut stdout = io::stdout().lock();
    let summary = hq_artifact::streamlog::try_watch_reader(
        reader,
        &source_name,
        chunk_bytes,
        writer.as_mut(),
        |rec| {
            if alerts_only && !rec.has_any_alert() {
                return Ok(());
            }
            if jsonl {
                let line = serde_json::to_string(rec).map_err(io::Error::other)?;
                writeln!(stdout, "{line}")
            } else {
                writeln!(
                    stdout,
                    "off={:>10}  len={:>7}  noise={:>5.1}%  anom={:>2}  [{}]",
                    rec.stream_offset,
                    rec.chunk_len,
                    rec.noise_ratio * 100.0,
                    rec.anomaly_count,
                    rec.alert_labels()
                )
            }
        },
    )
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
