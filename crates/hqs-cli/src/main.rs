//! `hqs` — CLI utility for HQ-Sphere binary structural fingerprinting, streaming X-Ray,
//! Hamming search over indexed SimHash keys, and storage manifest management.

use clap::Parser;
use std::process::ExitCode;

#[macro_use]
mod output;
mod analysis;
mod args;
mod artifacts;
mod search;
mod watch;

use analysis::{cmd_compare, cmd_fingerprint, cmd_scan};
use args::{Cli, Commands};
use artifacts::{cmd_audit, cmd_diff, cmd_export, cmd_snapshot};
use search::{cmd_cache, cmd_index, cmd_search};
use watch::cmd_watch;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            return if err.print().is_err() || err.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };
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
            summary,
        } => cmd_scan(&file, window, media, summary).map(|()| ExitCode::SUCCESS),
        Commands::Index { dir, out } => cmd_index(&dir, &out).map(|()| ExitCode::SUCCESS),
        Commands::Search {
            index,
            query,
            max_k,
            top,
            ext,
        } => cmd_search(&index, &query, max_k, top, ext.as_deref()).map(|()| ExitCode::SUCCESS),
        Commands::Cache { action } => cmd_cache(action).map(|()| ExitCode::SUCCESS),
        Commands::Snapshot {
            dir,
            out,
            json,
            legacy,
        } => cmd_snapshot(&dir, &out, json, legacy),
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
