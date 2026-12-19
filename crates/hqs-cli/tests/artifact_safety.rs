use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "hqs_safety_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let dir = Self(root);
        fs::create_dir(dir.0.join("docs")).unwrap();
        fs::write(dir.0.join("docs/a.txt"), "Original test document").unwrap();
        dir
    }

    fn run(&self, args: &[&str], expected: i32) -> Output {
        self.run_in(&self.0, args, expected)
    }

    fn run_in(&self, cwd: &Path, args: &[&str], expected: i32) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_hqs"))
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(expected), "{args:?}: {out:?}");
        out
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
struct RestoreMode(PathBuf, u32);

#[cfg(unix)]
impl Drop for RestoreMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn bad_roots_preserve_previous_artifacts_and_empty_directory_is_valid() {
    let dir = Fixture::new();
    let index = dir.0.join("i.hqs");
    let snap_path = dir.0.join("s.hqsnap");
    dir.run(&["index", "docs", "--out", "i.hqs"], 0);
    dir.run(&["snapshot", "docs", "--out", "s.hqsnap"], 0);
    let before_idx = fs::read(&index).unwrap();
    let before_snap = fs::read(&snap_path).unwrap();

    for bad in ["missing", "docs/a.txt"] {
        dir.run(&["index", bad, "--out", "i.hqs"], 1);
        assert_eq!(fs::read(&index).unwrap(), before_idx);
        dir.run(&["snapshot", bad, "--out", "s.hqsnap"], 1);
        assert_eq!(fs::read(&snap_path).unwrap(), before_snap);
    }

    fs::create_dir(dir.0.join("empty")).unwrap();
    dir.run(&["index", "empty", "--out", "i.hqs"], 0);
    assert_eq!(
        hq_artifact::LocalSearchIndex::load(&index)
            .unwrap()
            .doc_count(),
        0
    );
    dir.run(&["snapshot", "empty", "--out", "s.hqsnap"], 0);
    assert!(hq_artifact::load_snapshot(&snap_path)
        .unwrap()
        .entries
        .is_empty());
}

#[test]
fn unsupported_and_oversized_files_retain_skip_policy() {
    let dir = Fixture::new();
    // Unsupported extension for index; oversized valid UTF-8 text for index (> 25 MiB);
    // oversized binary for snapshot (> 64 MiB).
    fs::write(dir.0.join("docs/ignored.bin"), b"\x00\x01\x02\x03").unwrap();

    // Confirm the exact byte pattern passes text extraction when under MAX_INDEX_FILE_BYTES,
    // ensuring `huge.txt` is skipped solely by the size limit and not the binary classifier.
    let block = b"Oversized valid UTF-8 text line for index size limit check.\n".repeat(1024);
    let sample = dir.0.join("sample.txt");
    fs::write(&sample, &block[..4096]).unwrap();
    assert!(hq_artifact::extract::extract_text_from_file(
        &sample,
        &hq_core::HQStreamAnalyzer::default(),
    )
    .is_some());

    let target_len = hq_artifact::extract::MAX_INDEX_FILE_BYTES as usize + 1;
    let huge_txt_path = dir.0.join("docs/huge.txt");
    {
        let mut writer = BufWriter::new(File::create(&huge_txt_path).unwrap());
        let mut remaining = target_len;
        while remaining > 0 {
            let n = remaining.min(block.len());
            writer.write_all(&block[..n]).unwrap();
            remaining -= n;
        }
        writer.flush().unwrap();
    }
    assert_eq!(
        fs::metadata(&huge_txt_path).unwrap().len(),
        target_len as u64
    );

    let huge_bin = File::create(dir.0.join("docs/huge.bin")).unwrap();
    huge_bin.set_len(64 * 1024 * 1024 + 1).unwrap();

    dir.run(&["index", "docs", "--out", "i.hqs"], 0);
    let idx = hq_artifact::LocalSearchIndex::load(&dir.0.join("i.hqs")).unwrap();
    assert_eq!(idx.doc_count(), 1);

    dir.run(&["snapshot", "docs", "--out", "s.hqsnap"], 0);
    let snap = hq_artifact::load_snapshot(&dir.0.join("s.hqsnap")).unwrap();
    let huge_entry = snap
        .entries
        .iter()
        .find(|e| e.rel_path == "huge.bin")
        .unwrap();
    assert!(huge_entry.skipped_large());
}

#[test]
fn repeated_snapshot_excludes_only_its_destination() {
    let dir = Fixture::new();
    fs::write(dir.0.join("docs/other.hqsnap"), b"other").unwrap();

    // Two runs of `hqs snapshot .` using default output name `snapshot.hqsnap`.
    let docs_dir = dir.0.join("docs");
    for _ in 0..2 {
        dir.run_in(&docs_dir, &["snapshot", "."], 0);
        let snap = hq_artifact::load_snapshot(&docs_dir.join("snapshot.hqsnap")).unwrap();
        let paths: Vec<_> = snap.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "other.hqsnap"]);
    }
    fs::remove_file(docs_dir.join("snapshot.hqsnap")).unwrap();

    // Relative, non-normalized relative, and absolute destination paths.
    let abs_dest = dir.0.join("docs/current.hqsnap");
    let abs_dest_str = abs_dest.to_str().unwrap();
    let abs_docs = docs_dir.to_str().unwrap();
    for (src, dest) in [
        ("docs", "docs/current.hqsnap"),
        ("docs", "./docs/../docs/current.hqsnap"),
        ("docs", abs_dest_str),
        (abs_docs, "docs/current.hqsnap"),
        (abs_docs, abs_dest_str),
    ] {
        dir.run(&["snapshot", src, "--out", dest], 0);
        let snap = hq_artifact::load_snapshot(&abs_dest).unwrap();
        let paths: Vec<_> = snap.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "other.hqsnap"], "src={src} dest={dest}");
    }
}

#[cfg(unix)]
#[test]
fn repeated_snapshot_handles_directory_symlink_aliases_and_ignores_symlink_output_exclusion() {
    use std::os::unix::fs::symlink;

    let dir = Fixture::new();
    fs::write(dir.0.join("docs/other.hqsnap"), b"other").unwrap();
    symlink("docs", dir.0.join("alias")).unwrap();

    for (src, dest) in [
        ("alias", "alias/current.hqsnap"),
        ("alias", "docs/current.hqsnap"),
        ("docs", "alias/current.hqsnap"),
    ] {
        dir.run(&["snapshot", src, "--out", dest], 0);
        let snap = hq_artifact::load_snapshot(&dir.0.join("docs/current.hqsnap")).unwrap();
        let paths: Vec<_> = snap.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(paths, ["a.txt", "other.hqsnap"], "src={src} dest={dest}");
    }

    // Passing a symlink pointing to an existing file inside `docs` must not exclude that target file.
    let link_to_input = dir.0.join("link-to-a");
    symlink(dir.0.join("docs/a.txt"), &link_to_input).unwrap();
    let snap = hq_artifact::snapshot::build_snapshot_excluding(
        &dir.0.join("docs"),
        &hq_artifact::SnapshotOptions::default(),
        Some(&link_to_input),
    )
    .unwrap();
    assert!(snap.entries.iter().any(|e| e.rel_path == "a.txt"));
}

#[test]
fn watch_appends_valid_log_refuses_partial_tail_and_export_keeps_complete_records() {
    let dir = Fixture::new();
    let args = ["watch", "docs/a.txt", "--out", "s.hqlog"];
    dir.run(&args, 0);
    dir.run(&args, 0);
    let out = dir.run(&["export", "s.hqlog"], 0);
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 2);

    let path = dir.0.join("s.hqlog");
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_within(16..39);
    fs::write(&path, &bytes).unwrap();
    dir.run(&args, 1);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let out = dir.run(&["export", "s.hqlog"], 0);
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 2);
}

#[cfg(unix)]
#[test]
fn unreadable_files_and_nested_dirs_fail_index_snapshot_and_audit() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Fixture::new();
    let input = dir.0.join("docs/a.txt");
    fs::set_permissions(&input, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_file = RestoreMode(input.clone(), 0o600);
    if File::open(&input).is_ok() {
        return; // A privileged runner may bypass file modes.
    }

    for op in ["index", "snapshot"] {
        let dest = dir.0.join("previous");
        fs::write(&dest, b"previous").unwrap();
        dir.run(&[op, "docs", "--out", "previous"], 1);
        assert_eq!(fs::read(&dest).unwrap(), b"previous");
    }
    // Audit must exit with code 1 in both normal and strict modes.
    dir.run(&["audit", "docs"], 1);
    dir.run(&["audit", "docs", "--strict"], 1);
    dir.run(&["audit", "docs", "--strict", "--json"], 1);

    // Restore a.txt; test unreadable 0-byte supported file (index) and unreadable unsupported file (index skips).
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    let unsupported = dir.0.join("docs/opaque.bin");
    fs::write(&unsupported, b"binary").unwrap();
    fs::set_permissions(&unsupported, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_unsupported = RestoreMode(unsupported.clone(), 0o600);
    dir.run(&["index", "docs", "--out", "skip.hqs"], 0);
    fs::remove_file(&unsupported).unwrap();

    let empty_txt = dir.0.join("docs/empty.txt");
    fs::write(&empty_txt, b"").unwrap();
    fs::set_permissions(&empty_txt, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_empty = RestoreMode(empty_txt.clone(), 0o600);
    let idx = dir.0.join("idx.hqs");
    fs::write(&idx, b"old-idx").unwrap();
    dir.run(&["index", "docs", "--out", "idx.hqs"], 1);
    assert_eq!(fs::read(&idx).unwrap(), b"old-idx");
    fs::remove_file(&empty_txt).unwrap();

    // Unreadable nested directory must fail index, snapshot, and audit without touching previous artifacts.
    let nested = dir.0.join("docs/locked");
    fs::create_dir(&nested).unwrap();
    fs::write(nested.join("b.txt"), "nested").unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_nested = RestoreMode(nested.clone(), 0o700);
    for op in ["index", "snapshot"] {
        let dest = dir.0.join("nested-prev");
        fs::write(&dest, b"nested-prev").unwrap();
        dir.run(&[op, "docs", "--out", "nested-prev"], 1);
        assert_eq!(fs::read(&dest).unwrap(), b"nested-prev");
    }
    dir.run(&["audit", "docs"], 1);
    dir.run(&["audit", "docs", "--strict"], 1);
}

#[cfg(unix)]
#[test]
fn new_files_use_0600_replacements_preserve_0640_new_inode_and_reject_symlinks() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let dir = Fixture::new();
    let path = dir.0.join("output");
    symlink("output", dir.0.join("link")).unwrap();
    symlink("missing", dir.0.join("dangling")).unwrap();

    for op in ["index", "snapshot"] {
        let fresh = dir.0.join(format!("fresh-{op}"));
        dir.run(&[op, "docs", "--out", fresh.to_str().unwrap()], 0);
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let ino_before = fs::metadata(&path).unwrap().ino();

        dir.run(&[op, "docs", "--out", "link"], 1);
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(dir.0.join("link").is_symlink());

        dir.run(&[op, "docs", "--out", "dangling"], 1);
        assert!(dir.0.join("dangling").is_symlink());
        assert!(!dir.0.join("missing").exists());

        dir.run(&[op, "docs", "--out", "output"], 0);
        let meta_after = fs::metadata(&path).unwrap();
        assert_eq!(meta_after.permissions().mode() & 0o777, 0o640);
        assert_ne!(meta_after.ino(), ino_before);
        assert_ne!(fs::read(&path).unwrap(), b"old");
    }
}

#[test]
fn watch_bad_input_leaves_new_and_existing_destinations_untouched() {
    let dir = Fixture::new();
    let log = dir.0.join("existing.hqlog");
    fs::write(&log, b"").unwrap();
    for input in ["missing", "docs"] {
        dir.run(&["watch", input, "--out", "new/log.hqlog"], 1);
        assert!(!dir.0.join("new").exists());
        dir.run(&["watch", input, "--out", "existing.hqlog"], 1);
        assert_eq!(fs::read(&log).unwrap(), b"");
    }

    // Mode without `--out` succeeds and creates no extra files.
    let out = dir.run(&["watch", "--jsonl", "docs/a.txt"], 0);
    assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 1);
    assert!(!dir.0.join("new").exists());
}

#[cfg(unix)]
#[test]
fn watch_unix_guards_denied_input_output_symlinks_and_same_file_feedback() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::process::Stdio;

    let dir = Fixture::new();

    // Denied input must not create new output or parent dir, and must keep existing empty log empty.
    let denied = dir.0.join("docs/denied.txt");
    fs::write(&denied, b"secret").unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore_denied = RestoreMode(denied.clone(), 0o600);
    if File::open(&denied).is_err() {
        let existing = dir.0.join("empty.hqlog");
        fs::write(&existing, b"").unwrap();
        dir.run(&["watch", "docs/denied.txt", "--out", "never/out.hqlog"], 1);
        assert!(!dir.0.join("never").exists());
        dir.run(&["watch", "docs/denied.txt", "--out", "empty.hqlog"], 1);
        assert_eq!(fs::read(&existing).unwrap(), b"");
    }

    // Directory redirected to stdin must be rejected before creating the log.
    let dir_fd = File::open(dir.0.join("docs")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hqs"))
        .current_dir(&dir.0)
        .args(["watch", "-", "--out", "stdin_dir.hqlog"])
        .stdin(Stdio::from(dir_fd))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!dir.0.join("stdin_dir.hqlog").exists());

    // Live & dangling output symlinks are rejected; parent directory symlink alias is allowed.
    let target = dir.0.join("target.hqlog");
    fs::write(&target, b"").unwrap();
    symlink("target.hqlog", dir.0.join("live.hqlog")).unwrap();
    symlink("missing.hqlog", dir.0.join("dangling.hqlog")).unwrap();
    dir.run(&["watch", "docs/a.txt", "--out", "live.hqlog"], 1);
    assert_eq!(fs::read(&target).unwrap(), b"");
    assert!(dir.0.join("live.hqlog").is_symlink());
    dir.run(&["watch", "docs/a.txt", "--out", "dangling.hqlog"], 1);
    assert!(!dir.0.join("missing.hqlog").exists());
    assert!(dir.0.join("dangling.hqlog").is_symlink());

    fs::create_dir(dir.0.join("real_logs")).unwrap();
    symlink("real_logs", dir.0.join("alias_logs")).unwrap();
    dir.run(&["watch", "docs/a.txt", "--out", "alias_logs/ok.hqlog"], 0);
    assert_eq!(
        hq_artifact::read_stream_log(&dir.0.join("real_logs/ok.hqlog"))
            .unwrap()
            .len(),
        1
    );

    // Same file on input and output (direct path, hard link, and redirected stdin) must fail before writing.
    let self_log = dir.0.join("self.hqlog");
    fs::write(&self_log, b"").unwrap();
    fs::hard_link(&self_log, dir.0.join("self_hardlink.hqlog")).unwrap();
    for dest in ["self.hqlog", "self_hardlink.hqlog"] {
        dir.run(&["watch", "self.hqlog", "--out", dest], 1);
        assert_eq!(fs::read(&self_log).unwrap(), b"");
    }
    let stdin_self = File::open(&self_log).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hqs"))
        .current_dir(&dir.0)
        .args(["watch", "-", "--out", "self.hqlog"])
        .stdin(Stdio::from(stdin_self))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(fs::read(&self_log).unwrap(), b"");
}

#[test]
fn cli_exit_codes_and_search_audit_diff_contracts() {
    let dir = Fixture::new();

    // --help and --version exit 0; unknown/missing args exit 1 (distinct from --strict exit 2).
    dir.run(&["--help"], 0);
    dir.run(&["--version"], 0);
    dir.run(&["audit", "--bad-option"], 1);
    dir.run(&["audit"], 1);
    dir.run(&["export", "x", "--format", "invalid"], 1);

    // Search from a different CWD must never read an unrelated file at the same relative path.
    dir.run(&["index", "docs", "--out", "i.hqs"], 0);
    let other = dir.0.join("other");
    fs::create_dir_all(other.join("docs")).unwrap();
    fs::write(other.join("docs/a.txt"), b"UNRELATED_SNIPPET").unwrap();
    let search_out = dir.run_in(
        &other,
        &[
            "search",
            "../i.hqs",
            "Original test document",
            "--max-k",
            "0",
        ],
        0,
    );
    let stdout = String::from_utf8(search_out.stdout).unwrap();
    assert!(!stdout.contains("UNRELATED_SNIPPET"), "{stdout}");
    assert!(stdout.contains("d_H="), "{stdout}");

    // --top 0 and empty query exit 1 with no hits on stdout.
    let zero_top = dir.run(
        &["search", "i.hqs", "Original test document", "--top", "0"],
        1,
    );
    assert!(!String::from_utf8(zero_top.stdout).unwrap().contains("d_H="));
    let empty_q = dir.run(&["search", "i.hqs", "   "], 1);
    assert!(!String::from_utf8(empty_q.stdout).unwrap().contains("d_H="));

    // Audit & diff with an oversized skipped file report partial coverage accurately.
    let big = File::create(dir.0.join("docs/large.bin")).unwrap();
    big.set_len(64 * 1024 * 1024 + 1).unwrap();
    let audit_json_out = dir.run(&["audit", "docs", "--json"], 0);
    let report: serde_json::Value =
        serde_json::from_slice(&audit_json_out.stdout).expect("valid audit json");
    assert_eq!(report["files_scanned"], 1);
    assert_eq!(report["files_total"], 2);
    assert_eq!(report["files_skipped"], 1);
    assert_eq!(report["complete"], false);

    let audit_text = dir.run(&["audit", "docs", "--strict"], 0);
    let text_out = String::from_utf8(audit_text.stdout).unwrap();
    let text_err = String::from_utf8(audit_text.stderr).unwrap();
    assert!(text_out.contains("[PARTIAL]"), "{text_out}");
    assert!(text_err.contains("audit incomplete"), "{text_err}");

    dir.run(&["snapshot", "docs", "--legacy", "--out", "s1.hqsnap"], 0);
    dir.run(&["snapshot", "docs", "--legacy", "--out", "s2.hqsnap"], 0);
    let diff_out = dir.run(&["diff", "s1.hqsnap", "s2.hqsnap", "--json"], 0);
    let diff: serde_json::Value =
        serde_json::from_slice(&diff_out.stdout).expect("valid diff json");
    assert_eq!(diff["unchanged_count"], 1);
    assert_eq!(diff["structural_match_count"], 1);
    assert_eq!(diff["byte_verified_unchanged_count"], 0);
    assert_eq!(diff["unanalyzed_count"], 1);
    assert_eq!(diff["integrity_mode"], "structural_hqs1");
}

#[test]
fn search_keeps_the_index_hit_but_never_previews_a_mismatched_chunk() {
    let dir = Fixture::new();
    dir.run(&["index", "docs", "--out", "i.hqs"], 0);
    let query = ["search", "i.hqs", "Original test document", "--max-k", "0"];
    let original = String::from_utf8(dir.run(&query, 0).stdout).unwrap();
    assert!(
        original.contains("    Original test document"),
        "{original}"
    );
    fs::write(dir.0.join("docs/a.txt"), "Replaced private value").unwrap();
    let result = String::from_utf8(dir.run(&query, 0).stdout).unwrap();
    assert!(result.contains("d_H="), "{result}");
    assert!(!result.contains("Replaced private value"), "{result}");
    dir.run(&["search", "i.hqs", "anything", "--max-k", "64"], 0);
    dir.run(&["search", "i.hqs", "anything", "--max-k", "65"], 1);
}

#[test]
fn watch_rejects_unrepresentable_chunks_before_creating_a_log() {
    let root = Fixture::new();
    let output = root.run(
        &[
            "watch",
            "docs/a.txt",
            "--chunk-kb",
            &usize::MAX.to_string(),
            "--out",
            "sample.hqlog",
        ],
        1,
    );
    assert!(!root.0.join("sample.hqlog").exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
}

#[cfg(unix)]
#[test]
fn stdout_failure_is_an_io_error_for_text_and_machine_formats() {
    let root = Fixture::new();
    root.run(&["snapshot", "docs", "--out", "old.hqsnap"], 0);
    for args in [
        &["fingerprint", "docs/a.txt"][..],
        &["watch", "docs/a.txt", "--jsonl"],
        &["audit", "old.hqsnap", "--sarif"],
        &["export", "old.hqsnap", "--format", "sql"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let result = Command::new(env!("CARGO_BIN_EXE_hqs"))
            .args(args)
            .current_dir(&root.0)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{args:?}: {result:?}");
        assert!(!String::from_utf8_lossy(&result.stderr).contains("panicked"));
    }
}

#[test]
fn scan_summary_distinguishes_overlap_and_rejects_window_overflow() {
    let root = Fixture::new();
    let stream = [[0; 256], [b'A'; 256]].concat().repeat(10);
    fs::write(root.0.join("input"), stream).unwrap();
    root.run(&["scan", "input", "--window", &usize::MAX.to_string()], 1);
    let full = root.run(&["scan", "input"], 0);
    let short = root.run(&["scan", "input", "--summary"], 0);
    let full = String::from_utf8(full.stdout).unwrap();
    let text = String::from_utf8(short.stdout).unwrap();
    assert!(full.lines().take(2).eq(text.lines().take(2)));
    assert!(text.contains("5120 bytes"));
    assert!(text.contains("Segments: 20"));
    assert!(text.contains("7552 classified bytes"));
    assert!(!text.contains("START"));
    root.run(&["scan", "input", "--summary", "--media"], 1);
}

#[test]
fn snapshot_and_sql_export_disclose_partial_coverage() {
    let root = Fixture::new();
    File::create(root.0.join("docs/large"))
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let report = root.run(&["snapshot", "docs", "--json", "--out", "a.hqsnap"], 0);
    let json: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(json["files"], 2);
    assert_eq!(json["files_scanned"], 1);
    assert_eq!(json["files_skipped"], 1);
    assert_eq!(json["complete"], false);
    let human = root.run(&["snapshot", "docs", "--out", "b.hqsnap"], 0);
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        text.contains("64.0 MiB") && text.contains("1 skipped"),
        "{text}"
    );
    let sql = root.run(&["export", "a.hqsnap", "--format", "sql"], 0);
    assert!(String::from_utf8_lossy(&sql.stderr).contains("skipped"));
    assert!(String::from_utf8_lossy(&sql.stdout).contains("INSERT INTO"));
}

#[test]
fn a_changed_prefix_invalidates_a_preview_even_if_the_suffix_matches() {
    let dir = Fixture::new();
    let path = dir.0.join("docs/a.txt");
    let suffix = "b".repeat(132);
    let mut text = format!("{}{suffix}", "a".repeat(768));
    fs::write(&path, &text).unwrap();
    dir.run(&["index", "docs", "--out", "index.hqs"], 0);
    let query = ["search", "index.hqs", &suffix, "--max-k", "0"];
    let output = || String::from_utf8(dir.run(&query, 0).stdout).unwrap();
    let has_preview = |s: &str| s.lines().any(|l| l.trim() == suffix);
    assert!(has_preview(&output()));
    text.replace_range(400..401, " ");
    fs::write(&path, &text).unwrap();
    let stale = output();
    assert!(stale.contains("offset 768"));
    assert!(!has_preview(&stale));
    dir.run(&["index", "docs", "--out", "index.hqs"], 0);
    assert!(output().contains("offset 656"));
}

#[cfg(unix)]
#[test]
fn oversized_unreadable_file_is_skipped_before_open() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Fixture::new();
    let path = dir.0.join("docs/large");
    let limit = hq_artifact::SnapshotOptions::default().max_file_bytes;
    File::create(&path).unwrap().set_len(limit + 1).unwrap();
    let _restore = RestoreMode(path.clone(), 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

    for extra in [None, Some("--legacy")] {
        let mut args = vec!["snapshot", "docs", "--out", "out.snap", "--json"];
        args.extend(extra);
        let out = dir.run(&args, 0);
        let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["files_skipped"], 1);
        assert_eq!(j["complete"], false);
        for mode in ["sql", "sql-sha256"] {
            let out = dir.run(&["export", "out.snap", "--format", mode], 0);
            assert!(String::from_utf8_lossy(&out.stderr).contains("placeholder"));
            assert!(String::from_utf8_lossy(&out.stdout)
                .starts_with(&format!("-- Generated by hqs export --format {mode} ")));
        }
    }
    let out = dir.run(&["audit", "docs", "--strict", "--json"], 0);
    let j: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(j["files_skipped"], 1);
}
