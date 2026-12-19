use hq_artifact::fingerprint_hex;
use hq_core::{process_bytes_parallel, HQEngine, HQFingerprint, HQStreamAnalyzer};
use hq_stego::{scan_media_bytes, MediaFormat};
use std::fs::{self, File};
use std::path::Path;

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

pub(crate) fn cmd_fingerprint(path: &Path, parallel: bool) -> Result<(), String> {
    let (fp, total_bytes) = compute_fingerprint(path, parallel)?;
    let e = fp.energies();
    let q = fp.quadrupole();
    let quat = fp.quaternion;
    let raw = fp.to_bytes();

    outln!(
        "File:       {} ({} bytes, mode={})",
        path.display(),
        total_bytes,
        if parallel { "parallel" } else { "sequential" }
    )?;
    outln!("Magic:      {}", String::from_utf8_lossy(&fp.magic))?;
    outln!("Monopole:   c0 = {:.6}", fp.c0())?;
    outln!(
        "Dipole:     dx = {:+.6}, dy = {:+.6}, dw = {:+.6}",
        fp.dx(),
        fp.dy(),
        fp.dw()
    )?;
    outln!(
        "Quadrupole: q1 = {:+.6}, q2 = {:+.6}, q3 = {:+.6}, q4 = {:+.6}, q5 = {:+.6}",
        q[0],
        q[1],
        q[2],
        q[3],
        q[4]
    )?;
    outln!(
        "Energies:   E0 = {:.6}, E1 = {:.6}, E2 = {:.6}",
        e.e0,
        e.e1,
        e.e2
    )?;
    outln!(
        "Quaternion: [{:+.6}, {:+.6}, {:+.6}, {:+.6}]",
        quat[0],
        quat[1],
        quat[2],
        quat[3]
    )?;
    outln!("Hex (56B):  {}", fingerprint_hex(&raw))?;
    Ok(())
}

pub(crate) fn cmd_compare(path_a: &Path, path_b: &Path, parallel: bool) -> Result<(), String> {
    let (fp_a, size_a) = compute_fingerprint(path_a, parallel)?;
    let (fp_b, size_b) = compute_fingerprint(path_b, parallel)?;

    outln!("File A:      {} ({} bytes)", path_a.display(), size_a)?;
    outln!("File B:      {} ({} bytes)", path_b.display(), size_b)?;
    outln!("d_full:      {:.6}", fp_a.d_full(&fp_b))?;
    outln!("d_inv:       {:.6}", fp_a.d_inv(&fp_b))?;
    outln!("delta_theta: {:.4} deg", fp_a.delta_theta(&fp_b))?;
    Ok(())
}

fn scan_header(
    path: &Path,
    analyzer: &HQStreamAnalyzer,
    total_bytes: u64,
    count: usize,
    noise_pct: f64,
) -> Result<(), String> {
    outln!(
        "Scan: {} ({} bytes) | window={} words ({} B), step={} words ({} B)",
        path.display(),
        total_bytes,
        analyzer.window_size(),
        analyzer.window_size() * 8,
        analyzer.step_size(),
        analyzer.step_size() * 8
    )?;
    outln!(
        "Segments: {} | Encrypted/Noise share: {:.2}%",
        count,
        noise_pct
    )?;
    Ok(())
}

pub(crate) fn cmd_scan(
    path: &Path,
    window: usize,
    media: bool,
    summary: bool,
) -> Result<(), String> {
    if media {
        let bytes =
            fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let rep = scan_media_bytes(&bytes);
        outln!("Media Scan: {} ({} bytes)", path.display(), bytes.len())?;
        outln!("  Format:            {}", rep.format)?;
        if rep.format == MediaFormat::WavPcm {
            outln!("  Sample rate / ch:  {} Hz / {} ch", rep.width, rep.height)?;
        } else if rep.width > 0 && rep.height > 0 {
            outln!("  Dimensions:        {}x{}", rep.width, rep.height)?;
        }
        outln!("  Trailing bytes:    {}", rep.trailing_bytes)?;
        outln!("  LSB applicable:    {}", rep.lsb_applicable)?;
        if rep.lsb_applicable {
            outln!("  Flat synthetic:    {}", rep.is_flat_synthetic)?;
            outln!("  Chi2 seq prob:     {:.4}", rep.chi2_seq_prob)?;
            outln!("  RS payload est:    {:.2}%", rep.rs_payload_est * 100.0)?;
            outln!("  LSB suspicious:    {}", rep.lsb_suspicious)?;
        }
        if rep.trailing_bytes >= 16 {
            outln!(
                "  [!] ALERT: {} unexpected trailing bytes appended after container EOF!",
                rep.trailing_bytes
            )?;
        }
        if rep.lsb_suspicious {
            outln!("  [!] ALERT: Spatial/PCM LSB steganography signature detected!")?;
        }
        return Ok(());
    }

    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let analyzer = HQStreamAnalyzer::new(window);
    if analyzer.window_size().checked_mul(8).is_none() {
        return Err("--window exceeds the supported byte range".into());
    }
    if summary {
        let stats = analyzer
            .scan_summary(file)
            .map_err(|e| format!("failed to scan '{}': {e}", path.display()))?;
        scan_header(
            path,
            &analyzer,
            stats.total_bytes,
            stats.segment_count,
            stats.noise_ratio * 100.0,
        )?;
        outln!(
            "{} classified bytes (overlap included) | Anomalies: {}",
            stats.classified_bytes,
            stats.anomaly_count
        )?;
        if let Some(offset) = stats.first_anomaly_offset {
            outln!(
                "First anomaly at offset {offset} ({} bytes)",
                stats.first_anomaly_len
            )?;
        }
        return Ok(());
    }

    let report = analyzer
        .scan_reader(file)
        .map_err(|e| format!("failed to scan '{}': {e}", path.display()))?;

    let noise_pct = report.noise_ratio() * 100.0;
    scan_header(
        path,
        &analyzer,
        report.total_bytes,
        report.segments.len(),
        noise_pct,
    )?;
    outln!(
        "{:>10}  {:>10}  {:>10}  {:<22}  {:>7}  {:>7}  {:>7}  {:>8}  {:>8}",
        "START",
        "END",
        "LENGTH",
        "TYPE",
        "r3d",
        "mean_y",
        "mean_w",
        "e1",
        "cos_th"
    )?;
    outln!("{}", "-".repeat(104))?;

    for seg in &report.segments {
        outln!(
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
        )?;
    }

    let anomalies = report.anomalies();
    if !anomalies.is_empty() {
        outln!()?;
        outln!(
            "WARNING [ANOMALY]: Detected {} non-noise segment(s) embedded inside {:.2}% high-entropy noise:",
            anomalies.len(),
            noise_pct
        )?;
        for seg in anomalies {
            outln!(
                "  - {} at offset {}..{} ({} bytes, mean_w={:+.3}, mean_y={:+.3}, e1={:.5}, r3d={:.3})",
                seg.kind,
                seg.start_byte,
                seg.end_byte,
                seg.len(),
                seg.metrics.mean_w,
                seg.metrics.mean_y,
                seg.metrics.window_e1,
                seg.metrics.mean_r3d
            )?;
        }
    }

    Ok(())
}
