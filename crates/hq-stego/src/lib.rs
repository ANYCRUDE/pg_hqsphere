//! Multi-format media steganalysis (`hq_steganalysis`).
//!
//! Auto-detects container format by magic bytes and runs format-appropriate detectors:
//! - **PNG** (expanded to 8-bit channels, 16-bit inputs stripped to 8 bits): full pixel decode + RS Steganalysis + Chi-Square PoV + `IEND` trailer check.
//! - **WebP Lossless (`VP8L`)**: RIFF trailer check + lossless pixel decode + RS + Chi-Square PoV.
//! - **WebP Lossy (`VP8 `)**: RIFF trailer check (`lsb_applicable = false`, honest about lossy DCT).
//! - **BMP** (24/32/8-bit uncompressed): pure-Rust decoder + RS + Chi-Square PoV + trailer check.
//! - **WAV** (8/16-bit PCM audio): pure-Rust RIFF/WAV decoder + RS + Chi-Square PoV on PCM samples + trailer check.
//! - **JPEG**: pure-Rust segment walker + `EOI (0xFF 0xD9)` trailing payload check (`lsb_applicable = false`).
//!
//! Five container families, six paths. These signals are heuristic. A clean result
//! cannot rule out hidden data. Decoding is limited to 16,777,216 pixels and PCM
//! analysis to 2,000,000 samples per channel (1–8 channels). Neither limit bounds
//! total process or PostgreSQL backend memory.

use std::fmt;
use std::io::Cursor;

/// Maximum decoded image pixels allowed (`4096 * 4096`) to prevent decompression bombs.
pub const MAX_DECODE_PIXELS: u64 = 16_777_216;

/// Maximum PCM samples analyzed per WAV channel to bound execution time.
pub const MAX_WAV_SAMPLES_PER_CHANNEL: usize = 2_000_000;

/// Recognized media container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaFormat {
    Png,
    WebpLossless,
    WebpLossy,
    Bmp,
    WavPcm,
    Jpeg,
    Unknown,
}

impl MediaFormat {
    /// Short lowercase identifier used in SQL, C ABI, and CLI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::WebpLossless => "webp_lossless",
            Self::WebpLossy => "webp_lossy",
            Self::Bmp => "bmp",
            Self::WavPcm => "wav_pcm",
            Self::Jpeg => "jpeg",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for MediaFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of [`scan_media_bytes`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MediaStegoReport {
    pub format: MediaFormat,
    /// Image width in pixels (or WAV sample rate in Hz for `WavPcm`, 0 if unavailable).
    pub width: u32,
    /// Image height in pixels (or WAV channel count for `WavPcm`, 0 if unavailable).
    pub height: u32,
    /// Number of unexpected trailing bytes appended after the logical container end
    /// (`IEND` for PNG, `EOI 0xFFD9` for JPEG, RIFF size for WebP/WAV).
    /// For decoded BMP, use the later of the pixel array end and the declared
    /// file size, capped at EOF. Over-limit BMP uses the declared size alone.
    pub trailing_bytes: u64,
    /// `true` when lossless spatial/PCM samples were decoded and analyzed for LSB steganography.
    pub lsb_applicable: bool,
    /// `true` if decoded image is predominantly flat synthetic solid-color blocks (`< 15%` textured).
    pub is_flat_synthetic: bool,
    /// Peak Pairs-of-Values Chi-Square LSB probability in `[0.0, 1.0]` across progressive prefixes
    /// (Westfeld & Pfitzmann, 1999). Values `>= 0.98` strongly indicate sequential LSB replacement.
    pub chi2_seq_prob: f64,
    /// Estimated fraction of samples carrying random LSB replacement in `[0.0, 1.0]` via RS
    /// Steganalysis (Fridrich, Goljan & Du, 2001).
    pub rs_payload_est: f64,
    /// `true` if strong spatial/PCM LSB steganography indicators were detected.
    pub lsb_suspicious: bool,
}

impl Default for MediaStegoReport {
    fn default() -> Self {
        Self {
            format: MediaFormat::Unknown,
            width: 0,
            height: 0,
            trailing_bytes: 0,
            lsb_applicable: false,
            is_flat_synthetic: false,
            chi2_seq_prob: 0.0,
            rs_payload_est: 0.0,
            lsb_suspicious: false,
        }
    }
}

/// Auto-detects format (`PNG`, `WebP`, `BMP`, `WAV`, `JPEG`) and runs LSB steganalysis + trailing
/// payload inspection on `bytes`.
pub fn scan_media_bytes(bytes: &[u8]) -> MediaStegoReport {
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" {
        return analyze_png(bytes);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return analyze_webp(bytes);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return analyze_wav(bytes);
    }
    if bytes.len() >= 54 && &bytes[0..2] == b"BM" {
        return analyze_bmp(bytes);
    }
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        return analyze_jpeg(bytes);
    }
    MediaStegoReport::default()
}

// ============================================================================
// 1. Format Decoders & Trailing-Payload Inspectors
// ============================================================================

fn png_trailing_bytes(bytes: &[u8]) -> u64 {
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let next = pos.saturating_add(12).saturating_add(len);
        if next > bytes.len() {
            return 0;
        }
        if chunk_type == b"IEND" {
            return (bytes.len() - next) as u64;
        }
        pos = next;
    }
    0
}

fn analyze_png(bytes: &[u8]) -> MediaStegoReport {
    let trailing_bytes = png_trailing_bytes(bytes);
    let mut report = MediaStegoReport {
        format: MediaFormat::Png,
        trailing_bytes,
        ..Default::default()
    };

    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let Ok(mut reader) = decoder.read_info() else {
        return report;
    };

    let info = reader.info();
    let w = info.width;
    let h = info.height;
    report.width = w;
    report.height = h;
    if (w as u64).saturating_mul(h as u64) > MAX_DECODE_PIXELS || w == 0 || h == 0 {
        return report;
    }

    let Some(buf_len) = reader.output_buffer_size() else {
        return report;
    };
    if buf_len > (MAX_DECODE_PIXELS as usize) * 4 {
        return report;
    }

    let mut buf = vec![0u8; buf_len];
    let Ok(frame) = reader.next_frame(&mut buf) else {
        return report;
    };
    let pixels = &buf[..frame.buffer_size()];
    let stride = match frame.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        _ => return report,
    };
    let color_channels = match frame.color_type {
        png::ColorType::Grayscale | png::ColorType::GrayscaleAlpha => 1,
        png::ColorType::Rgb | png::ColorType::Rgba => 3,
        _ => return report,
    };

    run_pixel_lsb_suite(&mut report, pixels, stride, color_channels);
    report
}

fn riff_trailing_bytes(bytes: &[u8]) -> u64 {
    if bytes.len() < 12 {
        return 0;
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let logical_end = 8usize.saturating_add(riff_size);
    // RIFF chunks may have a single pad byte to align to even length
    if bytes.len() > logical_end.saturating_add(1) {
        (bytes.len() - logical_end) as u64
    } else {
        0
    }
}

fn webp_is_lossless(bytes: &[u8]) -> bool {
    // Simple VP8L file starts directly with "VP8L" at offset 12,
    // or extended VP8X file contains a "VP8L" chunk inside RIFF.
    if bytes.len() >= 16 && &bytes[12..16] == b"VP8L" {
        return true;
    }
    let mut pos = 12usize;
    let limit = bytes.len().min(
        8usize
            .saturating_add(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize),
    );
    while pos + 8 <= limit {
        let fourcc = &bytes[pos..pos + 4];
        let clen = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        if fourcc == b"VP8L" {
            return true;
        }
        if fourcc == b"VP8 " {
            return false;
        }
        let step = 8usize.saturating_add(clen).saturating_add(clen & 1);
        if step == 0 || pos.saturating_add(step) > limit {
            break;
        }
        pos += step;
    }
    false
}

fn analyze_webp(bytes: &[u8]) -> MediaStegoReport {
    let trailing_bytes = riff_trailing_bytes(bytes);
    let lossless = webp_is_lossless(bytes);
    let mut report = MediaStegoReport {
        format: if lossless {
            MediaFormat::WebpLossless
        } else {
            MediaFormat::WebpLossy
        },
        trailing_bytes,
        ..Default::default()
    };

    let Ok(mut decoder) = image_webp::WebPDecoder::new(Cursor::new(bytes)) else {
        return report;
    };
    let (w, h) = decoder.dimensions();
    report.width = w;
    report.height = h;

    // Lossy VP8 (DCT) does not preserve spatial LSB; honestly report container & trailer only.
    if !lossless {
        return report;
    }
    if (w as u64).saturating_mul(h as u64) > MAX_DECODE_PIXELS || w == 0 || h == 0 {
        return report;
    }

    let Some(out_len) = decoder.output_buffer_size() else {
        return report;
    };
    if out_len > (MAX_DECODE_PIXELS as usize) * 4 {
        return report;
    }
    let mut buf = vec![0u8; out_len];
    if decoder.read_image(&mut buf).is_err() {
        return report;
    }
    let stride = if decoder.has_alpha() { 4 } else { 3 };
    run_pixel_lsb_suite(&mut report, &buf, stride, 3);
    report
}

fn analyze_bmp(bytes: &[u8]) -> MediaStegoReport {
    let mut report = MediaStegoReport {
        format: MediaFormat::Bmp,
        ..Default::default()
    };
    if bytes.len() < 54 {
        return report;
    }
    let declared_size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let width_i32 = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let height_i32 = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);

    if width_i32 <= 0 || height_i32 == 0 {
        return report;
    }
    let w = width_i32 as u32;
    let h = height_i32.unsigned_abs();
    report.width = w;
    report.height = h;

    if compression != 0 || (w as u64).saturating_mul(h as u64) > MAX_DECODE_PIXELS {
        if declared_size >= 54 && bytes.len() > declared_size {
            report.trailing_bytes = (bytes.len() - declared_size) as u64;
        }
        return report;
    }

    let bytes_per_pixel = match bpp {
        8 => 1usize,
        24 => 3usize,
        32 => 4usize,
        _ => return report,
    };
    let row_stride = ((w as usize) * bytes_per_pixel + 3) & !3;
    let pixel_bytes_len = row_stride.saturating_mul(h as usize);
    let logical_end = pixel_offset.saturating_add(pixel_bytes_len);
    if logical_end > bytes.len() {
        return report;
    }
    let expected_end = logical_end.max(declared_size.min(bytes.len()));
    if bytes.len() > expected_end {
        report.trailing_bytes = (bytes.len() - expected_end) as u64;
    }

    let color_channels = if bytes_per_pixel == 1 { 1 } else { 3 };
    let mut channels: Vec<Vec<u8>> = (0..color_channels)
        .map(|_| Vec::with_capacity((w as usize) * (h as usize)))
        .collect();

    // Walk top-to-bottom scanlines (BMP with positive height is stored bottom-up)
    let bottom_up = height_i32 > 0;
    for row_idx in 0..(h as usize) {
        let src_row = if bottom_up {
            (h as usize - 1) - row_idx
        } else {
            row_idx
        };
        let row_start = pixel_offset + src_row * row_stride;
        let row = &bytes[row_start..row_start + (w as usize) * bytes_per_pixel];
        for px in row.chunks_exact(bytes_per_pixel) {
            for (c, ch) in channels.iter_mut().enumerate() {
                ch.push(px[c]);
            }
        }
    }

    run_u8_channel_suite(&mut report, &channels);
    report
}

fn analyze_wav(bytes: &[u8]) -> MediaStegoReport {
    let trailing_bytes = riff_trailing_bytes(bytes);
    let mut report = MediaStegoReport {
        format: MediaFormat::WavPcm,
        trailing_bytes,
        ..Default::default()
    };

    let limit = bytes.len().min(
        8usize
            .saturating_add(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize),
    );
    let mut pos = 12usize;
    let mut audio_format: u16 = 0;
    let mut num_channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_slice: Option<&[u8]> = None;

    while pos + 8 <= limit {
        let id = &bytes[pos..pos + 4];
        let clen = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let body_start = pos + 8;
        let body_end = body_start.saturating_add(clen).min(limit);

        if id == b"fmt " && body_end - body_start >= 16 {
            let f = &bytes[body_start..body_end];
            audio_format = u16::from_le_bytes([f[0], f[1]]);
            num_channels = u16::from_le_bytes([f[2], f[3]]);
            sample_rate = u32::from_le_bytes([f[4], f[5], f[6], f[7]]);
            bits_per_sample = u16::from_le_bytes([f[14], f[15]]);
        } else if id == b"data" {
            data_slice = Some(&bytes[body_start..body_end]);
        }

        let step = 8usize.saturating_add(clen).saturating_add(clen & 1);
        if step == 0 || pos.saturating_add(step) > limit {
            break;
        }
        pos += step;
    }

    report.width = sample_rate;
    report.height = num_channels as u32;

    // Only uncompressed PCM (format = 1) 8-bit or 16-bit
    let Some(pcm) = data_slice else {
        return report;
    };
    if audio_format != 1 || num_channels == 0 || num_channels > 8 {
        return report;
    }

    let ch_n = num_channels as usize;
    if bits_per_sample == 8 {
        let frames = (pcm.len() / ch_n).min(MAX_WAV_SAMPLES_PER_CHANNEL);
        let mut channels: Vec<Vec<u8>> = (0..ch_n).map(|_| Vec::with_capacity(frames)).collect();
        for frame in pcm.chunks_exact(ch_n).take(frames) {
            for (c, &v) in frame.iter().enumerate() {
                channels[c].push(v);
            }
        }
        run_u8_channel_suite(&mut report, &channels);
    } else if bits_per_sample == 16 {
        let frame_bytes = ch_n * 2;
        let frames = (pcm.len() / frame_bytes).min(MAX_WAV_SAMPLES_PER_CHANNEL);
        let mut channels: Vec<Vec<i32>> = (0..ch_n).map(|_| Vec::with_capacity(frames)).collect();
        for frame in pcm.chunks_exact(frame_bytes).take(frames) {
            for c in 0..ch_n {
                let s = i16::from_le_bytes([frame[c * 2], frame[c * 2 + 1]]);
                // Shift signed i16 into non-negative 0..65535 preserving exact LSB parity
                channels[c].push((s as i32) + 32768);
            }
        }
        run_i32_channel_suite(&mut report, &channels, true);
    }

    report
}

fn analyze_jpeg(bytes: &[u8]) -> MediaStegoReport {
    let mut report = MediaStegoReport {
        format: MediaFormat::Jpeg,
        ..Default::default()
    };

    // Walk JPEG segments cleanly to find SOF dimensions and EOI (0xFF 0xD9)
    let mut pos = 2usize;
    let mut eoi_end: Option<usize> = None;

    while pos + 1 < bytes.len() {
        if bytes[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        if marker == 0xD9 {
            // End Of Image (EOI)
            eoi_end = Some(pos);
            break;
        }
        if marker == 0x00 || (0xD0..=0xD8).contains(&marker) || marker == 0x01 {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > bytes.len() {
            break;
        }
        // SOF0 / SOF1 / SOF2 frame dimensions
        if matches!(marker, 0xC0..=0xC2) && seg_len >= 7 {
            report.height = u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]) as u32;
            report.width = u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]) as u32;
        }
        pos += seg_len;

        if marker == 0xDA {
            // Start of Scan (entropy-coded data until non-stuffed 0xFF 0xD9)
            while pos + 1 < bytes.len() {
                if bytes[pos] == 0xFF {
                    let next = bytes[pos + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        pos += 2;
                        continue;
                    }
                    if next == 0xD9 {
                        eoi_end = Some(pos + 2);
                        break;
                    }
                    // Another marker after scan (e.g., progressive JPEG)
                    break;
                }
                pos += 1;
            }
            if eoi_end.is_some() {
                break;
            }
        }
    }

    if let Some(end) = eoi_end {
        if bytes.len() > end {
            report.trailing_bytes = (bytes.len() - end) as u64;
        }
    }
    report
}

// ============================================================================
// 2. Spatial / PCM LSB Steganalysis Suite (RS + Pairs-of-Values Chi-Square)
// ============================================================================

fn run_pixel_lsb_suite(
    report: &mut MediaStegoReport,
    pixels: &[u8],
    stride: usize,
    color_channels: usize,
) {
    let pixel_count = pixels.len() / stride;
    if pixel_count < 256 {
        return;
    }
    let mut channels: Vec<Vec<u8>> = (0..color_channels)
        .map(|_| Vec::with_capacity(pixel_count))
        .collect();
    for px in pixels.chunks_exact(stride) {
        for (c, ch) in channels.iter_mut().enumerate() {
            ch.push(px[c]);
        }
    }
    run_u8_channel_suite(report, &channels);
}

fn run_u8_channel_suite(report: &mut MediaStegoReport, channels: &[Vec<u8>]) {
    let i32_channels: Vec<Vec<i32>> = channels
        .iter()
        .map(|ch| ch.iter().map(|&v| v as i32).collect())
        .collect();
    run_i32_channel_suite(report, &i32_channels, false);
}

fn run_i32_channel_suite(report: &mut MediaStegoReport, channels: &[Vec<i32>], is_16bit_pcm: bool) {
    if channels.is_empty() || channels[0].len() < 256 {
        return;
    }
    report.lsb_applicable = true;

    let mut rs_full_sum = 0.0f64;
    let mut rs_top_sum = 0.0f64;
    let mut rs_valid = 0usize;
    let mut max_chi2_p = 0.0f64;
    let mut flat_channels = 0usize;

    for ch in channels {
        let (non_flat_ratio, rs_full) = rs_analyze_channel(ch, is_16bit_pcm);
        if non_flat_ratio < 0.15 {
            flat_channels += 1;
            continue;
        }
        // Also evaluate RS on the top 25% prefix to catch sequential LSB embedded at the start
        let top_len = (ch.len() / 4).max(256).min(ch.len());
        let (top_non_flat, rs_top) = rs_analyze_channel(&ch[..top_len], is_16bit_pcm);
        let rs_top_valid = if top_non_flat >= 0.15 { rs_top } else { 0.0 };

        rs_full_sum += rs_full;
        rs_top_sum += rs_top_valid;
        rs_valid += 1;

        let p = chi2_pov_prefixes(ch, is_16bit_pcm);
        if p > max_chi2_p {
            max_chi2_p = p;
        }
    }

    if rs_valid == 0 || flat_channels == channels.len() {
        report.is_flat_synthetic = true;
        return;
    }

    let mean_rs_full = (rs_full_sum / rs_valid as f64).clamp(0.0, 1.0);
    let mean_rs_top = (rs_top_sum / rs_valid as f64).clamp(0.0, 1.0);

    // Report full-image RS estimate (or effective sequential fraction if top-25% dominates)
    report.rs_payload_est = mean_rs_full.max(mean_rs_top * 0.25).clamp(0.0, 1.0);
    report.chi2_seq_prob = if is_16bit_pcm {
        0.0
    } else {
        max_chi2_p.clamp(0.0, 1.0)
    };
    report.lsb_suspicious =
        !report.is_flat_synthetic && (mean_rs_full >= 0.12 || mean_rs_top >= 0.25);
}

/// Fridrich–Goljan–Du (2001) RS Steganalysis on a 1D channel of non-negative samples.
///
/// For 8-bit spatial pixels uses 1st-order variation `|b-a| + |c-b| + |d-c|`;
/// for 16-bit PCM audio uses 2nd-order curvature `|a - 2b + c| + |b - 2c + d|` so steep
/// monotonic waveform slopes do not telescope out middle samples.
///
/// Returns `(non_flat_ratio, estimated_payload_fraction)`.
fn rs_analyze_channel(samples: &[i32], use_curvature: bool) -> (f64, f64) {
    let groups = samples.len() / 4;
    if groups < 64 {
        return (0.0, 0.0);
    }

    let mut non_flat = 0u64;
    let mut r_m = 0u64;
    let mut s_m = 0u64;
    let mut r_neg_m = 0u64;
    let mut s_neg_m = 0u64;
    let mut r_m_inv = 0u64;
    let mut s_m_inv = 0u64;
    let mut r_neg_m_inv = 0u64;
    let mut s_neg_m_inv = 0u64;

    #[inline]
    fn smoothness(a: i32, b: i32, c: i32, d: i32, use_curvature: bool) -> i32 {
        if use_curvature {
            (a - 2 * b + c).abs() + (b - 2 * c + d).abs()
        } else {
            (b - a).abs() + (c - b).abs() + (d - c).abs()
        }
    }

    #[inline]
    fn f1(x: i32) -> i32 {
        x ^ 1
    }

    #[inline]
    fn f_neg1(x: i32) -> i32 {
        ((x + 1) ^ 1) - 1
    }

    for g in samples.as_chunks::<4>().0 {
        let (x0, x1, x2, x3) = (g[0], g[1], g[2], g[3]);
        let f_orig = smoothness(x0, x1, x2, x3, use_curvature);
        if f_orig > 0 {
            non_flat += 1;
        }

        // Mask M = [0, 1, 1, 0]
        let f_pos = smoothness(x0, f1(x1), f1(x2), x3, use_curvature);
        if f_pos > f_orig {
            r_m += 1;
        } else if f_pos < f_orig {
            s_m += 1;
        }

        // Mask -M = [0, -1, -1, 0]
        let f_neg = smoothness(x0, f_neg1(x1), f_neg1(x2), x3, use_curvature);
        if f_neg > f_orig {
            r_neg_m += 1;
        } else if f_neg < f_orig {
            s_neg_m += 1;
        }

        // All-LSB-flipped image P' = F1(P)
        let (y0, y1, y2, y3) = (f1(x0), f1(x1), f1(x2), f1(x3));
        let f_inv_orig = smoothness(y0, y1, y2, y3, use_curvature);

        let f_inv_pos = smoothness(y0, f1(y1), f1(y2), y3, use_curvature);
        if f_inv_pos > f_inv_orig {
            r_m_inv += 1;
        } else if f_inv_pos < f_inv_orig {
            s_m_inv += 1;
        }

        let f_inv_neg = smoothness(y0, f_neg1(y1), f_neg1(y2), y3, use_curvature);
        if f_inv_neg > f_inv_orig {
            r_neg_m_inv += 1;
        } else if f_inv_neg < f_inv_orig {
            s_neg_m_inv += 1;
        }
    }

    let n = groups as f64;
    let non_flat_ratio = (non_flat as f64) / n;

    let d0 = (r_m as f64 - s_m as f64) / n;
    let d_m0 = (r_neg_m as f64 - s_neg_m as f64) / n;
    let d1 = (r_m_inv as f64 - s_m_inv as f64) / n;
    let d_m1 = (r_neg_m_inv as f64 - s_neg_m_inv as f64) / n;

    // Fridrich's exact quadratic: 2(d1 + d0)x^2 + (d_m0 - d_m1 - d1 - 3*d0)x + (d0 - d_m0) = 0
    let a = 2.0 * (d1 + d0);
    let b = d_m0 - d_m1 - d1 - 3.0 * d0;
    let c = d0 - d_m0;

    if a.abs() < 1e-12 {
        return (non_flat_ratio, 0.0);
    }
    let disc = b * b - 4.0 * a * c;
    if disc < 0.0 {
        return (non_flat_ratio, 0.0);
    }
    let sqrt_d = disc.sqrt();
    let x1 = (-b + sqrt_d) / (2.0 * a);
    let x2 = (-b - sqrt_d) / (2.0 * a);
    let x = if x1.abs() < x2.abs() { x1 } else { x2 };

    let denom = x - 0.5;
    if denom.abs() < 1e-12 {
        return (non_flat_ratio, 0.0);
    }
    let p = (x / denom).clamp(0.0, 1.0);
    (non_flat_ratio, p)
}

/// Westfeld & Pfitzmann (1999) Pairs-of-Values Chi-Square attack across progressive prefixes.
/// Returns the maximum LSB-embedding probability `p ∈ [0.0, 1.0]`.
fn chi2_pov_prefixes(samples: &[i32], is_16bit_pcm: bool) -> f64 {
    const PREFIX_PCTS: [usize; 6] = [10, 20, 35, 50, 75, 100];
    let mut best_p = 0.0f64;
    let mut hist = [0u64; 256];
    let mut prev_end = 0usize;

    for pct in PREFIX_PCTS {
        let end = (samples.len() * pct) / 100;
        if end <= prev_end {
            continue;
        }
        for &v in &samples[prev_end..end] {
            let bin = if is_16bit_pcm {
                // Fold 16-bit PCM into 256 bins preserving exact LSB parity (bit 0)
                ((v as u32) & 0xFF) as usize
            } else {
                (v.clamp(0, 255)) as usize
            };
            hist[bin] += 1;
        }
        prev_end = end;

        let mut chi2 = 0.0f64;
        let mut active_pairs = 0usize;
        for k in 0..128 {
            let even = hist[2 * k] as f64;
            let odd = hist[2 * k + 1] as f64;
            let sum = even + odd;
            if sum >= 10.0 {
                let expected = 0.5 * sum;
                let diff = even - expected;
                chi2 += (diff * diff) / expected;
                active_pairs += 1;
            }
        }

        if active_pairs >= 16 {
            let df = (active_pairs - 1) as f64;
            let p = chi2_upper_tail(chi2, df);
            if p > best_p {
                best_p = p;
            }
        }
    }
    best_p
}

/// Regularized upper incomplete gamma `Q(df / 2, chi2 / 2)` = `P(Chi2_df >= chi2)`.
fn chi2_upper_tail(chi2: f64, df: f64) -> f64 {
    if chi2 <= 0.0 {
        return 1.0;
    }
    if df <= 0.0 {
        return 0.0;
    }
    gamma_q(0.5 * df, 0.5 * chi2)
}

fn gamma_q(a: f64, x: f64) -> f64 {
    if x < a + 1.0 {
        1.0 - gamma_p_series(a, x)
    } else {
        gamma_q_cf(a, x)
    }
}

fn gamma_p_series(a: f64, x: f64) -> f64 {
    let gln = ln_gamma(a);
    let mut ap = a;
    let mut term = 1.0 / a;
    let mut sum = term;
    for _ in 0..200 {
        ap += 1.0;
        term *= x / ap;
        sum += term;
        if term.abs() < sum.abs() * 1e-12 {
            break;
        }
    }
    (sum * (-x + a * x.ln() - gln).exp()).clamp(0.0, 1.0)
}

fn gamma_q_cf(a: f64, x: f64) -> f64 {
    let gln = ln_gamma(a);
    let fpmin = 1e-30;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / fpmin;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=200 {
        let an = -(i as f64) * ((i as f64) - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < fpmin {
            d = fpmin;
        }
        c = b + an / c;
        if c.abs() < fpmin {
            c = fpmin;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < 1e-12 {
            break;
        }
    }
    ((-x + a * x.ln() - gln).exp() * h).clamp(0.0, 1.0)
}

/// Lanczos approximation to `ln(Gamma(z))` (accurate to ~15 digits for `z > 0`).
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}
