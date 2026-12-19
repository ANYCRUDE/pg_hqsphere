use std::io::Cursor;

use hq_stego::{scan_media_bytes, MediaFormat};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

/// Generates a natural-looking 256x256 RGB photograph (smooth 2D illumination + mild Gaussian-like
/// camera sensor grain) with realistic spatial correlation and zero artificial LSB parity bias.
fn make_natural_rgb(w: u32, h: u32, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        let fy = y as f64 / h as f64;
        for x in 0..w {
            let fx = x as f64 / w as f64;
            let wave = (fx * 9.0).sin() * 26.0 + (fy * 7.0).cos() * 24.0;
            let base_r = 120.0 + fx * 55.0 + wave;
            let base_g = 110.0 + fy * 60.0 - wave * 0.7;
            let base_b = 130.0 + (fx - fy) * 40.0 + ((fx + fy) * 11.0).sin() * 18.0;

            for base in [base_r, base_g, base_b] {
                // Triangular noise in [-4, +4] (mimics natural sensor grain)
                let grain = (rng.next_f64() + rng.next_f64() - 1.0) * 4.5;
                let v = (base + grain).round().clamp(8.0, 247.0) as u8;
                rgb.push(v);
            }
        }
    }
    rgb
}

/// Embeds uniform random LSB bits into `fraction` of all bytes, either sequentially from the top
/// or scattered uniformly at random across the whole image.
fn embed_lsb(mut data: Vec<u8>, fraction: f64, sequential: bool, seed: u64) -> Vec<u8> {
    let mut rng = Rng::new(seed);
    if sequential {
        let n = ((data.len() as f64) * fraction) as usize;
        for b in data.iter_mut().take(n) {
            let bit = (rng.next_u64() & 1) as u8;
            *b = (*b & !1) | bit;
        }
    } else {
        for b in &mut data {
            if rng.next_f64() < fraction {
                let bit = (rng.next_u64() & 1) as u8;
                *b = (*b & !1) | bit;
            }
        }
    }
    data
}

fn encode_png_rgb(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(Cursor::new(&mut out), w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().expect("png header");
        writer.write_image_data(rgb).expect("png data");
    }
    out
}

fn encode_webp_lossless_rgb(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let enc = image_webp::WebPEncoder::new(&mut out);
    enc.encode(rgb, w, h, image_webp::ColorType::Rgb8)
        .expect("webp lossless encode");
    out
}

fn encode_bmp_24(w: u32, h: u32, rgb: &[u8]) -> Vec<u8> {
    let row_stride = ((w as usize) * 3 + 3) & !3;
    let pixel_size = row_stride * (h as usize);
    let file_size = 54 + pixel_size;
    let mut out = vec![0u8; file_size];
    out[0..2].copy_from_slice(b"BM");
    out[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
    out[10..14].copy_from_slice(&54u32.to_le_bytes());
    out[14..18].copy_from_slice(&40u32.to_le_bytes());
    out[18..22].copy_from_slice(&(w as i32).to_le_bytes());
    out[22..26].copy_from_slice(&(h as i32).to_le_bytes());
    out[26..28].copy_from_slice(&1u16.to_le_bytes());
    out[28..30].copy_from_slice(&24u16.to_le_bytes());
    out[34..38].copy_from_slice(&(pixel_size as u32).to_le_bytes());

    for y in 0..(h as usize) {
        let dst_row = (h as usize - 1) - y;
        let dst = 54 + dst_row * row_stride;
        for x in 0..(w as usize) {
            let src = (y * (w as usize) + x) * 3;
            out[dst + x * 3] = rgb[src + 2]; // B
            out[dst + x * 3 + 1] = rgb[src + 1]; // G
            out[dst + x * 3 + 2] = rgb[src]; // R
        }
    }
    out
}

fn encode_wav_16bit_mono(sample_rate: u32, samples: &[i16]) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36 + data_bytes;
    let mut out = Vec::with_capacity((8 + riff_size) as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

#[test]
fn test_png_clean_vs_random_lsb_vs_sequential_lsb_vs_trailing() {
    let rgb = make_natural_rgb(256, 256, 0x1111);

    // 1. Clean PNG
    let clean_png = encode_png_rgb(256, 256, &rgb);
    let r_clean = scan_media_bytes(&clean_png);
    assert_eq!(r_clean.format, MediaFormat::Png);
    assert_eq!((r_clean.width, r_clean.height), (256, 256));
    assert_eq!(r_clean.trailing_bytes, 0);
    assert!(r_clean.lsb_applicable);
    assert!(
        !r_clean.lsb_suspicious && r_clean.rs_payload_est < 0.08,
        "clean PNG false positive: {r_clean:?}"
    );

    // 2. Random scattered 30% LSB in PNG
    let rand_rgb = embed_lsb(rgb.clone(), 0.30, false, 0x2222);
    let rand_png = encode_png_rgb(256, 256, &rand_rgb);
    let r_rand = scan_media_bytes(&rand_png);
    assert!(
        r_rand.lsb_suspicious && r_rand.rs_payload_est > 0.15,
        "expected RS detection on 30% random LSB PNG, got {r_rand:?}"
    );

    // 3. Sequential 35% LSB in top rows of PNG
    let seq_rgb = embed_lsb(rgb, 0.35, true, 0x3333);
    let seq_png = encode_png_rgb(256, 256, &seq_rgb);
    let r_seq = scan_media_bytes(&seq_png);
    assert!(
        r_seq.lsb_suspicious && (r_seq.chi2_seq_prob > 0.90 || r_seq.rs_payload_est > 0.15),
        "expected sequential LSB detection on PNG, got {r_seq:?}"
    );

    // 4. Trailing 256 bytes appended after PNG IEND
    let mut polyglot = clean_png;
    polyglot.extend_from_slice(&[b'S'; 256]);
    let r_trail = scan_media_bytes(&polyglot);
    assert_eq!(r_trail.trailing_bytes, 256);
}

#[test]
fn test_webp_lossless_clean_vs_lsb_and_trailing() {
    let rgb = make_natural_rgb(256, 256, 0x4444);

    let clean_webp = encode_webp_lossless_rgb(256, 256, &rgb);
    let r_clean = scan_media_bytes(&clean_webp);
    assert_eq!(r_clean.format, MediaFormat::WebpLossless);
    assert_eq!((r_clean.width, r_clean.height), (256, 256));
    assert_eq!(r_clean.trailing_bytes, 0);
    assert!(r_clean.lsb_applicable);
    assert!(
        !r_clean.lsb_suspicious && r_clean.rs_payload_est < 0.08,
        "clean WebP false positive: {r_clean:?}"
    );

    let stego_rgb = embed_lsb(rgb, 0.35, false, 0x5555);
    let mut stego_webp = encode_webp_lossless_rgb(256, 256, &stego_rgb);
    let r_stego = scan_media_bytes(&stego_webp);
    assert!(
        r_stego.lsb_suspicious && r_stego.rs_payload_est > 0.18,
        "expected RS detection on 35% LSB lossless WebP, got {r_stego:?}"
    );

    stego_webp.extend_from_slice(&[b'X'; 300]);
    let r_trail = scan_media_bytes(&stego_webp);
    assert_eq!(r_trail.trailing_bytes, 300);
}

#[test]
fn test_bmp_clean_vs_lsb_and_trailing() {
    let rgb = make_natural_rgb(256, 256, 0x6666);
    let clean_bmp = encode_bmp_24(256, 256, &rgb);
    let r_clean = scan_media_bytes(&clean_bmp);
    assert_eq!(r_clean.format, MediaFormat::Bmp);
    assert_eq!(r_clean.trailing_bytes, 0);
    assert!(
        !r_clean.lsb_suspicious,
        "clean BMP false positive: {r_clean:?}"
    );

    let stego_rgb = embed_lsb(rgb, 0.35, false, 0x7777);
    let mut stego_bmp = encode_bmp_24(256, 256, &stego_rgb);
    let r_stego = scan_media_bytes(&stego_bmp);
    assert!(
        r_stego.lsb_suspicious && r_stego.rs_payload_est > 0.18,
        "expected RS detection on 35% LSB BMP, got {r_stego:?}"
    );

    stego_bmp.extend_from_slice(&[b'B'; 128]);
    assert_eq!(scan_media_bytes(&stego_bmp).trailing_bytes, 128);
}

#[test]
fn test_wav_pcm_16bit_clean_vs_lsb_and_trailing() {
    // Realistic smooth audio waveform (multi-harmonic synth + mild dither)
    let mut rng = Rng::new(0x8888);
    let n = 44_100usize;
    let mut clean = Vec::with_capacity(n);
    for i in 0..n {
        let t = i as f64 / 44_100.0;
        let sig = (2.0 * std::f64::consts::PI * 220.0 * t).sin() * 9000.0
            + (2.0 * std::f64::consts::PI * 554.37 * t).sin() * 4500.0
            + (2.0 * std::f64::consts::PI * 880.0 * t).cos() * 2000.0;
        let dither = (rng.next_f64() + rng.next_f64() - 1.0) * 6.0;
        clean.push((sig + dither).round() as i16);
    }

    let clean_wav = encode_wav_16bit_mono(44_100, &clean);
    let r_clean = scan_media_bytes(&clean_wav);
    assert_eq!(r_clean.format, MediaFormat::WavPcm);
    assert_eq!(r_clean.width, 44_100);
    assert_eq!(r_clean.height, 1);
    assert_eq!(r_clean.trailing_bytes, 0);
    assert!(
        !r_clean.lsb_suspicious,
        "clean WAV false positive: {r_clean:?}"
    );

    // Embed 40% random LSB into 16-bit PCM audio samples
    let mut rng2 = Rng::new(0x9999);
    let stego_samples: Vec<i16> = clean
        .iter()
        .map(|&s| {
            if rng2.next_f64() < 0.40 {
                let bit = (rng2.next_u64() & 1) as i16;
                (s & !1) | bit
            } else {
                s
            }
        })
        .collect();
    let mut stego_wav = encode_wav_16bit_mono(44_100, &stego_samples);
    let r_stego = scan_media_bytes(&stego_wav);
    assert!(
        r_stego.lsb_suspicious && r_stego.rs_payload_est > 0.20,
        "expected RS detection on 40% LSB WAV PCM, got {r_stego:?}"
    );

    stego_wav.extend_from_slice(&[b'W'; 200]);
    assert_eq!(scan_media_bytes(&stego_wav).trailing_bytes, 200);
}

#[test]
fn test_jpeg_trailing_detection_and_flat_png_no_false_positive() {
    // Minimal valid JPEG skeleton: SOI + SOF0(64x32) + SOS + scan + EOI
    let mut jpeg = vec![
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x20, 0x00, 0x40, 0x01, 0x01, 0x11,
        0x00, // SOF0 64x32
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
        0x12, 0x34, 0x56, 0x78, // dummy scan bytes
        0xFF, 0xD9, // EOI
    ];
    let r_clean = scan_media_bytes(&jpeg);
    assert_eq!(r_clean.format, MediaFormat::Jpeg);
    assert_eq!((r_clean.width, r_clean.height), (64, 32));
    assert_eq!(r_clean.trailing_bytes, 0);
    assert!(!r_clean.lsb_applicable);

    jpeg.extend_from_slice(&[b'J'; 256]);
    let r_trail = scan_media_bytes(&jpeg);
    assert_eq!(r_trail.trailing_bytes, 256);

    // Solid-color synthetic flat PNG must NOT false-trigger LSB detection
    let flat_rgb = vec![42u8; 256 * 256 * 3];
    let flat_png = encode_png_rgb(256, 256, &flat_rgb);
    let r_flat = scan_media_bytes(&flat_png);
    assert!(r_flat.is_flat_synthetic);
    assert!(!r_flat.lsb_suspicious);
}

#[test]
fn lossy_webp_reports_dimensions_and_trailer_without_spatial_lsb() {
    // A 2 x 1 black PPM encoded locally with cwebp -q 75.
    let mut data = vec![
        0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38,
        0x20, 0x18, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x02, 0x00, 0x01, 0x00,
        0x02, 0x00, 0x34, 0x25, 0xa4, 0x00, 0x03, 0x70, 0x00, 0xfe, 0xfb, 0xfd, 0x50, 0x00,
    ];
    for trailer in [0, 17] {
        data.resize(44 + trailer, 2);
        let report = scan_media_bytes(&data);
        assert_eq!(report.format, MediaFormat::WebpLossy);
        assert_eq!((report.width, report.height), (2, 1));
        assert!(!report.lsb_applicable && !report.lsb_suspicious);
        assert_eq!(report.trailing_bytes, trailer as u64);
    }
}

#[test]
fn seeded_synthetic_rgb_detection_matrix() {
    // These encodings all originate from the same synthetic source per seed.
    // Record the lower-payload cases, but only require the calibrated 30% case.
    const N: u64 = 8;
    let mut alarms = [0; 3];
    for seed in 0..N {
        let rgb = make_natural_rgb(192, 192, 0x4100 + seed);
        for (i, rate) in [0.0, 0.1, 0.3].into_iter().enumerate() {
            let pixels = if i == 0 {
                rgb.clone()
            } else {
                embed_lsb(rgb.clone(), rate, false, 0xb200 + seed)
            };
            for encoded in [
                encode_png_rgb(192, 192, &pixels),
                encode_bmp_24(192, 192, &pixels),
                encode_webp_lossless_rgb(192, 192, &pixels),
            ] {
                let report = scan_media_bytes(&encoded);
                assert!(report.lsb_applicable);
                assert_eq!(report.trailing_bytes, 0);
                alarms[i] += u64::from(report.lsb_suspicious);
            }
        }
    }
    eprintln!("synthetic RGB ({N} seeds x 3 lossless formats per rate), alarms at 0%, 10%, 30% = {alarms:?}");
    assert_eq!(alarms[0], 0);
    assert_eq!(alarms[2], N * 3);
}

#[test]
fn pixel_and_pcm_limits() {
    let mut bmp = encode_bmp_24(32, 32, &vec![128; 32 * 32 * 3]);
    bmp[18..22].copy_from_slice(&4097u32.to_le_bytes());
    bmp[22..26].copy_from_slice(&4096u32.to_le_bytes());
    // Truncation alone also suppresses LSB. Only the over-limit path
    // recognises this trailer at the BMP header's declared file size.
    bmp.push(0);
    let report = scan_media_bytes(&bmp);
    assert!(!report.lsb_applicable);
    assert_eq!(report.trailing_bytes, 1);
    let mut samples = vec![123; hq_stego::MAX_WAV_SAMPLES_PER_CHANNEL];
    let at_limit = scan_media_bytes(&encode_wav_16bit_mono(44100, &samples));
    assert!(at_limit.lsb_applicable);
    // Including this alternating tail would change the flat-signal verdict.
    assert!(at_limit.is_flat_synthetic);
    samples.extend([0, 1024].repeat(200_000));
    let mut wav = encode_wav_16bit_mono(44100, &samples);
    assert_eq!(at_limit, scan_media_bytes(&wav));
    wav[34] = 24;
    assert!(!scan_media_bytes(&wav).lsb_applicable);
}
