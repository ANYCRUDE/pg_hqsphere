//! C ABI foreign-function interface (`hq_sphere.h`) for embedding HQ-Sphere into
//! PostgreSQL (`pg_hqsphere`), DuckDB, SQLite, C/C++, Go, and Python.
//!
//! All exported functions are `extern "C"`, panic-safe (`catch_unwind` at boundaries where
//! appropriate), and operate strictly on caller-owned buffers (zero cross-FFI heap ownership).

use std::slice;

use crate::mih::{split_u64, MAX_MIH_SUB_K};
use crate::parallel::process_bytes_parallel;
use crate::simhash::{hamming_distance, simhash_64};
use crate::steganalysis::{scan_media_bytes, MediaFormat};
use crate::stream::HQStreamAnalyzer;
use crate::{HQEngine, HQFingerprint, HQ_FINGERPRINT_SIZE};

/// Summary returned by [`hq_scan_media`].
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HQMediaStegoC {
    /// Format code: `0=unknown, 1=png, 2=webp_lossless, 3=webp_lossy, 4=bmp, 5=wav_pcm, 6=jpeg`.
    pub format_code: u32,
    pub width: u32,
    pub height: u32,
    pub trailing_bytes: u64,
    pub lsb_applicable: u8,
    pub is_flat_synthetic: u8,
    pub lsb_suspicious: u8,
    pub _pad: u8,
    pub chi2_seq_prob: f64,
    pub rs_payload_est: f64,
}

/// Summary returned by [`hq_scan_summary`].
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HQScanSummaryC {
    pub noise_ratio: f64,
    pub segment_count: u32,
    pub anomaly_count: u32,
    pub first_anomaly_offset: i64,
    pub first_anomaly_len: i64,
}

/// Computes a 56-byte `HQS1` fingerprint from `data[0..len]` and writes it to `out_56`.
///
/// Set `parallel != 0` to use the multi-threaded `rayon` engine (recommended for buffers >= 1 MiB).
/// Returns `0` on success, `-1` on null output pointer.
///
/// # Safety
/// - If `len > 0`, `data` must be valid for reads of `len` bytes.
/// - `out_56` must be valid for writes of `56` bytes.
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_bytes(
    data: *const u8,
    len: usize,
    parallel: i32,
    out_56: *mut u8,
) -> i32 {
    if out_56.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let bytes: &[u8] = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let fp = if parallel != 0 {
        process_bytes_parallel(bytes)
    } else {
        HQEngine::process_bytes(bytes)
    };
    let raw = fp.to_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(raw.as_ptr(), out_56, HQ_FINGERPRINT_SIZE);
    }
    0
}

unsafe fn decode_fp(ptr: *const u8) -> Option<HQFingerprint> {
    if ptr.is_null() {
        return None;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, HQ_FINGERPRINT_SIZE) };
    let arr: &[u8; HQ_FINGERPRINT_SIZE] = bytes.try_into().ok()?;
    HQFingerprint::from_bytes(arr).ok()
}

/// Full L2 harmonic distance (`d_full`) between two 56-byte `HQS1` fingerprints.
/// Returns `-1.0` if either buffer is null or has an invalid `HQS1` magic header.
///
/// # Safety
/// Both `a_56` and `b_56` must point to at least 56 readable bytes (or be null).
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_d_full(a_56: *const u8, b_56: *const u8) -> f32 {
    match (unsafe { decode_fp(a_56) }, unsafe { decode_fp(b_56) }) {
        (Some(a), Some(b)) => a.d_full(&b),
        _ => -1.0,
    }
}

/// Rotation & bitwise-inversion invariant L2 energy distance (`d_inv`) between two 56-byte `HQS1`
/// fingerprints. Returns `-1.0` if either input is invalid.
///
/// # Safety
/// Both `a_56` and `b_56` must point to at least 56 readable bytes (or be null).
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_d_inv(a_56: *const u8, b_56: *const u8) -> f32 {
    match (unsafe { decode_fp(a_56) }, unsafe { decode_fp(b_56) }) {
        (Some(a), Some(b)) => a.d_inv(&b),
        _ => -1.0,
    }
}

/// Quaternion angular divergence (`delta_theta`, degrees in `[0, 180]`) between two 56-byte `HQS1`
/// fingerprints. Returns `-1.0` if either input is invalid.
///
/// # Safety
/// Both `a_56` and `b_56` must point to at least 56 readable bytes (or be null).
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_delta_theta(a_56: *const u8, b_56: *const u8) -> f32 {
    match (unsafe { decode_fp(a_56) }, unsafe { decode_fp(b_56) }) {
        (Some(a), Some(b)) => a.delta_theta(&b),
        _ => -1.0,
    }
}

/// Extracts `(c0, E0, E1, E2)` from a 56-byte `HQS1` fingerprint.
/// Returns `0` on success, `-1` on invalid input.
///
/// # Safety
/// `fp_56` must point to 56 readable bytes; non-null output pointers must be valid for writes.
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_energies(
    fp_56: *const u8,
    out_c0: *mut f32,
    out_e0: *mut f32,
    out_e1: *mut f32,
    out_e2: *mut f32,
) -> i32 {
    let Some(fp) = (unsafe { decode_fp(fp_56) }) else {
        return -1;
    };
    let e = fp.energies();
    if !out_c0.is_null() {
        unsafe { *out_c0 = fp.c0() };
    }
    if !out_e0.is_null() {
        unsafe { *out_e0 = e.e0 };
    }
    if !out_e1.is_null() {
        unsafe { *out_e1 = e.e1 };
    }
    if !out_e2.is_null() {
        unsafe { *out_e2 = e.e2 };
    }
    0
}

/// Runs the `O(1)`-RAM dipole-gated streaming X-Ray scanner on `data[0..len]`.
///
/// Pass `window_words = 0` to use the default 32-word (256-byte) window.
/// Returns `0` on success, `-1` on invalid pointers.
///
/// # Safety
/// - If `len > 0`, `data` must be valid for reads of `len` bytes.
/// - `out` must be a valid non-null pointer to [`HQScanSummaryC`].
#[no_mangle]
pub unsafe extern "C" fn hq_scan_summary(
    data: *const u8,
    len: usize,
    window_words: u32,
    out: *mut HQScanSummaryC,
) -> i32 {
    if out.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let bytes: &[u8] = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let analyzer = if window_words == 0 {
        HQStreamAnalyzer::default()
    } else {
        HQStreamAnalyzer::new(window_words as usize)
    };
    let report = analyzer.scan_bytes(bytes);
    let anomalies = report.anomalies();
    let (first_off, first_len) = match anomalies.first() {
        Some(seg) => (seg.start_byte as i64, seg.len() as i64),
        None => (-1, 0),
    };
    unsafe {
        *out = HQScanSummaryC {
            noise_ratio: report.noise_ratio(),
            segment_count: report.segments.len() as u32,
            anomaly_count: anomalies.len() as u32,
            first_anomaly_offset: first_off,
            first_anomaly_len: first_len,
        };
    }
    0
}

/// Auto-detects media format (`PNG`, `WebP`, `BMP`, `WAV`, `JPEG`) and runs spatial/PCM LSB
/// steganalysis (RS + Chi-Square PoV) and trailing-payload inspection.
///
/// Returns `0` on success, `-1` on invalid pointers.
///
/// # Safety
/// - If `len > 0`, `data` must be valid for reads of `len` bytes.
/// - `out` must be a valid non-null pointer to [`HQMediaStegoC`].
#[no_mangle]
pub unsafe extern "C" fn hq_scan_media(
    data: *const u8,
    len: usize,
    out: *mut HQMediaStegoC,
) -> i32 {
    if out.is_null() || (len > 0 && data.is_null()) {
        return -1;
    }
    let bytes: &[u8] = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let rep = scan_media_bytes(bytes);
    let format_code = match rep.format {
        MediaFormat::Unknown => 0,
        MediaFormat::Png => 1,
        MediaFormat::WebpLossless => 2,
        MediaFormat::WebpLossy => 3,
        MediaFormat::Bmp => 4,
        MediaFormat::WavPcm => 5,
        MediaFormat::Jpeg => 6,
    };
    unsafe {
        *out = HQMediaStegoC {
            format_code,
            width: rep.width,
            height: rep.height,
            trailing_bytes: rep.trailing_bytes,
            lsb_applicable: u8::from(rep.lsb_applicable),
            is_flat_synthetic: u8::from(rep.is_flat_synthetic),
            lsb_suspicious: u8::from(rep.lsb_suspicious),
            _pad: 0,
            chi2_seq_prob: rep.chi2_seq_prob,
            rs_payload_est: rep.rs_payload_est,
        };
    }
    0
}

/// Computes the 64-bit Unicode SimHash of a UTF-8 byte buffer.
///
/// # Safety
/// If `len > 0`, `data` must be valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hq_simhash_utf8(data: *const u8, len: usize) -> u64 {
    if len == 0 || data.is_null() {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    let text = String::from_utf8_lossy(bytes);
    simhash_64(&text)
}

/// Exact 64-bit Hamming distance (`POPCNT(a ^ b)`).
#[no_mangle]
pub extern "C" fn hq_hamming_u64(a: u64, b: u64) -> u32 {
    hamming_distance(a, b)
}

/// Encodes a 16-bit MIH sub-block `val` at block slot `t in 0..4` into a unique signed 32-bit
/// token `(t << 16) | val` suitable for PostgreSQL `int4[]` GIN indexing.
#[inline]
pub fn encode_mih_token(block_idx: usize, sub16: u16) -> i32 {
    (((block_idx as u32) & 0x3) << 16 | (sub16 as u32)) as i32
}

/// Splits `key` into 4 tagged 16-bit MIH tokens (`int4[4]`) for PostgreSQL GIN indexing.
///
/// # Safety
/// `out_4` must be valid for writes of 4 `i32` elements.
#[no_mangle]
pub unsafe extern "C" fn hq_mih_tokens(key: u64, out_4: *mut i32) -> i32 {
    if out_4.is_null() {
        return -1;
    }
    let blocks = split_u64(key);
    let out = unsafe { slice::from_raw_parts_mut(out_4, 4) };
    for (t, &sub) in blocks.iter().enumerate() {
        out[t] = encode_mih_token(t, sub);
    }
    0
}

/// Returns the exact number of tagged 16-bit MIH probe tokens needed for Hamming radius `max_k`
/// (`<= 15`), or `0` if `max_k > 15` (exceeds `sub_k <= 3`, requiring a linear scan fallback).
#[no_mangle]
pub extern "C" fn hq_mih_probe_count(max_k: u32) -> usize {
    let sub_k = max_k / 4;
    if sub_k > MAX_MIH_SUB_K {
        return 0;
    }
    let per_table = match sub_k {
        0 => 1,
        1 => 1 + 16,
        2 => 1 + 16 + 120,
        3 => 1 + 16 + 120 + 560,
        _ => return 0,
    };
    4 * per_table
}

/// Generates all Pigeonhole-guaranteed MIH probe tokens for `(query, max_k)` into `out_buf`.
///
/// Any indexed key `x` with `hamming(x, query) <= max_k` is mathematically guaranteed to share
/// at least one token between `hq_mih_tokens(x)` and `hq_mih_probes(query, max_k)` (**0% FN**).
///
/// Returns the number of tokens written, or `0` if `max_k > 15`, `out_buf` is null, or `cap`
/// is smaller than [`hq_mih_probe_count`].
///
/// # Safety
/// `out_buf` must be valid for writes of `cap` `i32` elements.
#[no_mangle]
pub unsafe extern "C" fn hq_mih_probes(
    query: u64,
    max_k: u32,
    out_buf: *mut i32,
    cap: usize,
) -> usize {
    let needed = hq_mih_probe_count(max_k);
    if needed == 0 || out_buf.is_null() || cap < needed {
        return 0;
    }
    let sub_k = max_k / 4;
    let blocks = split_u64(query);
    let out = unsafe { slice::from_raw_parts_mut(out_buf, needed) };
    let mut pos = 0usize;

    for (t, &base) in blocks.iter().enumerate() {
        // Distance 0
        out[pos] = encode_mih_token(t, base);
        pos += 1;

        // Distance 1 (16 keys)
        if sub_k >= 1 {
            for b0 in 0..16u32 {
                out[pos] = encode_mih_token(t, base ^ (1u16 << b0));
                pos += 1;
            }
        }

        // Distance 2 (120 keys)
        if sub_k >= 2 {
            for b0 in 0..16u32 {
                let k0 = base ^ (1u16 << b0);
                for b1 in (b0 + 1)..16u32 {
                    out[pos] = encode_mih_token(t, k0 ^ (1u16 << b1));
                    pos += 1;
                }
            }
        }

        // Distance 3 (560 keys)
        if sub_k >= 3 {
            for b0 in 0..16u32 {
                let k0 = base ^ (1u16 << b0);
                for b1 in (b0 + 1)..16u32 {
                    let k1 = k0 ^ (1u16 << b1);
                    for b2 in (b1 + 1)..16u32 {
                        out[pos] = encode_mih_token(t, k1 ^ (1u16 << b2));
                        pos += 1;
                    }
                }
            }
        }
    }

    pos
}
