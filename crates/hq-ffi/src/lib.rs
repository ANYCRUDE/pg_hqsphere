//! C ABI foreign-function interface (`hq_sphere.h`) for embedding HQ-Sphere into
//! PostgreSQL (`pg_hqsphere`), DuckDB, SQLite, C/C++, Go, and Python.
//!
//! Callers own all buffers. Null, length and capacity checks cannot establish
//! that a non-null pointer is aligned, live and large enough for the request.

use std::slice;

use hq_core::mih::{split_u64, tight_block_radius, visit_u16_ball, MAX_MIH_SUB_K};
use hq_core::parallel::process_bytes_parallel;
use hq_core::simhash::{hamming_distance, simhash_64};
use hq_core::stream::HQStreamAnalyzer;
use hq_core::{HQEngine, HQFingerprint, HQ_FINGERPRINT_SIZE};
use hq_stego::{scan_media_bytes, MediaFormat};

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

// A Rust slice cannot span more than isize::MAX bytes, even on a system
// whose size_t can represent a larger count. Validate before constructing it.
fn valid_input(data: *const u8, len: usize) -> bool {
    len == 0 || (!data.is_null() && len <= isize::MAX as usize)
}

/// Computes a 56-byte `HQS1` fingerprint from `data[0..len]` and writes it to `out_56`.
///
/// Set `parallel != 0` to use the multi-threaded `rayon` engine (recommended for buffers >= 1 MiB).
/// Returns `0` on success, `-1` for null output, missing input or an unrepresentable length.
///
/// # Safety
/// - For a non-null input and `0 < len <= isize::MAX`, the buffer must contain `len` readable bytes.
/// - `out_56` must be valid for writes of `56` bytes.
#[no_mangle]
pub unsafe extern "C" fn hq_fingerprint_bytes(
    data: *const u8,
    len: usize,
    parallel: i32,
    out_56: *mut u8,
) -> i32 {
    if out_56.is_null() || !valid_input(data, len) {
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

/// L2 band-energy distance between two `HQS1` fingerprints. Complementing all bits of all
/// full words preserves the energies. Partial words get zero padding after inversion.
/// Returns `-1.0` for missing input or an invalid fingerprint header.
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

/// Runs the dipole-gated scanner with working space proportional to the window size on `data[0..len]`.
///
/// Pass `window_words = 0` to use the default 32-word (256-byte) window.
/// Returns 0 on success, -1 on null output, missing input or an unrepresentable length or count.
///
/// # Safety
/// - For a non-null input and `0 < len <= isize::MAX`, the buffer must contain `len` readable bytes.
/// - `out` must be a valid non-null pointer to [`HQScanSummaryC`].
#[no_mangle]
pub unsafe extern "C" fn hq_scan_summary(
    data: *const u8,
    len: usize,
    window_words: u32,
    out: *mut HQScanSummaryC,
) -> i32 {
    if out.is_null() || !valid_input(data, len) {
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
    let summary = analyzer.scan_summary_bytes(bytes);
    let (Ok(segment_count), Ok(anomaly_count)) = (
        u32::try_from(summary.segment_count),
        u32::try_from(summary.anomaly_count),
    ) else {
        return -1;
    };
    unsafe {
        *out = HQScanSummaryC {
            noise_ratio: summary.noise_ratio,
            segment_count,
            anomaly_count,
            first_anomaly_offset: summary.first_anomaly_offset.map_or(-1, |off| off as i64),
            first_anomaly_len: summary.first_anomaly_len as i64,
        };
    }
    0
}

/// Auto-detects media format (`PNG`, `WebP`, `BMP`, `WAV`, `JPEG`) and runs spatial/PCM LSB
/// steganalysis (RS + Chi-Square PoV) and trailing-payload inspection.
///
/// Returns 0 on success, -1 on null output, missing input or an unrepresentable length.
///
/// # Safety
/// - For a non-null input and `0 < len <= isize::MAX`, the buffer must contain `len` readable bytes.
/// - `out` must be a valid non-null pointer to [`HQMediaStegoC`].
#[no_mangle]
pub unsafe extern "C" fn hq_scan_media(
    data: *const u8,
    len: usize,
    out: *mut HQMediaStegoC,
) -> i32 {
    if out.is_null() || !valid_input(data, len) {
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
/// For a non-null input and `0 < len <= isize::MAX`, the buffer must contain `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn hq_simhash_utf8(data: *const u8, len: usize) -> u64 {
    if len == 0 || !valid_input(data, len) {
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
/// A non-null `out_4` must be valid for writes of 4 `i32` elements.
#[no_mangle]
pub unsafe extern "C" fn hq_mih_tokens(key: u64, out_4: *mut i32) -> i32 {
    if out_4.is_null() {
        return -1;
    }
    let blocks = split_u64(key);
    for (t, &sub) in blocks.iter().enumerate() {
        // SAFETY: split_u64 emits exactly four elements. The caller supplies
        // four writable slots, which need not be initialized.
        unsafe { out_4.add(t).write(encode_mih_token(t, sub)) };
    }
    0
}

fn block_radii(max_k: u32, tight: bool) -> [Option<u32>; 4] {
    if max_k / 4 > MAX_MIH_SUB_K {
        [None; 4]
    } else if tight {
        std::array::from_fn(|t| tight_block_radius(max_k, t))
    } else {
        [Some(max_k / 4); 4]
    }
}

fn probe_count(radii: [Option<u32>; 4]) -> usize {
    radii
        .into_iter()
        .flatten()
        .map(|r| [1, 17, 137, 697][r as usize])
        .sum()
}

/// Legacy uniform probe count, or zero above radius 15.
#[no_mangle]
pub extern "C" fn hq_mih_probe_count(max_k: u32) -> usize {
    probe_count(block_radii(max_k, false))
}

/// Asymmetric probe count for [`hq_mih_probes_tight`], or zero above radius 15.
#[no_mangle]
pub extern "C" fn hq_mih_tight_probe_count(max_k: u32) -> usize {
    probe_count(block_radii(max_k, true))
}

/// Generates all Pigeonhole-guaranteed MIH probe tokens for `(query, max_k)` into `out_buf`.
///
/// For `max_k <= 15`, any key `x` with `hamming(x, query) <= max_k` is guaranteed to share
/// at least one token between `hq_mih_tokens(x)` and `hq_mih_probes(query, max_k)` (**0% FN**).
///
/// Returns the number of tokens written, or `0` if `max_k > 15`, `out_buf` is null, or `cap`
/// is smaller than [`hq_mih_probe_count`].
///
/// # Safety
/// A non-null `out_buf` must be valid for writes of `cap` `i32` elements.
#[no_mangle]
pub unsafe extern "C" fn hq_mih_probes(
    query: u64,
    max_k: u32,
    out_buf: *mut i32,
    cap: usize,
) -> usize {
    // SAFETY: forward the caller's writable buffer and capacity unchanged.
    unsafe { write_probes(query, block_radii(max_k, false), out_buf, cap) }
}

/// Asymmetric MIH probes with the same recall guarantee as [`hq_mih_probes`].
/// Returns zero for radius > 15, null output or insufficient capacity.
///
/// # Safety
/// A non-null `out_buf` must be writable for `cap` elements.
#[no_mangle]
pub unsafe extern "C" fn hq_mih_probes_tight(
    query: u64,
    max_k: u32,
    out_buf: *mut i32,
    cap: usize,
) -> usize {
    // SAFETY: forward the caller's writable buffer and capacity unchanged.
    unsafe { write_probes(query, block_radii(max_k, true), out_buf, cap) }
}

// Same buffer contract as the exported functions. Count and emit using
// exactly the same radii and the original block / distance / bit order.
unsafe fn write_probes(
    query: u64,
    radii: [Option<u32>; 4],
    out_buf: *mut i32,
    cap: usize,
) -> usize {
    let needed = probe_count(radii);
    if needed == 0 || out_buf.is_null() || cap < needed {
        return 0;
    }
    let mut pos = 0;
    for (t, base) in split_u64(query).into_iter().enumerate() {
        if let Some(radius) = radii[t] {
            visit_u16_ball(base, radius, |sub| {
                // SAFETY: validate capacity before the first write. The same
                // radii determine the count and traversal. Never read C storage.
                assert!(pos < needed);
                unsafe { out_buf.add(pos).write(encode_mih_token(t, sub)) };
                pos += 1;
            });
        }
    }
    pos
}

#[cfg(test)]
mod output_tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn uninitialized_c_outputs() {
        let mut slots = [MaybeUninit::<i32>::uninit(); 70];
        // SAFETY: 68 writable slots between initialized sentinels. Read only
        // the returned prefix after success and initialized guards on failure.
        unsafe {
            slots[0].write(-1);
            slots[5].write(-1);
            assert_eq!(hq_mih_tokens(0, slots.as_mut_ptr().cast::<i32>().add(1)), 0);
            assert_eq!(slots[4].assume_init(), 3 << 16);
            assert_eq!(slots[5].assume_init(), -1);
            assert_eq!(hq_mih_tokens(0, std::ptr::null_mut()), -1);
            for tight in [false, true] {
                let (count, emit) = if tight {
                    (
                        hq_mih_tight_probe_count(4),
                        hq_mih_probes_tight
                            as unsafe extern "C" fn(u64, u32, *mut i32, usize) -> usize,
                    )
                } else {
                    (hq_mih_probe_count(4), hq_mih_probes as _)
                };
                slots[1].write(-1);
                slots[count + 1].write(-1);
                assert_eq!(
                    emit(0, 4, slots.as_mut_ptr().cast::<i32>().add(1), count - 1),
                    0
                );
                assert_eq!(slots[1].assume_init(), -1);
                assert_eq!(
                    emit(0, 4, slots.as_mut_ptr().cast::<i32>().add(1), 68),
                    count
                );
                for x in &slots[1..=count] {
                    assert!(x.assume_init() >= 0);
                }
                assert_eq!(slots[count + 1].assume_init(), -1);
                assert_eq!(slots[0].assume_init(), -1);
            }
        }
    }
}
