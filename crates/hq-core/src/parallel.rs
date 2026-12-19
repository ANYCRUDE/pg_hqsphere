//! SIMD-friendly, allocation-free, branchless core kernel and `rayon` parallel engine (`hq_parallel`).

use rayon::prelude::*;

use crate::quaternion::{hamilton_mul, normalize, IDENTITY_QUATERNION};
use crate::HQFingerprint;

/// Chunk size for parallel byte processing: 512 KB (`65_536` 64-bit words).
pub const PARALLEL_CHUNK_BYTES: usize = 512 * 1024;

/// Number of `u64` words per parallel chunk (`65_536`).
const PARALLEL_CHUNK_WORDS: usize = PARALLEL_CHUNK_BYTES / 8;

/// Sub-block size for branchless SIMD-friendly processing and quaternion renormalization.
///
/// Over 64 words, even the smallest non-zero step norm `(1/32)^64 = 2^-320 ≈ 4.7e-97`
/// remains over 200 orders of magnitude above `f64::MIN_POSITIVE`, and the maximum norm
/// is `<= 1.0`, so we can normalize per block. Floating-point evaluation order still affects rounding.
const BLOCK_WORDS: usize = 64;

const INV_32: f32 = 1.0 / 32.0;
const MASK_EVEN_BITS: u64 = 0x5555_5555_5555_5555;
const MASK_EVEN_BYTES: u64 = 0x00FF_00FF_00FF_00FF;

/// Associative intermediate state produced by [`process_chunk`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PartialState {
    /// Unnormalized sums of the 9 spherical harmonic moments in `f64`.
    pub harmonic_sums: [f64; 9],
    /// Unit-normalized accumulated quaternion `[w, x, y, z]`.
    pub quaternion: [f64; 4],
    /// Number of 64-bit words accumulated.
    pub count: u64,
}

impl Default for PartialState {
    #[inline]
    fn default() -> Self {
        Self::identity()
    }
}

impl PartialState {
    /// Empty associative identity element.
    #[inline]
    pub const fn identity() -> Self {
        Self {
            harmonic_sums: [0.0; 9],
            quaternion: IDENTITY_QUATERNION,
            count: 0,
        }
    }

    /// Folds `rhs` into `self` from left to right (summing harmonics and multiplying quaternions).
    #[inline]
    pub fn merge_right(&mut self, rhs: &Self) {
        if rhs.count == 0 {
            return;
        }
        for i in 0..9 {
            self.harmonic_sums[i] += rhs.harmonic_sums[i];
        }
        self.quaternion = normalize(hamilton_mul(self.quaternion, rhs.quaternion));
        self.count += rhs.count;
    }

    /// Converts accumulated sums and quaternion into an [`HQFingerprint`].
    pub fn finalize(&self) -> HQFingerprint {
        let mut harmonics = [0.0f32; 9];
        if self.count > 0 {
            let inv_n = 1.0 / (self.count as f64);
            for (dst, &sum) in harmonics.iter_mut().zip(self.harmonic_sums.iter()) {
                *dst = (sum * inv_n) as f32;
            }
        }
        let unit = normalize(self.quaternion);
        let quaternion = [
            unit[0] as f32,
            unit[1] as f32,
            unit[2] as f32,
            unit[3] as f32,
        ];
        HQFingerprint::new(harmonics, quaternion)
    }
}

/// Computes `(w, x, y, z)` in `f32` using only 4 `POPCNT` instructions per `u64`
/// (exploiting complementary bit partitions).
#[inline(always)]
fn project_coords_fast(n: u64) -> (f32, f32, f32, f32) {
    let total = n.count_ones() as i32;
    let hi = ((n >> 32) as u32).count_ones() as i32;
    let even_bits = (n & MASK_EVEN_BITS).count_ones() as i32;
    let even_bytes = (n & MASK_EVEN_BYTES).count_ones() as i32;

    let w = (total - 32) as f32 * INV_32;
    let x = ((hi << 1) - total) as f32 * INV_32;
    let y = ((even_bits << 1) - total) as f32 * INV_32;
    let z = ((even_bytes << 1) - total) as f32 * INV_32;
    (w, x, y, z)
}

/// Processes a slice of `u64` words with zero heap allocations and no branches in the hot loop.
pub fn process_chunk(words: &[u64]) -> PartialState {
    if words.is_empty() {
        return PartialState::identity();
    }

    let mut sums = [0.0f64; 9];
    let mut q_acc = IDENTITY_QUATERNION;

    // Fixed stack scratch buffers for auto-vectorizable coordinate projection & harmonic sums.
    let mut ws = [0.0f32; BLOCK_WORDS];
    let mut xs = [0.0f32; BLOCK_WORDS];
    let mut ys = [0.0f32; BLOCK_WORDS];
    let mut zs = [0.0f32; BLOCK_WORDS];

    let (chunks, rem) = words.as_chunks::<BLOCK_WORDS>();
    for block in chunks {
        // Pass 1: Project 64 words into contiguous SoA arrays (4 POPCNTs/word, branchless).
        for i in 0..BLOCK_WORDS {
            let (w, x, y, z) = project_coords_fast(block[i]);
            ws[i] = w;
            xs[i] = x;
            ys[i] = y;
            zs[i] = z;
        }

        // Pass 2: Accumulate 9 spherical harmonics in f32 over the 64-word micro-block
        // (auto-vectorizes to SIMD sqrt + FMA), then fold into f64 totals.
        let mut b0 = 0.0f32;
        let mut b1 = 0.0f32;
        let mut b2 = 0.0f32;
        let mut b3 = 0.0f32;
        let mut b4 = 0.0f32;
        let mut b5 = 0.0f32;
        let mut b6 = 0.0f32;
        let mut b7 = 0.0f32;
        let mut b8 = 0.0f32;

        for i in 0..BLOCK_WORDS {
            let w = ws[i];
            let x = xs[i];
            let y = ys[i];
            let r_sq = x * x + y * y + w * w;
            let r = r_sq.sqrt();

            b0 += r;
            b1 += x;
            b2 += y;
            b3 += w;
            b4 += 3.0 * w * w - r_sq;
            b5 += x * x - y * y;
            b6 += x * y;
            b7 += x * w;
            b8 += y * w;
        }

        sums[0] += b0 as f64;
        sums[1] += b1 as f64;
        sums[2] += b2 as f64;
        sums[3] += b3 as f64;
        sums[4] += b4 as f64;
        sums[5] += b5 as f64;
        sums[6] += b6 as f64;
        sums[7] += b7 as f64;
        sums[8] += b8 as f64;

        // Pass 3: Branchless 4-way associative quaternion product over the 64 words
        // (breaks loop-carried dependency chain by 4x), renormalized once per 64 words.
        let mut i = 0;
        while i < BLOCK_WORDS {
            let step = |idx: usize| -> [f64; 4] {
                let w = ws[idx] as f64;
                let x = xs[idx] as f64;
                let y = ys[idx] as f64;
                let z = zs[idx] as f64;
                let is_zero = ((w * w + x * x + y * y + z * z) == 0.0) as u32 as f64;
                [w + is_zero, x, y, z]
            };

            let p01 = hamilton_mul(step(i), step(i + 1));
            let p23 = hamilton_mul(step(i + 2), step(i + 3));
            let p0123 = hamilton_mul(p01, p23);
            q_acc = hamilton_mul(q_acc, p0123);
            i += 4;
        }
        q_acc = normalize(q_acc);
    }

    // Remainder (< 64 words): branchless scalar accumulation.
    if !rem.is_empty() {
        for &word in rem {
            let (wf, xf, yf, zf) = project_coords_fast(word);
            let w = wf as f64;
            let x = xf as f64;
            let y = yf as f64;
            let z = zf as f64;
            let r3d_sq = x * x + y * y + w * w;
            let r3d = (xf * xf + yf * yf + wf * wf).sqrt() as f64;

            sums[0] += r3d;
            sums[1] += x;
            sums[2] += y;
            sums[3] += w;
            sums[4] += 3.0 * w * w - r3d_sq;
            sums[5] += x * x - y * y;
            sums[6] += x * y;
            sums[7] += x * w;
            sums[8] += y * w;

            let is_zero = ((r3d_sq + z * z) == 0.0) as u32 as f64;
            q_acc = hamilton_mul(q_acc, [w + is_zero, x, y, z]);
        }
        q_acc = normalize(q_acc);
    }

    PartialState {
        harmonic_sums: sums,
        quaternion: q_acc,
        count: words.len() as u64,
    }
}

/// Processes a byte slice whose length is a multiple of 8 without heap allocations.
fn process_aligned_byte_chunk(bytes: &[u8]) -> PartialState {
    debug_assert_eq!(bytes.len() % 8, 0);
    let mut state = PartialState::identity();
    let mut word_buf = [0u64; BLOCK_WORDS];

    let (byte_blocks, rem) = bytes.as_chunks::<{ BLOCK_WORDS * 8 }>();
    for raw_block in byte_blocks {
        for (dst, raw_word) in word_buf.iter_mut().zip(raw_block.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*raw_word);
        }
        let partial = process_chunk(&word_buf);
        state.merge_right(&partial);
    }

    if !rem.is_empty() {
        let count = rem.len() / 8;
        for (dst, raw_word) in word_buf[..count].iter_mut().zip(rem.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*raw_word);
        }
        let partial = process_chunk(&word_buf[..count]);
        state.merge_right(&partial);
    }

    state
}

/// Single-threaded fast path using the SIMD-friendly [`process_chunk`] kernel.
pub fn process_bytes_fast_seq(bytes: &[u8]) -> HQFingerprint {
    let full_len = bytes.len() - (bytes.len() % 8);
    let mut total = process_aligned_byte_chunk(&bytes[..full_len]);

    let tail = &bytes[full_len..];
    if !tail.is_empty() {
        let mut padded = [0u8; 8];
        padded[..tail.len()].copy_from_slice(tail);
        let partial = process_chunk(&[u64::from_le_bytes(padded)]);
        total.merge_right(&partial);
    }

    total.finalize()
}

/// Multi-threaded parallel engine over 512 KB chunks using `rayon`, followed by
/// deterministic left-to-right folding. Fixed chunk order is independent of worker count.
/// The fast path accumulates partial sums in f32 and can differ from the scalar
/// path in its least significant bits.
pub fn process_bytes_parallel(bytes: &[u8]) -> HQFingerprint {
    if bytes.is_empty() {
        return PartialState::identity().finalize();
    }

    let full_len = bytes.len() - (bytes.len() % 8);
    let full_bytes = &bytes[..full_len];
    let tail = &bytes[full_len..];

    let partials: Vec<PartialState> = full_bytes
        .par_chunks(PARALLEL_CHUNK_BYTES)
        .map(process_aligned_byte_chunk)
        .collect();

    let mut total = PartialState::identity();
    for partial in &partials {
        total.merge_right(partial);
    }

    if !tail.is_empty() {
        let mut padded = [0u8; 8];
        padded[..tail.len()].copy_from_slice(tail);
        let tail_state = process_chunk(&[u64::from_le_bytes(padded)]);
        total.merge_right(&tail_state);
    }

    total.finalize()
}

/// Multi-threaded parallel engine operating directly on a slice of `u64` words.
pub fn process_words_parallel(words: &[u64]) -> HQFingerprint {
    if words.is_empty() {
        return PartialState::identity().finalize();
    }

    let partials: Vec<PartialState> = words
        .par_chunks(PARALLEL_CHUNK_WORDS)
        .map(process_chunk)
        .collect();

    let mut total = PartialState::identity();
    for partial in &partials {
        total.merge_right(partial);
    }

    total.finalize()
}
