//! HQ-Sphere (Harmonic Quaternion Sphere) mathematical core (`hq_core`).

pub mod extract;
pub mod ffi;
pub mod harmonics;
pub mod index;
pub mod manifest;
pub mod mih;
pub mod parallel;
pub mod projection;
pub mod quaternion;
pub mod search;
pub mod simhash;
pub mod snapshot;
pub mod steganalysis;
pub mod stream;

use std::fmt;
use std::io::{self, BufReader, Read};

pub use harmonics::{d_full, d_inv, energies, HarmonicEnergies, HarmonicsAccumulator};
pub use index::{CellKey, LshMatch, QueryStats, SphericalLSHIndex, DEFAULT_CELL_SIZE};
pub use manifest::{
    audit_cache_in, default_cache_dir, fast_cache_file_in, manifest_path_in, prune_cache_in,
    record_cached_index, CacheAuditReport, CacheIndexKind, CacheOrphan, CachedIndexEntry,
    PruneReport, StorageManifest, MANIFEST_SCHEMA_VERSION,
};
pub use mih::{split_u64, MihQueryStats, MultiIndexHamming, MAX_MIH_SUB_K};
pub use parallel::{
    process_bytes_fast_seq, process_bytes_parallel, process_chunk, process_words_parallel,
    PartialState, PARALLEL_CHUNK_BYTES,
};
pub use projection::{project_u64, HQPoint};
pub use quaternion::{
    delta_theta, hamilton_mul, normalize, point_to_quaternion, QuaternionAccumulator,
};
pub use search::{
    chunk_text, collect_supported_files, format_snippet, read_snippet_from_disk, should_skip_dir,
    DocRef, IndexStats, LocalSearchIndex, SearchResult, DEFAULT_CHUNK_CHARS, DEFAULT_OVERLAP_CHARS,
};
pub use simhash::{fnv1a_64, hamming_distance, simhash_64};
pub use snapshot::{
    audit_report_to_sarif, audit_snapshot, build_snapshot, crc32_ieee, decode_snapshot,
    diff_snapshots, encode_snapshot, export_snapshot_jsonl, export_snapshot_pg_sql, load_snapshot,
    save_snapshot, AuditFinding, AuditReport, DiffEntry, DiffKind, FindingKind, Severity, Snapshot,
    SnapshotDiff, SnapshotEntry, SnapshotOptions, HQSNAP_MAGIC, HQSNAP_VERSION,
};
pub use steganalysis::{scan_media_bytes, MediaFormat, MediaStegoReport};
pub use stream::{
    HQStreamAnalyzer, ScanReport, Segment, SegmentType, WindowMetrics, DEFAULT_WINDOW_SIZE,
};

/// 4-byte magic header identifying an `HQFingerprint` v1 payload.
pub const HQ_MAGIC: [u8; 4] = *b"HQS1";

/// Serialized size of `HQFingerprint` in bytes (`4 + 36 + 16 = 56`).
pub const HQ_FINGERPRINT_SIZE: usize = 56;

/// Error returned when decoding an `HQFingerprint` from raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FingerprintError {
    /// The 4-byte magic header did not match [`HQ_MAGIC`].
    InvalidMagic([u8; 4]),
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(got) => {
                write!(
                    f,
                    "invalid HQFingerprint magic: expected {:?}, got {:?}",
                    HQ_MAGIC, got
                )
            }
        }
    }
}

impl std::error::Error for FingerprintError {}

/// Compact 56-byte Harmonic Quaternion Sphere fingerprint.
///
/// Layout:
/// - `magic` (4 bytes): format magic [`HQ_MAGIC`]
/// - `harmonics` (36 bytes): 9 spherical harmonic coefficients `[c0, dx, dy, dw, q1..q5]`
/// - `quaternion` (16 bytes): unit quaternion `[w, x, y, z]` capturing block order
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HQFingerprint {
    pub magic: [u8; 4],
    pub harmonics: [f32; 9],
    pub quaternion: [f32; 4],
}

impl HQFingerprint {
    /// Creates a fingerprint from harmonic coefficients and a unit quaternion.
    #[inline]
    pub fn new(harmonics: [f32; 9], quaternion: [f32; 4]) -> Self {
        Self {
            magic: HQ_MAGIC,
            harmonics,
            quaternion,
        }
    }

    /// Monopole `c0 = mean(r3d)`.
    #[inline]
    pub fn c0(&self) -> f32 {
        self.harmonics[0]
    }

    /// Dipole `dx = mean(x)`.
    #[inline]
    pub fn dx(&self) -> f32 {
        self.harmonics[1]
    }

    /// Dipole `dy = mean(y)`.
    #[inline]
    pub fn dy(&self) -> f32 {
        self.harmonics[2]
    }

    /// Dipole `dw = mean(w)`.
    #[inline]
    pub fn dw(&self) -> f32 {
        self.harmonics[3]
    }

    /// Quadrupole coefficients `[q1, q2, q3, q4, q5]`.
    #[inline]
    pub fn quadrupole(&self) -> [f32; 5] {
        [
            self.harmonics[4],
            self.harmonics[5],
            self.harmonics[6],
            self.harmonics[7],
            self.harmonics[8],
        ]
    }

    /// Band energies `(E0, E1, E2)`.
    #[inline]
    pub fn energies(&self) -> HarmonicEnergies {
        harmonics::energies(&self.harmonics)
    }

    /// Full `L2` distance across all 9 harmonics.
    #[inline]
    pub fn d_full(&self, other: &Self) -> f32 {
        harmonics::d_full(&self.harmonics, &other.harmonics)
    }

    /// Invariant `L2` distance across `(E0, E1, E2)`.
    #[inline]
    pub fn d_inv(&self, other: &Self) -> f32 {
        harmonics::d_inv(&self.harmonics, &other.harmonics)
    }

    /// Quaternion angular divergence in degrees (`[0, 180]`).
    #[inline]
    pub fn delta_theta(&self, other: &Self) -> f32 {
        quaternion::delta_theta(&self.quaternion, &other.quaternion)
    }

    /// Serializes the fingerprint into a canonical 56-byte Little-Endian buffer.
    pub fn to_bytes(&self) -> [u8; HQ_FINGERPRINT_SIZE] {
        let mut buf = [0u8; HQ_FINGERPRINT_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        let mut offset = 4;
        for &val in &self.harmonics {
            buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            offset += 4;
        }
        for &val in &self.quaternion {
            buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            offset += 4;
        }
        buf
    }

    /// Deserializes a fingerprint from a 56-byte Little-Endian buffer.
    pub fn from_bytes(bytes: &[u8; HQ_FINGERPRINT_SIZE]) -> Result<Self, FingerprintError> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != HQ_MAGIC {
            return Err(FingerprintError::InvalidMagic(magic));
        }

        let mut harmonics = [0.0f32; 9];
        let mut offset = 4;
        for slot in &mut harmonics {
            let chunk: [u8; 4] = bytes[offset..offset + 4]
                .try_into()
                .expect("slice length is 4");
            *slot = f32::from_le_bytes(chunk);
            offset += 4;
        }

        let mut quaternion = [0.0f32; 4];
        for slot in &mut quaternion {
            let chunk: [u8; 4] = bytes[offset..offset + 4]
                .try_into()
                .expect("slice length is 4");
            *slot = f32::from_le_bytes(chunk);
            offset += 4;
        }

        Ok(Self {
            magic,
            harmonics,
            quaternion,
        })
    }
}

/// Core HQ-Sphere processing engine.
pub struct HQEngine;

impl HQEngine {
    /// Computes an [`HQFingerprint`] from a raw byte slice.
    ///
    /// Data is framed into 8-byte Little-Endian `u64` words; any trailing
    /// partial block is right-padded with `0x00` bytes (Section 2.1).
    pub fn process_bytes(bytes: &[u8]) -> HQFingerprint {
        let mut h_acc = HarmonicsAccumulator::new();
        let mut q_acc = QuaternionAccumulator::new();

        let (chunks, remainder) = bytes.as_chunks::<8>();

        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            let pt = project_u64(word);
            h_acc.push(&pt);
            q_acc.push(&pt);
        }

        if !remainder.is_empty() {
            let mut tail = [0u8; 8];
            tail[..remainder.len()].copy_from_slice(remainder);
            let word = u64::from_le_bytes(tail);
            let pt = project_u64(word);
            h_acc.push(&pt);
            q_acc.push(&pt);
        }

        HQFingerprint::new(h_acc.finalize(), q_acc.finalize())
    }

    /// Computes an [`HQFingerprint`] directly from a slice of `u64` words.
    pub fn process_words(words: &[u64]) -> HQFingerprint {
        let mut h_acc = HarmonicsAccumulator::new();
        let mut q_acc = QuaternionAccumulator::new();

        for &word in words {
            let pt = project_u64(word);
            h_acc.push(&pt);
            q_acc.push(&pt);
        }

        HQFingerprint::new(h_acc.finalize(), q_acc.finalize())
    }

    /// Computes an [`HQFingerprint`] incrementally from any [`Read`] stream.
    ///
    /// Produces bit-identical results to [`HQEngine::process_bytes`] without
    /// loading the entire input into memory.
    pub fn process_reader<R: Read>(reader: R) -> io::Result<(HQFingerprint, u64)> {
        let mut reader = BufReader::with_capacity(64 * 1024, reader);
        let mut h_acc = HarmonicsAccumulator::new();
        let mut q_acc = QuaternionAccumulator::new();

        let mut buf = [0u8; 64 * 1024];
        let mut carry = [0u8; 8];
        let mut carry_len = 0usize;
        let mut total_bytes = 0u64;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes += n as u64;

            let mut slice = &buf[..n];

            if carry_len > 0 {
                let need = 8 - carry_len;
                if slice.len() < need {
                    carry[carry_len..carry_len + slice.len()].copy_from_slice(slice);
                    carry_len += slice.len();
                    continue;
                }
                carry[carry_len..8].copy_from_slice(&slice[..need]);
                let word = u64::from_le_bytes(carry);
                let pt = project_u64(word);
                h_acc.push(&pt);
                q_acc.push(&pt);
                carry_len = 0;
                slice = &slice[need..];
            }

            let (chunks, rem) = slice.as_chunks::<8>();
            for chunk in chunks {
                let word = u64::from_le_bytes(*chunk);
                let pt = project_u64(word);
                h_acc.push(&pt);
                q_acc.push(&pt);
            }

            if !rem.is_empty() {
                carry[..rem.len()].copy_from_slice(rem);
                carry_len = rem.len();
            }
        }

        if carry_len > 0 {
            carry[carry_len..8].fill(0);
            let word = u64::from_le_bytes(carry);
            let pt = project_u64(word);
            h_acc.push(&pt);
            q_acc.push(&pt);
        }

        Ok((
            HQFingerprint::new(h_acc.finalize(), q_acc.finalize()),
            total_bytes,
        ))
    }
}
