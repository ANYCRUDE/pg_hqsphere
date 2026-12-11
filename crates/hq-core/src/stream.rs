//! Streaming sliding-window binary classifier (`hq_stream`).

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufReader, Cursor, Read};

use crate::projection::{project_u64, HQPoint};

/// Default sliding window size in 64-bit words (`32 * 8 = 256` bytes).
pub const DEFAULT_WINDOW_SIZE: usize = 32;

/// Calibrated dipole-gate threshold on `|mean_w|` for `EncryptedOrCompressed`.
///
/// Evaluated over a bounded 13-window (`~224` independent `u64` words) local context of
/// core-noise candidate windows (`std(w) ≈ 0.0084` -> `5.3σ` at `0.045`). Suppresses
/// finite-sample variance and DEFLATE Huffman jitter while cleanly rejecting multilingual
/// UTF-8 (Cyrillic, CJK, Arabic, European Latin-extended: DE/FR/PL/CS/ES/TR/VI), UTF-16,
/// and dense ASCII/hex (`Cargo.lock`, JSON).
const DIPOLE_GATE_W: f32 = 0.060;

/// Calibrated dipole-gate threshold on coherent dipole energy `E1 = dx^2 + dy^2 + dw^2`
/// for `EncryptedOrCompressed` (`> 5σ` above uniform 13-window `chi^2_3` noise `E1 ≈ 0.0002`,
/// preserving DEFLATE/gzip recall while rejecting European diacritic UTF-8 at `E1 >= 0.0027`).
const DIPOLE_GATE_E1: f32 = 0.0024;

/// Half-width (in sliding windows) of the bounded streaming context buffer (`2 * 6 + 1 = 13`
/// windows = `O(1)` memory) used for the local dipole gate.
const DIPOLE_CONTEXT_RADIUS: usize = 6;

/// Classification label assigned to a window or merged byte segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentType {
    /// Predominantly zero (or all-ones) padding: `|mean_w| >= 0.95`.
    ZeroPadding,
    /// Structured ASCII text halo near the Alpha pole:
    /// `mean_y >= 0.20 && mean_w < 0.0 && mean_r3d >= 0.25`.
    AsciiText,
    /// High-entropy encrypted, compressed, or random data collapsed in the sphere core
    /// and passing the dipole gate (`mean_r3d <= 0.26 && |mean_y| < 0.15 && mean_cos_theta < -0.30`
    /// with collapsed local dipole `|mean_w| < DIPOLE_GATE_W && window_e1 < DIPOLE_GATE_E1`).
    EncryptedOrCompressed,
    /// UTF-8 Cyrillic text or dense lowercase ASCII / hex-heavy text (`Cargo.lock`, Markdown):
    /// `mean_w <= -0.05 && mean_r3d <= 0.32 && |mean_z| < 0.25`.
    Utf8OrDenseText,
    /// Structured binary formats, machine code, or sparse formatted source code.
    StructuredOrCode,
}

impl fmt::Display for SegmentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::ZeroPadding => "ZeroPadding",
            Self::AsciiText => "AsciiText",
            Self::EncryptedOrCompressed => "EncryptedOrCompressed",
            Self::Utf8OrDenseText => "Utf8OrDenseText",
            Self::StructuredOrCode => "StructuredOrCode",
        };
        f.write_str(label)
    }
}

/// Summary statistics computed over a sliding window (or averaged across a merged segment).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowMetrics {
    pub mean_r3d: f32,
    pub mean_x: f32,
    pub mean_y: f32,
    pub mean_w: f32,
    pub mean_z: f32,
    /// Local dipole energy `mean_x^2 + mean_y^2 + mean_w^2`.
    pub window_e1: f32,
    pub mean_cos_theta: f32,
}

/// A contiguous merged byte range with a single [`SegmentType`].
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    /// Inclusive start byte offset in the input stream.
    pub start_byte: u64,
    /// Exclusive end byte offset in the input stream.
    pub end_byte: u64,
    /// Classified segment type.
    pub kind: SegmentType,
    /// Average metrics over the windows merged into this segment.
    pub metrics: WindowMetrics,
    /// Number of sliding windows merged into this segment.
    pub window_count: usize,
}

impl Segment {
    /// Length of the segment in bytes.
    #[inline]
    pub fn len(&self) -> u64 {
        self.end_byte.saturating_sub(self.start_byte)
    }

    /// Returns `true` if the segment spans zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Full output of a streaming scan.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanReport {
    /// Total number of bytes read from the stream.
    pub total_bytes: u64,
    /// Sliding window size in 64-bit words used during the scan.
    pub window_size: usize,
    /// Merged segments covering the stream.
    pub segments: Vec<Segment>,
}

impl ScanReport {
    /// Fraction of classified segment bytes labeled [`SegmentType::EncryptedOrCompressed`] in `[0.0, 1.0]`.
    pub fn noise_ratio(&self) -> f64 {
        let total_seg_bytes: u64 = self.segments.iter().map(Segment::len).sum();
        if total_seg_bytes == 0 {
            return 0.0;
        }
        let noise_bytes: u64 = self
            .segments
            .iter()
            .filter(|s| s.kind == SegmentType::EncryptedOrCompressed)
            .map(Segment::len)
            .sum();
        (noise_bytes as f64) / (total_seg_bytes as f64)
    }

    /// Returns embedded `AsciiText`, `Utf8OrDenseText`, or `StructuredOrCode` segments when the
    /// stream consists of `> 80%` high-entropy noise (`EncryptedOrCompressed`).
    pub fn anomalies(&self) -> Vec<&Segment> {
        if self.noise_ratio() <= 0.80 {
            return Vec::new();
        }
        self.segments
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    SegmentType::AsciiText
                        | SegmentType::Utf8OrDenseText
                        | SegmentType::StructuredOrCode
                )
            })
            .collect()
    }

    /// Returns `true` if an anomaly was detected (`> 80%` noise containing text/code).
    pub fn has_anomaly(&self) -> bool {
        !self.anomalies().is_empty()
    }
}

/// Streaming sliding-window classifier for binary data.
#[derive(Debug, Clone)]
pub struct HQStreamAnalyzer {
    window_size: usize,
}

impl Default for HQStreamAnalyzer {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW_SIZE)
    }
}

/// Compact per-window record held inside the bounded lookahead ring (`<= 13` entries).
#[derive(Debug, Clone, Copy)]
struct WindowRecord {
    start_byte: u64,
    end_byte: u64,
    metrics: WindowMetrics,
}

#[inline]
fn is_core_noise_candidate(m: &WindowMetrics) -> bool {
    m.mean_r3d <= 0.27 && m.mean_y.abs() < 0.15 && m.mean_cos_theta < -0.18
}

impl HQStreamAnalyzer {
    /// Creates an analyzer with the given window size in 64-bit words (clamped to `>= 3`).
    pub fn new(window_size: usize) -> Self {
        Self {
            window_size: window_size.max(3),
        }
    }

    /// Window size in 64-bit words.
    #[inline]
    pub fn window_size(&self) -> usize {
        self.window_size
    }

    /// Sliding step in 64-bit words (`window_size / 2`, minimum 1).
    #[inline]
    pub fn step_size(&self) -> usize {
        (self.window_size / 2).max(1)
    }

    /// Computes sliding-window metrics (`mean_r3d`, `mean_x`, `mean_y`, `mean_w`, `mean_z`,
    /// `window_e1`, `mean_cos_theta`).
    ///
    /// `mean_cos_theta` is the mean cosine of the turning angle between consecutive
    /// 4D step vectors `v1 = p[i] - p[i - 1]` and `v2 = p[i + 1] - p[i]`.
    pub fn analyze_window(points: &[HQPoint]) -> WindowMetrics {
        if points.is_empty() {
            return WindowMetrics {
                mean_r3d: 0.0,
                mean_x: 0.0,
                mean_y: 0.0,
                mean_w: 0.0,
                mean_z: 0.0,
                window_e1: 0.0,
                mean_cos_theta: 0.0,
            };
        }

        let mut sum_r3d = 0.0f64;
        let mut sum_x = 0.0f64;
        let mut sum_y = 0.0f64;
        let mut sum_w = 0.0f64;
        let mut sum_z = 0.0f64;

        for p in points {
            sum_r3d += p.r3d as f64;
            sum_x += p.x as f64;
            sum_y += p.y as f64;
            sum_w += p.w as f64;
            sum_z += p.z as f64;
        }

        let inv_n = 1.0 / (points.len() as f64);
        let mean_r3d = (sum_r3d * inv_n) as f32;
        let mean_x = (sum_x * inv_n) as f32;
        let mean_y = (sum_y * inv_n) as f32;
        let mean_w = (sum_w * inv_n) as f32;
        let mean_z = (sum_z * inv_n) as f32;
        let window_e1 =
            ((sum_x * inv_n).powi(2) + (sum_y * inv_n).powi(2) + (sum_w * inv_n).powi(2)) as f32;

        let mut cos_sum = 0.0f64;
        let mut cos_count = 0u64;

        if points.len() >= 3 {
            for i in 1..(points.len() - 1) {
                let p0 = &points[i - 1];
                let p1 = &points[i];
                let p2 = &points[i + 1];

                let v1w = (p1.w - p0.w) as f64;
                let v1x = (p1.x - p0.x) as f64;
                let v1y = (p1.y - p0.y) as f64;
                let v1z = (p1.z - p0.z) as f64;

                let v2w = (p2.w - p1.w) as f64;
                let v2x = (p2.x - p1.x) as f64;
                let v2y = (p2.y - p1.y) as f64;
                let v2z = (p2.z - p1.z) as f64;

                let n1 = (v1w * v1w + v1x * v1x + v1y * v1y + v1z * v1z).sqrt();
                let n2 = (v2w * v2w + v2x * v2x + v2y * v2y + v2z * v2z).sqrt();

                if n1 > 1e-9 && n2 > 1e-9 {
                    let dot = v1w * v2w + v1x * v2x + v1y * v2y + v1z * v2z;
                    cos_sum += (dot / (n1 * n2)).clamp(-1.0, 1.0);
                    cos_count += 1;
                }
            }
        }

        let mean_cos_theta = if cos_count > 0 {
            (cos_sum / (cos_count as f64)) as f32
        } else {
            0.0
        };

        WindowMetrics {
            mean_r3d,
            mean_x,
            mean_y,
            mean_w,
            mean_z,
            window_e1,
            mean_cos_theta,
        }
    }

    /// Classifies a single window's metrics using the dipole gate.
    #[inline]
    pub fn classify_metrics(m: &WindowMetrics) -> SegmentType {
        Self::classify_with_dipole(m, m.mean_w, m.window_e1)
    }

    #[inline]
    fn classify_with_dipole(m: &WindowMetrics, gate_w: f32, gate_e1: f32) -> SegmentType {
        if m.mean_w.abs() >= 0.95 {
            SegmentType::ZeroPadding
        } else if m.mean_y >= 0.20 && m.mean_w < 0.0 && m.mean_r3d >= 0.25 {
            SegmentType::AsciiText
        } else if is_core_noise_candidate(m)
            && gate_w.abs() < DIPOLE_GATE_W
            && gate_e1 < DIPOLE_GATE_E1
        {
            SegmentType::EncryptedOrCompressed
        } else if m.mean_w <= -0.05 && m.mean_r3d <= 0.32 && m.mean_z.abs() < 0.25 {
            SegmentType::Utf8OrDenseText
        } else {
            SegmentType::StructuredOrCode
        }
    }

    /// Scans an arbitrary [`Read`] stream incrementally using a rolling window and a bounded
    /// `O(1)`-memory dipole-context buffer, merging consecutive segments of the same type.
    pub fn scan_reader<R: Read>(&self, reader: R) -> io::Result<ScanReport> {
        let mut reader = BufReader::with_capacity(64 * 1024, reader);
        let win = self.window_size;
        let step = self.step_size();

        let mut io_buf = [0u8; 64 * 1024];
        let mut carry = [0u8; 8];
        let mut carry_len = 0usize;

        let mut points: Vec<HQPoint> = Vec::with_capacity(win * 2);
        let mut buf_start_word: u64 = 0;
        let mut cursor: usize = 0;
        let mut total_words: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut last_emitted_end_word: u64 = 0;

        // Bounded lookahead buffer (`<= 2 * DIPOLE_CONTEXT_RADIUS + 1` windows = O(1) RAM)
        let mut ctx_ring: VecDeque<WindowRecord> =
            VecDeque::with_capacity(DIPOLE_CONTEXT_RADIUS * 2 + 2);
        let mut emit_idx: usize = 0;
        let mut raw_segments: Vec<Segment> = Vec::new();

        let emit_at = |ring: &VecDeque<WindowRecord>, idx: usize, out: &mut Vec<Segment>| {
            let rec = &ring[idx];
            let kind = if is_core_noise_candidate(&rec.metrics) {
                let lo = idx.saturating_sub(DIPOLE_CONTEXT_RADIUS);
                let hi = (idx + DIPOLE_CONTEXT_RADIUS + 1).min(ring.len());
                let mut sx = 0.0f64;
                let mut sy = 0.0f64;
                let mut sw = 0.0f64;
                let mut cnt = 0u64;
                for neighbor in ring.iter().take(hi).skip(lo) {
                    let m = &neighbor.metrics;
                    if is_core_noise_candidate(m) {
                        sx += m.mean_x as f64;
                        sy += m.mean_y as f64;
                        sw += m.mean_w as f64;
                        cnt += 1;
                    }
                }
                let inv = 1.0 / (cnt.max(1) as f64);
                let cx = sx * inv;
                let cy = sy * inv;
                let cw = sw * inv;
                let ce1 = (cx * cx + cy * cy + cw * cw) as f32;
                Self::classify_with_dipole(&rec.metrics, cw as f32, ce1)
            } else {
                Self::classify_metrics(&rec.metrics)
            };

            push_or_merge_segment(
                out,
                Segment {
                    start_byte: rec.start_byte,
                    end_byte: rec.end_byte,
                    kind,
                    metrics: rec.metrics,
                    window_count: 1,
                },
            );
        };

        let mut push_window = |rec: WindowRecord| {
            ctx_ring.push_back(rec);
            while ctx_ring.len() > emit_idx + DIPOLE_CONTEXT_RADIUS {
                emit_at(&ctx_ring, emit_idx, &mut raw_segments);
                emit_idx += 1;
                if emit_idx > DIPOLE_CONTEXT_RADIUS {
                    ctx_ring.pop_front();
                    emit_idx -= 1;
                }
            }
        };

        let mut push_word = |word: u64| {
            points.push(project_u64(word));
            total_words += 1;

            while points.len() - cursor >= win {
                let slice = &points[cursor..cursor + win];
                let metrics = Self::analyze_window(slice);
                let start_word = buf_start_word + cursor as u64;
                let end_word = start_word + win as u64;

                push_window(WindowRecord {
                    start_byte: start_word * 8,
                    end_byte: end_word * 8,
                    metrics,
                });

                last_emitted_end_word = end_word;
                cursor += step;

                if cursor >= win && points.len() >= 2 * win {
                    let drain_count = cursor - (win - step);
                    points.drain(..drain_count);
                    buf_start_word += drain_count as u64;
                    cursor -= drain_count;
                }
            }
        };

        loop {
            let n = reader.read(&mut io_buf)?;
            if n == 0 {
                break;
            }
            total_bytes += n as u64;

            let mut slice = &io_buf[..n];

            if carry_len > 0 {
                let need = 8 - carry_len;
                if slice.len() < need {
                    carry[carry_len..carry_len + slice.len()].copy_from_slice(slice);
                    carry_len += slice.len();
                    continue;
                }
                carry[carry_len..8].copy_from_slice(&slice[..need]);
                let word = u64::from_le_bytes(carry);
                push_word(word);
                carry_len = 0;
                slice = &slice[need..];
            }

            let (chunks, rem) = slice.as_chunks::<8>();
            for chunk in chunks {
                let word = u64::from_le_bytes(*chunk);
                push_word(word);
            }

            if !rem.is_empty() {
                carry[..rem.len()].copy_from_slice(rem);
                carry_len = rem.len();
            }
        }

        if carry_len > 0 {
            carry[carry_len..8].fill(0);
            let word = u64::from_le_bytes(carry);
            push_word(word);
        }

        // Cover streams shorter than `window_size` or trailing bytes past the last full step.
        if total_words > last_emitted_end_word && !points.is_empty() {
            let (tail_slice, start_word) = if points.len() >= win {
                let offset = points.len() - win;
                (&points[offset..], buf_start_word + offset as u64)
            } else {
                (&points[..], buf_start_word)
            };

            let metrics = Self::analyze_window(tail_slice);
            push_window(WindowRecord {
                start_byte: start_word * 8,
                end_byte: total_bytes,
                metrics,
            });
        }

        // Flush remaining lookahead windows at EOF.
        while emit_idx < ctx_ring.len() {
            emit_at(&ctx_ring, emit_idx, &mut raw_segments);
            emit_idx += 1;
        }

        for seg in &mut raw_segments {
            if seg.end_byte > total_bytes {
                seg.end_byte = total_bytes;
            }
        }

        let segments = collapse_transition_artifacts(raw_segments);

        Ok(ScanReport {
            total_bytes,
            window_size: win,
            segments,
        })
    }

    /// Convenience wrapper over [`Self::scan_reader`] for an in-memory byte slice.
    pub fn scan_bytes(&self, bytes: &[u8]) -> ScanReport {
        self.scan_reader(Cursor::new(bytes))
            .expect("scanning an in-memory byte slice cannot fail")
    }
}

/// Appends `seg` to `out`, merging into the last segment if it has the same [`SegmentType`].
fn push_or_merge_segment(out: &mut Vec<Segment>, seg: Segment) {
    if let Some(last) = out.last_mut() {
        if last.kind == seg.kind {
            let w1 = last.window_count as f64;
            let w2 = seg.window_count as f64;
            let inv_total = 1.0 / (w1 + w2);

            let avg = |a: f32, b: f32| ((a as f64 * w1 + b as f64 * w2) * inv_total) as f32;

            last.end_byte = last.end_byte.max(seg.end_byte);
            last.metrics = WindowMetrics {
                mean_r3d: avg(last.metrics.mean_r3d, seg.metrics.mean_r3d),
                mean_x: avg(last.metrics.mean_x, seg.metrics.mean_x),
                mean_y: avg(last.metrics.mean_y, seg.metrics.mean_y),
                mean_w: avg(last.metrics.mean_w, seg.metrics.mean_w),
                mean_z: avg(last.metrics.mean_z, seg.metrics.mean_z),
                window_e1: avg(last.metrics.window_e1, seg.metrics.window_e1),
                mean_cos_theta: avg(last.metrics.mean_cos_theta, seg.metrics.mean_cos_theta),
            };
            last.window_count += seg.window_count;
            return;
        }
    }
    out.push(seg);
}

/// Removes single-window boundary transition artifacts (`StructuredOrCode` / `Utf8OrDenseText`)
/// whose entire byte range is already tiled with zero gap by neighboring segments
/// (`prev.end >= next.start`), then re-merges adjacent identical segments.
fn collapse_transition_artifacts(raw: Vec<Segment>) -> Vec<Segment> {
    let mut cleaned: Vec<Segment> = Vec::with_capacity(raw.len());
    let len = raw.len();

    for i in 0..len {
        let seg = &raw[i];
        let is_redundant_transition = matches!(
            seg.kind,
            SegmentType::StructuredOrCode | SegmentType::Utf8OrDenseText
        ) && seg.window_count == 1
            && !cleaned.is_empty()
            && i + 1 < len
            && cleaned
                .last()
                .is_some_and(|prev| prev.end_byte >= raw[i + 1].start_byte);

        if is_redundant_transition {
            continue;
        }
        push_or_merge_segment(&mut cleaned, seg.clone());
    }

    cleaned
}
