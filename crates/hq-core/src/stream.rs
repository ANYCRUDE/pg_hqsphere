//! Streaming sliding-window binary classifier (`hq_stream`).

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Cursor, Read};

use crate::projection::{project_stream_point, HQPoint, StreamPoint};

/// Default sliding window size in 64-bit words (`32 * 8 = 256` bytes).
pub const DEFAULT_WINDOW_SIZE: usize = 32;

/// Gate on the absolute average density of core-noise candidates in the local context.
const DIPOLE_GATE_W: f32 = 0.060;

/// Gate on the squared norm of their mean dipole.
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
    /// and passing the dipole gate (`mean_r3d <= 0.27 && |mean_y| < 0.15 && mean_cos_theta < -0.18`
    /// with context-averaged dipole `|mean_w| < DIPOLE_GATE_W && window_e1 < DIPOLE_GATE_E1`).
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

/// Compact statistics from finalized segments, without retaining the segments.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ScanSummary {
    /// Input length before zero-padding the final word.
    pub total_bytes: u64,
    /// Effective window size in 64-bit words.
    pub window_size: usize,
    /// Sum of merged span lengths. Overlap counts once per span.
    pub classified_bytes: u64,
    /// Noise span lengths divided by classified bytes, or zero for empty input.
    pub noise_ratio: f64,
    /// Count after transition cleanup and merging.
    pub segment_count: usize,
    /// Count of embedded text/code segments if the final noise share exceeds 80%.
    pub anomaly_count: usize,
    /// Byte offset of the first anomaly, if any.
    pub first_anomaly_offset: Option<u64>,
    /// Length of the first anomaly, or zero if absent.
    pub first_anomaly_len: u64,
}

const ANOMALY_THRESHOLD: f64 = 0.80;

fn is_anomaly_candidate(kind: SegmentType) -> bool {
    matches!(
        kind,
        SegmentType::AsciiText | SegmentType::Utf8OrDenseText | SegmentType::StructuredOrCode
    )
}

/// Full output of a streaming scan. Retains one record per merged segment.
#[derive(Debug, Clone, PartialEq)]
pub struct ScanReport {
    /// Total number of bytes read from the stream.
    pub total_bytes: u64,
    /// Sliding window size in 64-bit words used during the scan.
    pub window_size: usize,
    /// Merged segments covering the stream. Neighboring spans may overlap.
    pub segments: Vec<Segment>,
}

impl ScanReport {
    /// Fraction of classified segment bytes labeled [`SegmentType::EncryptedOrCompressed`] in `[0.0, 1.0]`.
    /// The denominator is the sum of merged segment lengths, not the input length.
    /// Neighboring segments of different kinds can overlap.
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
        if self.noise_ratio() <= ANOMALY_THRESHOLD {
            return Vec::new();
        }
        self.segments
            .iter()
            .filter(|s| is_anomaly_candidate(s.kind))
            .collect()
    }

    /// Returns `true` if an anomaly was detected (`> 80%` noise containing text/code).
    pub fn has_anomaly(&self) -> bool {
        self.noise_ratio() > ANOMALY_THRESHOLD
            && self.segments.iter().any(|s| is_anomaly_candidate(s.kind))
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
        Self::analyze_stream_points(points)
    }

    fn analyze_stream_points<T: Copy + Into<StreamPoint>>(points: &[T]) -> WindowMetrics {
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

        for &point in points {
            let p = point.into();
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
            let p0 = points[0].into();
            let p1 = points[1].into();
            let mut v1w = (p1.w - p0.w) as f64;
            let mut v1x = (p1.x - p0.x) as f64;
            let mut v1y = (p1.y - p0.y) as f64;
            let mut v1z = (p1.z - p0.z) as f64;
            let mut n1 = (v1w * v1w + v1x * v1x + v1y * v1y + v1z * v1z).sqrt();

            for i in 1..(points.len() - 1) {
                let p_curr = points[i].into();
                let p_next = points[i + 1].into();

                let v2w = (p_next.w - p_curr.w) as f64;
                let v2x = (p_next.x - p_curr.x) as f64;
                let v2y = (p_next.y - p_curr.y) as f64;
                let v2z = (p_next.z - p_curr.z) as f64;
                let n2 = (v2w * v2w + v2x * v2x + v2y * v2y + v2z * v2z).sqrt();

                if n1 > 1e-9 && n2 > 1e-9 {
                    let dot = v1w * v2w + v1x * v2x + v1y * v2y + v1z * v2z;
                    cos_sum += (dot / (n1 * n2)).clamp(-1.0, 1.0);
                    cos_count += 1;
                }

                v1w = v2w;
                v1x = v2x;
                v1y = v2y;
                v1z = v2z;
                n1 = n2;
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

    /// Scan incrementally, retaining all finalized segments in the returned report.
    /// Memory grows with the window size and number of output segments.
    pub fn scan_reader<R: Read>(&self, reader: R) -> io::Result<ScanReport> {
        let mut segments = Vec::new();
        let summary = self.scan_with_segments(reader, |segment| segments.push(segment))?;
        Ok(ScanReport {
            total_bytes: summary.total_bytes,
            window_size: summary.window_size,
            segments,
        })
    }

    /// Scan using O(window size) working memory, independent of stream length.
    pub fn scan_summary<R: Read>(&self, reader: R) -> io::Result<ScanSummary> {
        self.scan_with_segments(reader, |_| {})
    }

    /// Summarize an in-memory byte slice without retaining its segments.
    pub fn scan_summary_bytes(&self, bytes: &[u8]) -> ScanSummary {
        self.scan_summary(Cursor::new(bytes))
            .expect("scanning an in-memory byte slice cannot fail")
    }

    /// Deliver each merged segment in order as soon as it can no longer change.
    /// The scanner keeps only the rolling window, bounded classification context
    /// and two pending segments. The callback owns the delivered segment.
    ///
    /// Anomaly status depends on the final noise share and is only known at EOF.
    /// On an I/O error the callback may have received a prefix of the segments.
    pub fn scan_with_segments<R: Read, F: FnMut(Segment)>(
        &self,
        mut reader: R,
        on_segment: F,
    ) -> io::Result<ScanSummary> {
        let win = self.window_size;
        let step = self.step_size();

        let mut io_buf = [0u8; 64 * 1024];
        let mut carry = [0u8; 8];
        let mut carry_len = 0usize;

        let mut points: Vec<StreamPoint> = Vec::with_capacity(win.saturating_mul(2).min(8192));
        let mut buf_start_word: u64 = 0;
        let mut cursor: usize = 0;
        let mut total_words: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut last_emitted_end_word: u64 = 0;

        // Bounded lookahead buffer (`<= 2 * DIPOLE_CONTEXT_RADIUS + 1` windows = O(1) RAM)
        let mut ctx_ring: VecDeque<WindowRecord> =
            VecDeque::with_capacity(DIPOLE_CONTEXT_RADIUS * 2 + 2);
        let mut emit_idx: usize = 0;
        let mut sink = SegmentSink::new(on_segment);

        let emit_at = |ring: &VecDeque<WindowRecord>, idx: usize, out: &mut SegmentSink<F>| {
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

            out.push(Segment {
                start_byte: rec.start_byte,
                end_byte: rec.end_byte,
                kind,
                metrics: rec.metrics,
                window_count: 1,
            });
        };

        let mut push_window = |rec: WindowRecord| {
            ctx_ring.push_back(rec);
            while ctx_ring.len() > emit_idx + DIPOLE_CONTEXT_RADIUS {
                emit_at(&ctx_ring, emit_idx, &mut sink);
                emit_idx += 1;
                if emit_idx > DIPOLE_CONTEXT_RADIUS {
                    ctx_ring.pop_front();
                    emit_idx -= 1;
                }
            }
        };

        let mut push_word = |word: u64, bytes_read: u64| {
            points.push(project_stream_point(word));
            total_words += 1;

            while points.len() - cursor >= win {
                let slice = &points[cursor..cursor + win];
                let metrics = Self::analyze_stream_points(slice);
                let start_word = buf_start_word + cursor as u64;
                let end_word = start_word + win as u64;

                push_window(WindowRecord {
                    start_byte: start_word * 8,
                    // The final word can be padded. Clamp before it reaches the callback.
                    end_byte: (end_word * 8).min(bytes_read),
                    metrics,
                });

                last_emitted_end_word = end_word;
                cursor += step;

                if cursor >= win && points.len() >= win.saturating_mul(2) {
                    let drain_count = cursor - (win - step);
                    points.drain(..drain_count);
                    buf_start_word += drain_count as u64;
                    cursor -= drain_count;
                }
            }
        };

        loop {
            let n = match reader.read(&mut io_buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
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
                push_word(word, total_bytes);
                carry_len = 0;
                slice = &slice[need..];
            }

            let (chunks, rem) = slice.as_chunks::<8>();
            for chunk in chunks {
                let word = u64::from_le_bytes(*chunk);
                push_word(word, total_bytes);
            }

            if !rem.is_empty() {
                carry[..rem.len()].copy_from_slice(rem);
                carry_len = rem.len();
            }
        }

        if carry_len > 0 {
            carry[carry_len..8].fill(0);
            let word = u64::from_le_bytes(carry);
            push_word(word, total_bytes);
        }

        // Cover streams shorter than `window_size` or trailing bytes past the last full step.
        if total_words > last_emitted_end_word && !points.is_empty() {
            let (tail_slice, start_word) = if points.len() >= win {
                let offset = points.len() - win;
                (&points[offset..], buf_start_word + offset as u64)
            } else {
                (&points[..], buf_start_word)
            };

            let metrics = Self::analyze_stream_points(tail_slice);
            push_window(WindowRecord {
                start_byte: start_word * 8,
                end_byte: total_bytes,
                metrics,
            });
        }

        // Flush remaining lookahead windows at EOF.
        while emit_idx < ctx_ring.len() {
            emit_at(&ctx_ring, emit_idx, &mut sink);
            emit_idx += 1;
        }

        Ok(sink.finish(total_bytes, win))
    }

    /// Convenience wrapper over [`Self::scan_reader`] for an in-memory byte slice.
    pub fn scan_bytes(&self, bytes: &[u8]) -> ScanReport {
        self.scan_reader(Cursor::new(bytes))
            .expect("scanning an in-memory byte slice cannot fail")
    }
}

/// Preserve the original two merge passes and floating-point evaluation order.
/// A raw run needs one following start offset to decide if it is a redundant
/// transition. The previous retained run can still merge across that gap.
struct SegmentSink<F> {
    raw: Option<Segment>,
    retained: Option<Segment>,
    on_segment: F,
    summary: ScanSummary,
    noise_bytes: u64,
}

impl<F: FnMut(Segment)> SegmentSink<F> {
    fn new(on_segment: F) -> Self {
        Self {
            raw: None,
            retained: None,
            on_segment,
            summary: ScanSummary::default(),
            noise_bytes: 0,
        }
    }

    fn push(&mut self, window: Segment) {
        if merge_same(&mut self.raw, &window) {
            return;
        }
        self.finish_run(Some(window.start_byte));
        self.raw = Some(window);
    }

    fn finish_run(&mut self, next_start: Option<u64>) {
        let Some(run) = self.raw.take() else {
            return;
        };
        let redundant = run.window_count == 1
            && matches!(
                run.kind,
                SegmentType::StructuredOrCode | SegmentType::Utf8OrDenseText
            )
            && self
                .retained
                .as_ref()
                .zip(next_start)
                .is_some_and(|(prev, next)| prev.end_byte >= next);
        if redundant || merge_same(&mut self.retained, &run) {
            return;
        }
        self.emit();
        self.retained = Some(run);
    }

    fn emit(&mut self) {
        let Some(seg) = self.retained.take() else {
            return;
        };
        let summary = &mut self.summary;
        summary.classified_bytes += seg.len();
        summary.segment_count += 1;
        if seg.kind == SegmentType::EncryptedOrCompressed {
            self.noise_bytes += seg.len();
        } else if is_anomaly_candidate(seg.kind) {
            if summary.anomaly_count == 0 {
                summary.first_anomaly_offset = Some(seg.start_byte);
                summary.first_anomaly_len = seg.len();
            }
            summary.anomaly_count += 1;
        }
        (self.on_segment)(seg);
    }

    fn finish(mut self, total_bytes: u64, window_size: usize) -> ScanSummary {
        self.finish_run(None);
        self.emit();
        let mut summary = self.summary;
        summary.total_bytes = total_bytes;
        summary.window_size = window_size;
        if summary.classified_bytes > 0 {
            summary.noise_ratio = self.noise_bytes as f64 / summary.classified_bytes as f64;
        }
        // Do not label a text region as anomalous before the whole stream is known.
        if summary.noise_ratio <= ANOMALY_THRESHOLD {
            summary.anomaly_count = 0;
            summary.first_anomaly_offset = None;
            summary.first_anomaly_len = 0;
        }
        summary
    }
}

fn merge_same(pending: &mut Option<Segment>, seg: &Segment) -> bool {
    let Some(last) = pending else {
        return false;
    };
    if last.kind != seg.kind {
        return false;
    }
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
    true
}

#[test]
fn strict_context_gate() {
    let m = WindowMetrics {
        mean_r3d: 0.27,
        mean_x: 0.,
        mean_y: 0.,
        mean_z: 0.,
        mean_w: 0.,
        window_e1: 0.,
        mean_cos_theta: -0.19,
    };
    let passes = |w, e| {
        HQStreamAnalyzer::classify_with_dipole(&m, w, e) == SegmentType::EncryptedOrCompressed
    };
    for sign in [-1., 1.] {
        for (delta, expected) in [(-1, true), (0, false), (1, false)] {
            let near = |x: f32| f32::from_bits(x.to_bits().wrapping_add_signed(delta));
            assert_eq!(passes(sign * near(0.060), 0.), expected);
            assert_eq!(passes(0., near(0.0024)), expected);
        }
    }
}
