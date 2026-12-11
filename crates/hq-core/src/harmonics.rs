//! Spherical harmonics accumulator (`l = 0, 1, 2`), harmonic energies, and distance metrics.

use crate::projection::HQPoint;

/// Band energies `(E0, E1, E2)` of the 9 spherical harmonics.
///
/// Invariant to block permutations and bitwise inversion (`~N`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HarmonicEnergies {
    /// Monopole energy: `c0^2`.
    pub e0: f32,
    /// Dipole energy: `dx^2 + dy^2 + dw^2`.
    pub e1: f32,
    /// Quadrupole energy: `q1^2 + q2^2 + q3^2 + q4^2 + q5^2`.
    pub e2: f32,
}

impl HarmonicEnergies {
    /// Returns `[e0, e1, e2]`.
    #[inline]
    pub fn to_array(self) -> [f32; 3] {
        [self.e0, self.e1, self.e2]
    }
}

/// Accumulates the 9 real spherical harmonic moments in `f64` precision.
///
/// Output layout `[f32; 9]`:
/// `[c0, dx, dy, dw, q1, q2, q3, q4, q5]`.
#[derive(Debug, Clone, Default)]
pub struct HarmonicsAccumulator {
    sums: [f64; 9],
    count: u64,
}

impl HarmonicsAccumulator {
    /// Creates an empty accumulator.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accumulates a single projected point.
    #[inline]
    pub fn push(&mut self, p: &HQPoint) {
        let x = p.x as f64;
        let y = p.y as f64;
        let w = p.w as f64;
        let r = p.r3d as f64;
        let r_sq = r * r;

        self.sums[0] += r;
        self.sums[1] += x;
        self.sums[2] += y;
        self.sums[3] += w;
        self.sums[4] += 3.0 * w * w - r_sq;
        self.sums[5] += x * x - y * y;
        self.sums[6] += x * y;
        self.sums[7] += x * w;
        self.sums[8] += y * w;
        self.count += 1;
    }

    /// Merges another accumulator into `self`.
    #[inline]
    pub fn merge(&mut self, other: &Self) {
        for (dst, src) in self.sums.iter_mut().zip(other.sums.iter()) {
            *dst += *src;
        }
        self.count += other.count;
    }

    /// Number of points accumulated so far.
    #[inline]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Finalizes the accumulator into mean harmonic coefficients `[f32; 9]`.
    ///
    /// Returns all zeros if no points were accumulated.
    pub fn finalize(&self) -> [f32; 9] {
        if self.count == 0 {
            return [0.0; 9];
        }
        let inv_n = 1.0 / (self.count as f64);
        let mut out = [0.0f32; 9];
        for (dst, &sum) in out.iter_mut().zip(self.sums.iter()) {
            *dst = (sum * inv_n) as f32;
        }
        out
    }
}

/// Computes band energies `(E0, E1, E2)` from the 9 harmonic coefficients.
#[inline]
pub fn energies(h: &[f32; 9]) -> HarmonicEnergies {
    let e0 = (h[0] as f64).powi(2);
    let e1 = (h[1] as f64).powi(2) + (h[2] as f64).powi(2) + (h[3] as f64).powi(2);
    let e2 = (h[4] as f64).powi(2)
        + (h[5] as f64).powi(2)
        + (h[6] as f64).powi(2)
        + (h[7] as f64).powi(2)
        + (h[8] as f64).powi(2);

    HarmonicEnergies {
        e0: e0 as f32,
        e1: e1 as f32,
        e2: e2 as f32,
    }
}

/// Full Euclidean (`L2`) distance across all 9 harmonic coefficients.
#[inline]
pub fn d_full(a: &[f32; 9], b: &[f32; 9]) -> f32 {
    let mut sum_sq = 0.0f64;
    for i in 0..9 {
        let diff = a[i] as f64 - b[i] as f64;
        sum_sq += diff * diff;
    }
    sum_sq.sqrt() as f32
}

/// Invariant Euclidean (`L2`) distance across band energies `(E0, E1, E2)`.
#[inline]
pub fn d_inv(a: &[f32; 9], b: &[f32; 9]) -> f32 {
    let ea = energies(a);
    let eb = energies(b);
    let d0 = ea.e0 as f64 - eb.e0 as f64;
    let d1 = ea.e1 as f64 - eb.e1 as f64;
    let d2 = ea.e2 as f64 - eb.e2 as f64;
    (d0 * d0 + d1 * d1 + d2 * d2).sqrt() as f32
}
