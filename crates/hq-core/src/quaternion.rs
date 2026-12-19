//! Quaternion trajectory accumulation for order-sensitive fingerprinting.

use crate::projection::HQPoint;

/// Identity quaternion `(w = 1, x = 0, y = 0, z = 0)`.
pub const IDENTITY_QUATERNION: [f64; 4] = [1.0, 0.0, 0.0, 0.0];

/// Renormalization cadence in steps (Section 2.4).
const RENORM_INTERVAL: u64 = 256;

/// Hamilton product of two quaternions in `(w, x, y, z)` order.
#[inline]
pub fn hamilton_mul(a: [f64; 4], b: [f64; 4]) -> [f64; 4] {
    [
        a[0] * b[0] - a[1] * b[1] - a[2] * b[2] - a[3] * b[3],
        a[0] * b[1] + a[1] * b[0] + a[2] * b[3] - a[3] * b[2],
        a[0] * b[2] - a[1] * b[3] + a[2] * b[0] + a[3] * b[1],
        a[0] * b[3] + a[1] * b[2] - a[2] * b[1] + a[3] * b[0],
    ]
}

/// Normalizes a quaternion to unit length; returns identity if norm is zero.
#[inline]
pub fn normalize(q: [f64; 4]) -> [f64; 4] {
    let norm = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
    if norm == 0.0 {
        IDENTITY_QUATERNION
    } else {
        let inv = 1.0 / norm;
        [q[0] * inv, q[1] * inv, q[2] * inv, q[3] * inv]
    }
}

/// Converts a projected point to its unit step quaternion `q`.
///
/// If `r4d == 0.0`, returns the identity quaternion `(1, 0, 0, 0)`.
#[inline]
pub fn point_to_quaternion(p: &HQPoint) -> [f64; 4] {
    if p.r4d == 0.0 {
        IDENTITY_QUATERNION
    } else {
        let inv = 1.0 / (p.r4d as f64);
        [
            p.w as f64 * inv,
            p.x as f64 * inv,
            p.y as f64 * inv,
            p.z as f64 * inv,
        ]
    }
}

/// Accumulates the ordered Hamilton product of projected points.
#[derive(Debug, Clone)]
pub struct QuaternionAccumulator {
    q: [f64; 4],
    steps: u64,
}

impl Default for QuaternionAccumulator {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl QuaternionAccumulator {
    /// Creates an accumulator initialized to the identity quaternion `(1, 0, 0, 0)`.
    #[inline]
    pub fn new() -> Self {
        Self {
            q: IDENTITY_QUATERNION,
            steps: 0,
        }
    }

    /// Multiplies the accumulated state by the normalized step quaternion for `p`.
    ///
    /// Automatically renormalizes every 256 steps to prevent floating-point drift.
    #[inline]
    pub fn push(&mut self, p: &HQPoint) {
        let step = point_to_quaternion(p);
        self.q = hamilton_mul(self.q, step);
        self.steps += 1;
        if self.steps.is_multiple_of(RENORM_INTERVAL) {
            self.q = normalize(self.q);
        }
    }

    /// Multiplies the accumulated state by another accumulator's quaternion (associative fold).
    #[inline]
    pub fn combine(&mut self, other: &Self) {
        self.q = normalize(hamilton_mul(self.q, other.q));
        self.steps += other.steps;
    }

    /// Returns the number of steps accumulated.
    #[inline]
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Returns the unit-normalized accumulated quaternion as `[f32; 4]`.
    #[inline]
    pub fn finalize(&self) -> [f32; 4] {
        let unit = normalize(self.q);
        [
            unit[0] as f32,
            unit[1] as f32,
            unit[2] as f32,
            unit[3] as f32,
        ]
    }
}

/// Angular divergence `delta_theta` in degrees between two unit quaternions (`[0, 180]`).
///
/// Treats a quaternion and its negative as the same rotation. A zero-norm
/// input returns zero by convention and does not define a rotation.
#[inline]
pub fn delta_theta(qa: &[f32; 4], qb: &[f32; 4]) -> f32 {
    let na = (qa[0] as f64 * qa[0] as f64
        + qa[1] as f64 * qa[1] as f64
        + qa[2] as f64 * qa[2] as f64
        + qa[3] as f64 * qa[3] as f64)
        .sqrt();
    let nb = (qb[0] as f64 * qb[0] as f64
        + qb[1] as f64 * qb[1] as f64
        + qb[2] as f64 * qb[2] as f64
        + qb[3] as f64 * qb[3] as f64)
        .sqrt();
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    let dot = (qa[0] as f64 * qb[0] as f64
        + qa[1] as f64 * qb[1] as f64
        + qa[2] as f64 * qb[2] as f64
        + qa[3] as f64 * qb[3] as f64)
        .abs()
        / (na * nb);
    (2.0 * dot.min(1.0).acos()).to_degrees() as f32
}
