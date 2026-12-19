//! Four coordinates derived from bit counts over a 64-bit word.

const MASK_EVEN_BITS: u64 = 0x5555_5555_5555_5555;
const MASK_EVEN_BYTES: u64 = 0x00FF_00FF_00FF_00FF;

/// Projection of a 64-bit word into the 4D Harmonic Quaternion Sphere.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HQPoint {
    /// North-South axis: bit density (`popcnt`).
    pub w: f32,
    /// West-East axis: upper 32 bits vs lower 32 bits.
    pub x: f32,
    /// Alpha-Omega axis: even bits vs odd bits.
    pub y: f32,
    /// 4th axis: even bytes vs odd bytes.
    pub z: f32,
    /// 3D radius in `(x, y, w)` space.
    pub r3d: f32,
    /// 4D radius in `(w, x, y, z)` space.
    pub r4d: f32,
}

impl HQPoint {
    /// Projects a single `u64` word into `HQPoint`.
    #[inline]
    pub fn from_u64(n: u64) -> Self {
        project_u64(n)
    }
}

impl From<u64> for HQPoint {
    #[inline]
    fn from(n: u64) -> Self {
        project_u64(n)
    }
}

/// Compact 3D+4th-axis projected point omitting unused `r4d` (`sqrt`) in streaming windows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StreamPoint {
    pub(crate) w: f32,
    pub(crate) x: f32,
    pub(crate) y: f32,
    pub(crate) z: f32,
    pub(crate) r3d: f32,
}

#[inline]
pub(crate) fn project_stream_point(n: u64) -> StreamPoint {
    // A signed difference between complementary halves is twice one count minus the total.
    const INV_32: f32 = 1.0 / 32.0;
    let total = n.count_ones() as i32;
    let hi = ((n >> 32) as u32).count_ones() as i32;
    let even_bits = (n & MASK_EVEN_BITS).count_ones() as i32;
    let even_bytes = (n & MASK_EVEN_BYTES).count_ones() as i32;

    let w = (total - 32) as f32 * INV_32;
    let x = ((hi << 1) - total) as f32 * INV_32;
    let y = ((even_bits << 1) - total) as f32 * INV_32;
    let z = ((even_bytes << 1) - total) as f32 * INV_32;
    let r3d = (x * x + y * y + w * w).sqrt();

    StreamPoint { w, x, y, z, r3d }
}

impl From<HQPoint> for StreamPoint {
    #[inline]
    fn from(p: HQPoint) -> Self {
        Self {
            w: p.w,
            x: p.x,
            y: p.y,
            z: p.z,
            r3d: p.r3d,
        }
    }
}

/// Projects a word into the closed four-dimensional unit ball (Section 2.2).
///
/// Write each bit as +1 or -1. The four coordinates are inner products
/// with mutually orthogonal sign patterns (constant, half, bit parity,
/// byte parity), divided by 64. Their squared sum is at most one.
/// A balanced word can even map to the origin.
#[inline]
pub fn project_u64(n: u64) -> HQPoint {
    let StreamPoint { w, x, y, z, r3d } = project_stream_point(n);
    let r4d = (w * w + x * x + y * y + z * z).sqrt();

    HQPoint {
        w,
        x,
        y,
        z,
        r3d,
        r4d,
    }
}
