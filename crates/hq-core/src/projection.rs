//! 4D hypersphere projection of 64-bit binary words using hardware `POPCNT`.

const MASK_EVEN_BITS: u64 = 0x5555_5555_5555_5555;
const MASK_ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;
const MASK_EVEN_BYTES: u64 = 0x00FF_00FF_00FF_00FF;
const MASK_ODD_BYTES: u64 = 0xFF00_FF00_FF00_FF00;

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

/// Projects a 64-bit word `n` onto the 4D hypersphere according to Section 2.2 of the spec.
#[inline]
pub fn project_u64(n: u64) -> HQPoint {
    let w = (n.count_ones() as f32 - 32.0) / 32.0;
    let x = (((n >> 32) as u32).count_ones() as f32 - (n as u32).count_ones() as f32) / 32.0;
    let y =
        ((n & MASK_EVEN_BITS).count_ones() as f32 - (n & MASK_ODD_BITS).count_ones() as f32) / 32.0;
    let z = ((n & MASK_EVEN_BYTES).count_ones() as f32 - (n & MASK_ODD_BYTES).count_ones() as f32)
        / 32.0;
    let r3d = (x * x + y * y + w * w).sqrt();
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
