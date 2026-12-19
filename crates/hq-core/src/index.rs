//! Spherical LSH index (`hq_index`) with mathematically guaranteed 0% False Negatives.

use std::collections::HashMap;

/// Default 4D grid cell width (`1/8 = 0.125`, covering 4 quantization ticks of `1/32`).
pub const DEFAULT_CELL_SIZE: f32 = 0.125;

/// Step shift per 1-bit Hamming flip on each of the 4 sphere axes (`1/32 = 0.03125`).
const BIT_FLIP_STEP: f64 = 1.0 / 32.0;

const MASK_EVEN_BITS: u64 = 0x5555_5555_5555_5555;
const MASK_ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;
const MASK_EVEN_BYTES: u64 = 0x00FF_00FF_00FF_00FF;
const MASK_ODD_BYTES: u64 = 0xFF00_FF00_FF00_FF00;

/// Quantized 4D grid bucket coordinate `(cw, cx, cy, cz)`.
pub type CellKey = (i8, i8, i8, i8);

/// A single match returned by [`SphericalLSHIndex`] Hamming queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LshMatch<'a, T> {
    /// Matched 64-bit binary key.
    pub key: u64,
    /// Exact Hamming distance `(key ^ query).count_ones()`.
    pub distance: u32,
    /// Reference to the associated payload.
    pub payload: &'a T,
}

/// Diagnostic statistics for a single LSH Hamming query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryStats {
    /// Total number of entries stored in the index.
    pub total_items: usize,
    /// Grid lookups, or occupied cells inspected when iterating a sparse grid.
    pub cells_probed: usize,
    /// Non-empty buckets inside the bounding box.
    pub buckets_hit: usize,
    /// Number of candidate entries evaluated via exact `(cand ^ query).count_ones()`.
    pub candidates_checked: usize,
    /// Number of matching entries returned (`distance <= max_k`).
    pub matches_found: usize,
}

impl QueryStats {
    /// Fraction of the index checked during the query (`candidates_checked / total_items`).
    #[inline]
    pub fn checked_ratio(&self) -> f64 {
        if self.total_items == 0 {
            0.0
        } else {
            (self.candidates_checked as f64) / (self.total_items as f64)
        }
    }

    /// Fraction of the index pruned (`1.0 - checked_ratio()`).
    #[inline]
    pub fn pruned_ratio(&self) -> f64 {
        1.0 - self.checked_ratio()
    }
}

/// Computes the 4 exact axis coordinates `(w, x, y, z)` in `f64` without square roots.
///
/// Each coordinate is an exact integer multiple of `1/32` in `[-1.0, 1.0]`.
#[inline]
fn coords_4d(n: u64) -> [f64; 4] {
    let w = (n.count_ones() as i32 - 32) as f64 * BIT_FLIP_STEP;
    let x = (((n >> 32) as u32).count_ones() as i32 - (n as u32).count_ones() as i32) as f64
        * BIT_FLIP_STEP;
    let y = ((n & MASK_EVEN_BITS).count_ones() as i32 - (n & MASK_ODD_BITS).count_ones() as i32)
        as f64
        * BIT_FLIP_STEP;
    let z = ((n & MASK_EVEN_BYTES).count_ones() as i32 - (n & MASK_ODD_BYTES).count_ones() as i32)
        as f64
        * BIT_FLIP_STEP;
    [w, x, y, z]
}

#[inline]
fn quantize_axis(coord: f64, cell_size: f64) -> i8 {
    (coord / cell_size)
        .floor()
        .clamp(i8::MIN as f64, i8::MAX as f64) as i8
}

/// Generic 4D spherical LSH index for exact Hamming-ball queries over 64-bit keys.
///
/// Stores `(u64, T)` pairs inside 4D grid buckets keyed by `(i8, i8, i8, i8)`.
/// Because every single bit flip shifts each of `(w, x, y, z)` by at most `1/32`,
/// probing `[c - k/32 ..= c + k/32]` along all 4 axes mathematically guarantees
/// **0% False Negatives**.
#[derive(Debug, Clone)]
pub struct SphericalLSHIndex<T = ()> {
    cell_size: f32,
    buckets: HashMap<CellKey, Vec<(u64, T)>>,
    len: usize,
}

impl<T> Default for SphericalLSHIndex<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SphericalLSHIndex<T> {
    /// Creates an empty index with [`DEFAULT_CELL_SIZE`] (`0.125`).
    #[inline]
    pub fn new() -> Self {
        Self::with_cell_size(DEFAULT_CELL_SIZE)
    }

    /// Creates an empty index with a custom positive `cell_size`.
    ///
    /// # Panics
    /// Panics if `cell_size` is not finite or not strictly positive.
    pub fn with_cell_size(cell_size: f32) -> Self {
        assert!(
            cell_size.is_finite() && cell_size > 0.0,
            "cell_size must be finite and > 0.0, got {cell_size}"
        );
        Self {
            cell_size,
            buckets: HashMap::new(),
            len: 0,
        }
    }

    /// Returns the configured cell size.
    #[inline]
    pub fn cell_size(&self) -> f32 {
        self.cell_size
    }

    /// Total number of stored `(u64, T)` items.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no items have been inserted.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of occupied 4D grid buckets.
    #[inline]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Computes the 4D bucket key for a 64-bit word.
    #[inline]
    pub fn cell_key(&self, key: u64) -> CellKey {
        let cs = self.cell_size as f64;
        let [w, x, y, z] = coords_4d(key);
        (
            quantize_axis(w, cs),
            quantize_axis(x, cs),
            quantize_axis(y, cs),
            quantize_axis(z, cs),
        )
    }

    /// Inserts a single `(key, payload)` pair into the index.
    #[inline]
    pub fn insert(&mut self, key: u64, payload: T) {
        let cell = self.cell_key(key);
        self.buckets.entry(cell).or_default().push((key, payload));
        self.len += 1;
    }

    /// Inserts a batch of `(key, payload)` pairs into the index.
    pub fn insert_batch<I>(&mut self, items: I)
    where
        I: IntoIterator<Item = (u64, T)>,
    {
        for (key, payload) in items {
            self.insert(key, payload);
        }
    }

    /// Returns all entries within Hamming distance `<= max_k` of `query`,
    /// sorted by ascending Hamming distance.
    #[inline]
    pub fn query_hamming(&self, query: u64, max_k: u32) -> Vec<LshMatch<'_, T>> {
        self.query_with_stats(query, max_k).0
    }

    /// Returns all entries within Hamming distance `<= max_k` of `query` together with
    /// [`QueryStats`] (probed cells, candidates checked, pruning ratio).
    ///
    /// Results are sorted by ascending Hamming distance.
    pub fn query_with_stats<'a>(
        &'a self,
        query: u64,
        max_k: u32,
    ) -> (Vec<LshMatch<'a, T>>, QueryStats) {
        let k = max_k.min(64);
        let delta = (k as f64) * BIT_FLIP_STEP;
        let cs = self.cell_size as f64;
        let [w, x, y, z] = coords_4d(query);

        let range_for = |c: f64| -> std::ops::RangeInclusive<i8> {
            let lo = quantize_axis((c - delta).max(-1.0), cs);
            let hi = quantize_axis((c + delta).min(1.0), cs);
            lo..=hi
        };

        let rw = range_for(w);
        let rx = range_for(x);
        let ry = range_for(y);
        let rz = range_for(z);

        let mut matches = Vec::new();
        let mut buckets_hit = 0usize;
        let mut candidates_checked = 0usize;
        let mut visit = |bucket: &'a [(u64, T)]| {
            buckets_hit += 1;
            candidates_checked += bucket.len();
            for (cand, payload) in bucket {
                let dist = (*cand ^ query).count_ones();
                if dist <= k {
                    matches.push(LshMatch {
                        key: *cand,
                        distance: dist,
                        payload,
                    });
                }
            }
        };

        // A fine grid can span 256^4 cells. Both paths visit the very same
        // occupied buckets inside the box, then verify actual Hamming distance.
        let volume = rw.len() as u64 * rx.len() as u64 * ry.len() as u64 * rz.len() as u64;
        let cells_probed = if volume > self.buckets.len() as u64 {
            for (&(cw, cx, cy, cz), bucket) in &self.buckets {
                if rw.contains(&cw) && rx.contains(&cx) && ry.contains(&cy) && rz.contains(&cz) {
                    visit(bucket);
                }
            }
            self.buckets.len()
        } else {
            for cw in rw {
                for cx in rx.clone() {
                    for cy in ry.clone() {
                        for cz in rz.clone() {
                            if let Some(bucket) = self.buckets.get(&(cw, cx, cy, cz)) {
                                visit(bucket);
                            }
                        }
                    }
                }
            }
            volume as usize
        };

        matches.sort_unstable_by_key(|m| m.distance);

        let stats = QueryStats {
            total_items: self.len,
            cells_probed,
            buckets_hit,
            candidates_checked,
            matches_found: matches.len(),
        };

        (matches, stats)
    }

    /// Iterates over all stored `(u64, T)` entries across all buckets.
    pub fn iter(&self) -> impl Iterator<Item = &(u64, T)> {
        self.buckets.values().flat_map(|bucket| bucket.iter())
    }

    /// Read-only access to the underlying bucket map.
    #[inline]
    pub fn buckets(&self) -> &HashMap<CellKey, Vec<(u64, T)>> {
        &self.buckets
    }
}
