//! Multi-Index Hashing (`MultiIndexHamming<T>`) for exact large-radius Hamming search
//! over 64-bit keys with mathematically guaranteed **0% False Negatives**.
//!
//! Splits each 64-bit key into 4 disjoint 16-bit substrings and stores each substring table
//! in a flat **CSR (Compressed Sparse Row)** layout (`offsets: [u32; 65_537]`, contiguous
//! `bucket_keys: Vec<u64>`, `bucket_ids: Vec<u32>`). This eliminates hashing overhead and
//! per-bucket heap allocations, and checks `(cand_key ^ query).count_ones() <= max_k`
//! inline before touching payloads.
//!
//! **Pigeonhole principle (Norouzi et al., 0% False Negatives):**
//! If `d_H(x, y) <= max_k = 4 * q + a` (`0 <= a <= 3`), then either at least one of the
//! first `a + 1` substrings has distance `<= q`, or at least one of the remaining `3 - a`
//! substrings has distance `<= q - 1`.

use std::io;

/// Maximum per-substring Hamming radius enumerated via CSR table probing (`sub_k <= 3`).
///
/// For `max_k >= 16` (`sub_k > 3`), queries automatically fall back to a direct linear scan.
pub const MAX_MIH_SUB_K: u32 = 3;

/// Number of possible 16-bit substring values (`2^16 = 65_536`).
const SUB_BUCKETS: usize = 65_536;

/// Splits a 64-bit key into 4 contiguous 16-bit substrings `[s0, s1, s2, s3]`.
#[inline]
pub fn split_u64(key: u64) -> [u16; 4] {
    [
        key as u16,
        (key >> 16) as u16,
        (key >> 32) as u16,
        (key >> 48) as u16,
    ]
}

/// Diagnostic statistics returned by [`MultiIndexHamming::query_with_stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MihQueryStats {
    /// Total number of entries stored in the index.
    pub total_items: usize,
    /// Number of 16-bit substring CSR table probes performed (`0` on linear fallback).
    pub table_lookups: usize,
    /// Candidate visits capped at the index size. The same entry may be
    /// visited by several tables before deduplication, so this is an upper
    /// bound on distinct entries checked.
    pub candidates_checked: usize,
    /// Number of matching entries returned (`distance <= max_k`).
    pub matches_found: usize,
    /// `true` if `max_k >= 16` triggered the direct linear scan fallback.
    pub used_fallback: bool,
}

impl MihQueryStats {
    /// Fraction of the index checked during the query (`candidates_checked / total_items`).
    #[inline]
    pub fn checked_ratio(&self) -> f64 {
        if self.total_items == 0 {
            0.0
        } else {
            (self.candidates_checked as f64) / (self.total_items as f64)
        }
    }

    /// Lower bound on the fraction of the index pruned (`1.0 - checked_ratio()`).
    #[inline]
    pub fn pruned_ratio(&self) -> f64 {
        1.0 - self.checked_ratio()
    }
}

/// Flat CSR (Compressed Sparse Row) table for one 16-bit substring position.
///
/// Stores `bucket_keys` contiguously so `(cand_key ^ query).count_ones()` runs in-place
/// without chasing pointers into `entries`, touching `bucket_ids` and `payloads` only on hits.
#[derive(Debug, Clone)]
struct CsrSubTable {
    /// Prefix sums of bucket sizes: bucket `s` occupies `offsets[s]..offsets[s + 1]`.
    offsets: Box<[u32]>,
    /// Contiguous 64-bit keys grouped by 16-bit substring `s`.
    bucket_keys: Vec<u64>,
    /// Parallel entry indices into `MultiIndexHamming::entries`.
    bucket_ids: Vec<u32>,
    /// Count of non-empty 16-bit buckets.
    occupied_buckets: usize,
}

impl CsrSubTable {
    fn empty() -> Self {
        Self {
            offsets: Vec::new().into_boxed_slice(),
            bucket_keys: Vec::new(),
            bucket_ids: Vec::new(),
            occupied_buckets: 0,
        }
    }

    fn build<T>(entries: &[(u64, T)], shift: u32) -> io::Result<Self> {
        let n = entries.len();
        if n == 0 {
            return Ok(Self::empty());
        }

        fn zeroed<T: Default + Clone>(n: usize) -> io::Result<Vec<T>> {
            let mut values = Vec::new();
            values
                .try_reserve_exact(n)
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
            values.resize(n, T::default());
            Ok(values)
        }

        let mut counts = zeroed::<u32>(SUB_BUCKETS)?;
        for &(key, _) in entries {
            let sub = ((key >> shift) & 0xFFFF) as usize;
            counts[sub] += 1;
        }

        let mut offsets = zeroed::<u32>(SUB_BUCKETS + 1)?;
        let mut occupied = 0usize;
        let mut acc = 0u32;
        for s in 0..SUB_BUCKETS {
            offsets[s] = acc;
            let c = counts[s];
            if c > 0 {
                occupied += 1;
                acc += c;
            }
        }
        offsets[SUB_BUCKETS] = acc;

        // Reuse `counts` as per-bucket write cursors initialized to `offsets[..SUB_BUCKETS]`.
        counts.copy_from_slice(&offsets[..SUB_BUCKETS]);

        let mut bucket_keys = zeroed::<u64>(n)?;
        let mut bucket_ids = zeroed::<u32>(n)?;

        for (idx, &(key, _)) in entries.iter().enumerate() {
            let sub = ((key >> shift) & 0xFFFF) as usize;
            let pos = counts[sub] as usize;
            counts[sub] += 1;
            bucket_keys[pos] = key;
            bucket_ids[pos] = idx as u32;
        }

        Ok(Self {
            offsets: offsets.into_boxed_slice(),
            bucket_keys,
            bucket_ids,
            occupied_buckets: occupied,
        })
    }

    #[inline]
    fn is_built(&self) -> bool {
        self.offsets.len() == SUB_BUCKETS + 1
    }
}

/// Exact Multi-Index Hashing (MIH) index over 64-bit keys with arbitrary payloads `T`.
///
/// Uses 4 flat 16-bit CSR tables for zero-hash, cache-friendly probing at `max_k <= 15`,
/// with an automatic linear fallback for `max_k >= 16`.
#[derive(Debug, Clone)]
pub struct MultiIndexHamming<T> {
    entries: Vec<(u64, T)>,
    /// Number of leading entries already indexed into `tables` (`entries[indexed_len..]` is pending).
    indexed_len: usize,
    tables: [CsrSubTable; 4],
}

impl<T> Default for MultiIndexHamming<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> MultiIndexHamming<T> {
    /// Creates an empty Multi-Index Hashing index.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            indexed_len: 0,
            tables: [
                CsrSubTable::empty(),
                CsrSubTable::empty(),
                CsrSubTable::empty(),
                CsrSubTable::empty(),
            ],
        }
    }

    /// Creates an empty index with pre-allocated entry capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            indexed_len: 0,
            tables: [
                CsrSubTable::empty(),
                CsrSubTable::empty(),
                CsrSubTable::empty(),
                CsrSubTable::empty(),
            ],
        }
    }

    /// Total number of stored `(u64, T)` entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the index contains no entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read-only access to the contiguous entry storage.
    #[inline]
    pub fn entries(&self) -> &[(u64, T)] {
        &self.entries
    }

    /// Number of occupied 16-bit buckets in each of the 4 CSR tables.
    #[inline]
    pub fn table_bucket_counts(&self) -> [usize; 4] {
        [
            self.tables[0].occupied_buckets,
            self.tables[1].occupied_buckets,
            self.tables[2].occupied_buckets,
            self.tables[3].occupied_buckets,
        ]
    }

    /// Builds the CSR index using the original allocation for all entries.
    /// Returns an error if the 32-bit index space or memory is insufficient.
    pub fn try_from_entries(entries: Vec<(u64, T)>) -> io::Result<Self> {
        let mut index = Self {
            entries,
            ..Self::new()
        };
        index.try_rebuild()?;
        Ok(index)
    }

    /// Rebuilds the 4 flat CSR substring tables over all stored entries.
    pub fn rebuild(&mut self) {
        self.try_rebuild().expect("unable to build MIH tables");
    }

    fn try_rebuild(&mut self) -> io::Result<()> {
        if self.entries.len() == self.indexed_len && self.tables[0].is_built() {
            return Ok(());
        }
        if self.entries.len() > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many MIH entries",
            ));
        }
        self.tables = [
            CsrSubTable::build(&self.entries, 0)?,
            CsrSubTable::build(&self.entries, 16)?,
            CsrSubTable::build(&self.entries, 32)?,
            CsrSubTable::build(&self.entries, 48)?,
        ];
        self.indexed_len = self.entries.len();
        Ok(())
    }

    /// Inserts a single `(key, payload)` pair into the index.
    ///
    /// Amortizes CSR rebuilds automatically when many single inserts accumulate;
    /// call [`Self::rebuild`] (or prefer [`Self::insert_batch`]) to flush immediately.
    ///
    /// # Panics
    /// Exceeding `u32::MAX` entries panics before adding the item (CSR and HQS3 limit).
    #[inline]
    pub fn insert(&mut self, key: u64, payload: T) {
        self.insert_bounded(key, payload, u32::MAX as usize);
    }

    fn insert_bounded(&mut self, key: u64, payload: T, limit: usize) {
        assert!(self.entries.len() < limit, "too many MIH entries");
        self.entries.push((key, payload));
        let pending = self.entries.len() - self.indexed_len;
        if pending >= 512 && pending.saturating_mul(8) >= self.entries.len() {
            self.rebuild();
        }
    }

    /// Inserts a batch of `(key, payload)` pairs and builds the 4 flat CSR tables in one pass.
    ///
    /// # Panics
    /// Exceeding `u32::MAX` entries panics before adding any part of the batch.
    pub fn insert_batch<I>(&mut self, items: I)
    where
        I: IntoIterator<Item = (u64, T)>,
    {
        self.insert_batch_bounded(items.into_iter(), u32::MAX as usize);
    }

    fn insert_batch_bounded(&mut self, iter: impl Iterator<Item = (u64, T)>, limit: usize) {
        let remaining = limit - self.entries.len();
        let (lower, _) = iter.size_hint();
        assert!(lower <= remaining, "too many MIH entries");
        // A size hint is not a safety contract. Roll back even if a custom
        // iterator yields more than its advertised upper bound.
        let start = self.entries.len();
        self.entries.reserve(lower);
        for entry in iter {
            if self.entries.len() == limit {
                self.entries.truncate(start);
                panic!("too many MIH entries");
            }
            self.entries.push(entry);
        }
        self.rebuild();
    }

    /// Returns all entries within Hamming distance `<= max_k` of `query`,
    /// sorted by ascending Hamming distance, with **0% False Negatives**.
    #[inline]
    pub fn query_hamming(&self, query: u64, max_k: u32) -> Vec<(&T, u32)> {
        self.query_with_stats(query, max_k).0
    }

    /// Returns all entries within Hamming distance `<= max_k` of `query` together with
    /// [`MihQueryStats`] (table lookups, candidates checked, pruning ratio).
    #[inline]
    pub fn query_with_stats(&self, query: u64, max_k: u32) -> (Vec<(&T, u32)>, MihQueryStats) {
        let (raw, stats) = self.query_with_keys_and_stats(query, max_k);
        let mapped = raw.into_iter().map(|(_, p, d)| (p, d)).collect();
        (mapped, stats)
    }

    /// Extended query variant also returning the matched 64-bit key alongside payload & distance.
    pub fn query_with_keys_and_stats(
        &self,
        query: u64,
        max_k: u32,
    ) -> (Vec<(u64, &T, u32)>, MihQueryStats) {
        let total_items = self.entries.len();
        if total_items == 0 {
            return (
                Vec::new(),
                MihQueryStats {
                    total_items: 0,
                    table_lookups: 0,
                    candidates_checked: 0,
                    matches_found: 0,
                    used_fallback: false,
                },
            );
        }

        let max_k = max_k.min(64);
        let sub_k = max_k / 4;

        // Direct linear fallback for max_k >= 16 (sub_k > 3) or if CSR has not been built yet.
        if max_k >= 16 || sub_k > MAX_MIH_SUB_K || !self.tables[0].is_built() {
            let mut matches = Vec::new();
            for (cand, payload) in &self.entries {
                let dist = (*cand ^ query).count_ones();
                if dist <= max_k {
                    matches.push((*cand, payload, dist));
                }
            }
            matches.sort_unstable_by_key(|&(_, _, d)| d);
            let stats = MihQueryStats {
                total_items,
                table_lookups: 0,
                candidates_checked: total_items,
                matches_found: matches.len(),
                used_fallback: max_k >= 16 || sub_k > MAX_MIH_SUB_K,
            };
            return (matches, stats);
        }

        let query_subs = split_u64(query);

        // Collect hits as `(entry_idx, distance)` and deduplicate only actual matches!
        // This avoids allocating a `visited` bitset and never touches `payloads` on non-matches.
        let mut raw_hits: Vec<(u32, u32)> = Vec::new();
        let mut table_lookups = 0usize;
        let mut candidates_checked = 0usize;

        for (t, (&base_sub, table)) in query_subs.iter().zip(self.tables.iter()).enumerate() {
            let Some(radius) = tight_block_radius(max_k, t) else {
                continue;
            };

            let offsets = &table.offsets;
            let b_keys = &table.bucket_keys;
            let b_ids = &table.bucket_ids;

            visit_u16_ball(base_sub, radius, |probe| {
                table_lookups += 1;
                let p = probe as usize;
                let start = offsets[p] as usize;
                let end = offsets[p + 1] as usize;
                if start == end {
                    return;
                }
                candidates_checked += end - start;
                for pos in start..end {
                    let dist = (b_keys[pos] ^ query).count_ones();
                    if dist <= max_k {
                        raw_hits.push((b_ids[pos], dist));
                    }
                }
            });
        }

        // Scan any small unindexed tail appended since the last CSR build.
        if self.indexed_len < total_items {
            let tail = &self.entries[self.indexed_len..];
            candidates_checked += tail.len();
            for (offset, &(cand, _)) in tail.iter().enumerate() {
                let dist = (cand ^ query).count_ones();
                if dist <= max_k {
                    raw_hits.push((
                        u32::try_from(self.indexed_len + offset).expect("bounded MIH position"),
                        dist,
                    ));
                }
            }
        }

        // Deduplicate matches by entry index, then sort by ascending Hamming distance.
        raw_hits.sort_unstable_by_key(|&(id, _)| id);
        raw_hits.dedup_by_key(|hit| hit.0);
        raw_hits.sort_unstable_by_key(|&(_, d)| d);

        let matches: Vec<(u64, &T, u32)> = raw_hits
            .into_iter()
            .map(|(id, dist)| {
                let (key, payload) = &self.entries[id as usize];
                (*key, payload, dist)
            })
            .collect();

        let stats = MihQueryStats {
            total_items,
            table_lookups,
            candidates_checked: candidates_checked.min(total_items),
            matches_found: matches.len(),
            used_fallback: false,
        };

        (matches, stats)
    }
}

/// Per-block radius for the asymmetric pigeonhole bound. A missing radius
/// skips this block. Radii above 15 require a full scan instead.
#[inline]
pub fn tight_block_radius(max_k: u32, block: usize) -> Option<u32> {
    let q = max_k / 4;
    if q > MAX_MIH_SUB_K || block >= 4 {
        return None;
    }
    q.checked_sub(u32::from(block > (max_k % 4) as usize))
}

/// Visits every 16-bit value within Hamming distance `<= radius` (`0..=3`) of `base`,
/// with zero heap allocations. Order is part of the legacy C/SQL contract.
///
/// # Panics
/// Panics if `radius` exceeds 3.
#[inline]
pub fn visit_u16_ball<F: FnMut(u16)>(base: u16, radius: u32, mut f: F) {
    assert!(radius <= MAX_MIH_SUB_K);
    // Distance 0 (1 value)
    f(base);
    if radius == 0 {
        return;
    }

    // Distance 1 (16 values)
    for i in 0..16u32 {
        f(base ^ (1u16 << i));
    }
    if radius == 1 {
        return;
    }

    // Distance 2 (C(16, 2) = 120 values)
    for i in 0..16u32 {
        let b1 = base ^ (1u16 << i);
        for j in (i + 1)..16u32 {
            f(b1 ^ (1u16 << j));
        }
    }
    if radius == 2 {
        return;
    }

    // Distance 3 (C(16, 3) = 560 values)
    for i in 0..16u32 {
        let b1 = base ^ (1u16 << i);
        for j in (i + 1)..16u32 {
            let b2 = b1 ^ (1u16 << j);
            for k in (j + 1)..16u32 {
                f(b2 ^ (1u16 << k));
            }
        }
    }
}

#[test]
fn bounded_positions_keep_payloads_and_reject_overflow() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let mut x = MultiIndexHamming::new();
    for i in 0..512 {
        x.insert_bounded(i, i, 514);
    }
    assert_eq!(x.indexed_len, 512);
    x.insert_bounded(517, 1000, 514);
    assert!(catch_unwind(AssertUnwindSafe(|| x.insert_batch_bounded(
        [(517, 1001), (0, 1002)].into_iter().filter(|_| true),
        514
    )))
    .is_err());
    assert_eq!(x.len(), 513);
    assert_eq!(x.query_with_keys_and_stats(517, 0).0, vec![(517, &1000, 0)]);
    x.insert_bounded(517, 1001, 514);
    assert!(catch_unwind(AssertUnwindSafe(|| x.insert_bounded(518, 1002, 514))).is_err());
    for _ in 0..2 {
        let mut got = x.query_with_keys_and_stats(517, 0).0;
        got.sort();
        assert_eq!(got, vec![(517, &1000, 0), (517, &1001, 0)]);
        assert_eq!(x.query_with_keys_and_stats(0, 0).0, vec![(0, &0, 0)]);
        x.rebuild();
    }
    let mut y = MultiIndexHamming::new();
    y.insert_batch_bounded(x.entries().iter().copied(), 514);
    assert_eq!(y.entries(), x.entries());
}
