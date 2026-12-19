//! Reproducible public-API contracts. The Hamming oracle uses only XOR and popcount.
use hq_core::{HQEngine, SphericalLSHIndex};
use std::io::{self, Read};

#[test]
fn sparse_grid_search_does_not_probe_every_empty_cell() {
    let mut grid = SphericalLSHIndex::with_cell_size(0.125);
    for (i, key) in [0, 1, u64::MAX, 1].into_iter().enumerate() {
        grid.insert(key, i);
    }
    let (all, stats) = grid.query_with_stats(0, 64);
    assert_eq!(all.len(), 4);
    assert!(stats.cells_probed <= grid.bucket_count());
}

#[test]
fn reader_retries_interrupted_reads_and_preserves_short_word_boundaries() {
    struct Short<'a> {
        source: &'a [u8],
        interrupt: bool,
    }
    impl Read for Short<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.interrupt) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.interrupt = true;
            let n = out.len().min(3);
            self.source.read(&mut out[..n])
        }
    }
    let data = b"never lose a word across short reads";
    let (fp, len) = HQEngine::process_reader(Short {
        source: data,
        interrupt: true,
    })
    .unwrap();
    assert_eq!(len as usize, data.len());
    assert_eq!(fp.to_bytes(), HQEngine::process_bytes(data).to_bytes());
}

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn every_hamming_radius_matches_brute_force_with_duplicates_and_pending_rows() {
    use hq_core::MultiIndexHamming;
    const Q: u64 = 0x1234_5678_9abc_def0;
    let mut seed = 999;
    let mut keys = vec![0, u64::MAX, Q, Q, !Q, 1 << 63, 0x5555_5555_5555_5555];
    for radius in 1..=64 {
        for _ in 0..8 {
            let mut mask = 0u64;
            while mask.count_ones() < radius {
                mask |= 1 << (next(&mut seed) % 64);
            }
            keys.push(Q ^ mask);
        }
    }
    keys.extend((0..8192).map(|_| next(&mut seed)));
    let mut mih = MultiIndexHamming::new();
    let mut grid = SphericalLSHIndex::new();
    let check = |keys: &[u64],
                 grid: &SphericalLSHIndex<usize>,
                 mih: &MultiIndexHamming<usize>,
                 q: u64,
                 k: u32| {
        let mut expected = Vec::new();
        for (id, &key) in keys.iter().enumerate() {
            let d = (key ^ q).count_ones();
            if d <= k {
                expected.push((id, key, d));
            }
        }
        let (found, stats) = grid.query_with_stats(q, k);
        let (mi, mi_stats) = mih.query_with_keys_and_stats(q, k);
        assert_eq!(stats.matches_found, expected.len());
        assert_eq!(mi_stats.matches_found, expected.len());
        assert!(found.is_sorted_by_key(|m| m.distance));
        assert!(mi.is_sorted_by_key(|m| m.2));
        let mut a: Vec<_> = found
            .into_iter()
            .map(|m| (*m.payload, m.key, m.distance))
            .collect();
        let mut b: Vec<_> = mi.into_iter().map(|(key, id, d)| (*id, key, d)).collect();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a, expected, "grid q={q} k={k}");
        assert_eq!(b, expected, "MIH q={q} k={k}");
    };
    check(&[], &grid, &mih, Q, 0);
    for (i, &key) in keys[..7].iter().enumerate() {
        grid.insert(key, i);
        mih.insert(key, i);
    }
    check(&keys[..7], &grid, &mih, Q, 0);
    check(&keys[..7], &grid, &mih, Q, 64);
    let pairs = keys
        .iter()
        .copied()
        .enumerate()
        .skip(7)
        .map(|(id, key)| (key, id));
    grid.insert_batch(pairs.clone());
    mih.insert_batch(pairs);
    for key in [Q, 0, !Q, Q ^ 1, 1 << 63] {
        grid.insert(key, keys.len());
        mih.insert(key, keys.len());
        keys.push(key);
    }
    for k in (0..=64).chain([65, u32::MAX]) {
        check(&keys, &grid, &mih, Q, k);
    }
    for q in [0, !0, 1 << 63, !Q, next(&mut seed)] {
        for k in [0, 1, 3, 4, 7, 8, 11, 12, 15, 16, 32, 63, 64] {
            check(&keys, &grid, &mih, q, k);
        }
    }
    mih.rebuild();
    for size in [f32::MIN_POSITIVE, 1.0 / 32.0, 0.07, 1.0, 2.0] {
        let mut other = SphericalLSHIndex::with_cell_size(size);
        other.insert_batch(keys.iter().copied().enumerate().map(|(id, key)| (key, id)));
        for k in [0, 1, 7, 15, 16, 64] {
            check(&keys, &other, &mih, Q, k);
        }
    }
}

#[test]
fn inversion_has_an_explicit_word_boundary() {
    use hq_core::{process_bytes_fast_seq, process_bytes_parallel};
    let mut seed = 0x5eed;
    for n in (0..=64).chain(504..=512).chain(131072..131080) {
        let random: Vec<_> = (0..n).map(|_| next(&mut seed) as u8).collect();
        for input in [
            random,
            vec![0; n],
            (0..n).map(|i| b"abc123"[i % 6]).collect(),
        ] {
            let inverse: Vec<_> = input.iter().map(|b| !b).collect();
            let mut padded = input.clone();
            padded.resize(n.next_multiple_of(8), 0);
            let complement: Vec<_> = padded.iter().map(|b| !b).collect();
            assert_eq!(
                HQEngine::process_bytes(&input).to_bytes(),
                HQEngine::process_bytes(&padded).to_bytes()
            );
            for compute in [
                HQEngine::process_bytes,
                process_bytes_fast_seq,
                process_bytes_parallel,
            ] {
                let a = compute(&input);
                // Explicit padding can change the fast kernel's reduction groups
                // and the sign of a floating-point zero. Compare numerically.
                let framed = compute(&padded);
                assert!(a.d_full(&framed) < 1e-5);
                assert!(a.delta_theta(&framed) < 1e-3);
                // Padding first inverts the entire final word, including unused bits.
                assert_eq!(framed.d_inv(&compute(&complement)), 0.0);
                if n % 8 == 0 {
                    assert_eq!(a.d_inv(&compute(&inverse)), 0.0);
                }
            }
        }
    }
    for (n, d) in [
        (1, 2.8812585),
        (2, 3.8775194),
        (4, 2.0),
        (8, 0.0),
        (9, 1.9197814),
    ] {
        let measured =
            HQEngine::process_bytes(&vec![0; n]).d_inv(&HQEngine::process_bytes(&vec![255; n]));
        assert!((measured - d).abs() < 1e-6, "n={n} measured={measured}");
    }
}

#[test]
fn canonical_framing_and_parallel_reductions() {
    use hq_core::{
        process_bytes_fast_seq, process_bytes_parallel, process_words_parallel,
        PARALLEL_CHUNK_BYTES as C,
    };
    let mut seed = 0xc0ffee;
    let bytes: Vec<_> = (0..2 * C + 33).map(|_| next(&mut seed) as u8).collect();
    let pools = [1, 2, 4].map(|n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    });
    for n in (0..=64).chain([
        511,
        512,
        513,
        C - 9,
        C - 1,
        C,
        C + 1,
        C + 8,
        2 * C - 1,
        2 * C,
        2 * C + 33,
    ]) {
        let data = &bytes[..n];
        let mut padded = data.to_vec();
        padded.resize(n.next_multiple_of(8), 0);
        let words: Vec<_> = padded
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from_le_bytes(*w))
            .collect();
        let canonical = HQEngine::process_bytes(data);
        let (reader, len) = HQEngine::process_reader(data).unwrap();
        assert_eq!(len, n as u64);
        assert_eq!(canonical.to_bytes(), reader.to_bytes());
        assert_eq!(
            canonical.to_bytes(),
            HQEngine::process_words(&words).to_bytes()
        );
        let a = process_bytes_parallel(data);
        let b = process_words_parallel(&words);
        for pool in &pools {
            assert_eq!(
                pool.install(|| process_bytes_parallel(data)).to_bytes(),
                a.to_bytes()
            );
            assert_eq!(
                pool.install(|| process_words_parallel(&words)).to_bytes(),
                b.to_bytes()
            );
        }
        for result in [a, b, process_bytes_fast_seq(data)] {
            assert!(canonical.d_full(&result) < 1e-5, "len={n}");
            assert!(canonical.d_inv(&result) < 1e-5, "len={n}");
            assert!(canonical.delta_theta(&result) < 1e-3, "len={n}");
            assert_eq!(canonical.d_full(&result), result.d_full(&canonical));
            assert_eq!(canonical.d_inv(&result), result.d_inv(&canonical));
            assert_eq!(
                canonical.delta_theta(&result),
                result.delta_theta(&canonical)
            );
        }
    }
    let fixed = [1; 512];
    let canonical = HQEngine::process_bytes(&fixed);
    let optimized = process_bytes_parallel(&fixed);
    let distance = canonical.d_full(&optimized);
    assert!(distance < 1e-6);
    // Do not require byte inequality on every target or compiler.
    if distance > 0.0 {
        assert_ne!(canonical.to_bytes(), optimized.to_bytes());
    }
}

#[test]
fn projected_points_fill_a_ball_and_rotations_are_normalized() {
    use hq_core::{delta_theta, normalize, point_to_quaternion, project_u64};
    let mut seed = 9001;
    let balanced = 0x55aa_aa55_aa55_55aa;
    assert_eq!(project_u64(balanced).r4d, 0.0);
    assert_eq!(
        point_to_quaternion(&project_u64(balanced)),
        [1.0, 0.0, 0.0, 0.0]
    );
    assert_eq!(normalize([0.0; 4]), [1.0, 0.0, 0.0, 0.0]);
    for word in [
        0,
        !0,
        0x5555_5555_5555_5555,
        0xff00_ff00_ff00_ff00,
        0xffff_ffff_0000_0000,
    ] {
        assert_eq!(project_u64(word).r4d, 1.0);
    }
    let words = (0..10_000).map(|_| next(&mut seed));
    for word in words {
        let p = project_u64(word);
        let q = project_u64(!word);
        assert_eq!([p.w, p.x, p.y, p.z], [-q.w, -q.x, -q.y, -q.z]);
        for axis in [p.w, p.x, p.y, p.z] {
            assert!((-1.0..=1.0).contains(&axis));
            assert_eq!((axis * 32.0).fract(), 0.0);
        }
        assert!((0.0..=p.r4d).contains(&p.r3d) && p.r4d <= 1.0);
        let unit = point_to_quaternion(&p);
        assert!((unit.iter().map(|x| x * x).sum::<f64>() - 1.0).abs() < 2e-7);
    }
    let identity = [1.0, 0.0, 0.0, 0.0];
    assert_eq!(delta_theta(&identity, &[-1.0, 0.0, 0.0, 0.0]), 0.0);
    assert_eq!(delta_theta(&identity, &[0.0, 1.0, 0.0, 0.0]), 180.0);
    assert_eq!(delta_theta(&identity, &[0.0; 4]), 0.0);
    let a = HQEngine::process_words(&[1, 2, 3]);
    let swapped = HQEngine::process_words(&[2, 1, 3]);
    assert!(a.delta_theta(&swapped) > 0.01);
    assert_eq!(a.d_inv(&swapped), 0.0);
    let same = HQEngine::process_words(&[1, 1, 2]);
    let commuting = HQEngine::process_words(&[0, 1, 1, 2]);
    assert!(same.delta_theta(&commuting) < 1e-3);
    assert!(same.d_full(&commuting) > 0.0);
    let repeated = HQEngine::process_words(&vec![1; 262144]);
    assert!((repeated.quaternion.iter().map(|x| x * x).sum::<f32>() - 1.0).abs() < 2e-6);
}
