-- =============================================================================
-- pg_hqsphere: Reproducible 1M-Row Uniform + Skewed/Clustered Benchmark Suite
-- =============================================================================
-- Run against a database with `pg_hqsphere` installed:
--   psql -v ON_ERROR_STOP=1 -f pg_hqsphere/sql/bench_skewed_and_1m.sql
--
-- Produces raw EXPLAIN (ANALYZE, BUFFERS) plans with ZERO planner hints for:
--   1. Uniform 1,000,016 64-bit hashes (k = 3, 7, 11 literal & generic, k = 12)
--   2. Skewed / Clustered 1,000,000 media-like hashes:
--        - 200,000 rows in 500 viral hot clusters (~400 near-dups each, 1..5 bit flips)
--        - 300,000 rows in 50,000 medium clusters (~6 near-dups each, 1..4 bit flips)
--        - 500,000 rows in long-tail unique hashes
--      Tested on BOTH a long-tail query AND a viral hot-cluster query, with
--      bidirectional EXCEPT 0% False-Negative verification.
-- =============================================================================

\set ON_ERROR_STOP on
\timing on
SHOW server_version;
SHOW shared_buffers;
SHOW work_mem;

CREATE EXTENSION IF NOT EXISTS pg_hqsphere;
CREATE SCHEMA hqs_benchmark;
SET search_path = hqs_benchmark, public;

-- =============================================================================
-- PART A: 1,000,016 UNIFORM 64-BIT HASHES
-- =============================================================================
\echo '=== PART A: 1,000,016 UNIFORM 64-BIT HASHES ==='

CREATE TABLE bench_uniform_1m (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

INSERT INTO bench_uniform_1m (hash)
SELECT (('x' || substr(md5('u1m-' || g::text), 1, 16))::bit(64))::bigint
FROM generate_series(1, 1000000) AS g;

-- Insert 16 deterministic worst-case neighbors at exact distances k = 0..15
-- (bit flips spread evenly across all 4x16-bit sub-blocks)
DO $$
DECLARE
    q bigint := 1234567890123456789;
    k int;
    bit_pos int;
    h bigint;
BEGIN
    FOR k IN 0..15 LOOP
        h := q;
        FOR b IN 0..(k - 1) LOOP
            bit_pos := (b % 4) * 16 + (b / 4);
            h := h # (1::bigint << bit_pos);
        END LOOP;
        INSERT INTO bench_uniform_1m (hash) VALUES (h);
    END LOOP;
END $$;

CREATE INDEX idx_uniform_1m_mih
    ON bench_uniform_1m USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);
VACUUM ANALYZE bench_uniform_1m;

SELECT pg_size_pretty(pg_relation_size('bench_uniform_1m')) AS uniform_table_size,
       pg_size_pretty(pg_relation_size('idx_uniform_1m_mih')) AS uniform_gin_size;

-- Bidirectional EXCEPT 0% FN check (GIN MIH vs Seq Scan) at k = 3, 7, 11
DO $$
DECLARE
    q bigint := 1234567890123456789;
    max_k int;
    miss_count int;
    extra_count int;
    hit_count int;
BEGIN
    FOREACH max_k IN ARRAY ARRAY[3, 7, 11] LOOP
        SELECT count(*) INTO hit_count
        FROM bench_uniform_1m
        WHERE bit_count((hash # q)::bit(64)) <= max_k;

        SELECT count(*) INTO miss_count FROM (
            SELECT id FROM bench_uniform_1m WHERE bit_count((hash # q)::bit(64)) <= max_k
            EXCEPT
            SELECT id FROM bench_uniform_1m
            WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, max_k)
              AND hq_hamming(hash, q) <= max_k
        ) diff1;

        SELECT count(*) INTO extra_count FROM (
            SELECT id FROM bench_uniform_1m
            WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, max_k)
              AND hq_hamming(hash, q) <= max_k
            EXCEPT
            SELECT id FROM bench_uniform_1m WHERE bit_count((hash # q)::bit(64)) <= max_k
        ) diff2;

        IF miss_count <> 0 OR extra_count <> 0 THEN
            RAISE EXCEPTION 'Uniform 0%% FN check failed at k=%: miss=%, extra=%', max_k, miss_count, extra_count;
        END IF;
        RAISE NOTICE 'OK [Uniform 1M] 0%% FN verified at k=% (% exact matches, 0 missing, 0 extra)', max_k, hit_count;
    END LOOP;
END $$;

\echo '--- [A1] Uniform 1M: Seq Scan baseline (k = 7) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_uniform_1m
WHERE hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;

\echo '--- [A2] Uniform 1M: GIN MIH &? (k = 3, 4 probes, default planner) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 3)
  AND hq_hamming(hash, 1234567890123456789) <= 3
ORDER BY dist;

\echo '--- [A3] Uniform 1M: GIN MIH &? (k = 7, 68 probes, default planner) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;

\echo '--- [A4] Uniform 1M: GIN MIH &? (k = 11, 548 probes, prepared force_generic_plan) ---'
PREPARE q_uniform_k11(bigint) AS
SELECT id, hq_hamming(hash, $1) AS dist
FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, 11)
  AND hq_hamming(hash, $1) <= 11
ORDER BY dist;
SET plan_cache_mode = force_generic_plan;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE q_uniform_k11(1234567890123456789);
DEALLOCATE q_uniform_k11;
RESET plan_cache_mode;

\echo '--- [A5] Uniform 1M: Original hq_mih_probes (k = 12, 2788 probes, default planner) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 12)
  AND hq_hamming(hash, 1234567890123456789) <= 12
ORDER BY dist;

\echo '--- [A5b] Uniform 1M: hq_mih_probes_tight (0.2.1, k = 12, 1108 probes) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight(1234567890123456789, 12)
  AND hq_hamming(hash, 1234567890123456789) <= 12
ORDER BY dist;

-- Same-radius control for the crossover. Binding only q can produce a
-- costly generic GIN plan for k=12. Compare with a separate direct query.
PREPARE q_uniform_direct(bigint, int) AS
SELECT id, hq_hamming(hash, $1) AS dist FROM bench_uniform_1m
WHERE hq_hamming(hash, $1) <= $2 ORDER BY dist;
PREPARE q_uniform_k12(bigint) AS
SELECT id, hq_hamming(hash, $1) AS dist FROM bench_uniform_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, 12)
  AND hq_hamming(hash, $1) <= 12 ORDER BY dist;
SET plan_cache_mode = force_generic_plan;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE q_uniform_direct(1234567890123456789, 12);
EXPLAIN (ANALYZE, BUFFERS) EXECUTE q_uniform_k12(1234567890123456789);
RESET plan_cache_mode;
DEALLOCATE q_uniform_direct;
DEALLOCATE q_uniform_k12;

-- =============================================================================
-- PART B: 1,000,000 SKEWED / CLUSTERED MEDIA-LIKE HASHES
-- =============================================================================
\echo '=== PART B: 1,000,000 SKEWED / CLUSTERED MEDIA-LIKE HASHES ==='

CREATE TABLE bench_skewed_1m (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

-- 1) 200,000 viral/hot-cluster rows: 500 base hashes x 400 near-duplicate variants
--    (each variant flips 0..5 deterministic bits, simulating re-encoded/cropped memes)
WITH hot_bases AS (
    SELECT c, (('x' || substr(md5('hot-cluster-' || c::text), 1, 16))::bit(64))::bigint AS base_h
    FROM generate_series(1, 500) AS c
)
INSERT INTO bench_skewed_1m (hash)
SELECT base_h
       # CASE WHEN (v % 6) >= 1 THEN (1::bigint << ((v * 7 + c) % 64)) ELSE 0::bigint END
       # CASE WHEN (v % 6) >= 2 THEN (1::bigint << ((v * 13 + c * 3) % 64)) ELSE 0::bigint END
       # CASE WHEN (v % 6) >= 3 THEN (1::bigint << ((v * 19 + c * 5) % 64)) ELSE 0::bigint END
       # CASE WHEN (v % 6) >= 4 THEN (1::bigint << ((v * 29 + c * 7) % 64)) ELSE 0::bigint END
       # CASE WHEN (v % 6) >= 5 THEN (1::bigint << ((v * 37 + c * 11) % 64)) ELSE 0::bigint END
FROM hot_bases, generate_series(0, 399) AS v;

-- 2) 300,000 medium-cluster rows: 50,000 base hashes x 6 near-duplicate variants (0..3 bit flips)
WITH med_bases AS (
    SELECT c, (('x' || substr(md5('med-cluster-' || c::text), 1, 16))::bit(64))::bigint AS base_h
    FROM generate_series(1, 50000) AS c
)
INSERT INTO bench_skewed_1m (hash)
SELECT base_h
       # CASE WHEN v >= 1 THEN (1::bigint << ((v * 11 + c) % 64)) ELSE 0::bigint END
       # CASE WHEN v >= 2 THEN (1::bigint << ((v * 23 + c * 3) % 64)) ELSE 0::bigint END
       # CASE WHEN v >= 4 THEN (1::bigint << ((v * 41 + c * 7) % 64)) ELSE 0::bigint END
FROM med_bases, generate_series(0, 5) AS v;

-- 3) 500,000 long-tail unique hashes
INSERT INTO bench_skewed_1m (hash)
SELECT (('x' || substr(md5('tail-unique-' || g::text), 1, 16))::bit(64))::bigint
FROM generate_series(1, 500000) AS g;

CREATE INDEX idx_skewed_1m_mih
    ON bench_skewed_1m USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);
VACUUM ANALYZE bench_skewed_1m;

SELECT count(*) AS skewed_rows,
       pg_size_pretty(pg_relation_size('bench_skewed_1m')) AS skewed_table_size,
       pg_size_pretty(pg_relation_size('idx_skewed_1m_mih')) AS skewed_gin_size
FROM bench_skewed_1m;

-- Bidirectional EXCEPT 0% FN check on BOTH viral hot-cluster query and long-tail query
DO $$
DECLARE
    q_hot  bigint := (('x' || substr(md5('hot-cluster-1'), 1, 16))::bit(64))::bigint;
    q_tail bigint := (('x' || substr(md5('tail-unique-250000'), 1, 16))::bit(64))::bigint;
    q      bigint;
    label  text;
    max_k  int;
    miss_c int;
    ext_c  int;
    hit_c  int;
BEGIN
    FOREACH label IN ARRAY ARRAY['hot_cluster', 'long_tail'] LOOP
        q := CASE WHEN label = 'hot_cluster' THEN q_hot ELSE q_tail END;
        FOREACH max_k IN ARRAY ARRAY[3, 7] LOOP
            SELECT count(*) INTO hit_c FROM bench_skewed_1m WHERE bit_count((hash # q)::bit(64)) <= max_k;

            SELECT count(*) INTO miss_c FROM (
                SELECT id FROM bench_skewed_1m WHERE bit_count((hash # q)::bit(64)) <= max_k
                EXCEPT
                SELECT id FROM bench_skewed_1m
                WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, max_k)
                  AND hq_hamming(hash, q) <= max_k
            ) d1;

            SELECT count(*) INTO ext_c FROM (
                SELECT id FROM bench_skewed_1m
                WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, max_k)
                  AND hq_hamming(hash, q) <= max_k
                EXCEPT
                SELECT id FROM bench_skewed_1m WHERE bit_count((hash # q)::bit(64)) <= max_k
            ) d2;

            IF miss_c <> 0 OR ext_c <> 0 THEN
                RAISE EXCEPTION 'Skewed 0%% FN check failed (% k=%): miss=%, extra=%', label, max_k, miss_c, ext_c;
            END IF;
            RAISE NOTICE 'OK [Skewed 1M %] 0%% FN verified at k=% (% exact matches, 0 missing, 0 extra)', label, max_k, hit_c;
        END LOOP;
    END LOOP;
END $$;

-- Fixed literal constants matching hot-cluster-1 and tail-unique-250000 for clean EXPLAIN plans
SELECT (('x' || substr(md5('hot-cluster-1'), 1, 16))::bit(64))::bigint AS q_hot_literal,
       (('x' || substr(md5('tail-unique-250000'), 1, 16))::bit(64))::bigint AS q_tail_literal \gset

\echo '--- [B1] Skewed 1M: Seq Scan baseline (hot cluster, k = 7) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, :q_hot_literal) AS dist
FROM bench_skewed_1m
WHERE hq_hamming(hash, :q_hot_literal) <= 7
ORDER BY dist;

\echo '--- [B2] Skewed 1M: GIN MIH &? (long-tail rare photo, k = 3) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, :q_tail_literal) AS dist
FROM bench_skewed_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(:q_tail_literal, 3)
  AND hq_hamming(hash, :q_tail_literal) <= 3
ORDER BY dist;

\echo '--- [B3] Skewed 1M: GIN MIH &? (long-tail rare photo, k = 7) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, :q_tail_literal) AS dist
FROM bench_skewed_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(:q_tail_literal, 7)
  AND hq_hamming(hash, :q_tail_literal) <= 7
ORDER BY dist;

\echo '--- [B4] Skewed 1M: GIN MIH &? (viral hot cluster ~400 near-dups, k = 3) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, :q_hot_literal) AS dist
FROM bench_skewed_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(:q_hot_literal, 3)
  AND hq_hamming(hash, :q_hot_literal) <= 3
ORDER BY dist;

\echo '--- [B5] Skewed 1M: GIN MIH &? (viral hot cluster ~400 near-dups, k = 7) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, :q_hot_literal) AS dist
FROM bench_skewed_1m
WHERE hq_mih_tokens(hash) &? hq_mih_probes(:q_hot_literal, 7)
  AND hq_hamming(hash, :q_hot_literal) <= 7
ORDER BY dist;

DROP TABLE hqs_benchmark.bench_uniform_1m;
DROP TABLE hqs_benchmark.bench_skewed_1m;
RESET search_path;
DROP SCHEMA hqs_benchmark;
