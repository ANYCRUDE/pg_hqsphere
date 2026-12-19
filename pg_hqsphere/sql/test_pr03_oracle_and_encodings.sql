-- PR-03 Oracle & Planner Correctness Suite
-- Verifies MIH against independent bit_count((hash # q)::bit(64)) across k=0..15,
-- fallback k=16..20, edge bigint values, duplicates, NULL, DML, prepared statements,
-- and selectivity estimator edge cases.
\set ON_ERROR_STOP on

CREATE TEMP TABLE pr03_oracle (
    id   serial PRIMARY KEY,
    hash bigint
);

-- Edge values, duplicates, NULLs, uniform random hashes, clustered hashes, worst-case bit spreads
INSERT INTO pr03_oracle (hash) VALUES
    (NULL),
    (NULL),
    (0),
    (0),
    (-1),
    (-1),
    ('-9223372036854775808'::bigint), -- INT64_MIN
    (9223372036854775807),  -- INT64_MAX
    (1234567890123456789),
    (1234567890123456789);

-- 4,000 uniform hashes
INSERT INTO pr03_oracle (hash)
SELECT ('x' || substr(md5('u-' || g::text), 1, 16))::bit(64)::bigint
FROM generate_series(1, 4000) AS g;

-- Worst-case neighbors across all 4 blocks for 4 query anchors
DO $$
DECLARE
    queries bigint[] := ARRAY[0::bigint, -1::bigint, '-9223372036854775808'::bigint, 1234567890123456789::bigint];
    q bigint;
    k int;
    b int;
    pos int;
    neigh bigint;
BEGIN
    FOREACH q IN ARRAY queries LOOP
        FOR k IN 0..16 LOOP
            neigh := q;
            FOR b IN 0..(k - 1) LOOP
                pos := (b % 4) * 16 + (b / 4) * 3;
                neigh := neigh # (1::bigint << pos);
            END LOOP;
            INSERT INTO pr03_oracle (hash) VALUES (neigh);
        END LOOP;
    END LOOP;
END $$;

-- Clustered duplicates around anchor
INSERT INTO pr03_oracle (hash)
SELECT (1234567890123456789::bigint # (1::bigint << (g % 64)))
FROM generate_series(1, 100) AS g;

CREATE INDEX idx_pr03_oracle_mih ON pr03_oracle USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);
VACUUM ANALYZE pr03_oracle;

-- Exercise DML (INSERT, UPDATE, DELETE) with GIN index live
INSERT INTO pr03_oracle (hash) VALUES (-42), (42);
UPDATE pr03_oracle SET hash = hash # 1 WHERE hash = -42;
DELETE FROM pr03_oracle WHERE hash = 42;

-- Verify 0% FN & 0% FP vs independent bit_count((hash # q)::bit(64)) for ALL radii k=0..15 across 4 queries
DO $$
DECLARE
    queries bigint[] := ARRAY[0::bigint, -1::bigint, '-9223372036854775808'::bigint, 1234567890123456789::bigint];
    q bigint;
    k int;
    diffs int;
    oracle_cnt int;
BEGIN
    FOREACH q IN ARRAY queries LOOP
        FOR k IN 0..15 LOOP
            WITH oracle AS (
                SELECT id FROM pr03_oracle
                WHERE hash IS NOT NULL AND bit_count((hash # q)::bit(64)) <= k
            ),
            mih AS (
                SELECT id FROM pr03_oracle
                WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, k)
                  AND hq_hamming(hash, q) <= k
            )
            SELECT
                (SELECT count(*) FROM oracle),
                (SELECT count(*) FROM (
                    (SELECT id FROM oracle EXCEPT SELECT id FROM mih)
                    UNION ALL
                    (SELECT id FROM mih EXCEPT SELECT id FROM oracle)
                ) d)
            INTO oracle_cnt, diffs;

            IF diffs <> 0 THEN
                RAISE EXCEPTION 'Oracle mismatch for q=%, k=%: diffs=% (oracle_cnt=%)', q, k, diffs, oracle_cnt;
            END IF;
        END LOOP;

        -- Fallback radius k=16..20 via hq_hamming directly
        FOR k IN 16..20 LOOP
            SELECT count(*) INTO diffs FROM (
                (SELECT id FROM pr03_oracle WHERE hash IS NOT NULL AND bit_count((hash # q)::bit(64)) <= k
                 EXCEPT
                 SELECT id FROM pr03_oracle WHERE hq_hamming(hash, q) <= k)
                UNION ALL
                (SELECT id FROM pr03_oracle WHERE hq_hamming(hash, q) <= k
                 EXCEPT
                 SELECT id FROM pr03_oracle WHERE hash IS NOT NULL AND bit_count((hash # q)::bit(64)) <= k)
            ) d;
            IF diffs <> 0 THEN
                RAISE EXCEPTION 'Fallback hq_hamming mismatch for q=%, k=%: diffs=%', q, k, diffs;
            END IF;
        END LOOP;
    END LOOP;
    RAISE NOTICE 'OK [PR-03 Oracle] 64 exact MIH comparisons (4 anchors x k=0..15) + 20 fallback comparisons: 0 discrepancies';
END $$;

-- Verify out-of-range max_k raises explicit error
DO $$
BEGIN
    PERFORM hq_mih_probes(0, 16);
    RAISE EXCEPTION 'Expected error for max_k = 16';
EXCEPTION WHEN invalid_parameter_value THEN
    NULL;
END $$;

DO $$
BEGIN
    PERFORM hq_mih_probes(0, -1);
    RAISE EXCEPTION 'Expected error for max_k = -1';
EXCEPTION WHEN invalid_parameter_value THEN
    NULL;
END $$;

DO $$
DECLARE k int;
BEGIN
    IF (SELECT array_agg(cardinality(hq_mih_probes_tight(1,g)) ORDER BY g)
        FROM generate_series(0,15) g) IS DISTINCT FROM
        ARRAY[1,2,3,4,20,36,52,68,188,308,428,548,1108,1668,2228,2788] THEN
        RAISE EXCEPTION 'Wrong tight counts';
    END IF;
    FOREACH k IN ARRAY ARRAY[-1,16] LOOP
        BEGIN
            PERFORM hq_mih_probes_tight(0,k);
            RAISE EXCEPTION 'Expected invalid radius %', k;
        EXCEPTION WHEN invalid_parameter_value THEN NULL;
        END;
    END LOOP;
END $$;

-- Compare actual row IDs (including duplicate hashes) in each plan mode.
PREPARE pr03_mih_q(bigint, int) AS
SELECT array_agg(id ORDER BY id) FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, $2)
  AND hq_hamming(hash, $1) <= $2;

PREPARE tight_mih_q(bigint, int) AS
SELECT array_agg(id ORDER BY id) FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight($1, $2)
  AND hq_hamming(hash, $1) <= $2;

PREPARE pr03_mih_fixed(bigint) AS
SELECT array_agg(id ORDER BY id) FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, 7)
  AND hq_hamming(hash, $1) <= 7;

DO $$
DECLARE
    q bigint;
    k int;
    mode text;
    want int[];
    got int[];
BEGIN
    FOREACH mode IN ARRAY ARRAY['force_generic_plan','force_custom_plan','auto'] LOOP
        PERFORM set_config('plan_cache_mode', mode, true);
        FOREACH q IN ARRAY ARRAY[0::bigint, -1, '-9223372036854775808'::bigint,
                                  9223372036854775807, 1234567890123456789, -41] LOOP
            FOR k IN 0..15 LOOP
                SELECT array_agg(id ORDER BY id) INTO want FROM pr03_oracle
                WHERE bit_count((hash # q)::bit(64)) <= k;
                EXECUTE format('EXECUTE pr03_mih_q(%L,%s)', q, k) INTO got;
                IF got IS DISTINCT FROM want THEN
                    RAISE EXCEPTION 'Prepared mismatch: mode=%, q=%, k=%', mode, q, k;
                END IF;
                EXECUTE format('EXECUTE tight_mih_q(%L,%s)', q, k) INTO got;
                IF got IS DISTINCT FROM want THEN
                    RAISE EXCEPTION 'Tight mismatch: mode=%, q=%, k=%', mode, q, k;
                END IF;
                IF k = 7 THEN
                    EXECUTE format('EXECUTE pr03_mih_fixed(%L)', q) INTO got;
                    IF got IS DISTINCT FROM want THEN
                        RAISE EXCEPTION 'Fixed radius mismatch: mode=%, q=%', mode, q;
                    END IF;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;
    RAISE NOTICE 'OK [Prepared] 306 legacy + 288 tight ordered ID sets vs bit_count';
END $$;
DEALLOCATE tight_mih_q;
DEALLOCATE pr03_mih_q;
DEALLOCATE pr03_mih_fixed;

-- A SQL function could be inlined or constant folded. Keep a real FuncExpr
-- with a parameter on the right and compare with native overlap selectivity.
CREATE FUNCTION pg_temp.pr03_fake_probes(a bigint, b int) RETURNS int[]
LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN RETURN ARRAY[1,2,3,4]; END $$;
SET plan_cache_mode = force_generic_plan;
PREPARE pr03_fake(bigint) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? pg_temp.pr03_fake_probes($1, 12);
PREPARE pr03_native(bigint) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) && pg_temp.pr03_fake_probes($1, 12);
PREPARE pr03_real(bigint) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, 12);

DO $$
DECLARE
    plan_json json;
    n numeric;
    native_rows int;
    fake_rows int;
    real_rows int;
    dup_rows int;
    mixed_rows int;
BEGIN
    SELECT count(*) INTO n FROM pr03_oracle;
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE pr03_fake(1)' INTO plan_json;
    fake_rows := plan_json->0->'Plan'->>'Plan Rows';
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE pr03_native(1)' INTO plan_json;
    native_rows := plan_json->0->'Plan'->>'Plan Rows';
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE pr03_real(1)' INTO plan_json;
    real_rows := plan_json->0->'Plan'->>'Plan Rows';
    EXECUTE 'EXPLAIN (FORMAT JSON) SELECT id FROM pr03_oracle
        WHERE hq_mih_tokens(hash) &? (array_fill(5, ARRAY[1000]) || ARRAY[NULL,-1,262144])'
        INTO plan_json;
    dup_rows := plan_json->0->'Plan'->>'Plan Rows';
    -- 4096 distinct tokens in one block, 2048 in the next.
    EXECUTE format('EXPLAIN (FORMAT JSON) SELECT id FROM pr03_oracle
        WHERE hq_mih_tokens(hash) &? %L::int[]',
        ARRAY(SELECT g FROM generate_series(0,4095) g) ||
        ARRAY(SELECT g FROM generate_series(65536,67583) g)) INTO plan_json;
    mixed_rows := plan_json->0->'Plan'->>'Plan Rows';
    IF fake_rows IS DISTINCT FROM native_rows OR fake_rows = real_rows
       OR dup_rows IS DISTINCT FROM 1
       OR real_rows IS DISTINCT FROM round(n * (1 - power(1-697/65536.0,4)))::int
       OR mixed_rows IS DISTINCT FROM round(n * (1 - (1-4096/65536.0)*(1-2048/65536.0)))::int THEN
        RAISE EXCEPTION 'Estimates: fake=%, native=%, real=%, duplicate=%, mixed=%',
            fake_rows, native_rows, real_rows, dup_rows, mixed_rows;
    END IF;
    IF EXISTS (
        WITH arrays(a) AS (VALUES ('{}'::int[]), (ARRAY[1,2,3,4]),
            ('[2:5]={2,2,2,2}'::int[]), (ARRAY[NULL,2]), (ARRAY[[1,3],[4,5]]),
            (ARRAY[-1,65536,262144]), (NULL::int[]))
        SELECT 1 FROM arrays x CROSS JOIN arrays y
        WHERE (x.a &? y.a) IS DISTINCT FROM (x.a && y.a)
    ) THEN RAISE EXCEPTION 'MIH overlap disagrees with native &&'; END IF;
    RAISE NOTICE 'OK [Selectivity] fake/native=%, real=%, duplicate=%, mixed=%',
        fake_rows, real_rows, dup_rows, mixed_rows;
END $$;
RESET plan_cache_mode;
DEALLOCATE pr03_fake;
DEALLOCATE pr03_native;
DEALLOCATE pr03_real;
DROP FUNCTION pg_temp.pr03_fake_probes(bigint, int);
\ir test_radius.sql
DROP TABLE pg_temp.pr03_oracle;
