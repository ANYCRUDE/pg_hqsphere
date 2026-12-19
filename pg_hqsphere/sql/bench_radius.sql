\set ON_ERROR_STOP on
-- Disposable database only. The ordinary table allows parallel scans.
-- psql -X -v ON_ERROR_STOP=1 -f pg_hqsphere/sql/bench_radius.sql
-- With -v check_workers=1, reject worker startup on either small radius.
BEGIN;
SET LOCAL statement_timeout='90s';
CREATE EXTENSION IF NOT EXISTS pg_hqsphere;
SET LOCAL plan_cache_mode=force_generic_plan;
CREATE TABLE media_hashes (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

INSERT INTO media_hashes (hash)
SELECT (('x' || substr(md5('u1m-' || g::text), 1, 16))::bit(64))::bigint
FROM generate_series(1, 2000000) AS g;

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
        INSERT INTO media_hashes (hash) VALUES (h);
    END LOOP;
END $$;

CREATE INDEX idx_radius_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

ANALYZE media_hashes;

\ir prepare_radius.sql
PREPARE previous_radius(bigint,integer) AS
SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE $2 BETWEEN 0 AND 3
  AND hq_mih_tokens(hash) &? hq_mih_probes_tight($1, 3)
  AND hq_hamming(hash, $1) <= $2
UNION ALL
SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE $2 BETWEEN 4 AND 7
  AND hq_mih_tokens(hash) &? hq_mih_probes_tight($1, 7)
  AND hq_hamming(hash, $1) <= $2
UNION ALL
SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE $2 BETWEEN 8 AND 64 AND hq_hamming(hash, $1) <= $2
ORDER BY dist, id;

-- Measure workers actually started, not workers planned on an inactive branch.
\if :{?check_workers}
SELECT set_config('hqs.check_workers', :'check_workers', true);
\endif
DO $$
DECLARE
    plan jsonb;
    k int;
    trial int;
    stmt text;
    launched int;
    expected bigint;
    scans int;
    gin_scans int;
    want text[];
    got text[];
    rec record;
    branch record;
    running boolean;
    bands int;
BEGIN
    -- Columns: statement, k, trial (0 = warm-up), workers launched,
    -- active sequential scans, active GIN scans, rows, execution time in ms.
    FOREACH k IN ARRAY ARRAY[3,7,12] LOOP
        SELECT count(*), array_agg(format('%s/%s',id,bit_count((hash # 1234567890123456789::bigint)::bit(64)))
            ORDER BY bit_count((hash # 1234567890123456789::bigint)::bit(64)),id)
        INTO expected,want FROM media_hashes
        WHERE bit_count((hash # 1234567890123456789::bigint)::bit(64)) <= k;
        -- Check actual return order outside the measured EXPLAIN.
        FOREACH stmt IN ARRAY ARRAY['previous_radius','hq_radius'] LOOP
            got := NULL;
            FOR rec IN EXECUTE format('EXECUTE %I(1234567890123456789,%s)',stmt,k) LOOP
                got := array_append(got,format('%s/%s',rec.id,rec.dist));
            END LOOP;
            IF got IS DISTINCT FROM want THEN
                RAISE EXCEPTION 'Ordered result mismatch %, k=%',stmt,k;
            END IF;
        END LOOP;
        FOR trial IN 0..5 LOOP
            FOREACH stmt IN ARRAY (CASE WHEN trial % 2 = 0
                THEN ARRAY['previous_radius','hq_radius'] ELSE ARRAY['hq_radius','previous_radius'] END)
            LOOP
                EXECUTE format('EXPLAIN (ANALYZE, BUFFERS, SETTINGS, FORMAT JSON) EXECUTE %I(1234567890123456789,%s)',stmt,k) INTO plan;
                IF (plan->0->'Plan'->>'Actual Rows')::numeric IS DISTINCT FROM expected THEN
                    RAISE EXCEPTION 'Count mismatch for %, k=%',stmt,k;
                END IF;
                WITH RECURSIVE nodes(n) AS (
                    SELECT plan->0->'Plan'
                    UNION ALL SELECT child FROM nodes CROSS JOIN LATERAL jsonb_array_elements(n->'Plans') child
                )
                SELECT coalesce(sum((n->>'Workers Launched')::numeric),0),
                    count(*) FILTER (WHERE n->>'Node Type' = 'Seq Scan' AND (n->>'Actual Loops')::numeric > 0),
                    count(*) FILTER (WHERE n->>'Index Name' = 'idx_radius_mih' AND (n->>'Actual Loops')::numeric > 0)
                INTO launched,scans,gin_scans FROM nodes;
                RAISE NOTICE 'route % % % % % % % %',stmt,k,trial,launched,scans,gin_scans,expected,plan->0->>'Execution Time';
                IF stmt='hq_radius' THEN
                    -- A zero limit may itself run, but its child must stay idle.
                    bands := 0;
                    FOR branch IN
                        WITH RECURSIVE tree(node,path) AS (
                            SELECT plan->0->'Plan', ARRAY[]::int[]
                            UNION ALL
                            SELECT child, path || ord::int FROM tree
                            CROSS JOIN LATERAL jsonb_array_elements(node->'Plans')
                                WITH ORDINALITY AS children(child,ord)
                        )
                        SELECT node FROM tree WHERE node->>'Node Type'='Limit' ORDER BY path
                    LOOP
                        bands := bands + 1;
                        running := (branch.node->'Plans'->0->>'Actual Loops')::numeric > 0;
                        -- Verify the guarded UNION arm independently of its result count.
                        IF running IS DISTINCT FROM (CASE bands
                            WHEN 1 THEN k BETWEEN 0 AND 3
                            WHEN 2 THEN k BETWEEN 4 AND 7
                            WHEN 3 THEN k BETWEEN 8 AND 64 END) THEN
                            RAISE EXCEPTION 'Wrong active radius band % for k=%',bands,k;
                        END IF;
                        IF running AND k <= 7 AND NOT EXISTS (
                            SELECT FROM jsonb_path_query(branch.node, '$.**."Index Cond"') AS t(cond)
                            WHERE strpos(cond::text, format('hq_mih_probes_tight($1, %s)',
                                CASE WHEN k <= 3 THEN 3 ELSE 7 END)) > 0
                        ) AND gin_scans > 0 THEN
                            RAISE EXCEPTION 'Wrong GIN probe for k=%',k;
                        END IF;
                        IF NOT running AND jsonb_path_exists(branch.node,'$.** ? (@."Workers Launched" > 0 || (@."Relation Name" == "media_hashes" && @."Actual Loops" > 0))') THEN
                            RAISE EXCEPTION 'Inactive branch started work for k=%',k;
                        END IF;
                    END LOOP;
                    IF bands <> 3 THEN
                        RAISE EXCEPTION 'Expected three guarded branches, got %',bands;
                    END IF;
                    IF k >= 8 AND (scans <> 1 OR gin_scans <> 0) THEN
                        RAISE EXCEPTION 'Unexpected wide plan for k=%: %',k,plan;
                    END IF;
                END IF;
                IF current_setting('hqs.check_workers',true) = '1' AND stmt='hq_radius'
                   AND k <= 7 AND (launched <> 0 OR scans <> 0 OR gin_scans <> 1) THEN
                    RAISE EXCEPTION 'Unexpected small-radius plan for k=%: %',k,plan;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;
END $$;
DEALLOCATE hq_radius;
DEALLOCATE previous_radius;
ROLLBACK;
