-- Same database after the library switch. Do not refresh or rebuild anything.
\set ON_ERROR_STOP on
CREATE FUNCTION pg_temp.verify_legacy(expected bigint) RETURNS void LANGUAGE plpgsql SET enable_seqscan FROM CURRENT SET enable_indexscan FROM CURRENT SET enable_indexonlyscan FROM CURRENT SET enable_bitmapscan FROM CURRENT AS $$
DECLARE
    plan jsonb;
    idx_ids int[];
    seq_ids int[];
    stmt text := 'SELECT id FROM legacy WHERE cardinality(hq_mih_probes(id::bigint,k))=2788';
BEGIN
    IF (SELECT count(*) FROM legacy_arrays) <> 16 OR (SELECT count(*) FROM legacy) <> expected
       OR EXISTS (SELECT FROM legacy WHERE probes IS DISTINCT FROM hq_mih_probes(id::bigint,k))
       OR EXISTS (SELECT FROM legacy_arrays WHERE probes IS DISTINCT FROM hq_mih_probes(-42,k)) THEN
        RAISE EXCEPTION 'Stored legacy arrays changed';
    END IF;
    SET LOCAL enable_seqscan = off;
    EXECUTE 'EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ' || stmt INTO plan;
    IF NOT jsonb_path_exists(plan, '$.** ? (@."Index Name" == "legacy_cardinality" && @."Actual Loops" > 0)') THEN
        RAISE EXCEPTION 'Legacy index inactive: %', plan;
    END IF;
    EXECUTE 'SELECT array_agg(id ORDER BY id) FROM (' || stmt || ') t' INTO idx_ids;
    SET LOCAL enable_seqscan = on;
    SET LOCAL enable_indexscan = off;
    SET LOCAL enable_indexonlyscan = off;
    SET LOCAL enable_bitmapscan = off;
    EXECUTE 'EXPLAIN (ANALYZE, FORMAT JSON) ' || stmt INTO plan;
    IF NOT jsonb_path_exists(plan, '$.** ? (@."Node Type" == "Seq Scan" && @."Actual Loops" > 0)') THEN
        RAISE EXCEPTION 'Sequential control inactive';
    END IF;
    EXECUTE 'SELECT array_agg(id ORDER BY id) FROM (' || stmt || ') t' INTO seq_ids;
    IF cardinality(idx_ids) IS DISTINCT FROM expected OR idx_ids IS DISTINCT FROM seq_ids THEN
        RAISE EXCEPTION 'Legacy expression index returned different ids';
    END IF;
    RAISE NOTICE 'Legacy index and stored values agree on % rows, all 16 arrays unchanged', expected;
END $$;
SELECT pg_temp.verify_legacy(:rows);
ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.1';
SELECT pg_temp.verify_legacy(:rows);
DO $$ BEGIN
    IF cardinality(hq_mih_probes_tight(1,12)) IS DISTINCT FROM 1108 THEN
        RAISE EXCEPTION 'Missing tight generator';
    END IF;
END $$;
SELECT extversion FROM pg_extension WHERE extname='pg_hqsphere';
