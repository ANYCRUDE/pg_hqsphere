-- Reuse the DML and boundary cases of the primary oracle.
CREATE TEMP VIEW media_hashes AS SELECT id, hash FROM pr03_oracle;
\ir prepare_radius.sql
DO $$
DECLARE
    mode text;
    q bigint;
    k int;
    got text[];
    want text[];
    rec record;
    g bigint;
    c bigint;
    dg bigint;
    dc bigint;
BEGIN
    FOREACH mode IN ARRAY ARRAY['auto','force_custom_plan','force_generic_plan'] LOOP
        PERFORM set_config('plan_cache_mode',mode,true);
        SELECT generic_plans,custom_plans INTO STRICT g,c FROM pg_prepared_statements WHERE name='hq_radius';
        FOREACH q IN ARRAY ARRAY[0::bigint,1234567890123456789] LOOP
            FOR k IN 0..64 LOOP
                SELECT array_agg(format('%s/%s',id,bit_count((hash # q)::bit(64))) ORDER BY bit_count((hash # q)::bit(64)),id) INTO want
                FROM pr03_oracle WHERE bit_count((hash # q)::bit(64)) <= k;
                got := NULL;
                FOR rec IN EXECUTE format('EXECUTE hq_radius(%L,%s)',q,k) LOOP
                    got := array_append(got, format('%s/%s',rec.id,rec.dist));
                END LOOP;
                IF got IS DISTINCT FROM want THEN
                    RAISE EXCEPTION 'Routed mismatch: %, q=%, k=%', mode,q,k;
                END IF;
            END LOOP;
        END LOOP;
        SELECT generic_plans-g,custom_plans-c INTO STRICT dg,dc
        FROM pg_prepared_statements WHERE name='hq_radius';
        IF dg+dc <> 130 OR (mode='force_generic_plan' AND dg <> 130)
           OR (mode='force_custom_plan' AND dc <> 130) THEN
            RAISE EXCEPTION 'Unexpected plan counters for %: %, %',mode,dg,dc;
        END IF;
        RAISE NOTICE 'OK [Routed] % generic=%, custom=%',mode,dg,dc;
    END LOOP;
END $$;
DEALLOCATE hq_radius;
DROP VIEW pg_temp.media_hashes;

-- A fixed k with a parameterized key uses the same estimate as a folded array.
SET plan_cache_mode = force_generic_plan;
PREPARE tight_fixed(bigint) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight($1,12);
PREPARE tight_param(bigint,int) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight($1,$2);
PREPARE native_param(bigint,int) AS SELECT id FROM pr03_oracle
WHERE hq_mih_tokens(hash) && hq_mih_probes_tight($1,$2);
DO $$
DECLARE p json; r int; n int; startup numeric;
BEGIN
    SELECT count(*) INTO n FROM pr03_oracle;
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE tight_fixed(0)' INTO p;
    r := p->0->'Plan'->>'Plan Rows';
    IF r IS DISTINCT FROM round(n*(1-(1-697/65536.0)*power(1-137/65536.0,3)))::int THEN
        RAISE EXCEPTION 'Bad tight estimate %',r;
    END IF;
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE tight_param(0,12)' INTO p;
    r := p->0->'Plan'->>'Plan Rows';
    EXECUTE 'EXPLAIN (FORMAT JSON) EXECUTE native_param(0,12)' INTO p;
    IF r IS DISTINCT FROM (p->0->'Plan'->>'Plan Rows')::int THEN
        RAISE EXCEPTION 'Runtime k must use native estimate';
    END IF;
    EXECUTE 'EXPLAIN (FORMAT JSON) SELECT hq_mih_probes_tight(hash,3) FROM pr03_oracle' INTO p;
    startup := p->0->'Plan'->>'Startup Cost';
    EXECUTE 'EXPLAIN (FORMAT JSON) SELECT hq_mih_probes_tight(hash,id%16) FROM pr03_oracle' INTO p;
    IF startup IS DISTINCT FROM (p->0->'Plan'->>'Startup Cost')::numeric THEN
        RAISE EXCEPTION 'Unexpected startup cost for column radius';
    END IF;
END $$;
RESET plan_cache_mode;
DEALLOCATE tight_fixed;
DEALLOCATE tight_param;
DEALLOCATE native_param;
