-- pg_hqsphere end-to-end verification & 100,000-row PostgreSQL GIN MIH benchmark
\timing on
\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pg_hqsphere;
CREATE SCHEMA hqs_regression;
SET search_path = hqs_regression, public;

-- =============================================================================
-- 1. Binary Structural + Quaternion Fingerprinting (HQS1, 56 bytes)
-- =============================================================================
DO $$
DECLARE
    buf         bytea;
    buf_inv     bytea;
    buf_swap    bytea;
    fp_seq      bytea;
    fp_par      bytea;
    fp_inv      bytea;
    fp_swap     bytea;
    e           RECORD;
    d_par       real;
    d_inv_val   real;
    d_full_inv  real;
    d_full_swap real;
    theta_swap  real;
BEGIN
    -- Deterministic 32 KiB asymmetric structured buffer
    SELECT string_agg(set_byte(E'\\x00'::bytea, 0, ((g * 31 + 17) % 120)), '')
    INTO buf
    FROM generate_series(0, 16383) AS g;

    buf := buf || (
        SELECT string_agg(set_byte(E'\\x00'::bytea, 0, ((g * 13 + 70) % 120)), '')
        FROM generate_series(0, 16383) AS g
    );

    -- Bitwise inverted copy (byte XOR 0xFF)
    SELECT string_agg(set_byte(E'\\x00'::bytea, 0, 255 - get_byte(buf, g)), '')
    INTO buf_inv
    FROM generate_series(0, octet_length(buf) - 1) AS g;

    -- Swapped halves (right || left)
    buf_swap := substring(buf FROM 16385 FOR 16384) || substring(buf FROM 1 FOR 16384);

    fp_seq  := hq_fingerprint(buf, false);
    fp_par  := hq_fingerprint(buf, true);
    fp_inv  := hq_fingerprint(buf_inv, false);
    fp_swap := hq_fingerprint(buf_swap, false);

    IF octet_length(fp_seq) <> 56 THEN
        RAISE EXCEPTION 'Expected 56-byte fingerprint, got %', octet_length(fp_seq);
    END IF;

    d_par := hq_d_full(fp_seq, fp_par);
    IF d_par > 1e-5 THEN
        RAISE EXCEPTION 'Sequential vs parallel mismatch: d_full = %', d_par;
    END IF;

    d_inv_val  := hq_d_inv(fp_seq, fp_inv);
    d_full_inv := hq_d_full(fp_seq, fp_inv);
    IF d_inv_val > 1e-5 OR d_full_inv < 0.01 THEN
        RAISE EXCEPTION 'XOR invariance failed: d_inv=%, d_full=%', d_inv_val, d_full_inv;
    END IF;

    d_full_swap := hq_d_full(fp_seq, fp_swap);
    theta_swap  := hq_delta_theta(fp_seq, fp_swap);
    IF d_full_swap > 1e-5 OR theta_swap < 0.01 THEN
        RAISE EXCEPTION 'Block swap detection failed: d_full=%, delta_theta=%', d_full_swap, theta_swap;
    END IF;

    SELECT * INTO e FROM hq_energies(fp_seq);
    IF e.c0 <= 0 OR e.e0 <= 0 THEN
        RAISE EXCEPTION 'Invalid energies: %', e;
    END IF;

    RAISE NOTICE 'OK [1/4] Fingerprint: len=56, d_inv(XOR)=%, delta_theta(swap)=% deg, c0=%, E0=%, E1=%, E2=%',
        d_inv_val, round(theta_swap::numeric, 3), round(e.c0::numeric, 4),
        round(e.e0::numeric, 4), round(e.e1::numeric, 5), round(e.e2::numeric, 5);
END $$;

-- =============================================================================
-- 2. O(1)-RAM Dipole-Gated Entropy & Steganography X-Ray (hq_scan)
-- =============================================================================
DO $$
DECLARE
    noise   bytea;
    stego   bytea;
    cyr     bytea;
    r_noise RECORD;
    r_stego RECORD;
    r_cyr   RECORD;
BEGIN
    -- 128 KiB deterministic high-entropy noise via MD5 chaining (4096 * 32 bytes = 128 KiB)
    SELECT string_agg(decode(md5(g::text || '-a') || md5(g::text || '-b'), 'hex'), '')
    INTO noise
    FROM generate_series(1, 4096) AS g;

    SELECT * INTO r_noise FROM hq_scan(noise, 32);
    IF r_noise.noise_ratio < 0.99 OR r_noise.anomaly_count <> 0 THEN
        RAISE EXCEPTION 'Pure noise scan failed: %', r_noise;
    END IF;

    -- Inject 256 bytes of ASCII secret at byte 65536 inside 128 KiB noise
    stego := substring(noise FROM 1 FOR 65536)
          || convert_to(repeat('SECRET_STEGANOGRAPHY_PAYLOAD_KEY_0123456789_ABCDEFGHIJKLMNOPQRST', 4), 'UTF8')
          || substring(noise FROM 65793);

    SELECT * INTO r_stego FROM hq_scan(stego, 32);
    IF r_stego.anomaly_count < 1 OR abs(r_stego.first_anomaly_offset - 65536) > 512 THEN
        RAISE EXCEPTION 'Steganography scan failed: %', r_stego;
    END IF;

    -- UTF-8 Cyrillic text (dipole gate must prevent false entropy alarm)
    cyr := convert_to(
        repeat('Движок HQ-Sphere выполняет потоковый рентген энтропии в O(1) памяти без ложных срабатываний на кириллице UTF-8. ', 120),
        'UTF8'
    );
    SELECT * INTO r_cyr FROM hq_scan(cyr, 32);
    IF r_cyr.noise_ratio > 0.05 THEN
        RAISE EXCEPTION 'UTF-8 Cyrillic false noise: %', r_cyr;
    END IF;

    RAISE NOTICE 'OK [2/4] X-Ray Scan: noise=% pct (% anomalies), stego_offset=% (len=%), cyrillic_noise=% pct',
        round((r_noise.noise_ratio * 100)::numeric, 2), r_noise.anomaly_count,
        r_stego.first_anomaly_offset, r_stego.first_anomaly_len,
        round((r_cyr.noise_ratio * 100)::numeric, 2);
END $$;

-- =============================================================================
-- 2b. Multi-Format Media Steganalysis (hq_scan_media: JPEG EOI + BMP LSB)
-- =============================================================================
DO $$
DECLARE
    jpeg_clean bytea := E'\\xFFD8FFC0000B080020004001011100FFDA0008010100003F0012345678FFD9'::bytea;
    jpeg_trail bytea := jpeg_clean || convert_to(repeat('HIDDEN_TRAILING_SECRET_', 12), 'UTF8');
    bmp_hdr    bytea;
    bmp_clean  bytea;
    bmp_stego  bytea;
    rj         RECORD;
    rb_c       RECORD;
    rb_s       RECORD;
BEGIN
    SELECT * INTO rj FROM hq_scan_media(jpeg_trail);
    IF rj.format <> 'jpeg' OR rj.width <> 64 OR rj.height <> 32 OR rj.trailing_bytes <> 276 OR rj.lsb_applicable THEN
        RAISE EXCEPTION 'JPEG media scan failed: %', rj;
    END IF;

    -- Build a 128x128 24-bit BMP (file size = 54 + 128*128*3 = 49206 = 0x0000C036)
    bmp_hdr := E'\\x424D36C000000000000036000000280000008000000080000000010018000000000000C0000000000000000000000000000000000000'::bytea;

    SELECT bmp_hdr || string_agg(
        set_byte(set_byte(set_byte(E'\\x000000'::bytea,
            0, LEAST(245, GREATEST(10, round(125 + 50 * sin((g % 128) / 13.0) * cos((g / 128) / 15.0) + 14 * sin(((g % 128) + (g / 128)) / 7.0))::int))),
            1, LEAST(245, GREATEST(10, round(115 + 48 * cos((g % 128) / 17.0) * sin((g / 128) / 12.0) + 12 * cos(((g % 128) - (g / 128)) / 9.0))::int))),
            2, LEAST(245, GREATEST(10, round(130 + 45 * sin(((g % 128) * 1.1 + (g / 128) * 0.7) / 14.0) + 10 * sin((g / 128) / 6.0))::int))),
        ''
    ) INTO bmp_clean FROM generate_series(0, 16383) AS g;

    -- Embed ~40% random LSB bits into the BMP pixels
    SELECT bmp_hdr || string_agg(
        set_byte(E'\\x00'::bytea, 0,
            CASE WHEN (hashtext(g::text) & 255) < 102
                 THEN (get_byte(bmp_clean, 54 + g) & 254) | (hashtext((g + 99999)::text) & 1)
                 ELSE get_byte(bmp_clean, 54 + g)
            END),
        ''
    ) INTO bmp_stego FROM generate_series(0, 49151) AS g;

    SELECT * INTO rb_c FROM hq_scan_media(bmp_clean);
    SELECT * INTO rb_s FROM hq_scan_media(bmp_stego);
    IF rb_c.format <> 'bmp' OR rb_c.lsb_suspicious THEN
        RAISE EXCEPTION 'Clean BMP false positive: %', rb_c;
    END IF;
    IF NOT rb_s.lsb_suspicious OR rb_s.rs_payload_est < 0.15 THEN
        RAISE EXCEPTION 'Stego BMP missed: %', rb_s;
    END IF;

    RAISE NOTICE 'OK [2b/4] Media Stego: jpeg_trail=% B, bmp_clean_rs=%, bmp_stego_rs=% (suspicious=%)',
        rj.trailing_bytes, round(rb_c.rs_payload_est::numeric, 3),
        round(rb_s.rs_payload_est::numeric, 3), rb_s.lsb_suspicious;
END $$;

-- =============================================================================
-- 3. Text SimHash & Exact 64-bit Hamming Distance
-- =============================================================================
DO $$
DECLARE
    h1 bigint := hq_simhash('PostgreSQL exact Hamming index for perceptual hashes and deduplication');
    h2 bigint := hq_simhash('PostgreSQL exact Hamming index for perceptual hashes and deduplication!');
    h3 bigint := hq_simhash('Рецепт борща со сметаной и чесночными пампушками на выходные');
    d12 int := hq_hamming(h1, h2);
    d13 int := hq_hamming(h1, h3);
BEGIN
    IF hq_hamming(h1, h1) <> 0 OR d12 > 4 OR d13 < 16 THEN
        RAISE EXCEPTION 'SimHash check failed: d12=%, d13=%', d12, d13;
    END IF;
    RAISE NOTICE 'OK [3/4] SimHash: d(near-dup)=%, d(unrelated)=%', d12, d13;
END $$;

-- =============================================================================
-- 4. Exact 0% FN MIH + GIN Index on 100,000 Rows + EXPLAIN ANALYZE
-- =============================================================================
CREATE TABLE bench_hashes (
    id   int PRIMARY KEY,
    hash bigint NOT NULL
);

-- Insert 100,000 uniform 64-bit hashes (from MD5 first 8 bytes)
INSERT INTO bench_hashes (id, hash)
SELECT
    g,
    ('x' || substr(md5(g::text), 1, 16))::bit(64)::bigint
FROM generate_series(1, 100000) AS g;

-- Plant 16 worst-case neighbors of query_hash at exact distances k = 0..15
-- (bits flipped evenly across all 4 16-bit sub-blocks!)
DO $$
DECLARE
    q     bigint := 1234567890123456789;
    k     int;
    b     int;
    pos   int;
    neigh bigint;
BEGIN
    FOR k IN 0..15 LOOP
        neigh := q;
        FOR b IN 0..(k - 1) LOOP
            pos := (b % 4) * 16 + (b / 4) * 3;
            neigh := neigh # (1::bigint << pos);
        END LOOP;
        IF hq_hamming(q, neigh) <> k THEN
            RAISE EXCEPTION 'Planted neighbor mismatch at k=%: got %', k, hq_hamming(q, neigh);
        END IF;
        INSERT INTO bench_hashes (id, hash) VALUES (100001 + k, neigh);
    END LOOP;
END $$;

CREATE INDEX idx_bench_hashes_mih ON bench_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);
VACUUM ANALYZE bench_hashes;

SELECT
    pg_size_pretty(pg_relation_size('bench_hashes')) AS table_size,
    pg_size_pretty(pg_relation_size('idx_bench_hashes_mih')) AS gin_mih_index_size;

-- Proof of 0% False Negatives & 0% False Positives across k = 3, 7, 11, 15
DO $$
DECLARE
    q      bigint := 1234567890123456789;
    max_k  int;
    diff_n int;
    cnt_n  int;
BEGIN
    FOREACH max_k IN ARRAY ARRAY[3, 7, 11, 15] LOOP
        WITH seq_res AS (
            SELECT id FROM bench_hashes WHERE hq_hamming(hash, q) <= max_k
        ),
        gin_res AS (
            SELECT id FROM bench_hashes
            WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, max_k)
              AND hq_hamming(hash, q) <= max_k
        )
        SELECT
            (SELECT count(*) FROM seq_res),
            (SELECT count(*) FROM (
                (SELECT id FROM seq_res EXCEPT SELECT id FROM gin_res)
                UNION ALL
                (SELECT id FROM gin_res EXCEPT SELECT id FROM seq_res)
            ) diff)
        INTO cnt_n, diff_n;

        IF diff_n <> 0 OR cnt_n < (max_k + 1) THEN
            RAISE EXCEPTION '0%% FN check failed at k=%: cnt=%, diff=%', max_k, cnt_n, diff_n;
        END IF;
        RAISE NOTICE 'OK [4/4] 0%% FN verified at max_k=% (% exact matches, 0 discrepancies)', max_k, cnt_n;
    END LOOP;
END $$;

-- =============================================================================
-- 5. Live EXPLAIN (ANALYZE, BUFFERS) Benchmarks (100,016 rows, NO planner hints)
-- =============================================================================
\echo '--- BENCHMARK: Seq Scan (baseline, k = 3) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_hashes
WHERE hq_hamming(hash, 1234567890123456789) <= 3
ORDER BY dist;

\echo '--- BENCHMARK: GIN MIH &? (k = 3, 4 probes, auto-plan) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 3)
  AND hq_hamming(hash, 1234567890123456789) <= 3
ORDER BY dist;

\echo '--- BENCHMARK: GIN MIH &? (k = 7, 68 probes, auto-plan) ---'
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM bench_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;

\echo '--- BENCHMARK: GIN MIH &? (k = 11, 548 probes, prepared generic auto-plan) ---'
PREPARE mih_k11(bigint) AS
SELECT id, hq_hamming(hash, $1) AS dist
FROM bench_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, 11)
  AND hq_hamming(hash, $1) <= 11
ORDER BY dist;
SET plan_cache_mode = force_generic_plan;
EXPLAIN (ANALYZE, BUFFERS) EXECUTE mih_k11(1234567890123456789);
DEALLOCATE mih_k11;
RESET plan_cache_mode;

DROP TABLE hqs_regression.bench_hashes;
RESET search_path;
DROP SCHEMA hqs_regression;

-- Finalized stream summaries must preserve overlap, NULLs and the last partial word.
DO $$
DECLARE
    r record;
BEGIN
    SELECT * INTO r FROM hq_scan(decode(repeat(repeat('00', 256) || repeat('41', 256), 10000), 'hex'), 32);
    IF r.segment_count IS DISTINCT FROM 20000 OR r.noise_ratio IS DISTINCT FROM 0::float8
        OR r.anomaly_count IS DISTINCT FROM 0 OR r.first_anomaly_offset IS NOT NULL
        OR r.first_anomaly_len IS NOT NULL THEN
        RAISE EXCEPTION 'Unexpected summary of alternating blocks: %', r;
    END IF;
    SELECT * INTO r FROM hq_scan('abc'::bytea, 2147483647);
    IF r.segment_count IS DISTINCT FROM 1 OR r.anomaly_count IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'Unexpected partial word summary: %', r;
    END IF;
    SELECT * INTO r FROM hq_scan(''::bytea, 0);
    IF r.segment_count IS DISTINCT FROM 0 OR r.noise_ratio IS DISTINCT FROM 0::float8 THEN
        RAISE EXCEPTION 'Unexpected empty stream summary: %', r;
    END IF;
    RAISE NOTICE 'OK [Stream] 20000 alternating segments, partial word and empty input';
END $$;
