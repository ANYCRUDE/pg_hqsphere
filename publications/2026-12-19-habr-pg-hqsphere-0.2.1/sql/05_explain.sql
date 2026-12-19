SET plan_cache_mode = force_generic_plan;
SET jit = off;
SET work_mem = '4MB';
PREPARE direct(bigint, integer) AS
SELECT id, hq_hamming(hash, $1) AS dist
FROM media_hashes
WHERE hq_hamming(hash, $1) <= $2
ORDER BY dist, id;
EXPLAIN (ANALYZE, BUFFERS, SETTINGS, FORMAT JSON)
EXECUTE hq_radius(1234567890123456789, 7);
EXPLAIN (ANALYZE, BUFFERS, SETTINGS, FORMAT JSON)
EXECUTE direct(1234567890123456789, 7);
