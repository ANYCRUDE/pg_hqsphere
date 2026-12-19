-- Upgrade script from pg_hqsphere 0.1.0 to 0.2.0
-- NOTE: If you created expression indexes using hq_simhash(text) in a non-UTF8
-- database (such as LATIN1), run REINDEX INDEX on those indexes after upgrading.

\echo Use "ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.0'" to load this file. \quit

ALTER FUNCTION hq_hamming(bigint, bigint) COST 1;
ALTER FUNCTION hq_mih_tokens(bigint) COST 5;
ALTER FUNCTION hq_mih_overlap(integer[], integer[]) COST 20;

CREATE OR REPLACE FUNCTION hq_simhash(input text)
RETURNS bigint
AS 'MODULE_PATHNAME', 'pg_hq_simhash_v2'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_d_inv(bytea, bytea) IS
    'Band-energy distance. Complementing all bits of every complete word preserves energies within rounding. A partial word padded after inversion may change them.';

COMMENT ON FUNCTION hq_delta_theta(bytea, bytea) IS
    'Rotation angle in degrees [0, 180]. Whole zero words may flip the quaternion sign without changing the angle. Some reorderings also give the same angle.';

COMMENT ON FUNCTION hq_scan(bytea, integer) IS
    'Heuristic summary. Noise share weights segment lengths including overlap. Scanner memory is bounded for a fixed window, excluding the input bytea.';

COMMENT ON FUNCTION hq_simhash(text) IS
    'Computes a 64-bit Unicode-aware SimHash (FNV-1a). Converts non-UTF8 server encodings (e.g. LATIN1) to UTF-8 and rejects non-ASCII bytes in SQL_ASCII databases.';

COMMENT ON FUNCTION hq_mih_tokens(bigint) IS
    'Splits a 64-bit hash into 4 tagged 16-bit MIH sub-block tokens for transactional PostgreSQL GIN indexing: CREATE INDEX ON t USING gin (hq_mih_tokens(hash) hq_mih_gin_ops).';

COMMENT ON OPERATOR &? (integer[], integer[]) IS
    'Tests token overlap. The planner estimates selectivity under a uniform model for MIH keys. Check the actual Hamming distance separately.';

COMMENT ON OPERATOR CLASS hq_mih_gin_ops USING gin IS
    'GIN operator class for 4x16-bit tagged HQ-Sphere MIH tokens with 4-block uniform selectivity estimation.';

COMMENT ON FUNCTION hq_fingerprint(bytea, boolean) IS
    'Computes a 56-byte structural HQS1 fingerprint. Parallel processing can change rounding. Equality does not prove byte identity.';

COMMENT ON FUNCTION hq_scan_media(bytea) IS
    'Checks trailers for PNG, WebP, BMP, PCM WAV and JPEG. Spatial or PCM LSB tests are heuristic and exclude JPEG and lossy WebP.';

COMMENT ON FUNCTION hq_mih_probes(bigint, integer) IS
    'Candidate tokens for a Hamming radius of 0 to 15. Filter with hq_hamming for exact matches on 64-bit keys.';
