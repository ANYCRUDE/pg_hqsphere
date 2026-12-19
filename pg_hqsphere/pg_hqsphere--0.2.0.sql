-- pg_hqsphere 0.2.0
-- Exact 0% False-Negative Hamming/pHash/SimHash MIH Index +
-- 56-byte structural fingerprints and heuristic stream analysis

\echo Use "CREATE EXTENSION pg_hqsphere" to load this file. \quit

-- ============================================================================
-- 1. 56-Byte Binary Structural + Quaternion Fingerprinting (HQS1)
-- ============================================================================

CREATE FUNCTION hq_fingerprint(data bytea, parallel boolean DEFAULT false)
RETURNS bytea
AS 'MODULE_PATHNAME', 'pg_hq_fingerprint'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_fingerprint(bytea, boolean) IS
    'Computes a 56-byte structural HQS1 fingerprint. Parallel processing can change rounding. Equality does not prove byte identity.';

CREATE FUNCTION hq_d_full(a bytea, b bytea)
RETURNS real
AS 'MODULE_PATHNAME', 'pg_hq_d_full'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_d_full(bytea, bytea) IS
    'Full L2 distance across all 9 spherical harmonic coefficients between two 56-byte HQS1 fingerprints.';

CREATE FUNCTION hq_d_inv(a bytea, b bytea)
RETURNS real
AS 'MODULE_PATHNAME', 'pg_hq_d_inv'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_d_inv(bytea, bytea) IS
    'Band-energy distance. Complementing all bits of every complete word preserves energies within rounding. A partial word padded after inversion may change them.';

CREATE FUNCTION hq_delta_theta(a bytea, b bytea)
RETURNS real
AS 'MODULE_PATHNAME', 'pg_hq_delta_theta'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_delta_theta(bytea, bytea) IS
    'Rotation angle in degrees [0, 180]. Whole zero words may flip the quaternion sign without changing the angle. Some reorderings also give the same angle.';

CREATE FUNCTION hq_energies(
    fp bytea,
    OUT c0 real,
    OUT e0 real,
    OUT e1 real,
    OUT e2 real
)
RETURNS record
AS 'MODULE_PATHNAME', 'pg_hq_energies'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_energies(bytea) IS
    'Extracts monopole c0 and harmonic band energies (E0, E1, E2) from a 56-byte HQS1 fingerprint.';

-- ============================================================================
-- 2. Dipole-Gated Streaming Entropy & Steganography X-Ray
-- ============================================================================

CREATE FUNCTION hq_scan(
    data bytea,
    window_words integer DEFAULT 32,
    OUT noise_ratio double precision,
    OUT segment_count integer,
    OUT anomaly_count integer,
    OUT first_anomaly_offset bigint,
    OUT first_anomaly_len bigint
)
RETURNS record
AS 'MODULE_PATHNAME', 'pg_hq_scan'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_scan(bytea, integer) IS
    'Heuristic summary. Noise share weights segment lengths including overlap. Scanner memory is bounded for a fixed window, excluding the input bytea.';

CREATE FUNCTION hq_scan_media(
    data bytea,
    OUT format text,
    OUT width integer,
    OUT height integer,
    OUT trailing_bytes bigint,
    OUT lsb_applicable boolean,
    OUT is_flat_synthetic boolean,
    OUT chi2_seq_prob double precision,
    OUT rs_payload_est double precision,
    OUT lsb_suspicious boolean
)
RETURNS record
AS 'MODULE_PATHNAME', 'pg_hq_scan_media'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_scan_media(bytea) IS
    'Checks trailers for PNG, WebP, BMP, PCM WAV and JPEG. Spatial or PCM LSB tests are heuristic and exclude JPEG and lossy WebP.';

-- ============================================================================
-- 3. 64-Bit SimHash & Exact 0% False-Negative Multi-Index Hashing (GIN MIH)
-- ============================================================================

CREATE FUNCTION hq_simhash(input text)
RETURNS bigint
AS 'MODULE_PATHNAME', 'pg_hq_simhash_v2'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_simhash(text) IS
    'Computes a 64-bit Unicode-aware SimHash (FNV-1a). Converts non-UTF8 server encodings (e.g. LATIN1) to UTF-8 and rejects non-ASCII bytes in SQL_ASCII databases.';

CREATE FUNCTION hq_hamming(a bigint, b bigint)
RETURNS integer
AS 'MODULE_PATHNAME', 'pg_hq_hamming'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE COST 1;

COMMENT ON FUNCTION hq_hamming(bigint, bigint) IS
    'Exact 64-bit Hamming distance POPCNT(a # b) in [0, 64] for SimHash, pHash, dHash, or aHash keys.';

CREATE FUNCTION hq_mih_tokens(hash bigint)
RETURNS integer[]
AS 'MODULE_PATHNAME', 'pg_hq_mih_tokens'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE COST 5;

COMMENT ON FUNCTION hq_mih_tokens(bigint) IS
    'Splits a 64-bit hash into 4 tagged 16-bit MIH sub-block tokens for transactional PostgreSQL GIN indexing: CREATE INDEX ON t USING gin (hq_mih_tokens(hash) hq_mih_gin_ops).';

CREATE FUNCTION hq_mih_probes(query bigint, max_k integer)
RETURNS integer[]
AS 'MODULE_PATHNAME', 'pg_hq_mih_probes'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_mih_probes(bigint, integer) IS
    'Candidate tokens for a Hamming radius of 0 to 15. Filter with hq_hamming for exact matches on 64-bit keys.';

-- ============================================================================
-- 4. Custom GIN Operator Class (`hq_mih_gin_ops`) & Uniform-Model Selectivity (`&?`)
-- ============================================================================
-- Uniform independent 4-block selectivity estimate:
--   P(match) = 1 - PRODUCT_{t=0..3} (1 - m_t / 65536)
-- Realistic COST on hq_mih_overlap (20) and hq_mih_tokens (5) vs hq_hamming (1)
-- encourages cheap filtering when PostgreSQL chooses a sequential scan.
-- Plans vary with table size, data distribution and server settings.

CREATE FUNCTION hq_mih_overlap(integer[], integer[])
RETURNS boolean
AS 'MODULE_PATHNAME', 'pg_hq_mih_overlap'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE COST 20;

CREATE FUNCTION hq_mih_selectivity(internal, oid, internal, integer)
RETURNS double precision
AS 'MODULE_PATHNAME', 'pg_hq_mih_selectivity'
LANGUAGE C STABLE STRICT PARALLEL SAFE;

CREATE OPERATOR &? (
    LEFTARG    = integer[],
    RIGHTARG   = integer[],
    FUNCTION   = hq_mih_overlap,
    COMMUTATOR = &?,
    RESTRICT   = hq_mih_selectivity,
    JOIN       = arraycontjoinsel
);

COMMENT ON OPERATOR &? (integer[], integer[]) IS
    'Tests token overlap. The planner estimates selectivity under a uniform model for MIH keys. Check the actual Hamming distance separately.';

CREATE OPERATOR CLASS hq_mih_gin_ops
    FOR TYPE integer[] USING gin AS
        OPERATOR 1 &? (integer[], integer[]),
        FUNCTION 1 btint4cmp(integer, integer),
        FUNCTION 2 ginarrayextract(anyarray, internal),
        FUNCTION 3 ginqueryarrayextract(anyarray, internal, smallint, internal, internal, internal, internal),
        FUNCTION 4 ginarrayconsistent(internal, smallint, anyarray, integer, internal, internal, internal, internal),
        FUNCTION 6 ginarraytriconsistent(internal, smallint, anyarray, integer, internal, internal, internal),
        STORAGE integer;

COMMENT ON OPERATOR CLASS hq_mih_gin_ops USING gin IS
    'GIN operator class for 4x16-bit tagged HQ-Sphere MIH tokens with 4-block uniform selectivity estimation.';
