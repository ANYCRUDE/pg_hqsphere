-- pg_hqsphere 0.1.0
-- Exact 0% False-Negative Hamming/pHash/SimHash MIH Index +
-- 7+ GB/s 56-byte Binary Structural Fingerprinting + O(1)-RAM Stego X-Ray

\echo Use "CREATE EXTENSION pg_hqsphere" to load this file. \quit

-- ============================================================================
-- 1. 56-Byte Binary Structural + Quaternion Fingerprinting (HQS1)
-- ============================================================================

CREATE FUNCTION hq_fingerprint(data bytea, parallel boolean DEFAULT false)
RETURNS bytea
AS 'MODULE_PATHNAME', 'pg_hq_fingerprint'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_fingerprint(bytea, boolean) IS
    'Computes a fixed 56-byte HQS1 fingerprint (9 spherical harmonics + 4D unit quaternion). Set parallel=true for >=1 MiB payloads.';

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
    'Bitwise-inversion (XOR 0xFF) & block-order invariant L2 distance across band energies (E0, E1, E2).';

CREATE FUNCTION hq_delta_theta(a bytea, b bytea)
RETURNS real
AS 'MODULE_PATHNAME', 'pg_hq_delta_theta'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_delta_theta(bytea, bytea) IS
    'Quaternion angular divergence in degrees [0, 180] capturing block-order mutations while remaining invariant to zero-padding.';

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
-- 2. O(1)-RAM Dipole-Gated Streaming Entropy & Steganography X-Ray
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
    'Runs O(1)-RAM dipole-gated streaming X-Ray: separates multilingual UTF-8/UTF-16/dense ASCII from encryption/compression and detects hidden embedded payloads.';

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
    'Auto-detects PNG, WebP (VP8L/VP8), BMP, WAV (PCM), and JPEG; runs RS Steganalysis + Chi-Square PoV for spatial/PCM LSB steganography and checks trailing payloads after container EOF.';

-- ============================================================================
-- 3. 64-Bit SimHash & Exact 0% False-Negative Multi-Index Hashing (GIN MIH)
-- ============================================================================

CREATE FUNCTION hq_simhash(input text)
RETURNS bigint
AS 'MODULE_PATHNAME', 'pg_hq_simhash'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_simhash(text) IS
    'Computes a 64-bit Unicode-aware SimHash (FNV-1a) suitable for near-duplicate text indexing.';

CREATE FUNCTION hq_hamming(a bigint, b bigint)
RETURNS integer
AS 'MODULE_PATHNAME', 'pg_hq_hamming'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_hamming(bigint, bigint) IS
    'Exact 64-bit Hamming distance POPCNT(a # b) in [0, 64] for SimHash, pHash, dHash, or aHash keys.';

CREATE FUNCTION hq_mih_tokens(hash bigint)
RETURNS integer[]
AS 'MODULE_PATHNAME', 'pg_hq_mih_tokens'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_mih_tokens(bigint) IS
    'Splits a 64-bit hash into 4 tagged 16-bit MIH sub-block tokens for transactional PostgreSQL GIN indexing: CREATE INDEX ON t USING gin (hq_mih_tokens(hash)).';

CREATE FUNCTION hq_mih_probes(query bigint, max_k integer)
RETURNS integer[]
AS 'MODULE_PATHNAME', 'pg_hq_mih_probes'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_mih_probes(bigint, integer) IS
    'Generates Pigeonhole-guaranteed MIH probe tokens for max_k in 0..15 (0% False Negatives): WHERE hq_mih_tokens(hash) &? hq_mih_probes(q, k) AND hq_hamming(hash, q) <= k.';

-- ============================================================================
-- 4. Custom GIN Operator Class (`hq_mih_gin_ops`) & Exact Selectivity (`&?`)
-- ============================================================================
-- Standard `int4[] && int4[]` uses PostgreSQL's `arraycontsel` which assumes
-- 0.5% selectivity per RHS array element (overestimating 548-probe queries by
-- >100x). The `&?` operator + `hq_mih_gin_ops` provides exact mathematical
-- selectivity `1 - (1 - 1/65536)^M` so PostgreSQL picks Bitmap Index Scan
-- automatically across k = 0..11 with zero hints.

CREATE FUNCTION hq_mih_overlap(integer[], integer[])
RETURNS boolean
AS 'MODULE_PATHNAME', 'pg_hq_mih_overlap'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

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
    'Exact-selectivity MIH token overlap operator for `hq_mih_gin_ops` GIN indexes (0% FN Hamming search across k = 0..11).';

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
    'GIN operator class for 4x16-bit tagged HQ-Sphere MIH tokens with exact mathematical selectivity estimation.';
