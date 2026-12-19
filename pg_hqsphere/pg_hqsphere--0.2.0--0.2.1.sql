-- Additive upgrade. Keep immutable hq_mih_probes and its output order intact.
\echo Use "ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.1'" to load this file. \quit

CREATE FUNCTION hq_mih_probes_tight(query bigint, max_k integer)
RETURNS integer[]
AS 'MODULE_PATHNAME', 'pg_hq_mih_probes_tight'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

COMMENT ON FUNCTION hq_mih_probes_tight(bigint, integer) IS
    'Asymmetric candidate probes for radii 0 through 15. Recheck with hq_hamming for exact matches.';
