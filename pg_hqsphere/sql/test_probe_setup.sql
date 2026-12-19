-- Run in an empty disposable database before replacing the shared library.
-- psql -v old_version=0.1.0 -v rows=10000 -f sql/test_probe_setup.sql
\set ON_ERROR_STOP on
CREATE EXTENSION pg_hqsphere VERSION :'old_version';
CREATE TABLE legacy (
    id int, k int,
    probes int[] GENERATED ALWAYS AS (hq_mih_probes(id::bigint, k)) STORED
);
INSERT INTO legacy(id,k) SELECT i,12 FROM generate_series(1,:rows) i;
CREATE INDEX legacy_cardinality ON legacy(cardinality(hq_mih_probes(id::bigint,k)));
CREATE MATERIALIZED VIEW legacy_arrays AS
    SELECT k, hq_mih_probes(-42,k) AS probes FROM generate_series(0,15) k;
ANALYZE legacy;
SELECT extversion, cardinality(hq_mih_probes(1,12)) FROM pg_extension WHERE extname='pg_hqsphere';
