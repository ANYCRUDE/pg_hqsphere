CREATE EXTENSION pg_hqsphere;
CREATE TABLE media_hashes(id bigserial PRIMARY KEY, hash bigint);
INSERT INTO media_hashes(hash) SELECT unnest(ARRAY[NULL::bigint,0,0,-1,9223372036854775807,'-9223372036854775808',1234567890123456789,1234567890123456789]);
INSERT INTO media_hashes(hash) SELECT 1234567890123456789::bigint # ((-1::bigint) << i) FROM generate_series(0,63) i;
INSERT INTO media_hashes(hash) SELECT CASE WHEN i<=70000 THEN 1234567890123456789 ELSE ('x'||substr(md5(i::text),1,16))::bit(64)::bigint END FROM generate_series(1,100000) i;
CREATE INDEX idx_radius_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

ANALYZE media_hashes;
