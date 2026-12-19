CREATE EXTENSION pg_hqsphere;
CREATE TABLE media_hashes (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

INSERT INTO media_hashes (hash)
SELECT (('x' || substr(md5('u1m-' || g::text), 1, 16))::bit(64))::bigint
FROM generate_series(1, 2000000) AS g;

-- Insert 16 deterministic worst-case neighbors at exact distances k = 0..15
-- (bit flips spread evenly across all 4x16-bit sub-blocks)
DO $$
DECLARE
    q bigint := 1234567890123456789;
    k int;
    bit_pos int;
    h bigint;
BEGIN
    FOR k IN 0..15 LOOP
        h := q;
        FOR b IN 0..(k - 1) LOOP
            bit_pos := (b % 4) * 16 + (b / 4);
            h := h # (1::bigint << bit_pos);
        END LOOP;
        INSERT INTO media_hashes (hash) VALUES (h);
    END LOOP;
END $$;

CREATE INDEX idx_radius_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

ANALYZE media_hashes;

SELECT count(*) FROM media_hashes;
