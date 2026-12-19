CREATE EXTENSION pg_hqsphere;
CREATE TABLE media_hashes (id bigserial PRIMARY KEY, hash bigint NOT NULL);
INSERT INTO media_hashes(hash)
SELECT ('x' || substr(md5('article-' || g::text), 1, 16))::bit(64)::bigint
FROM generate_series(1, 100000) AS g;
DO $$
DECLARE q bigint := 1234567890123456789; h bigint; k int; b int;
BEGIN
  FOR k IN 0..15 LOOP
    h := q;
    IF k > 0 THEN
      FOR b IN 0..k-1 LOOP
        h := h # (1::bigint << ((b % 4) * 16 + (b / 4)));
      END LOOP;
    END IF;
    INSERT INTO media_hashes(hash) VALUES(h);
  END LOOP;
END $$;
CREATE INDEX idx_radius_mih ON media_hashes
USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);
ANALYZE media_hashes;
