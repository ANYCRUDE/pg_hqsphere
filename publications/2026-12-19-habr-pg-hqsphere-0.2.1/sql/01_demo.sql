WITH keys(id, hash) AS (
  VALUES (1, 0::bigint), (2, 1), (3, 3), (4, 255)
)
SELECT id, bit_count((hash # 0::bigint)::bit(64)) AS dist
FROM keys
WHERE bit_count((hash # 0::bigint)::bit(64)) <= 1
ORDER BY dist, id;
