-- Example for media_hashes(id, hash bigint). Validate k in 0..64 at the caller.
-- Keep the radius bands disjoint. Tune them on your own key distribution.
PREPARE hq_radius(bigint, integer) AS
(SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight($1, 3)
  AND hq_hamming(hash, $1) <= $2
LIMIT CASE WHEN $2 BETWEEN 0 AND 3 THEN NULL ELSE 0 END)
UNION ALL
(SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight($1, 7)
  AND hq_hamming(hash, $1) <= $2
LIMIT CASE WHEN $2 BETWEEN 4 AND 7 THEN NULL ELSE 0 END)
UNION ALL
-- Guard the ordered wide scan *above* its Gather Merge. LIMIT 0 never
-- requests a row from the child. NULL removes the limit for the wide band.
-- The final ORDER BY is still required for the union as a whole.
(SELECT id, hq_hamming(hash, $1) AS dist FROM media_hashes
WHERE hq_hamming(hash, $1) <= $2
ORDER BY dist, id
LIMIT CASE WHEN $2 BETWEEN 8 AND 64 THEN NULL ELSE 0 END)
ORDER BY dist, id;
