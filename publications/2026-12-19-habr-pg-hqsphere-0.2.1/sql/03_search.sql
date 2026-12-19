SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &?
      hq_mih_probes_tight(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist, id;
