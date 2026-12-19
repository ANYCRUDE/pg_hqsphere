DO $$
DECLARE k int; q bigint := 1234567890123456789;
BEGIN
  FOR k IN 0..15 LOOP
    IF EXISTS (
      (SELECT id FROM media_hashes
       WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight(q, k)
         AND hq_hamming(hash, q) <= k
       EXCEPT
       SELECT id FROM media_hashes
       WHERE bit_count((hash # q)::bit(64)) <= k)
      UNION ALL
      (SELECT id FROM media_hashes
       WHERE bit_count((hash # q)::bit(64)) <= k
       EXCEPT
       SELECT id FROM media_hashes
       WHERE hq_mih_tokens(hash) &? hq_mih_probes_tight(q, k)
         AND hq_hamming(hash, q) <= k)
    ) THEN RAISE EXCEPTION 'Mismatch at k=%', k;
    END IF;
  END LOOP;
  RAISE NOTICE '16 MIH predicates match bit_count';
END $$;
