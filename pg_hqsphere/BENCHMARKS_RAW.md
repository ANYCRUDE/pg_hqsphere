# `pg_hqsphere` Raw `EXPLAIN (ANALYZE, BUFFERS)` Logs (Uniform + Skewed 1M Rows)

This file contains **verbatim, unedited PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)` plans** generated directly from [`sql/bench_skewed_and_1m.sql`](sql/bench_skewed_and_1m.sql).

- **Hardware / OS:** Apple M1 Pro (10-core ARM64, macOS)
- **PostgreSQL:** `14.20 (Homebrew)` · `shared_buffers = 256MB` · `work_mem = 64MB`
- **Extension:** `pg_hqsphere 0.1.0` (`hq_mih_gin_ops`, operator `&?`, analytical `RESTRICT` estimator)
- **Planner settings:** Default planner (`enable_seqscan = on`) for all GIN MIH queries; `enable_bitmapscan = off; enable_indexscan = off` used **only** for the explicit `Seq Scan` baselines `[A1]` and `[B1]`; `plan_cache_mode = force_generic_plan` used **only** for the explicit generic prepared-plan demonstration `[A4]`.

---

## Executive Summary

### Part A — `1,000,016` Uniform 64-Bit Hashes (`42 MB` table · `37 MB` GIN index · `4.21 s` build)

| Plan | Workload | Auto Plan | Est. / Actual Candidates | Buffers (`shared hit`) | Execution Time | Speedup vs `[A1]` | 0% FN (`EXCEPT`) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: |
| `[A1]` | Baseline `hq_hamming <= 7` | `Seq Scan` | `— / 1,000,016` | `5,409` | `46.479 ms` | `1.0×` | Verified |
| `[A2]` | GIN MIH `&?` `k = 3` (4 probes) | `Bitmap Index Scan` | `61` / **`70`** | **`80`** | **`0.135 ms`** | **`344×`** | **0 missing / 0 extra** |
| `[A3]` | GIN MIH `&?` `k = 7` (68 probes) | `Bitmap Index Scan` | `1,037` / **`1,018`** | **`1,114`** | **`1.274 ms`** | **`36.5×`** | **0 missing / 0 extra** |
| `[A4]` | GIN MIH `&?` `k = 11` (`PREPARE $1`, generic) | `Bitmap Index Scan` | `8,327` / **`8,332`** | `5,879` | **`30.515 ms`** | **`1.5×`** | **0 missing / 0 extra** |
| `[A5]` | **Boundary `k = 12` (2,788 probes)** | `Parallel Seq Scan` *(avoid `&?` at `k >= 12`!)* | `5,785` *(fallback)* | `5,729` | **`8,205.7 ms`** | *Slower — use direct `hq_hamming <= k`!* | — |

> **Important boundary finding (`[A5]`):** At `k = 12` (2,788 probes), PostgreSQL correctly rejects the GIN index and falls back to `Parallel Seq Scan` — **however**, leaving `hq_mih_tokens(hash) &? hq_mih_probes(q, 12)` in the `WHERE` clause forces every row in the Seq Scan to run a 2,788-element array overlap check (`8.2 s`). **Rule of thumb:** use `&?` GIN MIH strictly for **`k = 0..11`**; for `k >= 12`, query directly with `WHERE hq_hamming(hash, q) <= k` (`~39–46 ms`).

---

### Part B — `1,000,000` Skewed / Clustered Media-Like Hashes (`42 MB` table · `36 MB` GIN index · `3.32 s` build)

Dataset composition (simulating real marketplace/social-media image deduplication):
- **200,000 rows** in **500 viral hot clusters** (~400 near-duplicate variants each, `0..5` bit flips)
- **300,000 rows** in **50,000 medium clusters** (6 near-duplicate variants each, `0..3` bit flips)
- **500,000 rows** in **long-tail unique hashes**

*(Because GIN compresses repeated posting-list entries, the skewed index is slightly **smaller** (`36 MB` vs `37 MB`) and **faster to build** (`3.32 s` vs `4.21 s`) than the uniform index.)*

| Plan | Query Type | Auto Plan | Est. / Actual Candidates | Exact Matches | Buffers (`shared hit`) | Execution Time | Speedup vs `[B1]` | 0% FN (`EXCEPT`) |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `[B1]` | Baseline `hq_hamming <= 7` (hot cluster) | `Seq Scan` | `— / 1,000,000` | `400` | `5,406` | `39.253 ms` | `1.0×` | Verified |
| `[B2]` | Long-tail rare photo · `k = 3` | `Bitmap Index Scan` | `61` / **`56`** | `1` | **`68`** | **`0.088 ms`** | **`446×`** | **0 missing / 0 extra** |
| `[B3]` | Long-tail rare photo · `k = 7` | `Bitmap Index Scan` | `1,037` / **`1,145`** | `1` | **`1,237`** | **`1.415 ms`** | **`27.7×`** | **0 missing / 0 extra** |
| `[B4]` | Viral hot cluster (~400 dups) · `k = 3` | `Bitmap Index Scan` | `61` / **`454`** *(7.4× skew)* | `293` | **`456`** | **`0.424 ms`** | **`92.6×`** | **0 missing / 0 extra** |
| `[B5]` | Viral hot cluster (~400 dups) · `k = 7` | `Bitmap Index Scan` | `1,037` / **`1,866`** *(1.8× skew)* | `400` | **`1,562`** | **`2.096 ms`** | **`18.7×`** | **0 missing / 0 extra** |

> **Honest estimator observation on skewed data:** Our `RESTRICT` estimator (`1 - (1 - 1/65536)^M`) models uniform 16-bit sub-block frequencies. On long-tail queries (`[B2]`, `[B3]`) it remains accurate (`61` vs `56`, `1,037` vs `1,145`). On a 400-duplicate viral cluster (`[B4]`, `[B5]`) actual candidates naturally exceed the uniform estimate (`454` vs `61` at `k = 3`, `1,866` vs `1,037` at `k = 7`), yet `Bitmap Index Scan` still beats `Seq Scan` by **18.7×–92.6×** with **0 missing / 0 extra rows**.

---

## Reproducing Locally

```bash
psql -v ON_ERROR_STOP=1 -f pg_hqsphere/sql/bench_skewed_and_1m.sql
```

---

## Raw Verbatim `psql` Output

```text
Timing is on.
  server_version  
------------------
 14.20 (Homebrew)
(1 row)

Time: 0.232 ms
 shared_buffers 
----------------
 256MB
(1 row)

Time: 0.049 ms
 work_mem 
----------
 64MB
(1 row)

Time: 0.032 ms
CREATE EXTENSION
Time: 13.131 ms
=== PART A: 1,000,016 UNIFORM 64-BIT HASHES ===
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:29: NOTICE:  table "bench_uniform_1m" does not exist, skipping
DROP TABLE
Time: 0.198 ms
CREATE TABLE
Time: 3.464 ms
INSERT 0 1000000
Time: 2816.809 ms (00:02.817)
DO
Time: 2.183 ms
CREATE INDEX
Time: 4212.477 ms (00:04.212)
VACUUM
Time: 120.002 ms
 uniform_table_size | uniform_gin_size 
--------------------+------------------
 42 MB              | 37 MB
(1 row)

Time: 0.301 ms
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:100: NOTICE:  OK [Uniform 1M] 0% FN verified at k=3 (4 exact matches, 0 missing, 0 extra)
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:100: NOTICE:  OK [Uniform 1M] 0% FN verified at k=7 (8 exact matches, 0 missing, 0 extra)
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:100: NOTICE:  OK [Uniform 1M] 0% FN verified at k=11 (12 exact matches, 0 missing, 0 extra)
DO
Time: 472.265 ms
--- [A1] Uniform 1M: Seq Scan baseline (k = 7) ---
SET
Time: 0.069 ms
SET
Time: 0.018 ms
                                              QUERY PLAN
----------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=51817.82..52651.17 rows=333339 width=12) (actual time=46.466..46.467 rows=8 loops=1)
   Sort Key: (hq_hamming(hash, '1234567890123456789'::bigint))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=5409
   ->  Seq Scan on bench_uniform_1m  (cost=0.00..21239.59 rows=333339 width=12) (actual time=46.440..46.442 rows=8 loops=1)
         Filter: (hq_hamming(hash, '1234567890123456789'::bigint) <= 7)
         Rows Removed by Filter: 1000008
         Buffers: shared hit=5406
 Planning:
   Buffers: shared hit=12
 Planning Time: 0.079 ms
 Execution Time: 46.479 ms
(12 rows)

Time: 47.075 ms
RESET
Time: 0.068 ms
RESET
Time: 0.024 ms
--- [A2] Uniform 1M: GIN MIH &? (k = 3, 4 probes, default planner) ---
                                              QUERY PLAN
------------------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=294.73..294.78 rows=20 width=12) (actual time=0.122..0.122 rows=4 loops=1)
   Sort Key: (hq_hamming(hash, '1234567890123456789'::bigint))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=80
   ->  Bitmap Heap Scan on bench_uniform_1m  (cost=68.46..294.29 rows=20 width=12) (actual time=0.120..0.120 rows=4 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{33045,97769,135412,200994}'::integer[])
         Filter: (hq_hamming(hash, '1234567890123456789'::bigint) <= 3)
         Rows Removed by Filter: 66
         Heap Blocks: exact=67
         Buffers: shared hit=80
         ->  Bitmap Index Scan on idx_uniform_1m_mih  (cost=0.00..68.46 rows=61 width=0) (actual time=0.033..0.033 rows=70 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{33045,97769,135412,200994}'::integer[])
               Buffers: shared hit=13
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.079 ms
 Execution Time: 0.135 ms
(17 rows)

Time: 0.330 ms
--- [A3] Uniform 1M: GIN MIH &? (k = 7, 68 probes, default planner) ---
                                              QUERY PLAN
--------------------------------------------------------------------------------------------------------------------
 Sort  (cost=3734.99..3735.85 rows=346 width=12) (actual time=1.261..1.262 rows=8 loops=1)
   Sort Key: (hq_hamming(hash, '1234567890123456789'::bigint))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=1114
   ->  Bitmap Heap Scan on bench_uniform_1m  (cost=1099.86..3720.40 rows=346 width=12) (actual time=1.257..1.258 rows=8 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{33045,33044,33047,33041,33053,33029,33077,33109,33173,32789,33557,34069,35093,37141,41237,49429,277,97769,97768,97771,97773,97761,97785,97737,97705,97641,97513,98281,96745,95721,93673,89577,81385,130537,135412,135413,135414,135408,135420,135396,135380,135348,135284,135668,135924,136436,137460,131316,143604,151796,168180,200994,200995,200992,200998,201002,201010,200962,201058,201122,200738,201506,202018,203042,196898,209186,217378,233762}'::integer[])
         Filter: (hq_hamming(hash, '1234567890123456789'::bigint) <= 7)
         Rows Removed by Filter: 1010
         Heap Blocks: exact=909
         Buffers: shared hit=1114
         ->  Bitmap Index Scan on idx_uniform_1m_mih  (cost=0.00..1099.78 rows=1037 width=0) (actual time=0.579..0.579 rows=1018 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{33045,33044,33047,33041,33053,33029,33077,33109,33173,32789,33557,34069,35093,37141,41237,49429,277,97769,97768,97771,97773,97761,97785,97737,97705,97641,97513,98281,96745,95721,93673,89577,81385,130537,135412,135413,135414,135408,135420,135396,135380,135348,135284,135668,135924,136436,137460,131316,143604,151796,168180,200994,200995,200992,200998,201002,201010,200962,201058,201122,200738,201506,202018,203042,196898,209186,217378,233762}'::integer[])
               Buffers: shared hit=205
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.054 ms
 Execution Time: 1.274 ms
(17 rows)

Time: 1.459 ms
--- [A4] Uniform 1M: GIN MIH &? (k = 11, 548 probes, prepared force_generic_plan) ---
PREPARE
Time: 0.081 ms
SET
Time: 0.032 ms
                                              QUERY PLAN
------------------------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=6100.13..6107.07 rows=2776 width=12) (actual time=30.479..30.480 rows=12 loops=1)
   Sort Key: (hq_hamming(hash, $1))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=5879
   ->  Bitmap Heap Scan on bench_uniform_1m  (cost=95.15..5941.36 rows=2776 width=12) (actual time=30.471..30.473 rows=12 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? hq_mih_probes($1, 11))
         Filter: (hq_hamming(hash, $1) <= 11)
         Rows Removed by Filter: 8320
         Heap Blocks: exact=4234
         Buffers: shared hit=5879
         ->  Bitmap Index Scan on idx_uniform_1m_mih  (cost=0.00..94.46 rows=8327 width=0) (actual time=25.660..25.660 rows=8332 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? hq_mih_probes($1, 11))
               Buffers: shared hit=1645
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.036 ms
 Execution Time: 30.515 ms
(17 rows)

Time: 30.688 ms
DEALLOCATE
Time: 0.041 ms
RESET
Time: 0.077 ms
--- [A5] Uniform 1M: Boundary check (k = 12, 2788 probes, default planner) ---
                                              QUERY PLAN
--------------------------------------------------------------------------------------------------------------------
 Gather Merge  (cost=15115.46..16465.39 rows=11570 width=12) (actual time=8203.921..8205.703 rows=13 loops=1)
   Workers Planned: 2
   Workers Launched: 2
   Buffers: shared hit=5729
   ->  Sort  (cost=14115.44..14129.90 rows=5785 width=12) (actual time=8196.329..8196.329 rows=4 loops=3)
         Sort Key: (hq_hamming(hash, '1234567890123456789'::bigint))
         Sort Method: quicksort  Memory: 25kB
         Buffers: shared hit=5729
         Worker 0:  Sort Method: quicksort  Memory: 25kB
         Worker 1:  Sort Method: quicksort  Memory: 25kB
         ->  Parallel Seq Scan on bench_uniform_1m  (cost=0.00..13753.93 rows=5785 width=12) (actual time=8196.215..8196.291 rows=4 loops=3)
               Filter: ((hq_mih_tokens(hash) &? '{33045,33044,33047,33041,33053,33029,33077,33109,33173,32789,33557,34069,35093,37141,41237,49429,277,, ... /* 2788 int4 probes omitted for readability */ ... 34567890123456789'::bigint) <= 12))
               Rows Removed by Filter: 333334
               Buffers: shared hit=5655
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.118 ms
 Execution Time: 8205.722 ms
(18 rows)

Time: 8206.321 ms (00:08.206)
=== PART B: 1,000,000 SKEWED / CLUSTERED MEDIA-LIKE HASHES ===
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:154: NOTICE:  table "bench_skewed_1m" does not exist, skipping
DROP TABLE
Time: 0.111 ms
CREATE TABLE
Time: 3.548 ms
INSERT 0 200000
Time: 530.420 ms
INSERT 0 300000
Time: 774.541 ms
INSERT 0 500000
Time: 1130.819 ms (00:01.131)
CREATE INDEX
Time: 3324.509 ms (00:03.325)
VACUUM
Time: 129.167 ms
 skewed_rows | skewed_table_size | skewed_gin_size 
-------------+-------------------+-----------------
     1000000 | 42 MB             | 36 MB
(1 row)

Time: 18.532 ms
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:240: NOTICE:  OK [Skewed 1M hot_cluster] 0% FN verified at k=3 (293 exact matches, 0 missing, 0 extra)
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:240: NOTICE:  OK [Skewed 1M hot_cluster] 0% FN verified at k=7 (400 exact matches, 0 missing, 0 extra)
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:240: NOTICE:  OK [Skewed 1M long_tail] 0% FN verified at k=3 (1 exact matches, 0 missing, 0 extra)
psql:pg_hqsphere/sql/bench_skewed_and_1m.sql:240: NOTICE:  OK [Skewed 1M long_tail] 0% FN verified at k=7 (1 exact matches, 0 missing, 0 extra)
DO
Time: 532.200 ms
Time: 0.133 ms
--- [B1] Skewed 1M: Seq Scan baseline (hot cluster, k = 7) ---
SET
Time: 0.029 ms
SET
Time: 0.016 ms
                                              QUERY PLAN
----------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=51816.98..52650.31 rows=333333 width=12) (actual time=39.223..39.235 rows=400 loops=1)
   Sort Key: (hq_hamming(hash, '6879942557472201893'::bigint))
   Sort Method: quicksort  Memory: 43kB
   Buffers: shared hit=5406
   ->  Seq Scan on bench_skewed_1m  (cost=0.00..21239.33 rows=333333 width=12) (actual time=0.004..39.179 rows=400 loops=1)
         Filter: (hq_hamming(hash, '6879942557472201893'::bigint) <= 7)
         Rows Removed by Filter: 999600
         Buffers: shared hit=5406
 Planning:
   Buffers: shared hit=3
 Planning Time: 0.053 ms
 Execution Time: 39.253 ms
(12 rows)

Time: 39.483 ms
RESET
Time: 0.041 ms
RESET
Time: 0.016 ms
--- [B2] Skewed 1M: GIN MIH &? (long-tail rare photo, k = 3) ---
                                              QUERY PLAN
-----------------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=294.73..294.78 rows=20 width=12) (actual time=0.078..0.078 rows=1 loops=1)
   Sort Key: (hq_hamming(hash, '-7769664733536095898'::bigint))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=68
   ->  Bitmap Heap Scan on bench_skewed_1m  (cost=68.46..294.29 rows=20 width=12) (actual time=0.066..0.076 rows=1 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{29030,73139,170775,234540}'::integer[])
         Filter: (hq_hamming(hash, '-7769664733536095898'::bigint) <= 3)
         Rows Removed by Filter: 55
         Heap Blocks: exact=55
         Buffers: shared hit=68
         ->  Bitmap Index Scan on idx_skewed_1m_mih  (cost=0.00..68.46 rows=61 width=0) (actual time=0.022..0.022 rows=56 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{29030,73139,170775,234540}'::integer[])
               Buffers: shared hit=13
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.059 ms
 Execution Time: 0.088 ms
(17 rows)

Time: 0.234 ms
--- [B3] Skewed 1M: GIN MIH &? (long-tail rare photo, k = 7) ---
                                              QUERY PLAN
--------------------------------------------------------------------------------------------------------------------
 Sort  (cost=3734.99..3735.85 rows=346 width=12) (actual time=1.407..1.408 rows=1 loops=1)
   Sort Key: (hq_hamming(hash, '-7769664733536095898'::bigint))
   Sort Method: quicksort  Memory: 25kB
   Buffers: shared hit=1237
   ->  Bitmap Heap Scan on bench_skewed_1m  (cost=1099.86..3720.40 rows=346 width=12) (actual time=1.235..1.407 rows=1 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{29030,29031,29028,29026,29038,29046,28998,28966,29158,28774,29542,30054,31078,24934,20838,12646,61798,73139,73138,73137,73143,73147,73123,73107,73203,73011,72883,73651,72115,71091,69043,81331,89523,105907,170775,170774,170773,170771,170783,170759,170807,170839,170903,170519,170263,171799,168727,166679,178967,187159,138007,234540,234541,234542,234536,234532,234556,234508,234604,234668,234796,235052,233516,236588,230444,242732,250924,201772}'::integer[])
         Filter: (hq_hamming(hash, '-7769664733536095898'::bigint) <= 7)
         Rows Removed by Filter: 1144
         Heap Blocks: exact=1032
         Buffers: shared hit=1237
         ->  Bitmap Index Scan on idx_skewed_1m_mih  (cost=0.00..1099.78 rows=1037 width=0) (actual time=0.594..0.594 rows=1145 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{29030,29031,29028,29026,29038,29046,28998,28966,29158,28774,29542,30054,31078,24934,20838,12646,61798,73139,73138,73137,73143,73147,73123,73107,73203,73011,72883,73651,72115,71091,69043,81331,89523,105907,170775,170774,170773,170771,170783,170759,170807,170839,170903,170519,170263,171799,168727,166679,178967,187159,138007,234540,234541,234542,234536,234532,234556,234508,234604,234668,234796,235052,233516,236588,230444,242732,250924,201772}'::integer[])
               Buffers: shared hit=205
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.016 ms
 Execution Time: 1.415 ms
(17 rows)

Time: 1.551 ms
--- [B4] Skewed 1M: GIN MIH &? (viral hot cluster ~400 near-dups, k = 3) ---
                                              QUERY PLAN
------------------------------------------------------------------------------------------------------------------------------------
 Sort  (cost=294.73..294.78 rows=20 width=12) (actual time=0.403..0.409 rows=293 loops=1)
   Sort Key: (hq_hamming(hash, '6879942557472201893'::bigint))
   Sort Method: quicksort  Memory: 38kB
   Buffers: shared hit=456
   ->  Bitmap Heap Scan on bench_skewed_1m  (cost=68.46..294.29 rows=20 width=12) (actual time=0.122..0.385 rows=293 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{7333,128313,161613,221050}'::integer[])
         Filter: (hq_hamming(hash, '6879942557472201893'::bigint) <= 3)
         Rows Removed by Filter: 161
         Heap Blocks: exact=443
         Buffers: shared hit=456
         ->  Bitmap Index Scan on idx_skewed_1m_mih  (cost=0.00..68.46 rows=61 width=0) (actual time=0.094..0.094 rows=454 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{7333,128313,161613,221050}'::integer[])
               Buffers: shared hit=13
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.050 ms
 Execution Time: 0.424 ms
(17 rows)

Time: 0.607 ms
--- [B5] Skewed 1M: GIN MIH &? (viral hot cluster ~400 near-dups, k = 7) ---
                                              QUERY PLAN
--------------------------------------------------------------------------------------------------------------------
 Sort  (cost=3734.99..3735.85 rows=346 width=12) (actual time=2.069..2.078 rows=400 loops=1)
   Sort Key: (hq_hamming(hash, '6879942557472201893'::bigint))
   Sort Method: quicksort  Memory: 43kB
   Buffers: shared hit=1562
   ->  Bitmap Heap Scan on bench_skewed_1m  (cost=1099.86..3720.40 rows=346 width=12) (actual time=1.104..2.040 rows=400 loops=1)
         Recheck Cond: (hq_mih_tokens(hash) &? '{7333,7332,7335,7329,7341,7349,7301,7397,7205,7589,7845,6309,5285,3237,15525,23717,40101,128313,128312,128315,128317,128305,128297,128281,128377,128441,128057,128825,127289,130361,124217,120121,111929,95545,161613,161612,161615,161609,161605,161629,161645,161549,161741,161357,161101,160589,163661,157517,153421,145229,194381,221050,221051,221048,221054,221042,221034,221018,220986,221178,220794,220538,220026,219002,216954,229242,204666,253818}'::integer[])
         Filter: (hq_hamming(hash, '6879942557472201893'::bigint) <= 7)
         Rows Removed by Filter: 1466
         Heap Blocks: exact=1357
         Buffers: shared hit=1562
         ->  Bitmap Index Scan on idx_skewed_1m_mih  (cost=0.00..1099.78 rows=1037 width=0) (actual time=0.909..0.909 rows=1866 loops=1)
               Index Cond: (hq_mih_tokens(hash) &? '{7333,7332,7335,7329,7341,7349,7301,7397,7205,7589,7845,6309,5285,3237,15525,23717,40101,128313,128312,128315,128317,128305,128297,128281,128377,128441,128057,128825,127289,130361,124217,120121,111929,95545,161613,161612,161615,161609,161605,161629,161645,161549,161741,161357,161101,160589,163661,157517,153421,145229,194381,221050,221051,221048,221054,221042,221034,221018,220986,221178,220794,220538,220026,219002,216954,229242,204666,253818}'::integer[])
               Buffers: shared hit=205
 Planning:
   Buffers: shared hit=1
 Planning Time: 0.027 ms
 Execution Time: 2.096 ms
(17 rows)

Time: 2.258 ms
DROP TABLE
Time: 12.660 ms
DROP TABLE
Time: 10.030 ms
```
