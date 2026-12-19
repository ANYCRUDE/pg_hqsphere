# `pg_hqsphere`

The PGXS extension links a Rust static library. It offers exact Hamming-radius queries over 64-bit keys, 56-byte structural fingerprints and heuristic stream and media analysis. Exact results on stored keys do not establish image or text similarity.

## Run an isolated PostgreSQL 16 demo

Run from the workspace root. Leave the network disabled for this trust-authenticated disposable example. When the server is ready, run `docker exec -it hqs-demo psql -U postgres` in a second terminal. Finish with `docker stop hqs-demo`.

```bash
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
docker run --rm --network none -e POSTGRES_HOST_AUTH_METHOD=trust --name hqs-demo pg_hqsphere:pg16
```

## Build from source on macOS or Linux

Use Rust 1.88 or later, a C compiler, PGXS headers and the matching `pg_config` for PostgreSQL 14–18. Use a clean build directory for each major. Installation writes files to the selected server’s extension directories.

```bash
pg_config --version
cargo build --locked --release -p hq-ffi
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" PG_CFLAGS=-Werror
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" install
```

Enable in a test database where the extension is installed.

```sql
CREATE EXTENSION pg_hqsphere;
```

Run the tests only on an isolated cluster where your role can create test databases. The test runner creates fresh databases, tests installation and upgrade in different encodings, then drops only those databases.

```bash
bash pg_hqsphere/tests/run.sh
```

### Upgrading from 0.1.0 to 0.2.0

Install the new module, control file and all versioned SQL scripts. Reconnect all sessions that loaded the old shared library. The old SQL function retains its original byte interpretation until the extension update.

```sql
ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.0';
```

For UTF8 databases the SimHash input bytes stay the same. In other encodings, plan a maintenance window. Inspect any data derived from `hq_simhash(text)` before upgrading. Keep dependent queries and writers offline until stored hashes (including stored generated values) have been recomputed from source text, materialized results refreshed, affected expression indexes rebuilt with `REINDEX INDEX schema.index_name`, and statistics updated. Reindexing alone cannot recompute stored values. The GIN token layout for unchanged bigint keys is stable. In SQL_ASCII only ASCII bytes are accepted. Migrate non-ASCII text to a known encoding before rebuilding.

### Upgrading to 0.2.1

Install the new module, control file and all SQL files. Reconnect sessions using the old module. Fresh installations use the 0.2.0 script followed by the 0.2.1 update. For 0.1.0, first follow the encoding guidance above.

```sql
ALTER EXTENSION pg_hqsphere UPDATE TO '0.2.1';
```

The original `hq_mih_probes` retains its arrays and ordering. The new `hq_mih_probes_tight` uses fewer candidates for some radii and works with the same GIN token index. The additive update requires no rebuild for unchanged keys. If you used an experimental module that changed the original function, check derived arrays against a fresh computation and rebuild any affected objects before resuming queries.

For a two-build test, run `psql -v old_version=0.1.0 -v rows=10000 -f sql/test_probe_setup.sql` with the previous module in an empty disposable database. Stop the server, replace the extension files, restart and run `psql -v rows=10000 -f sql/test_probe_upgrade.sql` in that database. This checks stored columns, materialized arrays and an expression index before and after the catalog update.

## Exact search over 64-bit keys

```sql
CREATE TEMP TABLE media_hashes (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

INSERT INTO media_hashes (hash) VALUES (1234567890123456789), (1234567890123456788), (0);

-- Native transactional PostgreSQL GIN expression index with a four-block selectivity model
CREATE INDEX idx_media_hashes_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

-- Exact 0% False-Negative radius search (e.g., k <= 7 bits out of 64)
-- Keep the exact predicate even when the planner chooses a GIN index.
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist, id;
```

### Exact matches and planner estimates

At least one of four tagged 16-bit blocks differs in at most `floor(k / 4)` bits when two keys differ in at most `k` bits. The probes enumerate those candidates for `0..15`. The final Hamming comparison removes false positives. For larger radii use `WHERE hq_hamming(hash,q) <= k` alone.

For uniform independent blocks, let `m_i` count distinct valid probes for block `i`. Candidate selectivity is `1 - product(1 - m_i/65536)`. Values within a block are mutually exclusive. Duplicates, nulls and tokens outside the four ranges add no candidates. For unknown expressions or a runtime radius the estimator uses the native array overlap estimate. Skew and correlated blocks can affect the plan.

The original `hq_mih_probes` uses four equal radii. With `hq_mih_probes_tight` and `k=4q+r`, the first `r+1` blocks use radius `q` and the others use `q-1`. Skip negative radii. Missing every block would require at least `k+1` differing bits. Both variants require the exact distance predicate. The table gives modeled candidate shares before that predicate.

| k | Original probes | Original share | Tight probes | Tight share |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 4 | 0.0061% | 1 | 0.0015% |
| 1 | 4 | 0.0061% | 2 | 0.0031% |
| 2 | 4 | 0.0061% | 3 | 0.0046% |
| 3 | 4 | 0.0061% | 4 | 0.0061% |
| 4 | 68 | 0.1037% | 20 | 0.0305% |
| 5 | 68 | 0.1037% | 36 | 0.0549% |
| 6 | 68 | 0.1037% | 52 | 0.0793% |
| 7 | 68 | 0.1037% | 68 | 0.1037% |
| 8 | 548 | 0.8336% | 188 | 0.2867% |
| 9 | 548 | 0.8336% | 308 | 0.4693% |
| 10 | 548 | 0.8336% | 428 | 0.6516% |
| 11 | 548 | 0.8336% | 548 | 0.8336% |
| 12 | 2788 | 4.1868% | 1108 | 1.6827% |
| 13 | 2788 | 4.1868% | 1668 | 2.5246% |
| 14 | 2788 | 4.1868% | 2228 | 3.3592% |
| 15 | 2788 | 4.1868% | 2788 | 4.1868% |

Start with GIN for selective small radii. Compare the same radius with direct Hamming at 8–11 and try direct Hamming first at 12–15. At high candidate counts the extra GIN lookups and heap visits can dominate. Measure literals, custom and generic prepared plans with `EXPLAIN (ANALYZE, BUFFERS)` on representative data. The relative costs favor the cheaper distance test on a sequential scan. Neither evaluation order nor use of an index is guaranteed.

For clients with a variable radius, prepare two statements and select one in the client. Use the first for measured selective radii up to 15, the second for wider or low-selectivity searches. The second also avoids a generic plan with thousands of GIN probes. Validate the radius as an integer from 0 to 64.

```sql
PREPARE mih_small(bigint, integer) AS
SELECT id FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes($1, $2)
  AND hq_hamming(hash, $1) <= $2;
PREPARE direct_radius(bigint, integer) AS
SELECT id FROM media_hashes WHERE hq_hamming(hash, $1) <= $2;

EXECUTE mih_small(1234567890123456789, 7);
EXECUTE direct_radius(1234567890123456789, 12);
```

For a single prepared statement, run [prepare_radius.sql](sql/prepare_radius.sql) after creating `media_hashes`. Try `EXPLAIN (ANALYZE, BUFFERS) EXECUTE hq_radius(1234567890123456789, 3);` and repeat with 7 and 12. The example uses disjoint branches, fixed candidate radii 3 and 7, and a direct scan from 8. The actual distance bound is always the requested radius. Validate `0..64` in the caller. The bands are examples for benchmarking. Hot keys may favor a direct scan earlier. Check `generic_plans` and `custom_plans` in `pg_prepared_statements`. No startup surcharge applies to parameters or column expressions.

Each branch now has a conditional `LIMIT` above its scan. A zero limit can avoid starting workers in inactive branches. A null limit returns all matches for the active band. Keep the wide sort and the final ordering. Replace the client SQL separately and prepare it again in each session. Verify worker counts on your actual plan.

Compare the [two-million-key benchmark](sql/bench_radius.sql) in a disposable database with `psql -X -v check_workers=1 -f pg_hqsphere/sql/bench_radius.sql`. This optional check expects one active GIN scan and zero launched workers at 3 and 7. Omit `-v check_workers=1` to observe other server configurations. Inspect `Workers Launched` and `Actual Loops` on the executed plan. An inactive branch can still list planned workers.

## Compare plans

Compare the same key, radius and ordered output on the same server. Measure planning and execution separately. GIN can reduce distance checks on uniform keys. A frequent key can make a direct scan faster even at k = 7. Worker startup depends on the plan and settings. A complete radius query requires a valid index and a final Hamming filter on stored 64-bit keys. Hash collisions limit interpretation.

Run [bench_radius.sql](sql/bench_radius.sql) in an isolated database. [Historical logs](BENCHMARKS_RAW.md) include different keys and radii. Ratios across different queries do not measure speedup.

## SQL API Reference

The following public functions are `IMMUTABLE STRICT PARALLEL SAFE`. See the [installation script](pg_hqsphere--0.2.0.sql) for the planner support function.

### Exact Hamming / MIH Indexing
- `hq_hamming(a bigint, b bigint) -> integer` — Exact 64-bit Hamming distance (`POPCNT`).
- `hq_simhash(input text) -> bigint` — 64-bit SimHash after conversion from the database encoding to UTF-8. SQL_ASCII accepts only ASCII.
- `hq_mih_tokens(hash bigint) -> integer[]` — Returns 4 tagged 16-bit sub-block tokens for `USING gin (hq_mih_tokens(hash) hq_mih_gin_ops)`.
- `hq_mih_probes(query bigint, max_k integer) -> integer[]` — Returns candidate tokens for `max_k` in `0..15`. An out-of-range argument raises an error.
- `hq_mih_probes_tight(query bigint, max_k integer) -> integer[]` — Asymmetric probes for `0..15`, added by the [0.2.1 update](pg_hqsphere--0.2.0--0.2.1.sql). Other radii raise an error.
- `integer[] &? integer[] -> boolean` — MIH candidate overlap operator backed by `hq_mih_gin_ops`.

### 56-Byte Binary Structural & Quaternion Fingerprinting
- `hq_fingerprint(data bytea, parallel boolean DEFAULT false) -> bytea` — Computes 56-byte `HQS1` fingerprint (`parallel => true` uses `rayon` multi-threading for large blobs).
- `hq_d_full(a bytea, b bytea) -> real` — Full harmonic L2 structural distance.
- `hq_d_inv(a bytea, b bytea) -> real` — Band-energy distance. Inversion invariance applies to whole 8-byte words within numerical tolerance. A short last word is padded with zeros.
- `hq_delta_theta(a bytea, b bytea) -> real` — Quaternion angular divergence in degrees `[0, 180]` (sensitive to some reordering).
- `hq_energies(fp bytea) -> RECORD(c0 real, e0 real, e1 real, e2 real)` — Extracts mean 3D radius `c0` and spherical harmonic energies `(E0, E1, E2)`.

### Stream and media summaries
- `hq_scan(data bytea, window_words integer DEFAULT 32) -> RECORD(noise_ratio double precision, segment_count integer, anomaly_count integer, first_anomaly_offset bigint, first_anomaly_len bigint)` — Returns heuristic window statistics. The scanner uses bounded additional memory for a fixed window. PostgreSQL may also materialize the input `bytea`. Overlapping spans contribute to the noise ratio.
- `hq_scan_media(data bytea) -> RECORD(format text, width integer, height integer, trailing_bytes bigint, lsb_applicable boolean, is_flat_synthetic boolean, chi2_seq_prob double precision, rs_payload_est double precision, lsb_suspicious boolean)` — Checks trailers in PNG, BMP, WebP, PCM WAV and JPEG. JPEG and lossy WebP have no spatial LSB test. WAV uses `width` for the sample rate in Hz and `height` for the channel count.

```sql
SELECT * FROM hq_scan(convert_to('sample', 'UTF8'), 32);
SELECT * FROM hq_scan_media(decode('ffd8ffc0000b080020004001011100ffda0008010100003f0012345678ffd9', 'hex'));
SELECT hq_simhash('café') <> hq_simhash('cafè') AS distinct_keys;
```

Five container families, six paths. Trailer and low-bit checks apply to PNG (expanded to 8-bit channels, 16-bit reduced to 8), uncompressed BMP (8/24/32 bits), PCM WAV (8/16 bits, 1–8 channels) and WebP VP8L. JPEG and WebP VP8 support trailer checks only. Limits of 16,777,216 decoded pixels and 2,000,000 samples per channel do not cap total process memory.

On eight synthetic RGB sources encoded as PNG, BMP and VP8L, the seeded test flags 0/24, 9/24 and 24/24 at 0%, 10% and 30% random replacement. These are correlated encodings. Real photo error rates remain unknown.

## Powered by HQ-Sphere Core (Rust + C ABI)

`pg_hqsphere` runs on top of the standalone HQ-Sphere engine ([`include/hq_sphere.h`](../include/hq_sphere.h) + `target/release/libhq_sphere.a`), which is also available as a Rust crate and zero-daemon CLI (`hqs`).

## License

Dual-licensed under **GNU AGPL-3.0** ([`LICENSE`](../LICENSE)) or the **HQ-Sphere Commercial License** ([`COMMERCIAL_LICENSE.md`](../COMMERCIAL_LICENSE.md)).
