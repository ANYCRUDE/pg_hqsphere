# `pg_hqsphere` — Native PostgreSQL Extension for Exact 0% FN Hamming/pHash Indexing & Binary X-Ray

Native PostgreSQL extension (Rust `staticlib` + thin PGXS C gateway, zero `pgrx` toolchain lock-in, works on PostgreSQL 14–18) bringing three unique capabilities directly into SQL:

1. **Exact 0% False-Negative Hamming / Perceptual-Hash / SimHash Index** — `hq_mih_tokens(bigint)` + `hq_mih_probes(bigint, int)` + custom GIN operator class `hq_mih_gin_ops` (`&?`) with an exact mathematical `RESTRICT` selectivity estimator. Runs natively on PostgreSQL's transactional **GIN** index (100% MVCC, WAL, `VACUUM`, streaming replication).
2. **7+ GB/s 56-Byte Binary Structural & Quaternion Fingerprinting** — `hq_fingerprint(bytea)`, `hq_d_full`, `hq_d_inv` (XOR-invariant), `hq_delta_theta` (block-swap sensitive), `hq_energies`.
3. **`O(1)`-RAM Entropy X-Ray & Multi-Format Media Steganalysis** — `hq_scan(bytea)` detects hidden plaintext payloads inside high-entropy blobs without false alarms on multilingual UTF-8 (Cyrillic, CJK, Arabic, European scripts), UTF-16, JSON, and dense hex/logs; `hq_scan_media(bytea)` auto-detects **PNG**, **WebP** (`VP8L`/`VP8`), **BMP**, **WAV (PCM)**, and **JPEG** for spatial/PCM LSB steganography (RS + Chi-Square) and container EOF trailing payloads.

---

## Quick Start with Docker (60 seconds)

```bash
# Build from the repository root (targets PostgreSQL 16 by default; override with --build-arg PG_MAJOR=17)
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .

# Start PostgreSQL with pg_hqsphere preinstalled
docker run --rm -e POSTGRES_PASSWORD=postgres -p 5432:5432 pg_hqsphere:pg16
```

## Build from Source (macOS / Linux, PostgreSQL 14–18)

Prerequisites: Rust (`cargo`), C compiler (`clang`/`gcc`), PostgreSQL server development headers (`pg_config`).

```bash
# From the repository root:
cargo build --release -p hq-ffi
make -C pg_hqsphere
make -C pg_hqsphere install
```

Enable in any PostgreSQL database:

```sql
CREATE EXTENSION pg_hqsphere;
```

Run the included end-to-end verification & 100k-row benchmark suite:

```bash
psql -d your_db -v ON_ERROR_STOP=1 -f pg_hqsphere/sql/test_pg_hqsphere.sql
```

---

## Quick Start: Exact 0% FN Hamming / pHash Index

```sql
CREATE TABLE media_hashes (
    id   bigserial PRIMARY KEY,
    hash bigint NOT NULL
);

-- Native transactional PostgreSQL GIN expression index with exact selectivity opclass
CREATE INDEX idx_media_hashes_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

-- Exact 0% False-Negative radius search (e.g., k <= 7 bits out of 64)
-- Works automatically for both literal queries AND parameterized prepared statements!
SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;
```

### Why 0% False Negatives & Exact Planner Estimation?

Each 64-bit `bigint` is split into **4 tagged 16-bit sub-blocks** (`int4[4]`). By the Pigeonhole Principle, if two 64-bit keys differ in at most `k` bits, at least one 16-bit sub-block must differ in at most `floor(k / 4)` bits.

Standard `int4[] && int4[]` uses PostgreSQL's `arraycontsel`, which assumes 0.5% selectivity per RHS array element and overestimates 548-probe queries by >100×. `pg_hqsphere`'s custom operator **`&?`** and operator class **`hq_mih_gin_ops`** supply the exact mathematical selectivity `1 - (1 - 1/65536)^M` (supporting both constant-folded queries and parameterized `PREPARE ... hq_mih_probes($1, k)` plans), so PostgreSQL chooses `Bitmap Index Scan` **automatically with zero planner hints across `k = 0..11`**:

| Hamming radius `max_k` | Sub-block radius `floor(k/4)` | GIN probes `M` | Theoretical Selectivity | Actual Candidates / 1M |
| :--- | :---: | ---: | ---: | ---: |
| `0 .. 3` | `0` | `4` | `0.0061%` (`61` rows) | `76` rows |
| `4 .. 7` | `1` | `68` | `0.1037%` (`1,037` rows) | `1,009` rows |
| `8 .. 11` | `2` | `548` | `0.8327%` (`8,327` rows) | `8,103` rows |
| `12 .. 15` | `3` | `2,788` | `4.165%` | Prefer linear scan on `< 1M` rows |

*(Standard `USING gin (hq_mih_tokens(hash))` with built-in `&&` also remains supported for backwards compatibility.)*

---

## Measured Benchmarks (PostgreSQL 14.20, Apple M1 Pro)

### 1,000,016 Uniform 64-Bit Hashes (`42 MB` table, `37 MB` GIN MIH index, built in `3.11 s`, ZERO planner hints)

| Query | Auto-Selected Plan | Est. Rows vs Actual | Pruned | Buffers (`shared hit`) | Execution Time | Speedup | False Negatives |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| Baseline (`hq_hamming <= 7`) | `Seq Scan` | `— / 1,000,016` | `0.00%` | `5,406` | `38.855 ms` | `1.0×` | `0%` |
| **`&?` GIN MIH (`k = 3`, 4 probes)** | `Bitmap Index Scan` | `61` / **`76`** | **`99.992%`** | **`85`** | **`0.12–0.17 ms`** | **`230–321×`** | **`0%`** |
| **`&?` GIN MIH (`k = 7`, 68 probes)** | `Bitmap Index Scan` | `1,037` / **`1,009`** | **`99.90%`** | **`1,119`** | **`1.461 ms`** | **`26.6×`** | **`0%`** |
| **`&?` GIN MIH (`k = 11`, 548 probes)** | `Bitmap Index Scan` | `8,327` / **`8,103`** | **`99.19%`** | `5,822` | **`24.277 ms`** | **`1.6×`** | **`0%`** |
| **`&?` Prepared Generic Plan (`$1, 11`)** | `Bitmap Index Scan` | `8,327` / **`8,103`** | **`99.19%`** | `5,822` | **`24.724 ms`** | **`1.6×`** | **`0%`** |

### 100,016 Uniform 64-Bit Hashes (`4.3 MB` table, `13 MB` GIN MIH index, built in `347 ms`, ZERO planner hints)

- `Seq Scan` baseline: `3.789 ms`
- **`&?` GIN MIH `k = 3`:** **`0.066 ms`** (**57.4× faster**, est `6` vs actual `10`)
- **`&?` GIN MIH `k = 7`:** **`0.226 ms`** (**16.8× faster**, est `104` vs actual `106`)
- **`&?` Prepared Generic `k = 11`:** **`3.766 ms`** (auto `Bitmap Index Scan`, est `833` vs actual `789`)

### 1,000,000 Skewed / Clustered Media-Like Hashes + Raw `EXPLAIN (ANALYZE, BUFFERS)`

Real-world media tables have hot viral duplicate clusters alongside a long tail of unique uploads. Our reproducible [`sql/bench_skewed_and_1m.sql`](sql/bench_skewed_and_1m.sql) benchmark tests **500 viral clusters** (~400 near-duplicates each, `0..5` bit flips) + **50,000 medium clusters** + **500,000 unique hashes** (`42 MB` table, **`36 MB`** GIN index built in `3.32 s`, bidirectional `EXCEPT` = `0` discrepancies):

- `Seq Scan` baseline (`k = 7`): `39.253 ms` (`5,406` buffers)
- **Long-tail rare photo:** `k = 3` → **`0.088 ms`** (**446×**), `k = 7` → **`1.415 ms`** (**27.7×**)
- **Viral hot cluster (~400 near-dups):** `k = 3` → **`0.424 ms`** (**92.6×**, 293 matches), `k = 7` → **`2.096 ms`** (**18.7×**, 400 matches)
- **Boundary at `k >= 12`:** Full raw `EXPLAIN (ANALYZE, BUFFERS)` plans for uniform, skewed, and the `k = 12` (2,788-probe) crossover are archived verbatim in **[`BENCHMARKS_RAW.md`](BENCHMARKS_RAW.md)**.

> **PGXN Packaging:** [`META.json`](META.json) follows PGXN meta-spec v1.0.0. Because `pg_hqsphere` statically links the parent Rust crate (`libhq_sphere.a`), a PGXN upload tarball must bundle the repository root (`Cargo.toml`, `Cargo.lock`, `src/`, `include/`, and `pg_hqsphere/`) or a pre-vendored source archive.

---

## SQL API Reference

All functions are marked `IMMUTABLE STRICT PARALLEL SAFE` (except `hq_mih_selectivity`, which is `STABLE`).

### Exact Hamming / MIH Indexing
- `hq_hamming(a bigint, b bigint) -> integer` — Exact 64-bit Hamming distance (`POPCNT`).
- `hq_simhash(input text) -> bigint` — 64-bit Unicode SimHash of UTF-8 text.
- `hq_mih_tokens(hash bigint) -> integer[]` — Returns 4 tagged 16-bit sub-block tokens for `USING gin (hq_mih_tokens(hash) hq_mih_gin_ops)`.
- `hq_mih_probes(query bigint, max_k integer) -> integer[]` — Returns exact Pigeonhole 0% FN GIN probe tokens (`max_k` in `0..15`).
- `integer[] &? integer[] -> boolean` — Exact-selectivity MIH overlap operator backed by `hq_mih_gin_ops`.

### 56-Byte Binary Structural & Quaternion Fingerprinting
- `hq_fingerprint(data bytea, parallel boolean DEFAULT false) -> bytea` — Computes 56-byte `HQS1` fingerprint (`parallel => true` uses `rayon` multi-threading for large blobs).
- `hq_d_full(a bytea, b bytea) -> real` — Full harmonic L2 structural distance.
- `hq_d_inv(a bytea, b bytea) -> real` — Rotation & bitwise-inversion (XOR) invariant harmonic energy distance.
- `hq_delta_theta(a bytea, b bytea) -> real` — Quaternion angular divergence in degrees `[0, 180]` (detects block swaps and structural tampering).
- `hq_energies(fp bytea) -> RECORD(c0 real, e0 real, e1 real, e2 real)` — Extracts radial entropy mean `c0` and spherical harmonic energies `(E0, E1, E2)`.

### Streaming Entropy & Steganography X-Ray
- `hq_scan(data bytea, window_words integer DEFAULT 32) -> RECORD(noise_ratio double precision, segment_count integer, anomaly_count integer, first_anomaly_offset bigint, first_anomaly_len bigint)` — Runs the `O(1)`-RAM dipole-gated scanner on `bytea`. Detects hidden plaintext/structured payloads inside encrypted or compressed blobs without false alarms on multilingual UTF-8/UTF-16, JSON, and hex logs.
- `hq_scan_media(data bytea) -> RECORD(format text, width integer, height integer, trailing_bytes bigint, lsb_applicable boolean, is_flat_synthetic boolean, chi2_seq_prob double precision, rs_payload_est double precision, lsb_suspicious boolean)` — Auto-detects **PNG**, **WebP** (lossless `VP8L` & lossy `VP8`), **BMP**, **WAV (PCM audio)**, and **JPEG**. Runs **RS Steganalysis** (1st-order spatial for images, 2nd-order curvature for 16-bit PCM audio) + **Pairs-of-Values Chi-Square** for spatial/PCM LSB steganography, plus deterministic container **EOF trailing-payload detection** (`IEND`, `EOI 0xFFD9`, RIFF).

```sql
-- Example 1: flag uploaded blobs hiding plaintext inside encrypted/compressed data
SELECT id, (s).*
FROM uploads, LATERAL hq_scan(payload) AS s
WHERE s.anomaly_count > 0;

-- Example 2: flag PNG / WebP / BMP / WAV / JPEG uploads with LSB stego or trailing EOF junk
SELECT id, (m).*
FROM media_uploads, LATERAL hq_scan_media(payload) AS m
WHERE m.trailing_bytes >= 16 OR m.lsb_suspicious;
```

**Live accuracy on real macOS media (`Big Sur Coastline` photo, `Funk.aiff` 16-bit WAV, `1024×241` flat UI PNG):**
- Clean baselines: `0.42%` (photo PNG/WebP/BMP), `0.18%` (16-bit WAV), `0.00%` (`is_flat_synthetic = true` on UI PNG) — **0 false positives**.
- Real LSB payloads: `10%` sequential PNG → **`16.58%`** (`Chi² 0.989`), `20%` random PNG → **`20.41%`**, `30%` random WebP `VP8L` → **`30.89%`**, `30%` random BMP → **`30.08%`**, `30%` 16-bit WAV → **`26.90%`**, `30%` into flat UI PNG → **`30.10%`**, `40%` random PNG → **`41.02%`** — **all caught**.
- EOF trailers (`+537 B` ZIP after `IEND` / RIFF / `FF D9`): exact `537 B` reported across PNG, WebP, JPEG, and WAV.

---

## Powered by HQ-Sphere Core (Rust + C ABI)

`pg_hqsphere` runs on top of the standalone HQ-Sphere engine ([`include/hq_sphere.h`](../include/hq_sphere.h) + `target/release/libhq_sphere.a`), which is also available as a Rust crate and zero-daemon CLI (`hqs`).

## License

Dual-licensed under **GNU AGPL-3.0** ([`LICENSE`](../LICENSE)) or the **HQ-Sphere Commercial License** ([`COMMERCIAL_LICENSE.md`](../COMMERCIAL_LICENSE.md)).
