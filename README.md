# `pg_hqsphere` & HQ-Sphere

**English** | **[Русский](README.ru.md)**

[![License: AGPL v3 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)
[![PostgreSQL 14-18](https://img.shields.io/badge/PostgreSQL-14%E2%80%9318-336791.svg)](pg_hqsphere/README.md)
[![Rust 2021](https://img.shields.io/badge/rust-2021%2B-orange.svg)](Cargo.toml)

**`pg_hqsphere`** helps you find similar text, images, video frames and audio clips directly in PostgreSQL 14–18. Store 64‑bit fingerprints in a `bigint` column and set the number of bits that may differ in SQL. No separate search service is needed.

Choose a fingerprint that reflects similarity in your data. For example, use SimHash for text or a perceptual hash for images and video frames. For audio, supply compatible 64‑bit fingerprints of clips. Compare fingerprints produced by the same algorithm with the same settings. [Try changing the search radius in your browser](https://anycrude.github.io/pg_hqsphere/).

The HQ-Sphere Rust engine also computes 56-byte structural fingerprints and flags unusual patterns in files and streams. You can use the `hqs` CLI, the Rust crates or the [C interface](include/hq_sphere.h) without a database.

1. **Search.** GIN narrows the candidates. Keep `hq_hamming` in the query for exact results on the stored keys. The planner estimates candidate frequency under a model. A small bit distance alone cannot establish that two images or documents are similar.
2. **Compare.** The four coordinates of a projected word lie in the unit ball. `HQS1` combines nine harmonic coefficients with a quaternion. Some byte changes and block permutations produce the same fingerprint. Use a cryptographic digest when identity matters.
3. **Inspect.** `hq_scan` summarizes overlapping segments. `hq_scan_media` checks media trailers and supported low-bit patterns. Compression and encryption can look alike. Treat alerts as leads for review.

> **Why `pg_hqsphere`?** **`pg_`** (PostgreSQL 14–18) + **`hq`** (Harmonic Quaternion) + **`sphere`** (4D binary unit sphere).

---

## 60-Second Quick Start (`pg_hqsphere` for PostgreSQL)

### Option A: Docker (PostgreSQL 16 + `pg_hqsphere` preinstalled)
```bash
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
docker run --rm -e POSTGRES_PASSWORD=postgres -p 5432:5432 pg_hqsphere:pg16
```

### Option B: Build from Source (PGXS, PostgreSQL 14–18 on macOS / Linux)
```bash
cargo build --release -p hq-ffi
make -C pg_hqsphere
make -C pg_hqsphere install
```

### SQL Usage
```sql
CREATE EXTENSION pg_hqsphere;

-- 1. Exact 0% False-Negative pHash / SimHash / Hamming index (transactional GIN)
CREATE TABLE media_hashes (id bigserial PRIMARY KEY, hash bigint NOT NULL);
CREATE INDEX idx_media_mih
    ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

SELECT id, hq_hamming(hash, 1234567890123456789) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(1234567890123456789, 7)
  AND hq_hamming(hash, 1234567890123456789) <= 7
ORDER BY dist;

-- 2. Detect hidden plaintext/steganography inside uploaded blobs & media files
SELECT id, (s).*
FROM uploads, LATERAL hq_scan(payload) AS s
WHERE s.anomaly_count > 0;

SELECT id, (m).*
FROM media_uploads, LATERAL hq_scan_media(payload) AS m
WHERE m.lsb_suspicious OR m.trailing_bytes >= 16;

-- 3. Compare two binaries in SQL (XOR-invariant structure + block-order angle)
SELECT hq_d_inv(hq_fingerprint(blob_a), hq_fingerprint(blob_b))       AS d_inv,
       hq_delta_theta(hq_fingerprint(blob_a), hq_fingerprint(blob_b)) AS deg;
```

Full SQL reference, raw `EXPLAIN (ANALYZE, BUFFERS)` plans (uniform + skewed 1M clusters), and verification suite: **[`pg_hqsphere/README.md`](pg_hqsphere/README.md)** · **[`pg_hqsphere/BENCHMARKS_RAW.md`](pg_hqsphere/BENCHMARKS_RAW.md)** · **[`pg_hqsphere/sql/test_pg_hqsphere.sql`](pg_hqsphere/sql/test_pg_hqsphere.sql)**.

---

## Measured Benchmarks (Apple M1 Pro, 10-core)

All benchmarks are reproducible directly from this repository (`pg_hqsphere/sql/` and `examples/`).

### 1. Live PostgreSQL 14.20 — `pg_hqsphere` on `1,000,016` Uniform 64-Bit Hashes
Table: `42 MB` · GIN MIH Index (`hq_mih_gin_ops`): **`37 MB`** (smaller than the table, built in `3.11 s`) · **Zero planner hints** (`enable_seqscan = on`):

| Query | Auto-Selected Plan | Est. / Actual Candidates | Pruned | Buffers | Execution Time | Speedup | False Negatives |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| Baseline (`hq_hamming <= 7`) | `Seq Scan` | `— / 1,000,016` | `0.00%` | `5,406` | `38.855 ms` | `1.0×` | `0%` |
| **`&?` GIN MIH (`k = 3`, 4 probes)** | `Bitmap Index Scan` | `61` / **`76`** | **`99.992%`** | **`85`** | **`0.12–0.17 ms`** | **`230–321×`** | **`0%`** |
| **`&?` GIN MIH (`k = 7`, 68 probes)** | `Bitmap Index Scan` | `1,037` / **`1,009`** | **`99.90%`** | **`1,119`** | **`1.461 ms`** | **`26.6×`** | **`0%`** |
| **`&?` GIN MIH (`k = 11`, 548 probes)** | `Bitmap Index Scan` | `8,327` / **`8,103`** | **`99.19%`** | `5,822` | **`24.277 ms`** | **`1.6×`** | **`0%`** |
| **`&?` Prepared Generic Plan (`$1, 11`)** | `Bitmap Index Scan` | `8,327` / **`8,103`** | **`99.19%`** | `5,822` | **`24.724 ms`** | **`1.6×`** | **`0%`** |

### 2. Core Engine — Parallel 56-Byte Fingerprinting (`bench_throughput`, 256 MiB RAM)
```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_throughput
```
- Sequential `HQEngine`: `0.39 GB/s` · Parallel `rayon` (512 KB chunks): **`7.07 GB/s`** (**18.3× speedup**, bit-identical harmonics & quaternion).

### 3. Core Engine — Streaming X-Ray vs. 256-Bin Shannon Entropy (`bench_vs_shannon`)
```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_vs_shannon
```

| Workload | HQ-Sphere Stream (`O(1)` RAM) | Shannon Entropy (`H >= 6.8`, 256-bin) | Speedup |
| :--- | :--- | :--- | ---: |
| Pure Noise (8 MiB) | **390.1 MB/s** (`100.0%` noise, **`anom = 0`**) | 90.5 MB/s (`100.0%` noise) | **4.31×** |
| Stego 256 B ASCII in 8 MiB Noise | **402.6 MB/s** (`100.0%` noise, **`anom = 1`**, exact bytes) | 91.9 MB/s (`100.0%` noise, `non = 3`) | **4.38×** |
| UTF-8 Cyrillic (2 MiB) | **353.6 MB/s** (`0.0%` noise, `anom = 0`) | 257.3 MB/s (`0.0%` noise) | **1.37×** |
| `Cargo.lock` + SHA-256 Hex (2 MiB) | **367.7 MB/s** (`0.0%` noise, `anom = 0`) | 357.5 MB/s (`0.0%` noise) | **1.03×** |

### 4. Core Engine — Standalone In-Memory Exact Hamming Search (`bench_lsh` & `bench_mih`, 1M `u64` keys)
- `SphericalLSHIndex` (`k = 1`): **18.8×** speedup (**0% FN**)
- Flat CSR `MultiIndexHamming` (1M keys): **20.09×** at `k = 8`, **6.45×** at `k = 12`, **2.33×** at `k = 15` (**0% FN**)
- Compact `HQS3` disk format on `~/Code` (45,597 docs / 1.93M chunks): **`35 MB`** on disk, **58.7 ms** load, **2.20 ms** search.

### 5. Real-World Multi-Format Media Stego Auto-Detector (`hq_scan_media` / `hqs scan --media`)
Auto-detects **PNG**, **WebP** (lossless `VP8L` & lossy `VP8`), **BMP**, **WAV (8/16-bit PCM)**, and **JPEG** via magic bytes (16 MP OOM guard). Verified on real macOS photographs (`Big Sur Coastline` 356×356, `Big Sur Mountains`), real audio (`Funk.aiff` → 16-bit WAV), and a flat UI screenshot (`1024×241` PNG):

| Real Test Sample | Embedded Payload | Measured `RS est` | `Trailing` | Verdict (`hq_scan_media`) |
| :--- | :--- | ---: | ---: | :--- |
| Clean photo (`PNG` / `WebP VP8L` / `BMP`) | `0%` (clean) | **`0.42%`** | `0 B` | Clean (`0` FP) |
| Clean 16-bit WAV audio (`Funk.aiff`) | `0%` (clean) | **`0.18%`** | `0 B` | Clean (`0` FP) |
| Clean flat UI screenshot (`1024×241` PNG) | `0%` (clean, `flat=true`) | **`0.00%`** | `0 B` | Clean (`0` FP) |
| Real PNG photo · `10%` sequential LSB | `10%` sequential | **`16.58%`** (`Chi² 0.989`) | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| Real PNG photo · `20%` / `40%` random LSB | `20%` / `40%` scattered | **`20.41%` / `41.02%`** | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| Real WebP (`VP8L`) photo · `30%` random LSB | `30%` scattered | **`30.89%`** | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| Real BMP photo · `30%` random LSB | `30%` scattered | **`30.08%`** | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| Real 16-bit WAV audio · `30%` random LSB | `30%` scattered (2nd-order RS) | **`26.90%`** | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| Flat UI screenshot · `30%` random LSB | `30%` scattered (`flat→false`) | **`30.10%`** | `0 B` | **CAUGHT** (`lsb_suspicious`) |
| EOF trailer (`PNG` / `WebP` / `JPEG` / `WAV`) | `+537 B` ZIP after container EOF | `0.18%–0.42%` | **`537 B`** | **CAUGHT** (`trailing_bytes`) |

> **Honest detection boundary:** At `10%` scattered random LSB, `rs_payload_est` still measures `10.37%` accurately, while the default `lsb_suspicious` alarm gate sits at `12%` to avoid false positives on noisy photos (in SQL you can filter custom thresholds directly via `rs_payload_est > 0.08`). Lossy `JPEG` / `VP8` DCT stego is not covered by spatial LSB (`lsb_applicable = false`, EOF trailer check always active).

---

## Standalone HQ-Sphere Core (CLI, Rust Crate & C ABI)

HQ-Sphere maps every 64-bit word (`u64`) into a 4D unit ball via **4 branchless hardware `POPCNT` instructions** and extracts two complementary algebraic invariants: spherical harmonic band energies `(E0, E1, E2)` (invariant to bitwise inversion `XOR 0xFF` and block shuffling) and a non-commutative 4D unit quaternion `Q` (sensitive to even a single 8-byte adjacent block swap inside 100 MiB of noise while staying invariant to zero-padding).

```bash
cargo build --release

# 56-byte structural + quaternion fingerprint & binary diff
./target/release/hqs fingerprint --parallel binary.bin
./target/release/hqs compare --parallel build_a.bin build_b.bin

# O(1)-RAM streaming X-Ray & multi-format media LSB/EOF stego scanner
./target/release/hqs scan firmware_or_archive.bin
./target/release/hqs scan --media suspicious_photo.webp

# Portable .hqsnap directory snapshots, supply-chain audit (JSON / SARIF 2.1.0), algebraic diff & Postgres SQL export
./target/release/hqs snapshot ./repo --out v1.hqsnap
./target/release/hqs audit ./repo --sarif --strict > hqs.sarif
./target/release/hqs diff v1.hqsnap v2.hqsnap --strict
./target/release/hqs export v1.hqsnap --format sql | psql -d postgres

# Real-time stream/traffic anomaly watcher -> append-only .hqlog (96 B/window, per-record CRC32)
cat stream.bin | ./target/release/hqs watch --out traffic.hqlog --alerts-only --strict
./target/release/hqs export traffic.hqlog --format sql | psql -d postgres

# Compact HQS3 SimHash CSR-MIH index & search (.docx, .pdf, .rtf, .md, code)
./target/release/hqs index ~/Projects --out projects.hqs
./target/release/hqs search projects.hqs "quaternion projection" --max-k 15 --ext rs
./target/release/hqs cache status
```

Embed directly into C/C++, Go, Python, DuckDB, or SQLite via [`include/hq_sphere.h`](include/hq_sphere.h) and `target/release/libhq_sphere.a`.

---

## Repository Layout (Modular 5-Crate Cargo Workspace)

```text
pg_hqsphere/          # Native PostgreSQL PGXS extension (C gateway, SQL opclass &?, Dockerfile, META.json, raw EXPLAIN logs)
include/              # Standalone C ABI header (hq_sphere.h)
crates/
├── hq-core/          # Pure mathematical core (1 dep: rayon) — 56B HQS1, O(1) X-Ray, 0% FN MIH/LSH, SimHash
├── hq-stego/         # Pure-Rust 6-format media LSB + EOF trailer steganalysis (PNG, WebP, BMP, WAV, JPEG)
├── hq-artifact/      # Portable .hqsnap & .hqlog formats, supply-chain audit (JSON/SARIF 2.1.0), algebraic diff, SQL export, HQS3 search
├── hq-ffi/           # Zero-allocation extern "C" staticlib (libhq_sphere.a) powering pg_hqsphere & external bindings
└── hqs-cli/          # Zero-daemon CLI binary (`hqs`)
```

### ANYCRUDE HQ-Sphere Ecosystem
- **[`ANYCRUDE/pg_hqsphere`](https://github.com/ANYCRUDE/pg_hqsphere)** — Flagship PostgreSQL 14–18 extension, 5-crate Rust/C workspace & prebuilt `hqs` binaries ([landing](https://anycrude.github.io/pg_hqsphere/)).
- **[`ANYCRUDE/hqs-audit-action`](https://github.com/ANYCRUDE/hqs-audit-action)** — Drop-in GitHub Action (`@v1`) for PR supply-chain & media stego auditing with SHA-256 verified binary & SARIF 2.1.0 upload (~4 s CI runtime).
- **[`ANYCRUDE/hq-inspector`](https://github.com/ANYCRUDE/hq-inspector)** — Zero-backend client-side Web Inspector for `.hqsnap` directory audits, algebraic `v1 → v2` diffs & `.hqlog` stream timelines ([open live app](https://anycrude.github.io/hq-inspector/)).

For full mathematical proofs and empirical logs, see [HQ_SPHERE_SPEC.md](HQ_SPHERE_SPEC.md), [RESEARCH_LOG.md](RESEARCH_LOG.md), and [ROADMAP.md](ROADMAP.md).

---

## Unified Dual Licensing (Open Source & Commercial)

Both **`pg_hqsphere`** and **`HQ-Sphere Core`** share **one unified dual-license**:

1. **Open Source — GNU AGPL v3.0 ([LICENSE](LICENSE)):** Free for open-source projects, research, evaluation, and AGPL-3.0 services. Because both the core engine and extension are AGPL-3.0, re-wrapping `HQ-Sphere Core` into a proprietary database extension or closed SaaS still requires a Commercial License.
2. **Commercial License ([COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)):** Two clear tiers for closed-source production:
   - **`pg_hqsphere` Production Server License** — run `pg_hqsphere` in proprietary PostgreSQL backends without AGPL-3.0 disclosure.
   - **`HQ-Sphere Core` OEM / SDK License** — embed the Rust/C engine into proprietary DLP, EDR, SIEM, storage appliances, or other databases.

All third-party Rust dependencies in `Cargo.toml` use permissive licenses (`MIT` / `Apache-2.0`).

---

## Contributing

Contributions, PostgreSQL packaging/benchmarks, and bindings (DuckDB/SQLite/Python/Go) are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Contributor License Agreement (CLA.md)](CLA.md) before opening a pull request.
