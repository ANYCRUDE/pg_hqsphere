# `pg_hqsphere` & HQ-Sphere

**English** | **[Русский](README.ru.md)**

[![License: AGPL v3 / Commercial](https://img.shields.io/badge/license-AGPL--3.0%20%7C%20Commercial-blue.svg)](COMMERCIAL_LICENSE.md)
[![PostgreSQL 14-18](https://img.shields.io/badge/PostgreSQL-14%E2%80%9318-336791.svg)](pg_hqsphere/README.md)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)

**`pg_hqsphere`** helps you find similar text, images, video frames and audio clips directly in PostgreSQL 14–18. Store 64‑bit fingerprints in a `bigint` column and set the number of bits that may differ in SQL. No separate search service is needed.

Choose a fingerprint that reflects similarity in your data. For example, use SimHash for text or a perceptual hash for images and video frames. For audio, supply compatible 64‑bit fingerprints of clips. Compare fingerprints produced by the same algorithm with the same settings. [Try changing the search radius in your browser](https://anycrude.github.io/pg_hqsphere/).

The HQ-Sphere Rust engine also computes 56-byte structural fingerprints and flags unusual patterns in files and streams. You can use the `hqs` CLI, the Rust crates or the [C interface](include/hq_sphere.h) without a database.

1. **Search.** GIN narrows the candidates. Keep `hq_hamming` in the query for exact results on the stored keys. The planner estimates candidate frequency under a model. A small bit distance alone cannot establish that two images or documents are similar.
2. **Compare.** The four coordinates of a projected word lie in the unit ball. `HQS1` combines nine harmonic coefficients with a quaternion. Some byte changes and block permutations produce the same fingerprint. Use a cryptographic digest when identity matters.
3. **Inspect.** `hq_scan` summarizes overlapping segments. `hq_scan_media` checks media trailers and supported low-bit patterns. Compression and encryption can look alike. Treat alerts as leads for review.

**Version 0.2.1.** Build the PostgreSQL extension from source. The archives on the [releases page](https://github.com/ANYCRUDE/pg_hqsphere/releases) contain the `hqs` CLI. PostgreSQL extension `0.2.1` adds `hq_mih_probes_tight` alongside the original probe function. See the [upgrade instructions](pg_hqsphere/README.md) and [prepared query example](pg_hqsphere/sql/prepare_radius.sql).

## Try PostgreSQL

Run from the repository root. This disposable Docker example uses trust authentication inside an isolated container. Keep it off the network. In a second terminal run `docker exec -it hqs-demo psql -U postgres` when PostgreSQL is ready. Stop the example with `docker stop hqs-demo`.

```bash
docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
docker run --rm --network none -e POSTGRES_HOST_AUTH_METHOD=trust --name hqs-demo pg_hqsphere:pg16
```

For a PGXS installation, use Rust 1.88+, a C compiler, the target server headers and its `pg_config`. The last command installs the extension files into that PostgreSQL installation. Build in a clean directory for each major version.

```bash
pg_config --version
cargo build --locked --release -p hq-ffi
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" PG_CFLAGS=-Werror
make -C pg_hqsphere PG_CONFIG="$(command -v pg_config)" install
```

Run the SQL below in a fresh test session. The radius query returns `(1, 0)` and `(2, 1)`. The last expression returns zero for complementary full words. A scan of four rows can be cheaper than an index lookup.

```sql
CREATE EXTENSION IF NOT EXISTS pg_hqsphere;
CREATE TEMP TABLE media_hashes (id integer PRIMARY KEY, hash bigint NOT NULL);
INSERT INTO media_hashes VALUES (1, 0), (2, 1), (3, 3), (4, -1);
CREATE INDEX media_mih ON media_hashes USING gin (hq_mih_tokens(hash) hq_mih_gin_ops);

SELECT id, hq_hamming(hash, 0) AS dist
FROM media_hashes
WHERE hq_mih_tokens(hash) &? hq_mih_probes(0, 1)
  AND hq_hamming(hash, 0) <= 1
ORDER BY dist, id;

SELECT * FROM hq_scan(convert_to('hello', 'UTF8'));
SELECT * FROM hq_scan_media(decode('ffd8ffd9', 'hex'));
SELECT hq_d_inv(hq_fingerprint(decode('0000000000000000', 'hex')),
                hq_fingerprint(decode('ffffffffffffffff', 'hex'))) AS d_inv;
```

Use the MIH predicate only for `k = 0..15`. For larger radii use `WHERE hq_hamming(hash, query_key) <= k` alone. For busy clusters and prepared statements benchmark both plans at the same radius. See [the query guide](pg_hqsphere/README.md) and [measured plans](pg_hqsphere/BENCHMARKS_RAW.md).

## Local CLI walkthrough

The commands use a new temporary directory and print its path. They need Rust 1.88+ and a POSIX shell. Review generated SQL before running it against a database.

```bash
cargo build --locked --release -p hqs-cli -p hq-ffi
hqs=./target/release/hqs
demo=$(mktemp -d)
mkdir "$demo/files"
printf 'quaternion projection\n' > "$demo/files/notes.txt"
"$hqs" fingerprint "$demo/files/notes.txt"
"$hqs" scan --summary "$demo/files/notes.txt"
"$hqs" index "$demo/files" --out "$demo/code.hqs"
"$hqs" search "$demo/code.hqs" "quaternion projection" --max-k 0
"$hqs" snapshot "$demo/files" --out "$demo/one.hqsnap" --json
"$hqs" audit "$demo/one.hqsnap" --sarif --strict > "$demo/audit.sarif"
printf 'second line\n' >> "$demo/files/notes.txt"
"$hqs" snapshot "$demo/files" --out "$demo/two.hqsnap"
"$hqs" diff "$demo/one.hqsnap" "$demo/two.hqsnap" --json --strict
"$hqs" watch "$demo/files/notes.txt" --out "$demo/input.hqlog" --jsonl
"$hqs" export "$demo/one.hqsnap" --format sql > "$demo/snapshot.sql"
"$hqs" export "$demo/input.hqlog" --format jsonl > "$demo/log.jsonl"
printf '%s\n' "$demo"
```

### How to read the results

- `audit` and `snapshot` distinguish scanned files and size skips. The default limit is 64 MiB per file. `complete` describes recorded entries. Policy exclusions such as `.git`, `target`, `node_modules` and symlinks are outside those counts. I/O errors fail the command.
- `snapshot` writes `HQSNAP02`. Use `--legacy` for older readers. Check `diff --json` for `integrity_mode` and `structural_match_count`. JSONL includes available SHA-256 digests. SQL keeps the original columns. Use `--format sql-sha256` for a separate table with digests.
- Exit 0 means success, 1 means a usage, I/O or format error, and 2 means a qualifying finding in `--strict` mode. `audit` gates on High, `diff` on new High alerts and `watch` on noise bursts or embedded anomalies. A size skip alone does not return 2.
- `hqs scan --summary` and `HQStreamAnalyzer::scan_with_segments` use bounded additional memory at a fixed window size. A full report retains segments. Noise share weights segment lengths including overlaps. `hqs watch` needs one writer per log. A partial last record can be ignored on read. Appending to a torn log fails.
- `hqs index` extracts supported text up to 25 MiB per source. `search --max-k` accepts 0–64 and scans keys directly from 16. Missing or changed source chunks can suppress previews. Matching SimHash keys are not proof of identical text.
- `HQEngine::process_bytes` and `process_reader` are the scalar serialization reference. Parallel reductions may round differently. Complementing every bit of every full word preserves `d_inv` within rounding. A partial final word is zero-padded after inversion. JPEG and lossy WebP provide trailer checks only.

## Interpreting local measurements

For plain text hqs search checks the chunk boundary and SimHash in the prefix read. A later NUL or invalid UTF-8 can exclude that file on re-indexing even when an early preview is available. A stale hit can retain its offset without a preview.

HQS1 (56 bytes) can match even for A → D. Two HQSNAP02 snapshots also require equal SHA-256 digests for unchanged_count. With two HQSNAP01 files this count remains structural. With mixed versions it is zero. Check byte_verified_unchanged_count and unanalyzed_count separately. Only new High alerts make diff --strict return 2. CRC32 detects accidental corruption. Trust the snapshot source before relying on stored digests.

Compare the same key, radius and ordered output on the same server. Measure planning and execution separately. GIN can reduce distance checks on uniform keys. A frequent key can make a direct scan faster even at k = 7. Worker startup depends on the plan and settings. A complete radius query requires a valid index and a final Hamming filter on stored 64-bit keys. Hash collisions limit interpretation.

bench_vs_shannon recomputes a 256-bin histogram per 256-byte window, stride 128, H ≥ 6.8. It measures MiB/s and compares a fraction of windows with a segment-length share. For 256 ASCII bytes in 8 MiB of seeded noise, 128 offsets yield 128 overlaps, 118 full covers and one exact interval. A detection need not locate both boundaries.

Five container families, six paths. Trailer and low-bit checks apply to PNG (expanded to 8-bit channels, 16-bit reduced to 8), uncompressed BMP (8/24/32 bits), PCM WAV (8/16 bits, 1–8 channels) and WebP VP8L. JPEG and WebP VP8 support trailer checks only. Limits of 16,777,216 decoded pixels and 2,000,000 samples per channel do not cap total process memory.

On eight synthetic RGB sources encoded as PNG, BMP and VP8L, the seeded test flags 0/24, 9/24 and 24/24 at 0%, 10% and 30% random replacement. These are correlated encodings. Real photo error rates remain unknown.

`cargo test --locked -p hq-stego --test stego_tests seeded_synthetic_rgb_detection_matrix -- --exact --nocapture`

`cargo run --locked --release --example bench_vs_shannon`

## Repository Layout (Modular 5-Crate Cargo Workspace)

```text
pg_hqsphere/          # Native PostgreSQL PGXS extension (C gateway, SQL opclass &?, Dockerfile, META.json, raw EXPLAIN logs)
include/              # Standalone C ABI header (hq_sphere.h)
crates/
├── hq-core/          # Pure mathematical core (1 dep: rayon) — 56B HQS1, stream summaries, MIH/LSH (64-bit keys), SimHash
├── hq-stego/         # Five media families, six paths. JPEG and WebP VP8 check trailers only.
├── hq-artifact/      # Portable .hqsnap & .hqlog formats, supply-chain audit (JSON/SARIF 2.1.0), algebraic diff, SQL export, HQS3 search
├── hq-ffi/           # Caller-owned buffers, extern "C" staticlib (libhq_sphere.a) powering pg_hqsphere & external bindings
└── hqs-cli/          # Zero-daemon CLI binary (`hqs`)
```

### ANYCRUDE HQ-Sphere Ecosystem
- **[`ANYCRUDE/pg_hqsphere`](https://github.com/ANYCRUDE/pg_hqsphere)** — PostgreSQL and Rust sources.
- **[`ANYCRUDE/hqs-audit-action`](https://github.com/ANYCRUDE/hqs-audit-action)** — The Action creates a local SARIF 2.1.0 file. Uploading requires a separate step and permissions. Review paths, locations and rule messages first. The same-release SHA-256 checks archive bytes without independently authenticating the publisher. The Action ref and CLI tag are separate. The Action defaults to v0.2.1 on Linux arm64 and v0.2.0 elsewhere. Linux arm64 requires a published archive.
- **[`ANYCRUDE/hq-inspector`](https://github.com/ANYCRUDE/hq-inspector)** — Inspector parses files in the browser. The page requests external fonts. Uploaded reports may reveal filenames, sizes, fingerprints and alert metadata.

For full mathematical proofs and empirical logs, see [HQ_SPHERE_SPEC.md](HQ_SPHERE_SPEC.md), [RESEARCH_LOG.md](RESEARCH_LOG.md), and [ROADMAP.md](ROADMAP.md).

---

## Unified Dual Licensing (Open Source & Commercial)

Both **`pg_hqsphere`** and **`HQ-Sphere Core`** share **one unified dual-license**:

1. **Open Source — GNU AGPL v3.0 ([LICENSE](LICENSE)):** Free for open-source projects, research, evaluation, and AGPL-3.0 services. Because both the core engine and extension are AGPL-3.0, re-wrapping `HQ-Sphere Core` into a proprietary database extension or closed SaaS still requires a Commercial License.
2. **Commercial License ([COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md)):** Two clear tiers for closed-source production:
   - **`pg_hqsphere` Production Server License** — run `pg_hqsphere` in proprietary PostgreSQL backends without AGPL-3.0 disclosure.
   - **`HQ-Sphere Core` OEM / SDK License** — embed the Rust/C engine into proprietary DLP, EDR, SIEM, storage appliances, or other databases.

Review license expressions against `Cargo.lock` before distribution. Three transitive packages include `Unicode-3.0`.

---

## Contributing

Contributions, PostgreSQL packaging/benchmarks, and bindings (DuckDB/SQLite/Python/Go) are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Contributor License Agreement (CLA.md)](CLA.md) before opening a pull request.
