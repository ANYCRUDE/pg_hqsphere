# HQ-Sphere Ecosystem & Roadmap

## Stabilization snapshot · 14 December 2026

This source tree is ahead of the `v0.2.0` Git tag. The Rust workspace still uses package version `0.2.0`. The PostgreSQL extension updates independently from `0.1.0` to `0.2.0`. These changes have not been published.

- Local checks covered Rust 1.88.0 for the locked graph, Rust 1.93.1 for release builds, a C caller and PostgreSQL 14–18. See [the build instructions](CONTRIBUTING.md) and [the migration notes](pg_hqsphere/README.md).
- The wire formats `HQS1`, `HQS3`, `HQSNAP01` and `HQSLOG01` are unchanged. Snapshots identify structural matches and gaps. The PR-14 candidate adds `HQSNAP02` with SHA-256 and retains `--legacy` for older readers.
- `scan --summary` bounds additional memory for a fixed window. A full report retains all segments. Use a single writer per log.
- PostgreSQL estimates MIH selectivity under an independent uniform model. Choose by [same-radius measurements](pg_hqsphere/BENCHMARKS_RAW.md), including generic prepared plans.
- Before a release, choose a new tag and matching CLI version, review dependency notices, verify all three platform archives in CI and then update the companion action. Later milestones below are proposals.

- **Landing Page:** https://anycrude.github.io/pg_hqsphere/
- **Documentation (Diátaxis):** https://anycrude.github.io/pg_hqsphere/docs/
- **GitHub Action:** https://github.com/ANYCRUDE/hqs-audit-action (`@v1`)
- **Zero-Backend Web Inspector:** https://anycrude.github.io/hq-inspector/ (https://github.com/ANYCRUDE/hq-inspector)

---

## Ecosystem Architecture: One Core → Portable Artifacts → Multiple Products

Everything in the **ANYCRUDE / HQ-Sphere** ecosystem builds on one lean 5-crate Rust/C workspace (`hq-core` has only 1 dependency: `rayon`; `hq-ffi` produces `libhq_sphere.a` + [`include/hq_sphere.h`](include/hq_sphere.h)) and shares one unified dual license:

```text
                       ┌─────────────────────────────────────────┐
                       │         HQ-Sphere Core (v0.2.0)         │
                       │  56B HQS1 · bounded scan summary        │
                       │  6-Format LSB/EOF Stego · 0% FN MIH/LSH │
                       └────────────────────┬────────────────────┘
                                            │
                  ┌─────────────────────────┴─────────────────────────┐
                  ▼                                                   ▼
   ┌──────────────────────────────┐                    ┌──────────────────────────────┐
   │  Portable Binary Artifacts   │                    │      Database Extensions     │
   │  (v0.2.0 — Shipped ✓)        │                    │    (SQL / ACID / Parquet)    │
   │  • .hqsnap (HQSNAP01, CRC32) │                    │  • pg_hqsphere (PG 14–18) ✓  │
   │  • .hqlog  (HQSLOG01, 96 B)  │                    │  • duckdb_hqsphere (v0.3)    │
   │  • JSONL / SARIF / SQL INSERT  │                    │  • sqlite_hqsphere (v0.3)    │
   └──────────────┬───────────────┘                    └──────────────────────────────┘
                  │
     ┌────────────┼────────────┬─────────────────────┐
     ▼            ▼            ▼                     ▼
 hqs-audit-    hqs watch   Format Adapter SDK   hq-inspector (shipped ✓)
  action@v1    (shipped ✓)  & Python/Go (v0.3)  Zero-backend pure-JS viewer
 (shipped ✓)   96 B/window  Custom adapters     for .hqsnap & .hqlog with
 PR SARIF      .hqlog pipe  for any file format live demos + CRC32 checks
```

---

## Historical record of `v0.1.0` and `v0.2.0`

These figures describe earlier runs, primarily on an Apple M1 Pro. Exact dates for the original measurements were not recorded. See the [current measured results](README.md) and [numerical guarantees](HQ_SPHERE_SPEC.md).

### `v0.1.0` — Core Engine & Native PostgreSQL Extension
- **Binary Core (`hq-core`):** 56-byte `HQS1` fingerprint (spherical harmonics + unit quaternion), **7.07 GB/s** on `rayon`, with rounding differences possible.
- **Streaming X-Ray (`hq-core`):** sliding-window classifier with 13-window contextual dipole gate (**390–444 MB/s**, **4.3–4.6× faster** than 256-bin Shannon entropy, verified across 13+ multilingual UTF-8/UTF-16 scripts + `Cargo.lock`, `0` false anomalies on 8 MiB pure noise, exact 256 B embedded-payload detection).
- **Multi-Format Media Steganalysis (`hq-stego` + `hq_scan_media`):** Auto-detecting **PNG, WebP (`VP8L`/`VP8`), BMP, WAV (8/16-bit PCM), and JPEG** detector combining Fridrich **RS Steganalysis** (1st-order spatial for pixels, 2nd-order curvature for 16-bit PCM audio), **Chi-Square PoV**, flat-synthetic guard, 16 MP OOM cap, and deterministic **EOF trailing-payload detection** (`IEND`, `EOI 0xFFD9`, RIFF).
- **Zero-FN Indexes (`hq-core`):** `SphericalLSHIndex<T>` (`k = 1..3`) and Flat Inline-Key CSR `MultiIndexHamming<T>` (`k = 4..15`, **0% False Negatives**).
- **PostgreSQL Extension (`pg_hqsphere/`):** PGXS extension with custom GIN operator class `hq_mih_gin_ops` (`&?`) + analytical `RESTRICT` selectivity estimator (auto `Bitmap Index Scan` across `k = 0..11` including generic `PREPARE` plans — verified on both **1M uniform** and **1M skewed/clustered** datasets in [`pg_hqsphere/BENCHMARKS_RAW.md`](pg_hqsphere/BENCHMARKS_RAW.md), **0% FN**), `META.json` for PGXN, multi-stage `Dockerfile`, and live PostgreSQL 16 CI job.

### `v0.2.0` — 5-Crate Workspace, Portable Artifacts & Companion Ecosystem
- **5-Crate Modular Cargo Workspace:** Split into `hq-core` (1 dep: `rayon`), `hq-stego`, `hq-ffi` (`2.0 MB` `pg_hqsphere.so`, Docker PG 16 CI 2.5× faster), `hq-artifact`, and `hqs-cli`, with prebuilt Linux `x86_64` GitHub Releases + SHA-256 checksums.
- **`.hqsnap` (`HQSNAP01` + IEEE CRC32):** `hqs snapshot`, `hqs audit [--json|--sarif|--strict]` (SARIF 2.1.0, exit code `2`), algebraic `hqs diff` (`XOR_OBF`, `REORDER`, `NEW_ALERT`), and `hqs export --format jsonl|sql` directly into `pg_hqsphere`.
- **`.hqlog` (`HQSLOG01`, exact `96 B/record` + per-record IEEE CRC32, single writer, incomplete last records tolerated on read):** `hqs watch` streaming anomaly collector (`ENCRYPTION_BURST`, `EMBEDDED_ANOMALY`, `STRUCTURAL_SHIFT`) + auto-detecting `hqs export`.
- **Companion Public Repositories:**
  - [`ANYCRUDE/hqs-audit-action`](https://github.com/ANYCRUDE/hqs-audit-action) (`@v1`): GitHub Action for SHA-256-checked CLI installation and local SARIF generation. Upload is a separate step.
  - [`ANYCRUDE/hq-inspector`](https://github.com/ANYCRUDE/hq-inspector): zero-backend client-side pure-JS `DataView` viewer for `.hqsnap` & `.hqlog` with built-in Rust-generated live demos.
- **Documentation Portal:** Diátaxis bilingual (EN/RU) docs at https://anycrude.github.io/pg_hqsphere/docs/.

> *Note:* Earlier R&D experiments with local ONNX neural RAG (`multilingual-e5-small`, [RESEARCH_LOG.md](RESEARCH_LOG.md) Замер #9) and an embedded WebGL 3D UI (`hqs ui`) were intentionally removed from core to keep `pg_hqsphere` and `HQ-Sphere Core` minimal, zero-daemon, dependency-light, and focused on PostgreSQL and binary/Hamming infrastructure.

---

## `v0.2.x` — Packaging & Distribution Polish
- **PGXN & Packages:** Publish to PGXN from [`pg_hqsphere/META.json`](pg_hqsphere/META.json), prebuilt `.deb`/`.rpm` packages for PG 14–18, multi-arch GHCR Docker images (`amd64`/`arm64`), and multi-version CI matrix (PG 15, 16, 17, 18).
- **Comparative Benchmarks:** Reproducible head-to-head plans comparing `pg_hqsphere` GIN MIH vs `SP-GiST` / BK-tree / `pgvector` binary vectors on skewed real-world `pHash` corpora.
- **Machine-Readable CLI & MCP (`hqs mcp`):** `--json` flag across remaining commands (`fingerprint`, `compare`, `scan`, `search`, `cache`) and embedded `stdio` JSON-RPC MCP server for AI security & coding agents.

---

## `v0.3.0` — Format Adapter SDK, Multi-Engine Bindings & Binary Triage

### Track 1 — Format Adapter SDK (`hq-stego` Pluggable Trait & C Sample Plane API)
Enable community contributors and commercial OEM customers to add steganography, EOF-trailer, and substream inspection for **any file format** (standard or proprietary) in ~30–80 lines of code without re-implementing steganalysis math:
- **`trait FormatAdapter` & `MediaRegistry` in `crates/hq-stego`:**
  - Clean compile-time trait (`id()`, `matches(head: &[u8])`, `inspect(data: &[u8]) -> AdapterOutput`) returning container EOF trailer length plus optional decoded 8-bit pixel planes or 16-bit PCM sample buffers.
  - Migrate all 6 built-in formats (`PNG`, `WebP VP8L/VP8`, `BMP`, `WAV PCM`, `JPEG`) onto `FormatAdapter` with zero runtime overhead and 100% backward compatibility across `pg_hqsphere`, `hqs`, and `.hqsnap`.
  - Every custom adapter automatically inherits the shared `hq-stego` engine: Fridrich RS Steganalysis, Chi-Square PoV, 2nd-order PCM RS, flat-UI synthetic guard (`is_flat_synthetic`), and hard OOM caps (`16 MP` / `2M` samples).
- **Recursive Substream Extraction (`extract_substreams`) for Containers:**
  - Optional adapter hook for compound formats (**PDF**, **ZIP/DOCX**, **MP4/MOV/MKV**, **TIFF**, **FLAC**, **GIF**, **DICOM**, **ELF/PE**) so embedded images, streams, or payloads are routed back through `hq_scan` + `hq_scan_media`.
- **C ABI Low-Level Engine Entrypoint (`include/hq_sphere.h`):**
  - Expose `hq_analyze_lsb_u8_plane(...)` and `hq_analyze_lsb_i16_pcm(...)` so C/C++/Go/Python/OEM services can decode proprietary containers in their own language and feed raw sample planes directly into HQ-Sphere's RS + Chi-Square engine.
- **Explicit Security Boundary (PostgreSQL Safety):**
  - **No dynamic `.so` / WASM plugin loading inside PostgreSQL.** Inside `pg_hqsphere.so`, adapters are registered statically at compile time via Cargo feature flags so the extension stays ~`2 MB`, deterministic, and safe inside the `postgres` backend process.
- **Developer Experience:** Reference template `examples/custom_adapter.rs`, contributor guide in `/docs/`, and starter community adapters prioritized by real user issues (candidates: `TIFF`, `FLAC`, `GIF`, `PDF` substreams, `MP4` atom EOF).

### Track 2 — Database & Language Bindings (thin wrappers over `include/hq_sphere.h`)
- **`duckdb_hqsphere`:** DuckDB extension for scanning Parquet/S3 data lakes and querying millions of `.hqsnap` / `.hqlog` records & `pHash` columns analytically.
- **`sqlite_hqsphere`:** Loadable SQLite extension for edge/desktop apps and local forensic databases.
- **`pyhqsphere` (`PyO3`/`maturin`) & `go-hqsphere` (`cgo`):** `pip install hq-sphere` and Go module for SecOps pipelines, Jupyter notebooks, and DLP/EDR gateways.

### Track 3 — 3-Layer Read-Only Binary Triage (`hqs av`)
- **Layer 1 (Exact Hash):** `SHA-256` lookup against user-supplied public feeds (MalwareBazaar / external `.hdb`/`.hsb`, strictly external downloads to preserve license purity).
- **Layer 2 (Byte/String Signatures):** Parallel `Aho-Corasick` scanner for webshells, droppers, and scripts.
- **Layer 3 (HQ-Sphere Harmonic Heuristics):** Packer/crypter detection (Mach-O/ELF/PE stub + high-entropy payload), polyglot & trailing-payload detection, XOR-invariant `(E0, E1, E2)` clustering, and user-built `.hqsig` structural signature databases via `SphericalLSHIndex`.

### Track 4 — Incremental `HQS3` Search & Scale
- Incremental `HQS3` updates (`(mtime, size)` tracking) + `mmap` reader for instant cold-start on 10M+ chunks + `.xlsx`/`.pptx`/`.html` extractors.
