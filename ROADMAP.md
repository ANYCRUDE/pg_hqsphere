# HQ-Sphere Ecosystem & Roadmap

**Baseline:** `v0.1.0` (`master`, 38/38 Rust tests + live PostgreSQL 14.20 & Docker PG 16 `pg_hqsphere` verification, 0 compiler/clippy/rustdoc warnings, unified `AGPL-3.0 + Commercial` dual license).

---

## Ecosystem Architecture: One Core → Portable Artifacts → Multiple Products

Everything in the **ANYCRUDE / HQ-Sphere** ecosystem builds on one zero-dependency-bloat Rust/C core (`libhq_sphere.a` + [`include/hq_sphere.h`](include/hq_sphere.h)) and shares one unified dual license:

```text
                       ┌─────────────────────────────────────────┐
                       │         HQ-Sphere Core (v0.1.0)         │
                       │  56B HQS1 (7+ GB/s) · O(1) X-Ray ·      │
                       │  6-Format LSB/EOF Stego · 0% FN MIH/LSH │
                       └────────────────────┬────────────────────┘
                                            │
                  ┌─────────────────────────┴─────────────────────────┐
                  ▼                                                   ▼
   ┌──────────────────────────────┐                    ┌──────────────────────────────┐
   │  Portable Binary Artifacts   │                    │      Database Extensions     │
   │  (v0.2.0 — Core Glue Layer)  │                    │    (SQL / ACID / Parquet)    │
   │  • .hqsnap (dir/repo audit)  │                    │  • pg_hqsphere (PG 14–18) ✓  │
   │  • .hqlog  (stream/traffic)  │                    │  • duckdb_hqsphere (v0.3)    │
   │  • JSONL / SARIF / SQL COPY  │                    │  • sqlite_hqsphere (v0.3)    │
   └──────────────┬───────────────┘                    └──────────────────────────────┘
                  │
     ┌────────────┼────────────┬─────────────────────┐
     ▼            ▼            ▼                     ▼
  hqs audit    hqs watch   Python / Go SDK      hq-inspector (separate repo)
 (CI/CD &     (traffic &   (PyO3 / cgo for     Read-only TUI / Web viewer for
 supply-chain  log sensor,  DLP, SecOps &      .hqsnap & .hqlog — keeps core
 GitHub Act.)  mmap logs)   ML pipelines)      100% lean & zero-daemon
```

---

## Completed in `v0.1.0`
- **Binary Core (`hq_core` + `hq_parallel`):** 56-byte `HQS1` fingerprint (spherical harmonics + unit quaternion), **7.07 GB/s** on `rayon`, bit-identical to sequential engine.
- **Streaming X-Ray (`hq_stream`):** `O(1)`-RAM sliding-window classifier with 13-window contextual dipole gate (**390–444 MB/s**, **4.3–4.6× faster** than 256-bin Shannon entropy, verified across 13 multilingual UTF-8/UTF-16 scripts + `Cargo.lock`, `0` false anomalies on 8 MiB pure noise, exact 256 B embedded-payload detection).
- **Multi-Format Media Steganalysis (`hq_steganalysis` + `hq_scan_media`):** Auto-detecting **PNG, WebP (`VP8L`/`VP8`), BMP, WAV (8/16-bit PCM), and JPEG** detector combining Fridrich **RS Steganalysis** (1st-order spatial for pixels, 2nd-order curvature for 16-bit PCM audio), **Chi-Square PoV**, flat-synthetic guard, and deterministic **EOF trailing-payload detection** (`IEND`, `EOI 0xFFD9`, RIFF).
- **Zero-FN Indexes (`hq_index` + `hq_mih`):** `SphericalLSHIndex<T>` (`k = 1..3`) and Flat Inline-Key CSR `MultiIndexHamming<T>` (`k = 4..15`, **20.09×** at `k=8`, **6.45×** at `k=12` on 1M keys, **0% False Negatives**).
- **C ABI (`src/ffi.rs` + `include/hq_sphere.h` + `libhq_sphere.a`):** panic-safe zero-allocation `extern "C"` interface for PostgreSQL, DuckDB, SQLite, C/C++, Go, and Python.
- **PostgreSQL Extension (`pg_hqsphere/`):** Production PGXS extension with custom GIN operator class `hq_mih_gin_ops` (`&?`) + analytical `RESTRICT` selectivity estimator (auto `Bitmap Index Scan` across `k = 0..11` including generic `PREPARE` plans — verified on both **1M uniform** and **1M skewed/clustered** datasets in [`pg_hqsphere/BENCHMARKS_RAW.md`](pg_hqsphere/BENCHMARKS_RAW.md), **0% FN**), 56-byte `hq_fingerprint`, `hq_scan` & `hq_scan_media`, `META.json` for PGXN, multi-stage `Dockerfile`, and live PostgreSQL 16 CI job.
- **Compact Local Search (`hq_search`):** `HQS3` format (16 B/chunk, lazy disk snippets, **35 MB** for 1.93M chunks), `.docx`/`.pdf`/`.rtf`/code extractors, unified `~/.cache/hq-sphere/manifest.json` + `hqs cache`.

> *Note:* Earlier R&D experiments with local ONNX neural RAG (`multilingual-e5-small`, [RESEARCH_LOG.md](RESEARCH_LOG.md) Замер #9) and an embedded WebGL 3D UI (`hqs ui`) were intentionally removed from core to keep `pg_hqsphere` and `HQ-Sphere Core` minimal, zero-daemon, dependency-light, and focused on PostgreSQL and binary/Hamming infrastructure. Future UI viewers live as separate read-only consumers of `.hqsnap` / `.hqlog` / JSONL.

---

## `v0.2.0` — Portable Artifacts (`.hqsnap` & `.hqlog`), Supply-Chain Audit & PGXN Distribution

### Track 1 — `pg_hqsphere` Distribution & PostgreSQL Ecosystem
- **PGXN & Packages:** PGXN release tarball (building from [`pg_hqsphere/META.json`](pg_hqsphere/META.json)), prebuilt `.deb`/`.rpm` packages for PG 14–18, multi-arch GHCR Docker images (`amd64`/`arm64`), and multi-version CI matrix (PG 15, 16, 17, 18).
- **Comparative Benchmarks:** Reproducible head-to-head plans comparing `pg_hqsphere` GIN MIH vs `SP-GiST` / BK-tree / `pgvector` binary vectors on skewed real-world `pHash` corpora.
- **Direct Artifact Ingestion:** `COPY` / import workflow from `.hqsnap` and `.hqlog` directly into PostgreSQL tables for fleet-wide querying and historical diffing.

### Track 2 — Portable Binary Artifact Formats (`.hqsnap` & `.hqlog`) + `--json`
- **`.hqsnap` (Directory / Repository Integrity Snapshot):**
  - Single compact binary snapshot (~100 B/file: relative path, byte size, 56-byte `HQS1`, `hq_scan` anomaly summary, `hq_scan_media` LSB/EOF verdict, CRC32 footer) — a 10,000-file repository compresses into **~1 MB**.
  - `hqs snapshot <dir> --out repo.hqsnap` — parallel `rayon` directory scan at multi-GB/s.
  - `hqs diff old.hqsnap new.hqsnap [--json]` — structural diff separating benign text edits from binary tampering (`d_inv` vs `delta_theta`), newly injected encrypted payloads, or media LSB/EOF stego.
  - `hqs audit <dir|repo.hqsnap> [--sarif|--json]` — supply-chain & upload-folder auditor (packaged as a drop-in **GitHub Action** for PR artifact checks).
- **`.hqlog` (Append-Only Streaming & Traffic Telemetry Log):**
  - Fixed-size append-only binary records (~72 B/window: UTC timestamp, `source_id`, byte offset, 56-byte `HQS1`, anomaly bitmask) — 1M windows ≈ **72 MB**, `O(1)` append without any database daemon, `mmap` random-access read.
  - `hqs watch` — streaming collector over `stdin`, named pipes, log tails, or packet/stream captures writing `.hqlog` + optional real-time `JSONL` alerts for sudden encryption bursts (ransomware/exfiltration) or hidden payloads.
- **Machine-Readable CLI & MCP (`hqs mcp`):**
  - `--json` flag across `fingerprint`, `compare`, `scan`, `search`, `snapshot`, `diff`, and `cache status`.
  - Embedded `stdio` JSON-RPC MCP server (`hqs mcp`) exposing `hq_scan_file`, `hq_scan_media`, `hq_fingerprint`, `hq_compare`, `hq_snapshot_diff`, and `hq_search` directly to AI security & coding agents.

---

## `v0.3.0` — Multi-Engine Bindings, Binary Triage & Separate Visual Inspector

### Track 3 — Database & Language Bindings (thin wrappers over `include/hq_sphere.h`)
- **`duckdb_hqsphere`:** DuckDB extension for scanning Parquet/S3 data lakes and querying millions of `.hqsnap` / `.hqlog` records & `pHash` columns analytically.
- **`sqlite_hqsphere`:** Loadable SQLite extension for edge/desktop apps and local forensic databases.
- **`pyhqsphere` (`PyO3`/`maturin`) & `go-hqsphere` (`cgo`):** `pip install hq-sphere` and Go module for SecOps pipelines, Jupyter notebooks, and DLP/EDR gateways.

### Track 4 — 3-Layer Read-Only Binary Triage (`hqs av`)
- **Layer 1 (Exact Hash):** `SHA-256` lookup against user-supplied public feeds (MalwareBazaar / external `.hdb`/`.hsb`, strictly external downloads to preserve license purity).
- **Layer 2 (Byte/String Signatures):** Parallel `Aho-Corasick` scanner for webshells, droppers, and scripts.
- **Layer 3 (HQ-Sphere Harmonic Heuristics):** Packer/crypter detection (Mach-O/ELF/PE stub + high-entropy payload), polyglot & trailing-payload detection, XOR-invariant `(E0, E1, E2)` clustering, and user-built `.hqsig` structural signature databases via `SphericalLSHIndex`.

### Track 5 — Decoupled Visual Inspector (`hq-inspector`, separate repository)
- Standalone read-only TUI / Web UI that consumes `.hqsnap`, `.hqlog`, and `JSONL` exports (timeline of traffic/entropy anomalies, directory diff tree, media stego flags) — keeping `pg_hqsphere` and `HQ-Sphere Core` permanently small, zero-daemon, and production-hardened.

### Track 6 — Incremental `HQS3` Search & Scale
- Incremental `HQS3` updates (`(mtime, size)` tracking) + `mmap` reader for instant cold-start on 10M+ chunks + `.xlsx`/`.pptx`/`.html` extractors.
