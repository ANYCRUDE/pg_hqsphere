# HQ-Sphere Roadmap

**Baseline:** `v0.1.0` (`master`, 38/38 Rust tests + live PostgreSQL 14.20 `pg_hqsphere` verification, 0 compiler/clippy/rustdoc warnings, AGPL-3.0 + Commercial dual license).

## Completed in `v0.1.0`
- **Binary Core (`hq_core` + `hq_parallel`):** 56-byte `HQS1` fingerprint (spherical harmonics + unit quaternion), **7.07 GB/s** on `rayon`, bit-identical to sequential engine.
- **Streaming X-Ray (`hq_stream`):** `O(1)`-RAM sliding-window classifier with 13-window contextual dipole gate (**390–444 MB/s**, **4.3–4.6× faster** than 256-bin Shannon entropy, verified across 13 multilingual UTF-8/UTF-16 scripts + `Cargo.lock`, `0` false anomalies on 8 MiB pure noise, exact 256 B embedded-payload detection).
- **Multi-Format Media Steganalysis (`hq_steganalysis` + `hq_scan_media`):** Auto-detecting **PNG, WebP (`VP8L`/`VP8`), BMP, WAV (8/16-bit PCM), and JPEG** detector combining Fridrich **RS Steganalysis** (1st-order spatial for pixels, 2nd-order curvature for 16-bit PCM audio), **Chi-Square PoV**, flat-synthetic guard, and deterministic **EOF trailing-payload detection** (`IEND`, `EOI 0xFFD9`, RIFF).
- **Zero-FN Indexes (`hq_index` + `hq_mih`):** `SphericalLSHIndex<T>` (`k = 1..3`) and Flat Inline-Key CSR `MultiIndexHamming<T>` (`k = 4..15`, **20.09×** at `k=8`, **6.45×** at `k=12` on 1M keys, **0% False Negatives**).
- **C ABI (`src/ffi.rs` + `include/hq_sphere.h` + `libhq_sphere.a`):** panic-safe zero-allocation `extern "C"` interface for PostgreSQL, DuckDB, SQLite, C/C++, Go, and Python.
- **PostgreSQL Extension (`pg_hqsphere/`):** Production PGXS extension with custom GIN operator class `hq_mih_gin_ops` (`&?`) + exact `RESTRICT` selectivity estimator (auto `Bitmap Index Scan` across `k = 0..11` including generic `PREPARE` plans — **up to 321× faster** at `k = 3`, **26.6× faster** at `k = 7` on 1M rows, **0% FN**), 56-byte `hq_fingerprint`, `hq_scan` stego X-Ray, multi-stage `Dockerfile`, and live PostgreSQL 16 CI job.
- **Compact Local Search (`hq_search`):** `HQS3` format (16 B/chunk, lazy disk snippets, **35 MB** for 1.93M chunks), `.docx`/`.pdf`/`.rtf`/code extractors, unified `~/.cache/hq-sphere/manifest.json` + `hqs cache`.

> *Note:* Earlier R&D experiments with local ONNX neural RAG (`multilingual-e5-small`, [RESEARCH_LOG.md](RESEARCH_LOG.md) Замер #9) and a local WebGL 3D UI (`hqs ui`) were intentionally removed from core to keep `pg_hqsphere` and `HQ-Sphere Core` minimal, zero-daemon, dependency-light, and focused on PostgreSQL and binary/Hamming infrastructure.

---

## Track 1 — PostgreSQL Distribution & Database Ecosystem (Next Priority)
- **PostgreSQL Packaging (`pg_hqsphere`):** PGXN release, prebuilt `.deb`/`.rpm` packages for PG 14–18, multi-arch GHCR Docker images (`amd64`/`arm64`), and multi-version CI matrix (PG 15, 16, 17).
- **DuckDB & SQLite Extensions:** thin wrappers over `include/hq_sphere.h` (`libhq_sphere.a`) for Parquet/data-lake binary triage and embedded local security apps.
- **Python Package (`PyO3` / `maturin`):** `pip install hq-sphere` for SecOps, malware analysts, and Jupyter notebooks (`fingerprint_bytes`, `scan_file`, `MultiIndexHamming`).
- **Public Comparative Benchmark Suite:** reproducible `HQ-Sphere` vs `TLSH` vs `ssdeep` vs `Shannon Entropy` benchmark harness on mixed binary/firmware corpora.

## Track 2 — Machine-Readable CLI & AI-Agent Integration
- **`--json` flag** across `fingerprint`, `compare`, `scan`, `search`, and `cache status`.
- **Directory auto-resolve via `manifest.json`:** `hqs search ~/Projects "query" --json` automatically resolves the cached `.hqs` archive.
- **Embedded MCP server (`hqs mcp`, JSON-RPC over `stdio`):** native tools (`hq_scan_file`, `hq_fingerprint`, `hq_compare`, `hq_search`, `hq_preview_document`) for AI coding/security agents.

## Track 3 — 3-Layer Read-Only Binary Triage & Malware Heuristics (`hqs av`)
- **Layer 1 (Exact Hash):** `SHA-256` lookup against public hash feeds (MalwareBazaar / optional user-supplied ClamAV `.hdb`/`.hsb`, strictly external downloads to preserve license purity).
- **Layer 2 (Byte/String Signatures):** parallel `Aho-Corasick` scanner for scripts, webshells, droppers, and macOS stealers.
- **Layer 3 (HQ-Sphere Harmonic Heuristics):** packer/crypter detection (Mach-O/ELF/PE stub + high-entropy payload), polyglot & trailing-payload detection (e.g., data after `PNG IEND`), XOR-invariant `(E0, E1, E2)` clustering, and user-built `.hqsig` structural signature databases via `SphericalLSHIndex`.

## Track 4 — Incremental Indexing & Scale
- **Incremental `HQS3` updates:** track `(mtime, size)` per document so `Re-index` only re-hashes changed files.
- **Memory-mapped (`mmap`) `HQS3` reader** for instantaneous cold-start on 10M+ chunk corpora.
- **Additional document extractors:** `.xlsx`, `.pptx`, `.html`.
