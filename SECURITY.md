# Security Policy / Политика безопасности

## Reporting a Vulnerability

If you discover a security vulnerability in **`pg_hqsphere`** or **HQ-Sphere Core** (for example: memory-safety bugs across the C ABI / PostgreSQL PGXS boundary, DoS/OOM or panics on crafted `bytea`, `.docx`, `.pdf`, or `.hqs` inputs), please **do not open a public issue**.

Instead, report it privately via GitHub Security Advisories ("Report a vulnerability" in the **Security** tab of the repository) with:
- A clear description of the issue and affected component;
- Minimal steps, SQL query, or proof-of-concept file to reproduce;
- Potential impact.

## Security Model

- **Zero network attack surface:** neither `pg_hqsphere` nor `hqs` opens TCP sockets or runs background daemons.
- **FFI boundary safety:** all `extern "C"` functions in `src/ffi.rs` validate null pointers and buffer lengths and operate strictly on caller-owned buffers (zero cross-FFI heap ownership).
- **Privacy of `.hqs` (`HQS3`) indexes:** `.hqs` archives store only file paths, byte offsets, and 64-bit SimHash keys — never raw document text.
