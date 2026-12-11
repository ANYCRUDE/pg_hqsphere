# Contributing to HQ-Sphere / Участие в разработке

Thank you for considering contributing to **HQ-Sphere**!

---

## Development Setup

Requirements: **Rust 1.80+** (edition 2021) and `cargo`.

```bash
git clone <repo-url>
cd hq-sphere
cargo test
```

## Quality Checklist (Mandatory Before Opening a PR)

Every Pull Request must pass all four checks with **zero warnings**:

```bash
cargo fmt --check
RUSTFLAGS="-D warnings" cargo test
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

If you touch performance-critical modules (`projection.rs`, `parallel.rs`, `stream.rs`, `index.rs`, `mih.rs`), please include before/after measurements from the relevant example benchmark:

```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_throughput
RUSTFLAGS="-C target-cpu=native" cargo run --release --example bench_vs_shannon
cargo run --release --example bench_lsh
cargo run --release --example bench_mih
```

## Design Rules

1. **Core mathematical invariants are sacred:** never break the 56-byte `HQS1` binary layout, `d_inv` bitwise-inversion invariance, quaternion zero-padding invariance, or **0% False Negatives** guarantees in `SphericalLSHIndex` and `MultiIndexHamming`.
2. **Permissive dependencies only:** do **not** add GPL/AGPL-licensed crates to `Cargo.toml` (only `MIT` / `Apache-2.0` / `BSD` / `Zlib` dependencies are allowed for dual-licensing compliance).
3. **FFI & PostgreSQL hygiene:** all `extern "C"` functions in `src/ffi.rs` must validate null pointers and lengths with zero cross-FFI heap ownership; `pg_hqsphere.c` must compile with zero warnings under PGXS `-Wall` and pass `pg_hqsphere/sql/test_pg_hqsphere.sql`.
4. **CLA:** all contributions are subject to [CLA.md](CLA.md).

## Good First Areas for Contributors

- **Language Bindings:** C ABI (`cbindgen`) and Python wheel (`PyO3` / `maturin`) exposing `hq_core`, `hq_parallel`, and `hq_stream`.
- **CLI `--json` output & MCP server (`hqs mcp`):** machine-readable output for CI pipelines and AI agents.
- **SIMD micro-optimizations:** AVX2 / AVX-512 / NEON batch kernels for `projection.rs` and `mih.rs`.
- **Comparative benchmarks:** reproducible comparison harnesses against `TLSH` and `ssdeep` on public binary corpora.

---

## Кратко на русском

1. Перед отправкой PR убедитесь, что локально без единого предупреждения проходят 4 проверки: `cargo fmt --check`, `RUSTFLAGS="-D warnings" cargo test`, `cargo clippy --all-targets -- -D warnings` и `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
2. Не добавляйте в `Cargo.toml` зависимости с copyleft-лицензиями (GPL/AGPL) — допускаются только пермиссивные (`MIT`, `Apache-2.0`, `BSD`).
3. Не нарушайте математические инварианты ядра (`56 Б` `HQS1`, `0% False Negatives` в LSH/MIH, инвариантность `d_inv` и кватерниона).
4. Отправляя PR, вы подтверждаете согласие с [CLA.md](CLA.md) (подтвердите чекбокс в шаблоне PR).
