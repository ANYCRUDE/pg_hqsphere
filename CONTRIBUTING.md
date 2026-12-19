# Contributing to HQ-Sphere / Участие в разработке

Thank you for considering contributing to **HQ-Sphere**!

---

## Development Setup

Requirements: **Rust 1.88+** (edition 2021) and `cargo`.

```bash
git clone https://github.com/ANYCRUDE/pg_hqsphere.git hq-sphere
cd hq-sphere
cargo test --locked --workspace
```

The workspace requires Rust 1.88 for slice chunking and the locked dependencies. Keep `Cargo.lock` under version control. The MSRV job runs separately from the pinned release build. Use `cargo build --locked --release -p hqs-cli -p hq-ffi` for local release binaries.

## Quality Checklist (Mandatory Before Opening a PR)

Every Pull Request must pass these checks with **zero warnings**:

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo test --locked --workspace --all-targets
RUSTFLAGS="-D warnings" cargo test --locked --workspace --doc
cargo clippy --locked --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo build --locked --release -p hq-ffi
bash crates/hq-ffi/tests/check_abi.sh
```

If you touch performance-critical modules (`projection.rs`, `parallel.rs`, `stream.rs`, `index.rs`, `mih.rs`), please include before/after measurements from the relevant example benchmark:

```bash
RUSTFLAGS="-C target-cpu=native" cargo run --locked --release --example bench_throughput
RUSTFLAGS="-C target-cpu=native" cargo run --locked --release --example bench_vs_shannon
cargo run --locked --release --example bench_lsh
cargo run --locked --release --example bench_mih
```

## Design Rules

1. **Core mathematical invariants.** Preserve the 56-byte `HQS1` layout, `d_inv` under full-word complement, sign-insensitive rotation under whole zero-word padding and exact Hamming results over indexed keys. Check [the public contracts](crates/hq-core/tests/invariants.rs) before changing numerical code. Use `HQEngine::process_bytes` or `process_reader` as the scalar serialization reference.
2. **Permissive dependencies only:** do **not** add GPL/AGPL-licensed crates to `Cargo.toml` (only `MIT` / `Apache-2.0` / `BSD` / `Zlib` dependencies are allowed for dual-licensing compliance).
3. **FFI & PostgreSQL hygiene:** all `extern "C"` functions in `crates/hq-ffi/src/lib.rs` must validate null pointers and lengths with zero cross-FFI heap ownership; `pg_hqsphere.c` must compile with zero warnings under PGXS `-Wall` and pass `bash pg_hqsphere/tests/run.sh` on a disposable cluster. Use the matching `PG_CONFIG` and a clean PGXS build directory for each PostgreSQL major.
4. **CLA:** all contributions are subject to [CLA.md](CLA.md).

## Compatibility and release checks

Use `cargo metadata --locked --format-version 1` to review the resolved graph. In this lockfile `unicode-ident`, `unicode-normalization` and `unicode-properties` include `Unicode-3.0` alongside the MIT or Apache choice. Review the existing notice requirements with the maintainer before distribution. No dependency-policy change is implied.

Run `bash pg_hqsphere/tests/run.sh` on disposable databases only. Check matching `pg_config`, server headers and server major. The suite compares sorted IDs against `bit_count` and covers fresh installations, upgrades and text encodings. For release checks use the exact tag commit and verify the version, platform, single-file archive and SHA-256. A local dry run does not publish a release.

## Good First Areas for Contributors

- **Language Bindings:** C ABI (`cbindgen`) and Python wheel (`PyO3` / `maturin`) exposing `hq_core`, `hq_parallel`, and `hq_stream`.
- **CLI `--json` output & MCP server (`hqs mcp`):** machine-readable output for CI pipelines and AI agents.
- **SIMD micro-optimizations:** AVX2 / AVX-512 / NEON batch kernels for `projection.rs` and `mih.rs`.
- **Comparative benchmarks:** reproducible comparison harnesses against `TLSH` and `ssdeep` on public binary corpora.

---

## Кратко на русском

1. Минимальная версия Rust для всех пяти крейтов — 1.88. Выполните команды из раздела Quality Checklist, включая тесты документации, с зафиксированными зависимостями и без предупреждений.
2. Не добавляйте в `Cargo.toml` зависимости с copyleft-лицензиями (GPL/AGPL) — допускаются только пермиссивные (`MIT`, `Apache-2.0`, `BSD`).
3. Сохраняйте формат `HQS1` (56 байт), полноту поиска по ключам Хэмминга и инвариантность `d_inv` при инверсии полных слов. Нулевые слова могут менять знак кватерниона при сохранении угла.
4. Отправляя PR, вы подтверждаете согласие с [CLA.md](CLA.md) (подтвердите чекбокс в шаблоне PR).
