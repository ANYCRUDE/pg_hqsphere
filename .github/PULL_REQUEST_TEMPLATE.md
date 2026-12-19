## Summary
Brief description of what this PR changes and why.

## Verification Checklist
- [ ] `cargo fmt --all -- --check` passes
- [ ] `RUSTFLAGS="-D warnings" cargo test --locked --workspace --all-targets` and `RUSTFLAGS="-D warnings" cargo test --locked --workspace --doc` pass
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings` passes
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` passes
- [ ] `cargo build --locked --release -p hqs-cli -p hq-ffi` and `bash crates/hq-ffi/tests/check_abi.sh` pass
- [ ] `pg_hqsphere` builds with 0 warnings and passes `bash pg_hqsphere/tests/run.sh` on a disposable cluster for PostgreSQL changes
- [ ] No GPL/AGPL third-party dependencies added to `Cargo.toml`

## Contributor License Agreement (CLA)
- [ ] I have read and agree to the [CLA](../CLA.md) and confirm I have the legal right to submit this contribution.
