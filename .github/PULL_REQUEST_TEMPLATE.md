## Summary
Brief description of what this PR changes and why.

## Verification Checklist
- [ ] `cargo fmt --check` passes
- [ ] `RUSTFLAGS="-D warnings" cargo test` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` passes
- [ ] `pg_hqsphere` builds with 0 warnings and passes `pg_hqsphere/sql/test_pg_hqsphere.sql` (if touching `src/ffi.rs` or `pg_hqsphere/`)
- [ ] No GPL/AGPL third-party dependencies added to `Cargo.toml`

## Contributor License Agreement (CLA)
- [ ] I have read and agree to the [CLA](CLA.md) and confirm I have the legal right to submit this contribution.
