## Summary

<!-- Explain what this PR changes and which issue or RFC it addresses. -->

## Checklist

- [ ] Atomic, focused changes (follows `CONTRIBUTING.md`)
- [ ] Rust workspace passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
- [ ] Fuzz target harness compiles cleanly (`cargo check --manifest-path fuzz/Cargo.toml --bins`)
- [ ] Node & Web tests pass (`npm --prefix server-node test` and `npm --prefix android-app/web test`)
- [ ] If UI files changed: `bins/fsmpd/ui/{index.html,fsmp-cert.js}` match `android-app/app/src/main/assets/www/` (`cmp -s`)
- [ ] If canonical crypto, wire framing, or claims changed: `tests/vectors/fsmp-v0.9-vectors.json` updated deterministically and verified in both Rust and JS
- [ ] Documentation & `docs/SECURITY_INVARIANTS.md` remain strictly accurate (unimplemented items labeled **Future work**)
