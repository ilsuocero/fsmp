# FSMP Project Governance

## 1. Clear Separation: Open Standard vs. Reference Implementation

FSMP strictly separates the **protocol specification** from any single software implementation:

- **Protocol Specifications (`CC0-1.0` Public Domain):** [`FSMP_MANIFESTO.md`](FSMP_MANIFESTO.md), [`DESIGN_DOC.md`](DESIGN_DOC.md), [`docs/adr/`](docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md), [`docs/rfcs/`](docs/rfcs/0001-addressing-and-pow-ledger.md), and [`tests/vectors/`](tests/vectors/fsmp-v0.9-vectors.json) are dedicated unconditionally to the Public Domain under [`LICENSE-SPEC-CC0`](LICENSE-SPEC-CC0). Anyone may build independent interoperable clients, servers, or commercial/FOSS integrations without permission, royalties, or trademark lock-in.
- **Reference Implementation (`MIT OR Apache-2.0`):** Rust crates (`crates/*`), `bins/fsmpd`, `server-node`, `android-app`, and `desktop-tauri` are dual-licensed under [`LICENSE-MIT`](LICENSE-MIT) or [`LICENSE-APACHE`](LICENSE-APACHE) at your option.

## 2. Current Decision Model

FSMP is in pre-audit experimental alpha under a **benevolent-maintainer** model led by the repository creator (`@ilsuocero`), with strict technical gates on all merges:
- **Zero-regression crypto & invariants rule:** Changes touching `crates/fsmp-*`, `server-node/src/crypto.js`, or `android-app/web/src/{fsmp-core,cert-crypto}.js` MUST pass Rust + Node + Web unit tests, update or preserve cross-language vectors in `tests/vectors/fsmp-v0.9-vectors.json`, and maintain [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md).
- **Documentation honesty rule:** Unimplemented ideas are documented under *Future Work* / [`ROADMAP.md`](ROADMAP.md), never presented as active runtime protections.

## 3. Path to Maintainer / Reviewer Status

Contributors can earn subsystem **Reviewer** or **Maintainer** commit rights cleanly over time:
1. Submit consistent, high-quality PRs with clean tests and documentation parity (e.g., closing issues from [docs/CONTRIBUTOR_ISSUES_BACKLOG.md](docs/CONTRIBUTOR_ISSUES_BACKLOG.md)).
2. Demonstrate thoughtful cryptographic, systems, or packaging judgment in RFC and PR reviews.
3. Maintainers are added by consensus of existing maintainers and listed in this document, with two-factor authentication required on GitHub before receiving merge permissions.

## 4. RFC Process (`Draft -> Review -> Accepted -> Implemented`)

Protocol changes follow our Architecture Decision Record ([ADR](docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md)) and RFC lifecycle:
1. **Draft:** Open a `.md` PR under `docs/adr/` or `docs/rfcs/` explaining motivation, wire/digest changes, compatibility impact, and **Security Considerations**.
2. **Review:** Community discussion + cross-language (`Rust` + `JS`) test vector prototype and adversarial threat analysis (`>= 7` days open review for non-trivial protocol changes).
3. **Accepted -> Implemented:** Marked `Implemented in vX.Y.Z` only **after** merged reference code, cross-language vectors, and E2E lab tests pass in CI.
