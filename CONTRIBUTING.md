# Contributing to FSMP (Free Sovereign Mail Protocol)

Thank you for helping build an open, sovereign, metadata-shielded communication standard for everyone.

## Repository Governance & Licensing

- **Protocol Specifications (`FSMP_MANIFESTO.md`, `DESIGN_DOC.md`, `docs/rfcs/*`):**
  Dedicated to the public domain under **CC0 1.0 Universal** (`LICENSE-SPEC-CC0`). Any implementer, anywhere in the world, may build compatible clients, relays, or libraries without patent traps or licensing friction.
- **Reference Implementations (`crates/*`, `bins/*`, `server-node/*`):**
  Dual-licensed under **MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`).

## How to Contribute

1. **RFC Proposals:** Open an issue or pull request targeting `docs/rfcs/` for wire-format, cryptographic, or naming-ledger evolutions. Changes that affect cross-language interoperability MUST include test vectors verifiable by both `crates/` (Rust) and `server-node/` (Node.js).
2. **Interoperability First:** Every wire change must keep bit-for-bit compatibility between `server-node` and `fsmpd` (`4096`-byte `FSMP01` frames, `BLAKE3` canonical claim hashes, and `262144`-byte `PADMÉ` blob chunks).
3. **Zero-Knowledge Invariant:** Relays and storage nodes must never receive, log, or require plaintext message contents, sender identities, or unpadded attachment sizes. Pull requests that weaken metadata resistance or add silent key-escrow backdoors will be rejected.

## Running Local Tests

```bash
# 1. Node.js Seed & Zero-Knowledge Relay tests
cd server-node && npm install && npm test

# 2. Rust Core Protocol Workspace tests (via Docker, no host Rust install required)
docker build --target tester -t fsmp-rust-test .
docker run --rm fsmp-rust-test cargo test --workspace

# 3. Full multi-node E2E Docker lab
docker compose up -d --build
bash scripts/verify-lab.sh
```
