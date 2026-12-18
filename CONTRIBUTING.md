# Contributing to FSMP (`v0.9.0`)

Thank you for helping audit and improve **FSMP** — a `CC0-1.0` open mail protocol backed by `MIT OR Apache-2.0` Rust and Node.js reference software.

> **Please read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md), and [SECURITY.md](SECURITY.md) before opening PRs.** Do not disclose exploitable security vulnerabilities in public issues; report them privately via GitHub Security Advisories.

---

## 1. Quickstart (Under 10 Minutes)

You need **Node.js `>= 22.5.0`** and **Docker** (no host Rust toolchain required):

```bash
# 1. Node.js CDS/Relay & Web Crypto Core unit + v0.9 test vector suites (~6s)
npm --prefix server-node ci && npm --prefix server-node test
npm --prefix android-app/web ci && npm --prefix android-app/web test

# 2. Rust Workspace fmt, clippy (-D warnings), unit/vector tests & cargo-fuzz compile check
docker run --rm -v "$PWD:/work" -w /work rust:1-bookworm bash -euo pipefail -c '
  rustup component add rustfmt clippy
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo check --manifest-path fuzz/Cargo.toml --bins
'

# 3. Full 4-Container E2E Docker Lab (server-node + alice-pc + alice-phone + bob-acme)
docker compose -p fsmp-lab up -d --build
./scripts/verify-lab.sh
docker compose -p fsmp-lab down -v
```

*(Note: when modifying `crates/` in a Docker container with `rust:1-bookworm`, run `rm -f Cargo.lock fuzz/Cargo.lock` or run with `--user` so root-owned lockfiles are not left behind.)*

---

## 2. One-Page Architecture

```mermaid
flowchart LR
    Web["android-app/web<br/>JS X-Wing + cert2 + KT"]
    Node["server-node<br/>CDS / HRW Mirror / Transport Relay<br/>(Node.js 22 SQLite WAL)"]
    Id["crates/fsmp-identity<br/>.fsmp Domains, Skeletons, KT"]
    Wire["crates/fsmp-wire<br/>FSMP02 4096B, X-Wing, PQXDH, PADME Blobs"]
    Crdt["crates/fsmp-crdt<br/>Causal Merkle-DAG + Right-to-Shred"]
    Rec["crates/fsmp-recovery<br/>Argon2id + 3-of-5 Shamir GF(2^8)"]
    Daemon["bins/fsmpd & fsmp-org<br/>Loopback IMAP/SMTP/HTTP + Android JNI + Tauri"]
    Vec["tests/vectors/fsmp-v0.9-vectors.json"]

    Id --> Wire
    Id --> Daemon
    Wire --> Daemon
    Crdt --> Daemon
    Rec --> Daemon
    Vec -. "Verified identically" .-> Id
    Vec -. "Verified identically" .-> Wire
    Vec -. "Verified identically" .-> Node
    Vec -. "Verified identically" .-> Web
    Daemon <-->|"CDS + Blind mailbox_tag HTTP/WS"| Node
    Web <-->|"JSON / Binary Bundles"| Node
```

- **UI Asset Parity Rule:** [`bins/fsmpd/ui/index.html`](bins/fsmpd/ui/index.html) and [`bins/fsmpd/ui/fsmp-cert.js`](bins/fsmpd/ui/fsmp-cert.js) MUST stay byte-identical to their mirrors under `android-app/app/src/main/assets/www/` (`cmp -s` is enforced in CI).

---

## 3. Coding Conventions & Merge Gates

1. **Atomic commits:** Use Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `ci:`). Keep unrelated changes separate.
2. **Zero warnings & strict checks:** Rust PRs must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
3. **Cross-language vector parity:** If you touch canonical strings, domain separators, framing, claims, or KT proofs across Rust and JS, regenerate [`tests/vectors/fsmp-v0.9-vectors.json`](tests/vectors/fsmp-v0.9-vectors.json) via `node scripts/generate-test-vectors.mjs` and ensure all Rust, `server-node`, and `android-app/web` vector tests pass.
4. **Honesty & security invariants:** Update [`docs/SECURITY_INVARIANTS.md`](docs/SECURITY_INVARIANTS.md) and threat model docs accurately alongside code changes.

---

## 4. Proposing Protocol Changes (ADR & RFC Process)

Protocol changes follow **`Draft -> Review -> Accepted -> Implemented`**:
1. Open a draft ADR under [`docs/adr/`](docs/adr/) (non-obvious architectural trade-offs) or a draft RFC update under [`docs/rfcs/`](docs/rfcs/) using the [RFC Proposal template](.github/ISSUE_TEMPLATE/rfc_proposal.md).
2. Explicitly document wire layouts, domain separators, threat model assumptions, and a **Security Considerations** section.
3. Attach cross-language Rust + JS prototype tests and deterministic test vectors before an RFC moves from `Draft` to `Implemented`.
