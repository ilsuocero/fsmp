# Technical Announcement & Request for Cryptographic Review (Draft)

> **Status:** Draft prepared for maintainer review prior to posting (e.g., cryptography / security engineering forums). Do not publish until release checksums & GitHub Security Advisories are active.

---

**Title:** FSMP v0.9.0: Experimental Post-Quantum Split-Plane Mail with `.fsmp` Cryptographic Domains (Seeking Skeptical Review)

We have published **FSMP (`v0.9.0`)**, an open-specification (`CC0-1.0`) and `MIT / Apache-2.0` reference implementation (`Rust` + `Node.js 22` + `Android` + `Tauri`) exploring how to build end-to-end encrypted, post-quantum asynchronous mail without plaintext server storage or legacy DNS-MX lock-in — and **we are looking for cryptographers and protocol engineers to try to break it.**

⚠️ **Important upfront disclaimer:** This is an **experimental alpha** and has **not** yet undergone an independent cryptographic audit. Please do not rely on it for sensitive or high-risk communications.

### Core Ideas in `v0.9.0`
1. **Narrowing Zooko's Triangle to Level-1 `.fsmp` Domains (`ADR-0001` / `RFC-0001`):**
   - Instead of flat global personal handles (`p:alice`), every address uses RFC 5322 `<local>@<domain>.fsmp` (working 1:1 across native UIs and the localhost `IMAP`/`SMTP` bridge for Thunderbird & K-9 Mail).
   - **Sovereign domains (`<base>-<tag4>.fsmp`)** cryptographically bind `tag4` (20-bit base32 of `BLAKE3("FSMP-DOM-TAG-v1" || domain_pk)`) to the domain root key, while filtering `<base>` through a 3,099-entry homoglyph-folded brand/provider blocklist (`FSMP-RESERVED-SKELETONS-v1`).
   - **DNS-anchored domains (`<fqdn>.fsmp`)** require dual verification via `_fsmp.<fqdn>` DNS TXT and `https://<fqdn>/.well-known/fsmp-domain.json`.
   - On `open` domains, the founder CDS signs *only* genesis (`epoch = 1`); users own all `epoch > 1` key rotations (`prevSigHex`) and dual-signed `AddressRedirect`s, so mailboxes keep working even if the founder CDS shuts down (`FROZEN` survival on `/24`-diverse HRW mirrors).
2. **Split-Plane CDS vs. Blind `mailbox_tag` Transport (`RFC-0002`):**
   - CDS and per-domain RFC 6962 Key Transparency (`FSMP-KT-STH-v2`, consistency proofs, non-silent `/api/v1/cds/conflicts`) never carry IPs or transport routing hints.
   - Transport uses opaque 32-byte `mailbox_tag` (`HRW("FSMP-TRANSPORT-v1" || mailbox_tag)`), preferring Direct P2P (`:7790`) -> Zero-Disk Live Cut-Through -> SQLite WAL Parking + Delete-on-ACK.
3. **Wire Format & Crypto (`FSMP02` `4096 B`):**
   - IETF CFRG **`X-Wing`** (`ML-KEM-768 + X25519` via `SHA3-256` with `\.//^\`) + PQXDH one-time prekeys (erased on decrypt) + `XChaCha20-Poly1305`.
   - Both **`SignedNonRepudiable`** (`Ed25519` over `FSMP-ENVELOPE-DIGEST-v2`) and **`DeniableConfidential`** (`FSMP-DENIABLE-2DH-v2` keyed BLAKE3 MAC), plus `256 KiB` `PADMÉ`-padded attachment chunks (`FSMP-BLOB-CHUNK-v2` index/total AAD), Causal Merkle-DAG multi-device CRDT (`crates/fsmp-crdt`), `Argon2id` (`m=19456, t=2, p=1`) vaults, and `GF(2^8)` Shamir `3-of-5` recovery.

### Where We Want Harsh Scrutiny (Specific Review Questions)
We explicitly document our residual gaps in [`docs/SECURITY_AND_THREAT_MODEL.md`](../SECURITY_AND_THREAT_MODEL.md) (no mixnet against Global Passive Adversaries yet; classical `Ed25519` signatures until `ML-DSA`; GPU asymmetry on micro-PoW). Specifically, we invite review of:
1. [`crates/fsmp-wire/src/lib.rs`](../../crates/fsmp-wire/src/lib.rs): Is `FSMP-DENIABLE-2DH-v2` + `X-Wing` keywrap (`FSMP02-KEYWRAP` / `FSMP02-ESCROW-KEYWRAP`) free of subtle KCI, key-substitution, or Model A/B oracle issues?
2. [`crates/fsmp-identity/src/lib.rs`](../../crates/fsmp-identity/src/lib.rs): Are there edge cases in per-domain RFC 6962 consistency proof checking, `invite2:` replay prevention, or `open`-domain non-custodial rotation verification?
3. [`server-node/src/server.js`](../../server-node/src/server.js): Can `1-Relay-1-CDS`, burn-in probation, or `FSMP-RELAY-AUTH-v2` be bypassed or Sybil-captured on a low-node testnet?

### Reproducibility & Invariants
- 14 security invariants mapped directly to tests: [`docs/SECURITY_INVARIANTS.md`](../SECURITY_INVARIANTS.md)
- Deterministic Rust ↔ JS canonical test vectors: [`tests/vectors/fsmp-v0.9-vectors.json`](../../tests/vectors/fsmp-v0.9-vectors.json)
- 4 `cargo-fuzz` harness targets: [`fuzz/`](../../fuzz/Cargo.toml)
- One-command 4-container Docker E2E lab: `docker compose -p fsmp-lab up -d --build && ./scripts/verify-lab.sh`
- Private security reports: `SECURITY.md` (GitHub Security Advisories).
