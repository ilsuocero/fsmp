# NLnet / NGI Zero Proposal Draft — Free Sovereign Mail Protocol (`FSMP`)

> **Status:** Draft prepared for review by the project maintainer before submission. Do not submit without reviewing budget figures, applicant entity details, and milestone dates.

---

## 1. Project Information (Draft)
- **Project Name:** Free Sovereign Mail Protocol (`FSMP`) — Post-Quantum Split-Plane Encrypted Mail & Reproducible Cryptographic Domains
- **Repository:** `https://github.com/ilsuocero/fsmp`
- **Licenses:** Specifications `CC0-1.0` (Public Domain); Reference Software `MIT OR Apache-2.0`
- **Maturity Baseline:** Working pre-audit `v0.9.0` prototype (Rust workspace `crates/fsmp-*` + `bins/fsmpd`, Node.js 22 SQLite CDS/relay, Android APK, Tauri desktop, cross-language vectors, 4-node Docker E2E lab).

## 2. Abstract (Public Benefit)
Legacy email (`SMTP / IMAP / DNS-MX`) locks citizens and organizations into centralized mail providers and plaintext envelope metadata (`From`, `To`, `Subject`, exact attachment sizes, stored inbox state), while modern consumer messengers trade away open domain-based addressing, multi-client interoperability (`RFC 5322` / `IMAP` / `SMTP`), and long-term post-quantum confidentiality.

**FSMP** develops a completely open (`CC0-1.0`), vendor-neutral protocol and `MIT / Apache-2.0` reference stack that:
1. Decouples cryptographic naming (**Cryptographic Domain Servers**, `<local>@<base>-<tag4>.fsmp` and DNS-anchored `<local>@<fqdn>.fsmp`, backed by per-domain RFC 6962 Key Transparency logs and automatic Rendezvous-Hashed mirrors) from blind, content-agnostic mail dropboxes routed solely on opaque 32-byte `mailbox_tag` identifiers.
2. Protects correspondence end-to-end with **IETF CFRG `X-Wing`** (`ML-KEM-768 + X25519`) hybrid encryption + PQXDH one-time prekeys inside uniform `4096`-byte `FSMP02` packets and `256 KiB` `PADMÉ`-padded attachment blobs, without exposing mailbox state on relays (local **Causal Merkle-DAG CRDT** + loopback `IMAP`/`SMTP` bridge for Thunderbird and K-9 Mail).
3. Replaces speculative blockchains with `1-Relay-1-CDS` anti-Sybil bounds, homoglyph-folded brand protections, Blind Contact Passes, and non-custodial user key rotations that survive founder server shutdowns (`frozen` domain survival).

## 3. Proposed NGI Zero Grant Scope & Deliverables (12 Months)
The `v0.9.0` codebase already implements the core wire, CRDT, CDS, and bridge layers. Grant funding targets **independent security assurance, anti-equivocation witnessing, post-quantum signatures, and reproducible distribution**:

- **Deliverable 1 — External Independent Cryptographic Audit & Remediation:** Commission an independent cryptographic review of `crates/fsmp-wire`, `crates/fsmp-identity`, `crates/fsmp-recovery`, and `server-node/src/crypto.js`; publish the full audit report and resolve every critical/medium finding with regression tests in `docs/SECURITY_INVARIANTS.md`.
- **Deliverable 2 — Sigsum-Style External KT Witness Cosigning (`RFC-0001 v0.10`):** Specify and implement independent witness checkpoints co-signing Level-1 domain roots and `DomainKtLog` tree heads so first-contact lookups verify external consensus even if all HRW mirrors for a domain collude.
- **Deliverable 3 — Hybrid `Ed25519 + ML-DSA-65` Root & Claim Signatures:** Extend `DomainRootClaim`, `MailboxClaim`, `SignedTreeHead`, and `SignedNonRepudiable` envelopes with hybrid post-quantum authentication across Rust and Web/Node implementations + updated deterministic vectors.
- **Deliverable 4 — Continuous Fuzzing & Symbolic Verification (`ProVerif` / `Tamarin`):** Build formal symbolic proofs for `FSMP02` keywrapping, `2-DH DeniableConfidential` non-transferability, `PQXDH` OTK erasure, and Model B escrow AAD integrity, plus continuous CI fuzzing over untrusted network parsers.
- **Deliverable 5 — Reproducible F-Droid Release & Thunderbird Autoconfig Integration:** Upstream reproducible Android packaging to F-Droid, publish verifiable offline release keys, and add zero-friction Thunderbird autoconfig/mobile onboarding.

## 4. Comparison with State of the Art
- **Vs. Delta Chat / Autocrypt:** Retains OpenPGP/SMTP server metadata leakage and mail-provider account lock-in; FSMP eliminates central IMAP storage and enforces fixed `4096 B` packets + PQ KEM.
- **Vs. Matrix:** Relies on stateful federated homeservers storing encrypted room history; FSMP relays are stateless/blind queues deleted immediately on recipient ACK while state lives in user-owned local CRDTs.
- **Vs. Signal / SimpleX:** Optimized for mobile chat rather than domain-based organizational mail, `25 MiB` asynchronous attachments, or `Thunderbird` / `K-9` local bridge compatibility.
