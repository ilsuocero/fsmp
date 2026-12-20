# FSMP v1.0 — Architecture Overview

**Status:** Draft Standard (`0.10.0`)  
**Namespace:** `.fsmp.alt` (IETF RFC 9476 special-use non-DNS TLD)  
**Legacy Prototype:** `v0.9.2` in the repository root is frozen for reference and MUST NOT be deployed in production.

## 1. Purpose and Positioning

FSMP (Federated Sovereign Mail Protocol) v1.0 is an asynchronous, post-quantum, end-to-end encrypted mail protocol designed for enterprises, governments, and privacy-conscious individuals who require strong protection against third-party profiling, impersonation, and harvest-now-decrypt-later adversaries.

Every design choice resolves a structural flaw identified in the independent `v0.9.2` audits:

1. **No global user or domain gossip:** Directory authority is federated per DNS domain. Zero global databases, zero 16-relay limits, zero 5,000-user export caps.
2. **True Split-Plane architecture:** Key Directories never handle message ciphertexts or online presence. Blind Dropboxes never store email addresses or query Key Directories.
3. **Level 2 Anti-Profiling mandatory in core:** Lookup and deposit traverse single-hop Oblivious HTTP (RFC 9458-style X-Wing encapsulation), envelopes use Sealed Sender, wire frames are strictly fixed at `4096 B` with zero plaintext TTL/kind/prekey leaks, and there is no `/export` or `/presence` endpoint.
4. **Mixnet-ready for Level 3:** Asynchronous fixed-size framing and the `TransportAdapter` trait allow plugging in a Sphinx mixnet in `v1.1` without altering identity, envelope, or cryptographic formats.
5. **RFC 9476 `.fsmp.alt` namespace:** Prevents silent fallback to legacy SMTP and avoids ICANN gTLD collisions without requiring any IANA/ICANN registration.

## 2. Two Clean Identity Classes

The fragile 20-bit `open` domain system (`base-tag4`) from `v0.9.2` is permanently removed.

| Class | Syntax | Trust Anchor | Target Audience |
| :--- | :--- | :--- | :--- |
| **Domain-Anchored** | `<local>@<fqdn>.fsmp.alt` | Client-verified DNSSEC (`AD=1`) `_fsmp.<fqdn>` TXT + Deterministic RFC 6962 Key Transparency + Independent Witness quorum | Enterprises & governments (`policy=org_only`), public/community providers (`policy=open_provider` with portable user root keys) |
| **Self-Certifying Pure** | `<local>@[<hint>.]<key_id_26b32>.key.fsmp.alt` | 128-bit key ID derived from `user_root_pk` + signed QR `ContactCard` + local Petname | Zero-cost, zero-DNS, zero-third-party sovereign users |

## 3. Logical Actors and Trust Boundaries

```text
  Sender MUA / fsmp-bridge
       |
       +--> [OHTTP Relay] ---> [Domain Key Directory + Deterministic KT]
       |         |                        ^
       |         |                        | (consistency co-signing)
       |         |                 [Witness Quorum]
       |         |
       |         +-----------> [Blind Dropbox]  (optional: Org Archive Gateway)
       |                              ^
       +------------------------------+ (Recipient poll/ack via device auth)
```

- **OHTTP Relay** sees sender IP and target service URL, never the inner query, recipient address, or payload.
- **Key Directory** sees exact `subject_hash` lookups (never sender IP via OHTTP), never message traffic or presence.
- **Witnesses** independently verify append-only consistency of each domain's KT log and publish signed `EquivocationProof` records on split-view attempts.
- **Blind Dropbox** sees opaque `mailbox_id` and uniform `4096 B` frames with fixed server-side 14-day TTL, never email addresses or sender identities.
- **Org Archive Gateway** (only for domains declaring `compliance=archive_required`) verifies `ArchiveProof` and writes a hash-chained WORM audit record *before* storing/forwarding the frame to the recipient mailbox.

## 4. Cryptography Summary

All cryptography is implemented exclusively in `v1/crates/fsmp-crypto`:

- **Hybrid PQ KEM:** IETF CFRG `X-Wing` (`ML-KEM-768 + X25519`, label `[0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]`, constant-time all-zero `ss_X` rejection).
- **AEAD:** `XChaCha20-Poly1305` with explicit key commitment (`BLAKE3::derive_key("FSMP-V1-PAYLOAD-COMMIT", CEK)`).
- **Signatures:** `Ed25519` using `verify_strict` only.
- **Hash / KDF:** `BLAKE3` with domain-separated `derive_key`.
- **Password KDF & PoW:** `Argon2id` (production floor `m=65536 KiB, t=3, p=1` for vaults; configurable memory-hard PoW lane for unknown senders).
- **Custody Threshold Scheme:** True Feldman VSS over Ristretto255 (32-byte seed split into two exact 128-bit scalars `< L`, public commitments $C_j = a_j G$, individual encrypted guardian shares).
- **Attachment Padding:** `PADMÉ` chunking at `256 KiB` with `(blob_id, chunk_index, total_chunks, msg_id)` AAD.

## 5. Threat Model Tiers

- **Level 1 (Included):** Protects content against intermediaries, blocks org-chart scraping, provides PQ authenticated encryption.
- **Level 2 (Mandatory in v1.0):** Level 1 plus unlinkable lookup/deposit via OHTTP, Sealed Sender, uniform wire frames with masked key selectors, zero plaintext TTL/kind/presence leaks, opt-in receipts only.
- **Level 3 (Deferred to v1.1 via `TransportAdapter`):** Global passive adversary (ISP/AS traffic timing correlation) protection via Sphinx multi-hop mixnet with controlled delays and continuous cover traffic.

## 6. Explicit Non-Goals

- Backwards wire compatibility with `v0.9.2`.
- Silent fallback or bridging to legacy plaintext SMTP.
- Browser-served JavaScript handling organization root keys (`K_domain`) or Shamir/VSS shares.
- In-band synchronization of private one-time prekeys (OTKs) across devices.
- Global readable non-DNS namespaces (`open` 20-bit domains).

## 7. Specification Documents

- [CODING_STANDARDS.md](CODING_STANDARDS.md) — Engineering and modularity rules.
- [RFC-0001-identity-and-kt.md](RFC-0001-identity-and-kt.md) — Addressing, DNSSEC, attestations, self-certifying cards, deterministic KT & witnesses.
- [RFC-0002-wire-and-e2ee.md](RFC-0002-wire-and-e2ee.md) — `FSM1` 4096 B wire format, X-Wing, per-device keys, OTKs, PADMÉ blobs.
- [RFC-0003-blind-transport.md](RFC-0003-blind-transport.md) — Split-plane services, OHTTP, Privacy Pass/PoW lanes, mixnet contract.
- [RFC-0004-compliance-and-custody.md](RFC-0004-compliance-and-custody.md) — Model B verifiable escrow, WORM archive gateway, offline VSS custody.
- [RFC-0005-invariants.md](RFC-0005-invariants.md) — Formal invariants `INV-01`..`INV-20` and adversarial test mapping.
- [RED_TEAM_REVIEW.md](RED_TEAM_REVIEW.md) — Paper red-team analysis of the v1.0 design.
