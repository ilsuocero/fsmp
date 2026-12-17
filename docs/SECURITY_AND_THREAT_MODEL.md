# FSMP Cryptographic Capabilities, Threat Model & Positioning (`v0.8.1`)

> Detailed cryptographic guarantees, maturity matrix, explicit threat boundaries, and legal/technical positioning moved out of [README.md](../README.md) so the repository landing page stays focused on quick-start adoption.
>
> For protocol wire layouts and data structures, see [DESIGN_DOC.md](../DESIGN_DOC.md) and the formal specifications under [docs/rfcs/](rfcs/0001-addressing-and-pow-ledger.md).

---

## 1. Core Cryptographic & Protocol Capabilities (`v0.8.1`)

- **Self-Sovereign Human-Readable Addresses (`p:` / `o:`):** Register `p:alice` or `o:bob@acme` via CPU-fair `BLAKE3` Proof-of-Work and verify bindings via compact Merkle inclusion proofs plus **RFC 6962 Key Transparency (`STH` + consistency proof pinning)**. Unicode confusable skeletons are rejected (`409 Conflict`), and organizations (`o:`) support **Dual-Tier Anchoring**: sovereign PoW-only (`sovereign-pow`) or optional DNS / HTTPS domain binding (`dns-verified` via `_fsmp-org.<domain>` TXT + `/.well-known/fsmp-org.json`).
- **Post-Quantum Hybrid E2E Encryption + Forward Secrecy (PQXDH):** One-shot **IETF CFRG `X-Wing` (`X25519` + `ML-KEM-768` FIPS 203, `SHA3-256` with `\.//^\` domain separation)** combined with **PQXDH signed rotating & one-time prekeys** (CRDT-synchronized across user devices and erased on first decrypt) and `XChaCha20-Poly1305` (`40 B` header AAD).
- **Dual Cryptographic Authentication Modes + Bridge Proof-of-Delivery:**
  - `SignedNonRepudiable` (default): Non-repudiable `Ed25519` signature over a canonical length-prefixed digest (`FSMP-ENVELOPE-DIGEST-v2`) covering metadata, body, `BLAKE3` digests of all attachments (`plaintext_blake3`), and optional external `IdentityAttestation` claims.
  - `DeniableConfidential` (opt-in): Mutual-DH deniable authenticator (`FSMP-DENIABLE-2DH-v2` combining recipient ephemeral DH + static sender–recipient DH, bound via `verify_sender_claim_binding`) so the recipient verifies authenticity while transcripts remain non-transferable to third parties.
  - **Recipient-Bridge `SignedDeliveryReceipt`:** Signed exclusively by the recipient's local bridge upon real decryption—never by an intermediary relay.
- **Traffic-Analysis Blindness (`FSMP02` `4096 B` & `PADMÉ` `256 KiB`):** All control, envelope, receipt, CRDT, and self-draining cover-traffic packets are strictly **`4096` bytes (`FSMP02`)** with `FrameKind` and payload length encrypted inside AEAD ciphertext, `0xFF` decoy-tag cover frames indistinguishable from real traffic, and `PADMÉ`-padded **`262,144`-byte (`256 KiB`)** attachment chunks with per-chunk `FSMP-BLOB-CHUNK-v2` AAD.
- **Direct-First Delivery & Authenticated Blind Relays (`FSMP-RELAY-AUTH-v2`):**
  - Delivery prefers **Direct P2P (`:7790`) → Zero-Disk Live Cut-Through (`/api/v1/relay/live/:tag`) → Single-Relay Offline Parking + Delete-on-ACK**, minimizing relay disk retention.
  - `passes/register`, `relay/pull`, `relay/live`, `relay/ack`, `prekeys/publish`, `presence/heartbeat`, and WebSocket `subscribe` require short-lived `Ed25519` ownership signatures (`FSMP-RELAY-AUTH-v2`) with anti-replay protection and separate `priority` vs `pow` queues.
  - Relay storage runs on **SQLite WAL (`node:sqlite`)** with automatic migration from legacy `state.json`, dual-tier sliding-window anti-DoS rate limiting, salted-HMAC zero-logging IP keys, global `pow`-first queue eviction, per-uploader blob quotas, and SSRF protection on peer/DNS lookups.
- **Multi-Device CRDT Sync, Post-Quantum QR Pairing & Device Governance:** Authorized devices sync over an encrypted **Causal Merkle-DAG CRDT** (`HLC`, `LWW`, `OR-Set`, `Right-to-Shred`) with master-signed `DeviceGrant` / `DeviceRevocation` enforcement and a dedicated `Requests` quarantine folder for unknown senders (`requests-triage` vs `open-pow` vs `strict-allowlist`). Devices also pair directly via **`fsmp-pair://v1` Post-Quantum `X-Wing` QR Pairing** (`/api/v1/pairing/*`, RAM-only 180s TTL, one-time wipe) with `16`-byte `BLAKE3` public-key pinning (`pk_tag_16`) blocking relay MITM key substitution.
- **Enterprise Zero-Knowledge Relay & Bounded Revocation:** Model A (pure zero-knowledge) by default, or transparent org-level **Model B** threshold escrow declared on the `OrgRootClaim`. Bounded `cert2:` delegations and `invite2:` vouchers enforce `maxEpoch` and expiration timestamps, paired with signed **`OrgMailboxRevocation`** (`POST /api/v1/ledger/org-revoke` and `/org` portal UI).
- **Hardened Credentials & 1-Click Cloud Vault / Offline Recovery:** Multi-mailbox `.fsmp-vault` backups, single `.fsmpid` exports, and `.fsmp-org` files use **`Argon2id`** (`m=19456 KiB, t=2, p=1`, `fsmp-encrypted-cert-v2`), while both `p:` and `o:` support unified `3-of-5` Shamir's Secret Sharing (`SovereignShamirShareFile`, `fsmp-shamir-share-v2` `.fsmp-share` kits).
- **Multi-Mailbox Client + Authenticated Loopback Bridge (`127.0.0.1`):** A single `fsmpd` daemon powers both the built-in multi-mailbox client UI and concurrent `IMAP (:1143)` / `SMTP (:1025)` loopback listeners with mandatory per-account CSPRNG passwords, `MAIL FROM` ownership checks, and Bearer-token + `Host`/`Origin`/`Sec-Fetch-Site` protection on `:7780`.

---

## 2. Implementation Status (`v0.8.1`) vs. Roadmap / Research

FSMP distinguishes strictly between cryptographic and engineering controls **implemented and verified today** and longer-term **roadmap & research** items:

| Area | Implemented & Verified (`v0.8.1`) | Roadmap / Research |
| :--- | :--- | :--- |
| **Wire Format & Padding** | Strict `4096 B` `FSMP02` frames (encrypted `FrameKind` & inner length, `40 B` header AAD, decoy-tag cover frames) + `PADMÉ` `256 KiB` chunks (`FSMP-BLOB-CHUNK-v2`) | Multi-hop **Sphinx / Nym mixnet** batching & randomized inter-hop Poisson delays |
| **Confidentiality & FS** | IETF `X-Wing` (`X25519 + ML-KEM-768` via `SHA3-256`) + **PQXDH** signed rotating & one-time prekeys (single-use erasure on decrypt) + `X-Wing` QR Pairing (`fsmp-pair://v1`) | **OpenMLS (RFC 9420)** asynchronous team/self-sync continuous tree ratcheting |
| **Signatures & Auth** | `Ed25519` (`SignedNonRepudiable`), `FSMP-DENIABLE-2DH-v2` (`DeniableConfidential`), recipient `SignedDeliveryReceipt`, `FSMP-RELAY-AUTH-v2` | Post-quantum signature upgrade (`ML-DSA-65` / `SLH-DSA` hybrid certs) once standard crates stabilize |
| **Key Transparency & Naming** | Binary `NameLedger` Merkle proofs, RFC 6962 `kt_log` (`STH` + consistency proofs + client pinning), confusable skeleton guard, Dual-Tier `o:` DNS verification | Cross-relay witness co-signing / gossip threshold `STH` notarization |
| **Delivery & Anti-Spam** | Direct P2P → Zero-Disk Live Cut-Through → Offline Parking + Delete-on-ACK, `priority`/`pow` lane isolation, Blind Contact Passes, `Requests` triage, relay anti-DoS | Dynamic relay capacity proofs & federated relay reputation scoring |
| **Enterprise & Recovery** | `cert2:`/`invite2:` bounded delegation, `OrgMailboxRevocation`, org-level `Model B`, `Argon2id` `.fsmp-vault`/`.fsmpid`/`.fsmp-org`, unified `3-of-5` `.fsmp-share` | **FROST (RFC 9591)** distributed org root threshold signing without full seed reconstruction |
| **Endpoint & Ecosystem** | Android & Desktop (Tauri v2 `.deb`) multi-mailbox reference app + concurrent loopback `IMAP`/`SMTP` bridge, Android `FLAG_SECURE`, Docker verification lab | **iOS app**, native integration into third-party mail clients, hardware **TPM / StrongBox / Secure Enclave** custody, and formal **Tamarin / ProVerif** proofs |

---

## 3. Threat Model & Security Boundaries (`v0.8.1`)

- **Defended in `v0.8.1`:**
  - **Passive / Harvest-Now-Decrypt-Later wire eavesdropping:** Content keys are protected by IETF `X-Wing` (`X25519 + ML-KEM-768`), PQXDH one-time prekeys (when available), uniform `4096 B` `FSMP02` frames, and uniform `256 KiB` chunks.
  - **Malicious or curious storage relay:** Relays hold no plaintext, cannot distinguish frame types (`MailDirect` vs `DeliveryReceipt` vs `CrdtDelta` vs cover frames), cannot register passes or pull/delete frames without fresh `FSMP-RELAY-AUTH-v2` signatures, cannot substitute QR pairing public keys (`pk_tag_16` pin), cannot forge `o:` mailboxes or hide prior `kt_log` mutations without failing consistency proofs, and delete parked frames upon verified recipient ACK.
  - **Unauthenticated local loopback abuse:** `:7780` rejects DNS-rebinding `Host` headers, cross-site `Origin`/`Sec-Fetch-Site` requests, and requests missing the CSPRNG `FSMP_ADMIN_TOKEN`; `:1143`/`:1025` enforce per-account passwords and `MAIL FROM` ownership.
  - **Confusable lookalike names & silent enterprise backdoors:** Skeleton collision blocking (`409`), optional `o:` DNS binding (`_fsmp-org.<domain>` + `.well-known`), and protocol-level disclosure of Model B escrow policies.
- **Explicit Boundaries in `v0.8.1` (Not Claimed):**
  - **Global Passive Adversary (GPA) traffic timing correlation:** Because `v0.8.1` connects directly to a relay or P2P peer over TLS/TCP rather than a multi-hop mixnet (`Sphinx`/`Nym`), an adversary observing ISP links at both endpoints simultaneously can correlate connection timing and volume bursts.
  - **Active quantum attacker against `Ed25519` during live handshake:** Identity/claim signatures and `FSMP-RELAY-AUTH-v2` rely on classical `Ed25519` until hybrid `ML-DSA` signatures ship in a future release.
  - **Compromised endpoint OS / physical malware:** `fsmpd` holds active session seeds in process memory and local `.config` / app storage (`0600`). A root/kernel attacker on the user's device can read active keys.

---

## 4. Positioning vs. State-Regulated Certified Mail Systems

Many jurisdictions rely on statutory certified email frameworks operated by accredited Trust Service Providers / Certification Authorities (for example, national legal-mail standards built atop regulated `SMTP` / `S/MIME` intermediaries). Those regulated frameworks derive their *automatic legal presumption* from statutory accreditation, government-audited registries, and Qualified Electronic Time Stamping (e.g., eIDAS QTSP).

**FSMP does not act as a statutory Certification Authority and cannot by itself confer government-mandated legal presumption without institutional accreditation.** At the same time, FSMP natively implements roughly **90% of the underlying technical trust chain** with stronger cryptographic guarantees than legacy SMTP-based certified systems:

1. **Sender Non-Repudiation (`SignedNonRepudiable`):** Signatures bind `FSMP-ENVELOPE-DIGEST-v2` across canonical sender/recipient fields, timestamps, subject/body hashes, and the `BLAKE3` digest of every decrypted attachment (`plaintext_blake3`).
2. **True Endpoint Proof-of-Delivery (`SignedDeliveryReceipt`):** Unlike relay-issued acceptance receipts (where a server may still hold or drop an unread payload), FSMP delivery receipts are signed exclusively by the **recipient's own bridge after successful decryption**.
3. **Composable Legal/CA Bridge (`IdentityAttestation`):** `EnvelopeContent` includes an optional `IdentityAttestation` slot bound inside `FSMP-ENVELOPE-DIGEST-v2`, allowing accredited identity providers, corporate CAs, or qualified timestamp authorities to co-attest origin without surrendering E2E confidentiality.
