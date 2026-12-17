# FSMP — Free Sovereign Mail Protocol (`v0.8.0`)

> **A free, open, Post-Quantum Hybrid, metadata-shielded, peer-to-peer replacement for legacy email (`SMTP / IMAP / DNS-MX`).**

[![CI](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml/badge.svg)](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml)
[![Specs: CC0-1.0](https://img.shields.io/badge/specs-CC0%201.0-blue.svg)](LICENSE-SPEC-CC0)
[![Code: MIT/Apache-2.0](https://img.shields.io/badge/code-MIT%20%2F%20Apache--2.0-green.svg)](LICENSE-MIT)

**Start here:** Read the [FSMP Manifesto](FSMP_MANIFESTO.md) for the vision and the 7 Inviolable Principles, review the **[Mailbox Creation & Recovery Workflows](docs/MAILBOX_WORKFLOWS.md)** (`p:` & `o:`), check the **[Enterprise Organization Guide](docs/ENTERPRISE_GUIDE.md)**, or dive into the [Technical Architecture & Design Document](DESIGN_DOC.md) and formal [RFC Specifications](docs/rfcs/0001-addressing-and-pow-ledger.md).

---

## Core Capabilities (`v0.8.0`)

- **All-in-One `FSMP Mail` Client + Loopback Bridge (Android & Desktop Tauri v2):** Zero-configuration built-in multi-mailbox client (`p:` + multiple `o:` accounts with unified & per-mailbox views, Compose, Reply, file attachments up to `25 MiB`, `Requests` triage, and cryptographic signature/receipt badges) running alongside the authenticated loopback `IMAP (:1143)` / `SMTP (:1025)` bridge for Thunderbird, Gmail mobile IMAP, K-9 Mail, and Outlook.
- **1-Click Zero-Knowledge Cloud Backup (`.fsmp-vault`) & Post-Quantum `X-Wing` QR Pairing:** Back up all active mailboxes in a single `Argon2id + XChaCha20-Poly1305` `.fsmp-vault` file (with memorable recovery-key generator, native Cloud/Google Drive picker on Android, and printable emergency sheet) or link Phone &harr; PC instantaneously via ephemeral `X-Wing` QR pairing (`/api/v1/pairing/*`, RAM-only 180s TTL, `BLAKE3` public-key pin blocking relay MITM).

- **Self-Sovereign Human-Readable Addresses (`p:` / `o:`):** Register `p:alice` or `o:bob@acme` via CPU-fair `BLAKE3` Proof-of-Work and verify bindings via compact Merkle inclusion proofs plus **RFC 6962 Key Transparency (`STH` + consistency proof pinning)**. Unicode confusable skeletons are rejected (`409 Conflict`), and organizations (`o:`) support **Dual-Tier Anchoring**: sovereign PoW-only (`sovereign-pow`) or optional DNS / HTTPS domain binding (`dns-verified` via `_fsmp-org.<domain>` TXT + `/.well-known/fsmp-org.json`).
- **Post-Quantum Hybrid E2E Encryption + Forward Secrecy (PQXDH):** One-shot **IETF CFRG `X-Wing` (`X25519` + `ML-KEM-768` FIPS 203, `SHA3-256` with `\.//^\` domain separation)** combined with **PQXDH signed rotating & one-time prekeys** (CRDT-synchronized across user devices and erased on first decrypt) and `XChaCha20-Poly1305` (`40 B` header AAD).
- **Dual Cryptographic Authentication Modes + Bridge Proof-of-Delivery:**
  - `SignedNonRepudiable` (default): Non-repudiable `Ed25519` signature over a canonical length-prefixed digest (`FSMP-ENVELOPE-DIGEST-v2`) covering metadata, body, `BLAKE3` digests of all attachments, and optional external `IdentityAttestation` claims.
  - `DeniableConfidential` (opt-in): Mutual-DH deniable authenticator (`FSMP-DENIABLE-2DH-v2` combining recipient ephemeral DH + static sender–recipient DH, bound via `verify_sender_claim_binding`) so the recipient verifies authenticity while transcripts remain non-transferable to third parties.
  - **Recipient-Bridge `SignedDeliveryReceipt`:** Signed exclusively by the recipient's local bridge upon real decryption—never by an intermediary relay.
- **Traffic-Analysis Blindness (`FSMP02` `4096 B` & `PADMÉ` `256 KiB`):** All control, envelope, receipt, CRDT, and cover-traffic packets are strictly **`4096` bytes (`FSMP02`)** with `FrameKind` and payload length encrypted inside AEAD ciphertext, `0xFF` decoy-tag cover frames indistinguishable from real traffic, and `PADMÉ`-padded **`262,144`-byte (`256 KiB`)** attachment chunks with per-chunk `FSMP-BLOB-CHUNK-v2` AAD.
- **Direct-First Delivery & Authenticated Blind Relays (`FSMP-RELAY-AUTH-v2`):**
  - Delivery prefers **Direct P2P (`:7790`) → Zero-Disk Live Cut-Through (`/api/v1/relay/live/:tag`) → Single-Relay Offline Parking + Delete-on-ACK**, minimizing relay disk retention.
  - `passes/register`, `relay/pull`, `relay/live`, `relay/ack`, `prekeys/publish`, `presence/heartbeat`, and WebSocket `subscribe` require short-lived `Ed25519` ownership signatures (`FSMP-RELAY-AUTH-v2`) with anti-replay protection and separate `priority` vs `pow` queues.
  - Relay storage runs on **SQLite WAL (`node:sqlite`)** with automatic migration from legacy `state.json`, per-uploader blob quotas, and SSRF protection on peer/DNS lookups.
- **Multi-Device CRDT Sync, Device Governance & Cold-Contact Triage:** Authorized devices sync over an encrypted **Causal Merkle-DAG CRDT** (`HLC`, `LWW`, `OR-Set`, `Right-to-Shred`) with master-signed `DeviceGrant` / `DeviceRevocation` enforcement and a dedicated `Requests` quarantine folder for unknown senders (`Requests` triage vs `open-pow` vs `strict-allowlist`).
- **Enterprise Zero-Knowledge Relay & Bounded Revocation:** Model A (pure zero-knowledge) by default, or transparent org-level **Model B** threshold escrow declared on the `OrgRootClaim`. Bounded `cert2:` delegations and `invite2:` vouchers enforce `maxEpoch` and expiration timestamps, paired with signed **`OrgMailboxRevocation`** (`POST /api/v1/ledger/org-revoke` and `/org` portal UI).
- **Hardened Credentials & Unified Offline Recovery:** `.fsmpid` and `.fsmp-org` backups use `Argon2id` (`m=19456 KiB, t=2, p=1`, `fsmp-encrypted-cert-v2`), and both `p:` and `o:` support unified `3-of-5` Shamir's Secret Sharing (`SovereignShamirShareFile`, `fsmp-shamir-share-v2` `.fsmp-share` kits).
- **Multi-Account Local Loopback Bridge (`127.0.0.1`):** A single `fsmpd` daemon multiplexes multiple `p:` and `o:` mailboxes simultaneously on `IMAP (:1143)` and `SMTP (:1025)` with mandatory per-account CSPRNG passwords, `MAIL FROM` ownership checks, and Bearer-token + Host/Origin protection on `:7780`.

---

## Implementation Status (`v0.7.0`) vs. Roadmap / Research

FSMP distinguishes strictly between cryptographic/engineering controls **implemented and verified today** and longer-term **roadmap & research** items:

| Area | Implemented & Verified (`v0.7.0`) | Roadmap / Research |
| :--- | :--- | :--- |
| **Wire Format & Padding** | Strict `4096 B` `FSMP02` frames (encrypted `FrameKind` & inner length, `40 B` header AAD, decoy-tag cover frames) + `PADMÉ` `256 KiB` chunks (`FSMP-BLOB-CHUNK-v2`) | Multi-hop **Sphinx / Nym mixnet** batching & randomized inter-hop Poisson delays |
| **Confidentiality & FS** | IETF `X-Wing` (`X25519 + ML-KEM-768` via `SHA3-256`) + **PQXDH** signed rotating & one-time prekeys (single-use erasure on decrypt) | **OpenMLS (RFC 9420)** asynchronous team/self-sync continuous tree ratcheting |
| **Signatures & Auth** | `Ed25519` (`SignedNonRepudiable`), `FSMP-DENIABLE-2DH-v2` (`DeniableConfidential`), recipient `SignedDeliveryReceipt`, `FSMP-RELAY-AUTH-v2` | Post-quantum signature upgrade (`ML-DSA-65` / `SLH-DSA` hybrid certs) once standard crates stabilize |
| **Key Transparency & Naming** | Binary `NameLedger` Merkle proofs, RFC 6962 `kt_log` (`STH` + consistency proofs + client pinning), confusable skeleton guard, Dual-Tier `o:` DNS verification | Cross-relay witness co-signing / gossip threshold `STH` notarization |
| **Delivery & Anti-Spam** | Direct P2P → Zero-Disk Live Cut-Through → Offline Parking + Delete-on-ACK, `priority`/`pow` lane isolation, Blind Contact Passes, `Requests` triage | Dynamic relay capacity proofs & federated relay reputation scoring |
| **Enterprise & Recovery** | `cert2:`/`invite2:` bounded delegation, `OrgMailboxRevocation`, org-level `Model B`, `Argon2id` `.fsmpid`/`.fsmp-org`, unified `3-of-5` `.fsmp-share` | **FROST (RFC 9591)** distributed org root threshold signing without full seed reconstruction |
| **Endpoint & Federation** | Loopback `127.0.0.1` multi-account `IMAP`/`SMTP`, Bearer+Origin dashboard guard, Android `FLAG_SECURE`, Docker verification lab | Hardware **TPM / StrongBox / Secure Enclave** key custody, outbound/inbound legacy `SMTP` federation gateway, and formal **Tamarin / ProVerif** mechanized proofs |

---

## Threat Model & Security Boundaries (`v0.7.0`)

- **Defended in `v0.7.0`:**
  - **Passive / Harvest-Now-Decrypt-Later wire eavesdropping:** Content keys are protected by IETF `X-Wing` (`X25519 + ML-KEM-768`), PQXDH one-time prekeys (when available), uniform `4096 B` `FSMP02` frames, and uniform `256 KiB` chunks.
  - **Malicious or curious storage relay:** Relays hold no plaintext, cannot distinguish frame types (`MailDirect` vs `DeliveryReceipt` vs `CrdtDelta` vs cover frames), cannot register passes or pull/delete frames without fresh `FSMP-RELAY-AUTH-v2` signatures, cannot forge `o:` mailboxes or hide prior `kt_log` mutations without failing consistency proofs, and delete parked frames upon verified recipient ACK.
  - **Unauthenticated local loopback abuse:** `:7780` rejects DNS-rebinding `Host` headers, cross-site `Origin`/`Sec-Fetch-Site` requests, and requests missing the CSPRNG `FSMP_ADMIN_TOKEN`; `:1143`/`:1025` enforce per-account passwords and `MAIL FROM` ownership.
  - **Confusable lookalike names & silent enterprise backdoors:** Skeleton collision blocking (`409`), optional `o:` DNS binding (`_fsmp-org.<domain>` + `.well-known`), and protocol-level disclosure of Model B escrow policies.
- **Explicit Boundaries in `v0.7.0` (Not Claimed):**
  - **Global Passive Adversary (GPA) traffic timing correlation:** Because `v0.7.0` connects directly to a relay or P2P peer over TLS/TCP rather than a multi-hop mixnet (`Sphinx`/`Nym`), an adversary observing ISP links at both endpoints simultaneously can correlate connection timing and volume bursts.
  - **Active quantum attacker against `Ed25519` during live handshake:** Identity/claim signatures and `FSMP-RELAY-AUTH-v2` rely on classical `Ed25519` until hybrid `ML-DSA` signatures ship in a future release.
  - **Compromised endpoint OS / physical malware:** `fsmpd` holds active session seeds in process memory and local `.config` storage (`0600`). A root/kernel attacker on the user's device can read active keys.

---

## Positioning vs. State-Regulated Certified Mail Systems

Many jurisdictions rely on statutory certified email frameworks operated by accredited Trust Service Providers / Certification Authorities (for example, national legal-mail standards built atop regulated SMTP/S/MIME intermediaries). Those regulated frameworks derive their *automatic legal presumption* from statutory accreditation, government-audited registries, and Qualified Electronic Time Stamping (e.g., eIDAS QTSP).

**FSMP does not act as a statutory Certification Authority and cannot by itself confer government-mandated legal presumption without institutional accreditation.** At the same time, FSMP natively implements roughly **90% of the underlying technical trust chain** with stronger cryptographic guarantees than legacy SMTP-based certified systems:

1. **Sender Non-Repudiation (`SignedNonRepudiable`):** Signatures bind `FSMP-ENVELOPE-DIGEST-v2` across canonical sender/recipient fields, timestamps, subject/body hashes, and the `BLAKE3` digest of every decrypted attachment (`plaintext_blake3`).
2. **True Endpoint Proof-of-Delivery (`SignedDeliveryReceipt`):** Unlike relay-issued acceptance receipts (where a server may still hold or drop an unread payload), FSMP delivery receipts are signed exclusively by the **recipient's own bridge after successful decryption**.
3. **Composable Legal/CA Bridge (`IdentityAttestation`):** `EnvelopeContent` includes an optional `IdentityAttestation` slot bound inside `FSMP-ENVELOPE-DIGEST-v2`, allowing accredited identity providers, corporate CAs, or qualified timestamp authorities to co-attest origin without surrendering E2E confidentiality.

---

## Repository Layout

```text
.
├── FSMP_MANIFESTO.md          # Vision, 7 Inviolable Principles & honest maturity separation (CC0-1.0)
├── DESIGN_DOC.md              # Technical architecture, wire specs & Threat Model (CC0-1.0)
├── docs/
│   ├── MAILBOX_WORKFLOWS.md   # p: and o: onboarding, Argon2id .fsmpid, .fsmp-invite & 3-of-5 Shamir kits
│   ├── ENTERPRISE_GUIDE.md    # Org deployment, cert2:/invite2:, Model A/B & DNS tier verification
│   └── rfcs/                  # Protocol RFCs 0001–0005 (CC0-1.0)
├── server-node/               # Node.js 22+ Seed + PoW/KT Ledger + Blind SQLite WAL ZK-Relay
├── crates/
│   ├── fsmp-identity/         # p:/o: parser, confusable skeletons, PoW NameClaim, cert2/invite2/revocation
│   ├── fsmp-wire/             # IETF X-Wing + PQXDH, FSMP02 4096 B frames, Argon2id certs, PADMÉ chunks
│   ├── fsmp-crdt/             # Encrypted Causal Merkle-DAG CRDT, DeviceGrant/Revocation & Right-to-Shred
│   └── fsmp-recovery/         # Unified 3-of-5 SovereignShamirShareFile over GF(2^8)
├── bins/fsmpd/                # Client daemon + unified FSMP Mail UI, Multi-Account Bridge (:1143/:1025), fsmp-org
├── desktop-tauri/             # Native Tauri v2 desktop wrapper + Debian (.deb) & GitHub Actions cross-OS builders
├── android-app/               # Android FSMP Mail App (ARM64 libfsmpd.so, FLAG_SECURE, Cloud picker, QR Camera)
├── docker-compose.yml         # Multi-node local lab (Relay + Alice PC + Alice Phone + Bob Acme)
└── scripts/verify-lab.sh      # Automated 12-section E2E cryptographic & delivery verification suite
```

---

## Quick Start (Docker Multi-Node Lab)

No host Rust installation is required—everything builds and runs cleanly via Docker:

```bash
# 1. Start the full 4-node FSMP lab (Node.js 22 Blind Relay + 3 Rust client nodes)
docker compose up -d --build

# 2. Run the automated 12-section E2E verification (FSMP02, PQXDH, KT, Direct P2P, Live Cut-Through, CRDT, Revocation)
bash scripts/verify-lab.sh
```

Once running, use the daemon's `admin_token` (`<FSMP_DATA_DIR>/admin_token` or `FSMP_ADMIN_TOKEN`) to access the native Web Dashboards:
- **Alice PC (`p:alice`):** http://127.0.0.1:7780 (IMAP `127.0.0.1:1143`, SMTP `127.0.0.1:1025`)
- **Alice Phone (`p:alice` — Device 2 CRDT Sync):** http://127.0.0.1:7781
- **Bob Acme (`o:bob@acme`):** http://127.0.0.1:7782 (IMAP `127.0.0.1:2143`, SMTP `127.0.0.1:2025`)
- **Public Seed & Blind ZK-Relay Health:** http://127.0.0.1:7700/health

### Connecting Mozilla Thunderbird

1. In Thunderbird, choose **Set Up an Existing Email Address** → **Configure manually**.
2. **Email Address:** `alice@p.fsmp` (or `bob@acme.o.fsmp` on ports `2143`/`2025`).
3. **Incoming (IMAP):** `127.0.0.1`, Port `1143`, Connection security: `None`, Auth: `Normal password` (enter the account's configured `FSMP_LOCAL_PASSWORD` / generated `localPassword`).
4. **Outgoing (SMTP):** `127.0.0.1`, Port `1025`, Connection security: `None`, Auth: `Normal password` (same username & `localPassword`, matching `MAIL FROM` ownership).
5. Use one `fsmpd` daemon to host multiple `p:` and `o:` accounts concurrently—each account authenticates on `:1143` and `:1025` with its own bridge address and password.

### `FSMP Mail` Desktop & Android App (`v0.8.0` — No Docker Required)

1. Download `FSMP-Mail-v0.8.0.apk` (Android ARM64) or `fsmp-mail_0.8.0_amd64.deb` (Desktop Linux) from [GitHub Releases](https://github.com/ilsuocero/fsmp/releases/latest) (or Forgejo releases). Upgrade existing Android installs non-destructively with `adb install -r`.
2. Open **FSMP Mail**: create your first `p:` / `o:` mailbox in one click (federated default mesh **`https://fsmp.narrasite.com`** + **`https://fsmp.costadelgrillo.com`**), scan a **QR Code** from an existing device, or restore an encrypted `.fsmp-vault` / `.fsmpid` / `.fsmp-invite`.
3. Read and send encrypted mail & attachments directly inside the app — or open the **Bridge** tab anytime to export `.k9s` credentials for **Thunderbird**, **K-9 Mail**, or **Gmail IMAP**.

---

## Deploying a Public Seed & Blind ZK-Relay (`server-node`)

- **Public Testnet Seed #1:** [`https://fsmp.narrasite.com`](https://fsmp.narrasite.com) (sponsored by [Narrasite](https://narrasite.com))
- **Public Testnet Seed #2 (Federated Peer):** [`https://fsmp.costadelgrillo.com`](https://fsmp.costadelgrillo.com)

`server-node` requires **Node.js >= 22.5.0** (for built-in `node:sqlite` WAL storage). See [server-node/deploy/DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md) for deployment behind Nginx or Apache 2.4 (`MUST` reverse-proxy checklist + Let's Encrypt `HTTPS`/`WSS`), and read the **[Enterprise Organization Guide](docs/ENTERPRISE_GUIDE.md)** for `fsmp-org`, `/org`, DNS verification, and multi-relay resilience.
