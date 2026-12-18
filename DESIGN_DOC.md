# FSMP Technical Architecture & Design Document (`v0.9.0`)

**Free Sovereign Mail Protocol (`FSMP`)** — Reference Architecture

> **Status Note:** This document describes the implemented **`v0.9.0`** protocol across [`crates/`](crates/), [`bins/fsmpd/`](bins/fsmpd/), [`server-node/`](server-node/), and [`android-app/web/`](android-app/web/). Unimplemented research items are explicitly marked **Future work**.

---

## 1. Executive Summary

`FSMP v0.9.0` is an asynchronous, post-quantum hybrid encrypted mail protocol built around three strictly decoupled planes:

1. **Naming, Domain Authority & Key Transparency Plane (CDS / Mirrors):** Universal `<local>@<domain>.fsmp` addresses with strict 1:1 separation ([ADR-0002](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md)): public non-custodial **Open Sovereign Domains** (`<base>-<tag4>.fsmp`, `mode = "open"` only, `4..=24` `[a-z]` base, 3,641 multilingual reserved skeletons across 35+ languages) and **DNS-Verified Organizational Domains** (`<fqdn>.fsmp`, `mode = "org"` only, mandatory `_fsmp.<fqdn>` DNS `TXT` `FSMP-DOM-DNS-v2` proof + optional `.well-known`). Every domain maintains an **RFC 6962 Key Transparency Log (`DomainKtLog`)** signed with `FSMP-KT-STH-v2`, replicated automatically across `K = 5` Rendezvous-Hashed (`FSMP-MIRROR-v1`) peers in distinct `/24` IPv4 (`/48` IPv6) subnets. Conflicts are persisted (`/api/v1/cds/conflicts`) and surfaced in clients — never dropped silently.
2. **Opaque Transport & Wire Plane (`FSMP02` `4096 B`):** Senders resolve recipients on the CDS, derive the opaque `mailbox_tag` (`BLAKE3("FSMP-MBOX-TAG-v1" || ed25519_pk)`), rank transport relays via `HRW("FSMP-TRANSPORT-v1" || mailbox_tag)`, and prefer **Direct P2P HTTP Ingress (`:7790`) -> Zero-Disk Live Cut-Through (`/api/v1/relay/live/:tag`) -> Single-Relay Offline Parking + Delete-on-ACK (`/api/v1/relay/ack`)**. Every frame is strictly `4096` bytes sealed with **IETF `X-Wing`** (`ML-KEM-768 + X25519`) + `XChaCha20-Poly1305` and optional PQXDH one-time prekeys.
3. **Blind Attachment & Local Multi-Account Plane:** Attachments (`<= 25 MiB`) are padded via `PADMÉ` and split into uniform `262,144`-byte (`256 KiB`) chunks (`FSMP-BLOB-CHUNK-v2` AAD). Personal devices sync via an encrypted **Causal Merkle-DAG CRDT** (`fsmp-crdt`), while `fsmpd` exposes a single authenticated loopback bridge (`127.0.0.1:1143` IMAP4rev1, `127.0.0.1:1025` ESMTP, `127.0.0.1:7780` HTTP UI) using 1:1 native `.fsmp` email addresses.

```mermaid
flowchart TD
    Sender["FSMP Client / Bridge (alice@celeste-mja2.fsmp)"]
    CDS["1. CDS & HRW Mirrors<br/>DomainRootClaim + 16-bit k-Anon Buckets<br/>Per-Domain KT STH-v2 + Consistency Pinning"]
    P2P["2a. Direct P2P Ingress (:7790)<br/>Online endpoint? Deliver directly"]
    Live["2b. Zero-Disk Live Cut-Through<br/>Recipient /api/v1/relay/live/:tag"]
    Park["2c. Blind Transport Relay (SQLite WAL)<br/>HRW('FSMP-TRANSPORT-v1' || mailbox_tag)<br/>4096 B FSMP02 + 256 KiB PADMÉ Chunks"]
    Recv["Recipient Bridge (bob@acme.example.fsmp)<br/>Decrypt, Verify Sender & KT + Erase OTK<br/>Optional SignedDeliveryReceipt + CRDT Sync"]

    Sender -->|"GET /api/v1/cds/domain/:dom/bucket/:p4 + /kt/sth"| CDS
    Sender -->|"Upload 256 KiB PADMÉ chunks (or Direct P2P)"| Park
    Sender -->|"Try direct 4096 B FSMP02 frame"| P2P
    Sender -->|"Else live relay cut-through"| Live
    Sender -->|"Else park offline (PoW or Blind Pass)"| Park
    P2P --> Recv
    Live --> Recv
    Park -->|"Authenticated FSMP-RELAY-AUTH-v2 pull & Delete-on-ACK"| Recv
```

---

## 2. Pillar I — Universal `.fsmp` Domains, Zooko's Triangle & Split-Plane CDS

### 2.1 Addressing & Domain Classes ([RFC-0001](docs/rfcs/0001-addressing-and-pow-ledger.md), [ADR-0001](docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md), [ADR-0002](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md))
```text
# Sovereign Open Domain (mode="open" ONLY — personal, non-custodial rotations after genesis):
alice@celeste-mja2.fsmp      # tag4 = first 20 bits base32 of BLAKE3("FSMP-DOM-TAG-v1" || domain_pk)
marco@postalibera-z3w5.fsmp  # IMAP: X-FSMP-Sender-Class: personal-open; domain=postalibera-z3w5

# DNS-Verified Organizational Domain (mode="org" ONLY — mandatory _fsmp.<fqdn> DNS TXT):
bob@acme.example.fsmp        # IMAP: X-FSMP-Sender-Class: org-dns-verified; domain=acme.example
info@company.it.fsmp         # Optional secondary check: https://company.it/.well-known/fsmp-domain.json
```

- **Multilingual Brand & Institutional Guard:** Sovereign `<base>` labels (`4..=24` chars, `[a-z]` start) pass through `label_skeleton` (`0->o`, `1/i->l`, `rn->m`, `vv->w`) and are rejected (`403`) on exact skeleton match against 3,641 entries across 35+ languages (`FSMP-RESERVED-SKELETONS-v1`), allowing creative compounds like `postalibera` while blocking `posta`, `poste`, `banca`, `ministero`, `comune`, `finanzamt`, `gendarmerie`, `shurta`, `zhengfu`, and `keisatsu`. Address local parts within each domain also reject confusable duplicates (`409`).
- **Mandatory First-Install Setup & Anti-Phishing Badges:** Fresh production relays lock behind a single-use `setup_token` (`/setup` or `npm run setup`) forcing an explicit Public (`mode = "open"`) vs Dedicated Organizational (`mode = "org"`) choice, then permanently return `404` on `/setup`. Clients display emerald **`Verified Org (<fqdn>)`** vs amber **`Personal / Public Node`** badges on every message.
- **1-Relay-1-CDS & Domain Lifecycle:** A relay may originate at most 1 non-tombstoned sovereign `open` domain (`originRelayPkHex` + public `/24` IPv4 / `/48` IPv6 check). External sovereign domains enter `probation` until active burn-in, become `active`, transition to `frozen` if the origin vanishes while mailboxes exist (still serving mail and accepting user-signed `epoch > 1` rotations and `AddressRedirect`), or `tombstoned` if abandoned empty (`treeSize == 0`).
- **Per-Domain Key Transparency & Conflict Evidence:** Every mutation appends a leaf (`FSMP-KT-LEAF-v1`) to `DomainKtLog`. Relays sign `FSMP-KT-STH-v2|<domain>|<treeSize>|<rootHex>|<timestampMs>`. Clients verify inclusion and RFC 6962 consistency proofs across mirrors; any rollback, domain split, or split-view mismatch logs a `CdsConflictRecord` to `/api/v1/cds/conflicts` and displays an alert in `/api/status` and `#cdsConflictBanner`.

### 2.2 Cryptographic Primitives (`v0.9.0` Active vs. Future Work)

| Function | `v0.9.0` Implemented Primitive | Future Work |
| :--- | :--- | :--- |
| **Identity, CDS & Relay Auth** | `Ed25519` (`verify_strict`, `FSMP-DOMAIN-ROOT-v2`, `FSMP-MAILBOX-CLAIM-v2`, `FSMP-CDS-BIND-v1`, `FSMP-REDIRECT-v1`, `FSMP-ORG-CERT-v2`, `FSMP-ORG-REVOKE-v1`, `FSMP-RELAY-AUTH-v2`) | Hybrid `Ed25519 + ML-DSA-65` |
| **PQ Hybrid KEM** | **IETF CFRG `X-Wing`** (`SHA3-256(mlkem_ss \|\| x25519_ss \|\| ephem_x_pk \|\| recip_x_pk \|\| "\.//^\")`, rejecting all-zero `X25519` shared secrets) | — |
| **Forward Secrecy Prekeys** | **PQXDH** signed rotating & one-time prekeys (`FSMP-PREKEY-v1`, 4-byte `FSMP02-PKHINT-v1`), CRDT-synced & erased on decrypt | **OpenMLS (RFC 9420)** team ratcheting |
| **AEAD & Framing** | `XChaCha20-Poly1305` (`40 B` frame header AAD, `72 B` Model B AAD, `26 B` chunk AAD) | **Sphinx / Nym mixnet** routing |
| **Hashing, PoW & Password KDF** | `BLAKE3` (`FSMP-DOM-TAG-v1`, `FSMP-MBOX-TAG-v1`, `FSMP-STAMP-v2`, `FSMP-KT-*`), **`Argon2id`** (`m=19456 KiB, t=2, p=1`) | Hardware **TPM / StrongBox** KEK custody |
| **Secret Sharing** | `M`-of-`N` Shamir Secret Sharing over `GF(2^8)` (`0x11b`, `fsmp-shamir-share-v2`) | **FROST (RFC 9591)** threshold `K_domain` signing |

### 2.3 Dual Auth Modes & Recipient-Signed Delivery Receipts
Canonical signing/MAC digest `FSMP-ENVELOPE-DIGEST-v2` hashes length-prefixed envelope metadata, body, `attachments[]` (`k_blob`, `plaintext_blake3`, `locators`), optional `delivery_receipt`, optional `identity_attestation`, and `compliance_audited`:

1. **`SignedNonRepudiable`:** 64-byte `Ed25519` signature over `FSMP-ENVELOPE-DIGEST-v2`.
2. **`DeniableConfidential`:** 32-byte keyed `BLAKE3` MAC (`FSMP-DENIABLE-2DH-v2`) mixing `xwing_ss` and static `sender_x25519 * recv_x25519`, checked together with `verify_sender_claim_binding` (`Ed25519` + `X25519` match against verified `MailboxClaim`).
3. **`SignedDeliveryReceipt` (`FSMP-DELIVERY-RECEIPT-v2`):** Signed solely by the recipient's bridge after genuine AEAD decryption.

---

## 3. Wire Format (`FSMP02`), Authenticated Transport & Anti-Spam

Every network frame is **strictly `4096` bytes**:

```text
+================================================================================+
| FSMP02 FIXED-SIZE WIRE FRAME (Exact 4096 Bytes)                                |
|--------------------------------------------------------------------------------|
| [0..6]    Magic ("FSMP02")                                     \               |
| [6..38]   BlindedMailboxTag (32 B; decoy tag for cover traffic) } 40B AEAD AAD |
| [38..40]  CoarseTtlDay (u16 BE UTC day bucket)                 /               |
| [40..48]  AntiSpamPowNonce (u64 BE, FSMP-STAMP-v2)                             |
| [48..80]  BlindContactPass (32 B single-use token or 0x00*32 for Micro-PoW)    |
| [80..4096] SealedRegion (4016 B):                                              |
|   Asymmetric / PQXDH frame:                                                    |
|     [80..112]    ephem_x25519_pk (32 B)                                        |
|     [112..1200]  mlkem_ct (1088 B FIPS 203 ML-KEM-768)                         |
|     [1200..1224] key_nonce (24 B; bytes [0..4] = FSMP02-PKHINT-v1)             |
|     [1224..1272] wrapped_content_key (48 B AEAD, AAD="FSMP02-KEYWRAP")         |
|     [1272..1296] content_nonce (24 B)                                          |
|     [1296..4096] Model A: 2800 B CT | Model B: 1608 B CT + 1192 B Escrow Block |
|   Symmetric CRDT frame:                                                        |
|     [80..104]    content_nonce (24 B)                                          |
|     [104..4096]  3992 B XChaCha20-Poly1305 CT ([FrameKind || len || CBOR+Pad]) |
+================================================================================+
```

- **Queue Ownership Auth (`FSMP-RELAY-AUTH-v2`):** `/passes/register`, `/relay/pull/:tag`, `/relay/live/:tag`, `/relay/ack`, `/prekeys/publish`, `/presence/heartbeat`, and WebSocket `subscribe` require fresh `Ed25519` signatures over `"FSMP-RELAY-AUTH-v2|{action}|{tag}|{ts_ms}|{scope}"`.
- **Lane Isolation & Eviction:** `priority` frames (using a pre-registered Blind Contact Pass) are isolated from cold-contact `pow` frames (`FSMP-STAMP-v2`). Global relay storage caps evict `pow` frames first; unknown senders are quarantined in `Folder::Requests`.

---

## 4. Multi-Device CRDT Sync, Governance & Loopback Bridge

- **Causal Merkle-DAG (`fsmp-crdt`):** Mailbox state converges offline via `EncryptedCrdtOp` nodes signed by device keys holding an active master-signed `AuthorizeDevice` (`DeviceGrant`) and not revoked by `RevokeDevice`. Supports `SetReadFlag`, `SetStarredFlag`, `MoveFolder`, `TrustContact`, `AddLabel`/`RemoveLabel`, `SaveDraft`, `RegisterPrekeys`/`ConsumeOneTimePrekey`, and `ShredMessage` tombstones.
- **Enterprise Governance (`RFC-0004`):** Organizations (`mode = "org"`) issue bounded `cert2:` delegations and single-use `invite2:` vouchers, revoke credentials via `FSMP-ORG-REVOKE-v1`, and opt into Model A (`model-a`) or disclosed Model B (`model-b:<t>-of-<n>:<xPk>:<mlPk>`) threshold escrow.
- **Multi-Account `fsmpd` Bridge (`RFC-0005`):** Serves local `IMAP4rev1` (`127.0.0.1:1143`) and `ESMTP` (`127.0.0.1:1025`) with CSPRNG per-account passwords, strict `MAIL FROM` ownership enforcement, and DNS-rebinding/CSRF/Bearer guards on `127.0.0.1:7780`. Cross-language vector parity is enforced via [`tests/vectors/fsmp-v0.9-vectors.json`](tests/vectors/fsmp-v0.9-vectors.json).
