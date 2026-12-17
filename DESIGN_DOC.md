# FSMP Technical Architecture & Design Document (`v0.7.0`)

**Free Sovereign Mail Protocol (`FSMP`)**

---

## 1. Executive Summary

`FSMP` is an asynchronous, peer-to-peer-first, end-to-end encrypted, Post-Quantum Hybrid communication protocol designed to replace legacy `SMTP / IMAP / DNS-MX` for both individuals (`p:`) and organizations (`o:`).

`FSMP v0.7.0` organizes messaging across three cooperative planes, while keeping a strict engineering separation between **what is shipped and verified in `v0.7.0`** and **future research milestones**:

1. **Discovery, Naming & Key Transparency Plane:** Zero-Coin `BLAKE3` PoW Name Ledger (`16-bit` prefix buckets for `k`-anonymous lookup), Unicode confusable skeleton collision rejection, optional Dual-Tier DNS / `.well-known` verification for `o:` organizations, and an **RFC 6962 append-only Key Transparency Log (`kt_log`)** with client-side Signed Tree Head (`STH`) + consistency proof pinning.
2. **Direct-First & Blind Wire Plane (`FSMP02` `4096 B`):** Clients attempt **Direct P2P HTTP delivery (`:7790`) → Zero-Disk Relay Live Cut-Through (`/api/v1/relay/live/:tag`) → Single-Relay Offline Parking + Delete-on-ACK**, eliminating unnecessary relay disk retention. All frames are fixed **`4096`-byte `FSMP02` packets** with `FrameKind` and inner length encrypted inside AEAD ciphertext and `0xFF` decoy-tag cover frames.
3. **Blind Blob & Local Multi-Account Plane:** Attachments are padded via `PADMÉ` and split into uniform **`262,144`-byte (`256 KiB`)** `XChaCha20-Poly1305` chunks (`FSMP-BLOB-CHUNK-v2` AAD). Personal devices converge over an encrypted **Causal Merkle-DAG CRDT** governed by master-signed `DeviceGrant` / `DeviceRevocation` entries and expose a multi-account authenticated loopback `IMAP (:1143)` / `SMTP (:1025)` bridge (`fsmpd`).

```mermaid
flowchart TD
    Sender["FSMP Client / Bridge (p: or o:)"]
    Ledger["1. Discovery & KT Plane<br/>16-bit k-Anon Buckets + RFC 6962 STH Pinning<br/>Dual-Tier o: DNS Check + Prekey Fetch"]
    P2P["2a. Direct P2P Ingress (:7790)<br/>Online endpoint? Deliver directly"]
    Live["2b. Zero-Disk Live Cut-Through<br/>Recipient long-polling /api/v1/relay/live/:tag"]
    Park["2c. Blind SQLite WAL Relay + Blobs<br/>Offline 4096 B FSMP02 Parking + Delete-on-ACK<br/>256 KiB PADMÉ Chunks"]
    Recv["Recipient Bridge<br/>Decrypt, Verify Sender + OTK Erase<br/>Optional SignedDeliveryReceipt + CRDT Sync"]

    Sender -->|"1. Resolve key + verify Merkle & KT consistency + fetch PQXDH prekey"| Ledger
    Sender -->|"2. Upload 256 KiB PADMÉ chunks (if attachments)"| Park
    Sender -->|"3a. Try direct FSMP02 frame if online endpoint reachable"| P2P
    Sender -->|"3b. Else try zero-disk relay cut-through"| Live
    Sender -->|"3c. Else park single-relay offline (PoW or Blind Pass)"| Park
    P2P --> Recv
    Live --> Recv
    Park -->|"Authenticated FSMP-RELAY-AUTH-v2 pull & ACK delete"| Recv
```

---

## 2. Pillar I — Identity, Zooko's Triangle & Post-Quantum Hybrid Crypto

### 2.1 Self-Sovereign Addressing (`p:` and `o:`)
```text
# Personal addresses:
p:alice
p:caio#stel42        # Deterministic 4-letter syllable + 2-digit mnemonic tag

# Organizational addresses (individual employee or team mailbox):
o:bob@acme
o:legal@acme
```
- **Confusable Skeleton Protection:** Relays compute deterministic confusable skeletons (`confusableAddressSkeleton` / `confusableOrgSkeleton`) and reject lookalike spoofs (such as `0`/`o`, `1`/`l`/`i`, `rn`/`m`) with `409 Conflict`.
- **Dual-Tier Organization Anchoring (`o:`):** Organizations can remain pure sovereign PoW (`anchorTier: "sovereign-pow"`) or verify domain ownership via HTTPS `https://<domain>/.well-known/fsmp-org.json` + DNS TXT `_fsmp-org.<domain>` (`POST /api/v1/ledger/org-verify-dns`, elevating to `anchorTier: "dns-verified"` with SSRF IP validation).
- **RFC 6962 Key Transparency (`kt_log`):** Every `org_claim`, `claim`, `org_revoke`, and `org_dns_verify` mutation appends an immutable leaf to `kt_log`. Relays expose `GET /api/v1/kt/sth`, `GET /api/v1/kt/consistency`, and `GET /api/v1/kt/entries`; clients pin the last verified `(treeSize, rootHex)` per relay and verify `O(log N)` consistency proofs to detect split-view attacks or history rewrites.

### 2.2 Cryptographic Suite (`v0.7.0` Active vs. Roadmap)

| Function | `v0.7.0` Active Primitive | Roadmap Extension |
| :--- | :--- | :--- |
| **Identity, Claims & Relay Auth** | `Ed25519` (`FSMP-CLAIM-v1`, `FSMP-RELAY-AUTH-v2`, `FSMP-ORG-REVOKE-v1`) | Hybrid `Ed25519` + `ML-DSA-65` |
| **PQ Hybrid KEM** | **IETF CFRG `X-Wing`** (`X25519` + `ML-KEM-768` FIPS 203 via `SHA3-256` with `\.//^\`) + rejecting all-zero `X25519` shared secrets | — |
| **Forward Secrecy Prekeys** | **PQXDH** signed rotating prekeys + single-use one-time prekeys (`O(1)` blinded 4-byte `FSMP02-PKHINT-v1`), CRDT-synced & erased after decrypt | **OpenMLS (RFC 9420)** group ratcheting |
| **Authenticated Encryption (AEAD)** | `XChaCha20-Poly1305` (with 40-byte frame header AAD and per-chunk blob AAD) | — |
| **Hashing, PoW & Password KDF** | `BLAKE3` (Merkle/KT/PoW/digests) & **`Argon2id`** (`m=19456 KiB, t=2, p=1` for `.fsmpid`/`.fsmp-org`) | Hardware TPM / StrongBox sealed KEKs |
| **Secret Sharing Recovery** | Verifiable `M`-of-`N` Shamir Secret Sharing over `GF(2^8)` (`fsmp-shamir-share-v2`) | **FROST (RFC 9591)** distributed org root signing |

### 2.3 Dual Authentication Modes & Recipient Proof-of-Delivery
Inside the `XChaCha20-Poly1305` JSON payload, canonical signing/MAC input uses unambiguous length-prefixed encoding (`FSMP-ENVELOPE-DIGEST-v2`) binding `msg_id`, `thread_id`, `in_reply_to`, `sent_at_utc`, `sender_address`, `sender_ed25519_pk`, `sender_x25519_pk`, `recipient_address`, `subject`, `body_markdown`, every attachment's `(filename, mime_type, real_size, k_blob, plaintext_blake3)`, optional `delivery_receipt`, optional `identity_attestation`, and compliance flags:

1. **`SignedNonRepudiable` (Default):** Non-repudiable `Ed25519` signature over `FSMP-ENVELOPE-DIGEST-v2` (retaining silent legacy auth-mode wire compatibility).
2. **`DeniableConfidential` (Opt-In):** Mutual 2-DH keyed `BLAKE3` MAC (`FSMP-DENIABLE-2DH-v2`) combining the ephemeral DH secret (`ephem_x25519 * recv_x25519`) and static DH secret (`sender_x25519 * recv_x25519`), verified together with `verify_sender_claim_binding` (`Ed25519` + `X25519`). Any party possessing `(sender_pk, recv_sk)` can simulate a transcript, preventing third-party verification while guaranteeing authenticity to the recipient.
3. **Recipient-Signed Delivery Receipts (`SignedDeliveryReceipt`):** When `request_delivery_receipt` is set, only the **recipient's bridge** signs `{ msg_id, content_digest_hex, recipient_address, recipient_ed25519_pk, delivered_at_utc }` upon real AEAD decryption—proving endpoint receipt rather than relay storage.

---

## 3. Wire Format (`FSMP02`), Authenticated Relays & Anti-Spam

Every envelope, blob manifest, delivery receipt, CRDT op, or cover frame crossing the network is **strictly `4096` bytes**:

```text
+================================================================================+
| FSMP02 FIXED-SIZE WIRE FRAME (Exact 4096 Bytes)                                |
|--------------------------------------------------------------------------------|
| [0..6]    Magic ("FSMP02")                                     \               |
| [6..38]   BlindedMailboxTag (32 B; decoy tag for cover traffic) } 40B AEAD AAD |
| [38..40]  CoarseTtlDay (u16 BE UTC day bucket)                 /               |
| [40..48]  AntiSpamPowNonce (u64 BE)                                            |
| [48..80]  BlindContactPass (32 B single-use token or 0x00*32 for Micro-PoW)    |
| [80..4096] SealedRegion (4016 B):                                              |
|   Asymmetric / PQXDH frame:                                                    |
|     [80..112]    ephem_x25519_pk (32 B)                                        |
|     [112..1200]  mlkem_ct (1088 B FIPS 203 ML-KEM-768)                         |
|     [1200..1224] key_nonce (24 B; bytes [0..4] = FSMP02-PKHINT-v1)             |
|     [1224..1272] wrapped_content_key (48 B AEAD, AAD="FSMP02-KEYWRAP")         |
|     [1272..1296] content_nonce (24 B)                                          |
|     [1296..4096] [Optional 1192 B Model B Escrow] + XChaCha20-Poly1305 CT      |
|                  Plaintext = [FrameKind(1B) || u16_be len || Payload || Rand]  |
|   Symmetric CRDT frame:                                                        |
|     [80..104]    content_nonce (24 B)                                          |
|     [104..4096]  3992 B XChaCha20-Poly1305 CT ([FrameKind || len || CBOR+Pad]) |
+================================================================================+
```

### Relay Authentication, Admission & Load Minimization
- **`FSMP-RELAY-AUTH-v2`:** Mailbox owners must sign requests to `passes/register`, `relay/pull`, `relay/live`, `relay/ack`, `prekeys/publish`, `presence/heartbeat`, and WebSocket `subscribe` using their active `Ed25519` key over `"FSMP-RELAY-AUTH-v2|{action}|{tag}|{ts_ms}|{scope}"` within a bounded skew window and anti-replay nonce cache.
- **Lane Isolation & `Requests` Triage:** Relay queues separate `priority` frames (authenticated via pre-registered single-use Blind Contact Passes) from `pow` cold-contact frames (`FSMP-STAMP-v1` micro-PoW). Unknown senders land in `Folder::Requests` on the client (`requests-triage` default, or `open-pow` / `strict-allowlist`).
- **Delivery Cost Minimization:** Senders query presence/P2P endpoints first, deliver directly over `:7790` when reachable, else attempt zero-disk live relay streaming (`/api/v1/relay/live/:tag`), else park on one best relay (`202`) and delete immediately via `/api/v1/relay/ack` after `IngestOutcome::Accepted` or `Duplicate`.

---

## 4. Pillar II — Multi-Device CRDT Sync, PQXDH Sync & Device Governance

- **Causal Merkle-DAG (`fsmp-crdt`):** Mailbox state is an append-only, device-signed, `XChaCha20-Poly1305`-encrypted DAG of `EncryptedCrdtOp` nodes tied together by parent hashes and **Hybrid Logical Clocks (`HLC`)**:
  - `RecordMessage` / `RecordDeliveryReceipt` (handles out-of-order receipt buffering).
  - `SetReadFlag` / `SetStarredFlag` / `MoveFolder` (`LWW-Register`), `TrustContact` (for `Requests` promotion), `AddLabel`/`RemoveLabel` (Add-Wins `OR-Set`), `SaveDraft`, and cryptographic `ShredMessage` (erases key material/plaintext while keeping a minimal tombstone).
  - `RegisterPrekeys` & `ConsumeOneTimePrekey`: Encrypted device-to-device synchronization of 96-byte PQXDH prekey seeds across authorized devices using 16-bit device-namespaced prekey IDs, preventing multi-device collisions while preserving one-time erasure across sibling devices.
- **Master-Signed Device Registry:** `MasterSeed` signs `DeviceGrant` (`AuthorizeDevice`) and `DeviceRevocation` (`RevokeDevice`) mutations in the CRDT log. Non-revoked devices reject CRDT ops from revoked or unauthorized device keys deterministically.

---

## 5. Pillar III — Enterprise Zero-Knowledge Governance (`Model A` & `Model B`)

- **Organization Root (`K_org_root`):** Founded browser-side via `/org` or offline via `fsmp-org init` (`POST /api/v1/ledger/org-claim`, higher PoW difficulty `FSMP_POW_BITS + 2`), anchored in `kt_log`, and backed up as an `Argon2id`-encrypted `.fsmp-org` + 5 `.fsmp-share` files (`3-of-5`). Because relays only verify public certificates, an org administrator possessing `K_org_root` can provision redundant relays (`fsmp2.example.com`) or recover an entire organization domain elsewhere at any time.
- **Bounded Employee Delegations (`cert2:` & `invite2:`):**
  - `cert2:<maxEpoch>:<expiresAtMs>:<sigHex>` (direct issuance) and `invite2:<invitePkHex>:<maxEpoch>:<expiresAtMs>:<grantSigHex>:<bindSigHex>` (zero-knowledge collaborator onboarding) bind expiration timestamps and maximum epoch ceilings directly into the `K_org_root` signature. Relays enforce expiration unconditionally on renewals and rotations.
- **Explicit Mailbox Revocation (`FSMP-ORG-REVOKE-v1`):** Admins can revoke a compromised or offboarded mailbox (`POST /api/v1/ledger/org-revoke` via `fsmp-org revoke` or `/org`), which evicts active claims `< minValidEpoch` or matching the revoked key, records an immutable `kt_log` revocation entry, and blocks future `cert2:`/`invite2:` reuse below `minValidEpoch`.
- **Org-Level Governance Models:**
  - **Model A (Default):** Strictly employee/role keypair decryption only (`policyTag: "model-a"`).
  - **Model B (`policyTag: "model-b:<threshold>-of-3:<escrow_xwing_pk_hex>"`):** Org-level threshold escrow key derived from the org's declared escrow trustees; sending clients wrap the message's `content_key` to both recipient and escrow keys and surface a mandatory compliance badge (`compliance_audited = true`).

---

## 6. Offline Shamir Recovery & Multi-Account Local Bridge

- **Unified `3-of-5` Shamir Kit (`fsmp-shamir-share-v2`):** Splits the 256-bit Master Seed for either personal (`p:`) or organizational (`o:` / `K_org_root`) recovery over `GF(2^8)` with `BLAKE3` commitment & per-share MAC (`crates/fsmp-recovery`). Legacy `.fsmp-usb-recovery` files remain supported for restore.
- **Multi-Account Authenticated `fsmpd` Bridge:** A single `fsmpd` instance hosts multiple `p:` and `o:` accounts concurrently via `accounts.json`, isolating their encrypted mailbox state subdirectories while multiplexing `127.0.0.1:1143` (`IMAP`) and `127.0.0.1:1025` (`SMTP`). Every account has a CSPRNG `localPassword`, `SMTP` enforces `MAIL FROM` ownership against the authenticated user, and HTTP `:7780` enforces `FSMP_ADMIN_TOKEN` + `Host`/`Origin`/`Sec-Fetch-Site` validation.

---

## 7. Multi-Language Verification & Android Loopback APK

- **Rust Core & Daemon:** `crates/*` + `bins/fsmpd` (cross-compiled to `aarch64-linux-android` `libfsmpd.so` inside `FSMP-Bridge-v0.7.0.apk`).
- **Node.js 22+ Seed & Blind Relay:** `server-node/` (`node:sqlite` WAL + WebSocket + `/org` portal).
- **Web / JavaScript Crypto Core:** `android-app/web/` (`@noble/curves`, `@noble/post-quantum`, `@noble/ciphers`, `@noble/hashes` with cross-language interop tests verifying byte-for-byte parity with Rust).

---

## 8. Threat Model & Security Boundaries (`v0.7.0`)

| Threat Actor | Mitigation in `v0.7.0` | Residual Gap / Future Work |
| :--- | :--- | :--- |
| **Passive Wire Sniffer / HNDL Collector** | IETF `X-Wing` (`X25519 + ML-KEM-768`), PQXDH OTKs, `4096 B` `FSMP02` frames, `256 KiB` `PADMÉ` chunks | Long-term `Ed25519` handshake/claim auth remains classical until `ML-DSA` hybrid certs ship |
| **Compromised / Malicious Blind Relay** | AEAD hides `FrameKind` & inner len; `FSMP-RELAY-AUTH-v2` prevents queue spoofing/draining; RFC 6962 `kt_log` + client `STH` consistency pinning prevents silent key equivocation; `SignedDeliveryReceipt` prevents fake relay delivery claims | First-seen TOFU relay bias if all relays collude before cross-relay witness co-signing |
| **Global Passive Adversary (ISP/IXP timing)** | Fixed frame size (`4096 B`), decoupled blob chunks, direct P2P when online | No multi-hop Sphinx/Nym mixnet latency in `v0.7.0`; simultaneous endpoint packet timing correlation remains possible |
| **Spammer / Queue-Flooding Attacker** | Separate `priority` / `pow` lanes, `FSMP-STAMP-v1` micro-PoW, single-use Blind Contact Passes, `Requests` triage, per-uploader blob quotas | High-compute botnets solving PoW can still reach `Folder::Requests` (bounded by `FSMP_MAX_POW_FRAMES_PER_MAILBOX`) |
| **Malicious Local Browser / Process** | Loopback `127.0.0.1` binding, Host DNS-rebinding & Origin/Sec-Fetch-Site guards, Bearer `FSMP_ADMIN_TOKEN`, per-account IMAP/SMTP passwords | Same-user malware with filesystem read permissions can read `accounts.json` / `.config` until hardware enclave/keystore sealing is added |

---

## 9. Positioning vs. State-Regulated Certified Mail Systems

National certified email systems rely on legally accredited Certification Authorities / Qualified Trust Service Providers (and statutory qualified timestamps) to establish legal presumption in court. **FSMP `v0.7.0` is an open cryptographic protocol, not an accredited CA.** However, FSMP already delivers ~90% of the technical evidence layer with end-to-end properties legacy certified mail lacks:
- **`SignedNonRepudiable` origin proofs** bound to canonical `FSMP-ENVELOPE-DIGEST-v2` (including `plaintext_blake3` attachment digests, preventing post-hoc attachment substitution).
- **Endpoint `SignedDeliveryReceipt`** issued exclusively by the recipient's bridge after real AEAD decryption—proving the message was actually decrypted on the recipient's device, not merely accepted by an intermediate mail server.
- **Extensible `IdentityAttestation` hooks** inside the signed envelope digest so external institutional CAs, national eID providers, or qualified timestamping authorities can bind legal identity assertions when regulated compliance is desired.
