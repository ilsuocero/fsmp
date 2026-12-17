# FSMP Mailbox Creation, Identity Certificates & Recovery Workflows (`v0.7.0`)

> **Unified lifecycle for both today's Multi-Account Transition Bridge (`FSMP Bridge` / `fsmpd` + Thunderbird / Gmail) and native FSMP mail clients.**

---

## 1. Personal Mailboxes (`p:`) — Single-Actor Workflow

A personal mailbox (`p:<alias>` or `p:<alias>#<tag>`) involves **one single actor**: the individual owner. All cryptographic steps run inside the core FSMP libraries (`fsmp-identity`, `fsmp-wire`, `fsmp-crdt`, `fsmp-recovery`) on the user's own device.

```mermaid
flowchart TD
    A["1. Enter desired address (e.g. p:mario.rossi)"] --> B["Check Relay Ledger (409?)"]
    B -- "Free" --> C["Mine PoW NameClaim & pin KT STH"]
    B -- "Taken / Confusable (409)" --> D["Suggest memorable tag (p:mario.rossi#stel42)"] --> C
    C --> E["2. Export Argon2id .fsmpid Certificate (16+ chars + Double-Check + Eye)"]
    E --> F["3a. Pair 2nd Device (CRDT + DeviceGrant + PQXDH Prekey Sync)"]
    E --> G["3b. Disaster Backup: Blind Cloud .fsmpid"]
    E --> H["3c. Passphrase Recovery: 3-of-5 Shamir .fsmp-share Kit"]
```

### Step-by-Step Lifecycle

1. **Registration, Confusable Guard & Collision Handling (`409` → `#tag`):**
   - The client generates a CSPRNG `256`-bit Master Seed (`64` hex chars), derives `Ed25519` (`FSMP-MASTER-SK-v1`), `X-Wing` (`X25519 + ML-KEM-768`), PQXDH prekeys, and `CRDT` sync keys, plus a per-account CSPRNG loopback password (`localPassword`).
   - Relays check both exact availability and Unicode confusable skeleton collisions (`409`). If `p:mario.rossi` is already claimed, the UI offers the deterministic memorable suffix derived from `Ed25519` (`p:mario.rossi#stel42` → bridge email `mario.rossi.stel42@p.fsmp`).
   - Clients verify both the binary `NameClaim` Merkle inclusion proof and the RFC 6962 Key Transparency consistency proof, pinning the relay's Signed Tree Head (`STH`).
2. **Mandatory Encrypted Identity Certificate (`.fsmpid` — `v2 Argon2id`):**
   - Immediately after registration, the user sets a protection passphrase (minimum **16 characters** — `MIN_CERT_PASSPHRASE_CHARS = 16` — entered with Show/Hide Eye toggle and mandatory double confirmation).
   - The client exports `<alias>.fsmpid` (`fsmp-encrypted-cert-v2`), encrypting the JSON seed bundle with **`Argon2id` (`m=19456 KiB, t=2, p=1`)** + **`XChaCha20-Poly1305`** (authenticated with AAD `FSMP-CERT-v2|<certKind>|<hint>`). Legacy `fsmp-encrypted-cert-v1` backups remain readable on import for smooth migration.
3. **Second Device Pairing, PQXDH Sync & Device Governance:**
   - Importing `.fsmpid` on a second device registers a new device key signed by `MasterSeed` (`DeviceGrant`) and synchronizes mailbox folders, trusted contacts, shredded tombstones, and device-namespaced PQXDH one-time prekey seeds over encrypted `FrameKind::CrdtDelta` frames.
   - Compromised devices can be revoked at any time via `POST /api/devices/revoke` (`DeviceRevocation` signed by `MasterSeed`).
4. **Unified Disaster & Passphrase-Loss Recovery (`3-of-5` `.fsmp-share`):**
   - **Lifeline A — Blind Cloud Backup:** Store `<alias>.fsmpid` anywhere (cloud drive or offline media). Without the 16+ char passphrase, `Argon2id` + `XChaCha20-Poly1305` reveals no metadata or key material.
   - **Lifeline B — Unified `3-of-5` Shamir Kit (`fsmp-shamir-share-v2`):** Both `p:` and `o:` accounts share the unified `SovereignShamirShareFile` standard (`POST /api/recovery/shamir-kit`), exporting 5 individual `.fsmp-share` files distributed across trusted USB sticks, safes, or custodians. Any **3 of 5** shares reconstruct the 256-bit Master Seed via `GF(2^8)` Lagrange interpolation with `BLAKE3` commitment verification. (Previously generated `.fsmp-usb-recovery` vaults remain supported for restore.)

---

## 2. Organizational Mailboxes (`o:`) — Two-Actor Workflow

An organizational mailbox (`o:<handle>@<org>`) separates **authority** (`Actor 1: Organization Admin`) from **usage** (`Actor 2: Collaborator / Department`). Any public or self-hosted relay (such as `https://fsmp.narrasite.com/org`) serves the Admin Web Portal, while **100% of `K_org_root` generation, Shamir splitting, PoW mining, certificate issuance, and revocation signing runs locally in the Admin's browser or `fsmp-org` CLI**.

```mermaid
sequenceDiagram
    participant Admin as Actor 1: Org Admin (Browser /org or fsmp-org)
    participant Relay as Blind ZK-Relay (https://fsmp.narrasite.com)
    participant Staff as Actor 2: Collaborator Device (Bridge / Native)

    Note over Admin,Relay: Phase 0: Found #org & Optional DNS Tier
    Admin->>Relay: POST /api/v1/ledger/org-claim (FSMP-ORG-ROOT-v1)
    Admin-->>Admin: Save Argon2id .fsmp-org + 5 .fsmp-share files (3-of-5)
    Admin-->>Relay: Optional POST /api/v1/ledger/org-verify-dns (dns-verified)

    Note over Admin,Staff: Mode A: Zero-Knowledge Collaborator Invite (invite2:)
    Admin-->>Admin: Sign bounded invite2 voucher (maxEpoch + expiresAtMs)
    Admin->>Staff: Deliver .fsmp-invite
    Staff-->>Staff: Generate private 256-bit seed locally + bind invite
    Staff->>Relay: POST /api/v1/ledger/claim (orgCertSigHex = invite2:...)

    Note over Admin,Staff: Mode B: Pre-Configured Role Mailbox (.fsmpid with cert2:)
    Admin-->>Admin: Generate shared mailbox seed + cert2 delegation
    Admin->>Staff: Deliver Argon2id .fsmpid + passphrase
    Staff->>Relay: Import .fsmpid & POST /api/v1/ledger/claim
```

### Step-by-Step Lifecycle

1. **Phase 0 — Founding `#<org>` & Multi-Relay Redundancy:**
   - Admin opens `https://<relay>/org` (or runs `fsmp-org init`), chooses `<org>` and a 16+ char Master Passphrase, mines `OrgRootClaim`, exports `<org>.fsmp-org` (`Argon2id` encrypted), and stores the **5 `.fsmp-share` USB files** (`fsmp-shamir-share-v2`, `3-of-5`).
   - Because `K_org_root` is entirely portable and independent of any single server, the admin can deploy redundant relays (`fsmp2.example.com`) or resurrect their entire organization ledger on a new relay at any time.
   - Optionally anchor `<org>` to a real domain via **Dual-Tier DNS / `.well-known` verification** (`POST /api/v1/ledger/org-verify-dns`).
2. **Actor 1 — Creating Bounded Mailboxes (`cert2:` & `invite2:`):**
   - **Mode A (Personal Staff — `.fsmp-invite`):** Creates a time-bounded, `maxEpoch`-capped voucher (`invite2:<invitePkHex>:<maxEpoch>:<expiresAtMs>:<grantSigHex>:<bindSigHex>`). The Admin never learns the collaborator's private decryption key.
   - **Mode B (Departmental Role — `.fsmpid` with `cert2:`):** Creates an encrypted `.fsmpid` carrying `cert2:<maxEpoch>:<expiresAtMs>:<sigHex>`.
3. **Actor 2 — Multi-Account Loopback Activation:**
   - Collaborators can run their personal `p:` mailbox **and** one or more `o:` organizational mailboxes simultaneously on a single `fsmpd` daemon (via `/api/accounts` or Android Bridge multi-account UI), each exposing its own bridge email (`alice@p.fsmp`, `bob@acme.o.fsmp`) and per-account password on `127.0.0.1:1143` / `:1025`.
4. **Revocation & Rotation (`org-revoke` & `epoch + 1`):**
   - To revoke an employee or role key, Admin submits a signed **`OrgMailboxRevocation`** (`POST /api/v1/ledger/org-revoke` via `fsmp-org revoke` or `/org`). Relays evict stale claims, append the revocation to `kt_log`, and block any prior `cert2:`/`invite2:` token below `minValidEpoch`.

---

## 3. Mandatory Security Invariants (`v0.7.0`)

1. **Sender Claim & `2-DH` Verification:** Every incoming envelope is checked against the Key-Transparency-pinned ledger claim (`ed25519_pk`, `x25519_pk`, and valid non-expired, non-revoked `o:` delegation). Spoofed frames are dropped before `Inbox` / `Requests` admission.
2. **Cold-Contact `Requests` Triage:** Unknown senders passing anti-spam PoW land in `Folder::Requests` by default until explicitly promoted (`CrdtMutation::TrustContact`).
3. **Authenticated Relay & Loopback Boundaries:** Relay pull/live/ACK/passes/prekeys require fresh `Ed25519` `FSMP-RELAY-AUTH-v2` signatures; loopback `:7780` requires `FSMP_ADMIN_TOKEN` + `Host`/`Origin` checks; loopback `:1143`/`:1025` require each account's CSPRNG `localPassword` and enforce `MAIL FROM` ownership.
