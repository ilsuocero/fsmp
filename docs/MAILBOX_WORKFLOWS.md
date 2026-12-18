# FSMP Mailbox Creation, Backups, QR Pairing & Recovery (`v0.9.0`)

> **Lifecycle across the built-in multi-mailbox `FSMP Mail` UI (Android + Desktop Tauri v2 + local Web UI) and verified loopback IMAP/SMTP clients (`Mozilla Thunderbird` Desktop, `Thunderbird for Android` / `K-9 Mail`).**

---

## 1. Personal Open-Domain Mailboxes (`mode = "open"`)

Personal mailboxes use standard RFC 5322 `<local>@<domain>.fsmp` addresses on any active `mode = "open"` cryptographic domain (e.g. `alice@celeste-mja2.fsmp`).

```mermaid
flowchart TD
    A["1. Fetch Active Open Domains<br/>GET /api/v1/cds/domains?mode=open&status=active"] --> B["Choose Domain from Catalog<br/>or Click Random (CSPRNG)"]
    B --> C["2. Enter Local Handle & Generate 32B Seed<br/>Mine PoW MailboxClaim (epoch=1)"]
    C --> D["3. Request CDS Genesis Bind<br/>POST /api/v1/cds/claim (FSMP-CDS-BIND-v1)"]
    D --> E["Verify Merkle + KT STH-v2 Inclusion"]
    E --> F["4a. Export Argon2id .fsmp-vault / .fsmpid"]
    E --> G["4b. Pair 2nd Device (X-Wing QR + CRDT)"]
    E --> H["4c. 3-of-5 Shamir .fsmp-share Kit"]
```

### Step-by-Step Personal Lifecycle

1. **Open-Domain Discovery & Genesis Claim:**
   - The client queries `GET /api/cds/open-domains` (proxy in `fsmpd`) or `GET /api/v1/cds/domains?mode=open&status=active` on a relay/mirror, displays the active open-domain catalog, and offers a CSPRNG **Random Open Domain** button.
   - Locally, the client generates a 256-bit Master Seed, derives `Ed25519` (`FSMP-MASTER-SK-v1`), `X-Wing` (`X25519` + `ML-KEM-768`), PQXDH prekeys, and a per-account CSPRNG loopback `localPassword`.
   - It mines the `MailboxClaim` (`epoch = 1`, `policyTag = "model-a"`) and submits it to `POST /api/v1/cds/claim`. On an `open` domain, the founder CDS signs **only** genesis (`FSMP-CDS-BIND-v1`) and rejects confusable duplicates (`409`).
   - Clients verify both the claim's Merkle proof and the domain's **RFC 6962 Key Transparency `SignedTreeHead` (`FSMP-KT-STH-v2`)**. Any equivocation appears in `/api/status` (`cdsConflicts`) and the UI conflict banner.
2. **Self-Owned Key Rotation & Domain Survival (`FROZEN`):**
   - For `epoch > 1`, `K_domain` is **never** involved: the user signs the new `MailboxClaim` (`claim_hash`) with their previous `Ed25519` key (`prevSigHex`, `FSMP-MAILBOX-CLAIM-v2`).
   - If the original founder CDS stops operating and mirrors transition the domain to `frozen`, existing users continue receiving mail and publishing self-signed key rotations or dual-signed `AddressRedirect` migrations (`FSMP-REDIRECT-v1`) indefinitely on HRW mirrors.
3. **1-Click Encrypted Cloud Vault (`.fsmp-vault` / `.fsmpid` — `Argon2id`):**
   - Export all active accounts together into a `.fsmp-vault` (`multi-account-vault`, `fsmp-encrypted-cert-v2`) or single `.fsmpid` sealed with **`Argon2id` (`m=19456 KiB, t=2, p=1`) + `XChaCha20-Poly1305`** (16+ char passphrase). Legacy `fsmp-encrypted-cert-v1` backups remain readable on import.
4. **Post-Quantum `X-Wing` QR Device Pairing (`fsmp-pair://v1`):**
   - Device B registers an ephemeral `X-Wing` keypair (`POST /api/v1/pairing/init`, RAM-only `180s` TTL) and displays a QR URI carrying `pk_tag_16`.
   - Device A verifies `pk_tag_16` in constant time (blocking relay MITM substitution), seals the `MultiAccountVaultPayload` (`FSMP-QR-PAIR-AEAD-v1`), and posts to `/api/v1/pairing/:id/fulfill`. Device B consumes once, activates all accounts, and syncs via CRDT `DeviceGrant`.
5. **Unified `3-of-5` Shamir Recovery (`fsmp-shamir-share-v2`):**
   - `POST /api/recovery/shamir-kit` exports 5 `.fsmp-share` files (`GF(2^8)`, `BLAKE3` commitments + `FSMP-SHARE-v1` MACs). Any 3 shares reconstruct the 256-bit seed without exposing the raw seed in `/api/recovery/shamir-verify`.

---

## 2. Organizational Mailboxes (`mode = "org"`) — Two-Actor Workflow

An organizational domain (`acme.example.fsmp` or `company.it.fsmp` — strictly DNS-verified `<fqdn>.fsmp`, `mode = "org"` per `ADR-0002`) separates **Authority** (`Organization Admin`) from **Usage** (`Collaborator / Department`). `K_domain` generation, PoW mining, `cert2:` / `invite2:` signing, and revocations run strictly locally in the Admin's browser (`/org`) or `fsmp-org` CLI. Received messages from `mode = "org"` domains display a green **`Verified Org (<fqdn>)`** badge (`X-FSMP-Sender-Class: org-dns-verified`), while open community addresses display an amber **`Personal / Public Node`** badge (`X-FSMP-Sender-Class: personal-open`).

```mermaid
sequenceDiagram
    participant Admin as Actor 1: Org Admin (fsmp-org or /org-admin)
    participant Relay as CDS / Mirror Node
    participant Staff as Actor 2: Collaborator Device

    Note over Admin,Relay: Phase 0: Found Org Domain & Optional DNS+HTTPS Binding
    Admin->>Relay: POST /api/v1/cds/domain-claim (FSMP-DOMAIN-ROOT-v2, mode="org")
    Admin-->>Admin: Save Argon2id .fsmp-org + 5 .fsmp-share files (3-of-5)
    Admin-->>Relay: Optional POST /api/v1/cds/domain-verify-dns (FSMP-DOM-DNS-v2)

    Note over Admin,Staff: Mode A: Non-Custodial Collaborator Invite (invite2:)
    Admin-->>Admin: Sign single-use invite2 voucher (maxEpoch + expiresAtMs)
    Admin->>Staff: Deliver .fsmp-invite
    Staff-->>Staff: Generate private 32B seed locally + bind invite2
    Staff->>Relay: POST /api/v1/cds/claim (orgCertSigHex = invite2:...)

    Note over Admin,Staff: Mode B: Pre-Configured Role Mailbox (.fsmpid with cert2:)
    Admin-->>Admin: Generate role seed + cert2 delegation
    Admin->>Staff: Deliver Argon2id .fsmpid + passphrase
    Staff->>Relay: Import .fsmpid & POST /api/v1/cds/claim
```

### Connecting Verified Loopback Clients (`127.0.0.1`)
- Native `.fsmp` addresses work **1:1** inside **Mozilla Thunderbird** and **Thunderbird for Android / K-9 Mail** (1-click `.k9s` export via `/api/bridge/export-k9`):
  - **IMAP4rev1:** `127.0.0.1:1143`, Security `None` (loopback only), Username = `<local>@<domain>.fsmp`, Password = per-account CSPRNG `localPassword`.
  - **ESMTP:** `127.0.0.1:1025`, Security `None` (loopback only), Username = `<local>@<domain>.fsmp`, Password = per-account CSPRNG `localPassword` (`MAIL FROM` ownership enforced).

---

## 3. Mandatory Runtime Security Checks

1. **Sender Binding & KT Verification:** Incoming envelopes are matched against the recipient's pinned KT/CDS `MailboxClaim` (`ed25519_pk`, `x25519_pk`, valid `epoch`, and unexpired `org` delegation). Forged frames are dropped before `Inbox` / `Requests`.
2. **`Requests` Cold-Contact Quarantine:** Unknown senders using `pow` frames land in `Folder::Requests` until explicitly trusted (`POST /api/contacts/trust`).
3. **Strict Seed & Loopback Boundaries:** `fsmpd` rejects missing seeds unless `FSMP_ALLOW_EMPTY_BOOTSTRAP=1` onboarding mode is enabled, and `:7780` rejects missing Bearer tokens (`401`), foreign `Host` headers (`403`), and cross-site `Origin`/`Sec-Fetch-Site` requests (`403`).
