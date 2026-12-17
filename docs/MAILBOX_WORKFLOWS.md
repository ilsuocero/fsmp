# FSMP Mailbox Creation, Identity Certificates & Recovery Workflows

> **Unified lifecycle for both today's Transition Bridge (`FSMP Bridge` / `fsmpd` + Thunderbird / Gmail) and future native FSMP mail clients.**

---

## 1. Personal Mailboxes (`p:`) — Single-Actor Workflow

A personal mailbox (`p:<alias>` or `p:<alias>#<tag>`) involves **one single actor**: the individual owner. All cryptographic steps run inside the core FSMP libraries (`fsmp-identity`, `fsmp-wire`, `fsmp-crdt`, `fsmp-recovery`) on the user's own device, whether invoked through the local bridge today or a native client tomorrow.

```mermaid
flowchart TD
    A["1. Enter desired address (e.g. p:mario.rossi)"] --> B["Check Relay Ledger (409?)"]
    B -- "Free" --> C["Mine PoW NameClaim & lock on Merkle Tree"]
    B -- "Taken (409)" --> D["Suggest memorable tag (p:mario.rossi#vela42)"] --> C
    C --> E["2. Export Encrypted .fsmpid Certificate (16+ chars + Double-Check + Eye)"]
    E --> F["3a. Pair 2nd Device (Desktop <-> Phone CRDT Sync)"]
    E --> G["3b. House-Fire Survival: Blind Cloud .fsmpid Backup"]
    E --> H["3c. Forgot Passphrase: 1 Offline USB (.fsmp-usb-recovery, 5 Questions / 3-of-5)"]
```

### Step-by-Step Lifecycle

1. **Registration & Collision Handling (`409` → `#tag`):**
   - The library generates a local CSPRNG `256`-bit Master Seed (`64` hex chars), derives `Ed25519` (`FSMP-MASTER-SK-v1`), `X-Wing` (`X25519 + ML-KEM-768`), and `CRDT` sync keys, plus a random loopback password (`FSMP_LOCAL_PASSWORD`).
   - It checks the PoW Merkle Ledger: if `p:mario.rossi` is already claimed (`409`), the UI offers the deterministic memorable suffix derived from the user's public key (e.g. `p:mario.rossi#vela42` → bridge email `mario.rossi.vela42@p.fsmp`).
2. **Mandatory Encrypted Identity Certificate (`.fsmpid`):**
   - Immediately after registration, the user supplies a protection passphrase (minimum **16 characters** — `MIN_CERT_PASSPHRASE_CHARS = 16`, e.g., a 4-word passphrase — entered with a Show/Hide Eye toggle and mandatory double confirmation to prevent typos) to resist AI-assisted cracking and Post-Quantum Grover search on offline cloud backups.
   - The library writes `<alias>.fsmpid` (`fsmp-encrypted-cert-v1`), encrypting the JSON seed bundle with **`blake3-iter-65536`** (`FSMP-CERT-KDF-v1`) + **`XChaCha20-Poly1305`**.
3. **Second Device Pairing & Live Sync:**
   - On Desktop (or another device), choose **Import `.fsmpid` Certificate**, enter the passphrase, and the second device generates its own device key and converges via encrypted `CRDT` operations (`FrameKind::CrdtSync`).
4. **Total-Loss / House-Fire & Forgotten-Passphrase Recovery (`p:` Standard):**
   - **Lifeline A — Blind Cloud Backup:** Upload `<alias>.fsmpid` to Google Drive, iCloud, Dropbox, or a USB drive. Without your passphrase, the `XChaCha20-Poly1305` ciphertext is computationally indistinguishable from random noise.
   - **Lifeline B — Single-USB 5-Question Emergency Key (`.fsmp-usb-recovery`, `3-of-5`):** Exclusive personal recovery standard (`fsmp-personal-usb-recovery-v1`). The owner writes **5 free-form personal questions** and answers; the 256-bit Master Seed is Shamir-split `3-of-5`, and each share is XOR-masked with **`blake3-iter-131072`** (`FSMP-USB-QA-KDF-v1`) over the normalized answer (case/accents/spaces/hyphens stripped) **with zero per-question MAC oracle**. Store `<alias>.fsmp-usb-recovery` on one offline USB drive (never in cloud). Even if up to 2 answers are forgotten later, any **3 of 5** matching answers unlock full account recovery without needing any passphrase.

---

## 2. Organizational Mailboxes (`o:`) — Two-Actor Workflow

An organizational mailbox (`o:<handle>@<org>`) separates **authority** (`Actor 1: Organization Admin`) from **usage** (`Actor 2: Collaborator / Department`). Any relay (such as `https://fsmp.narrasite.com/org`) serves the **Admin Web Portal**, but **100% of key generation, Shamir splitting, PoW mining, and signing runs locally in the Admin's browser**: `K_org_root` never touches the server!

```mermaid
sequenceDiagram
    participant Admin as Actor 1: Org Admin (Browser /org)
    participant Relay as Blind ZK-Relay (https://fsmp.narrasite.com)
    participant Staff as Actor 2: Collaborator Device (Bridge / Native)

    Note over Admin,Relay: Phase 0: Found #org (Browser-side K_org_root)
    Admin->>Relay: POST /api/v1/ledger/org-claim (FSMP-ORG-ROOT-v1)
    Admin-->>Admin: Download encrypted .fsmp-org + 5 individual .fsmp-share USB files (3-of-5)

    Note over Admin,Staff: Mode A: Zero-Knowledge Collaborator Invite (.fsmp-invite)
    Admin-->>Admin: Unlock .fsmp-org in browser & sign 1-time invite voucher
    Admin->>Staff: Send .fsmp-invite (file / QR)
    Staff-->>Staff: Generate private 256-bit seed locally + bind invite
    Staff->>Relay: POST /api/v1/ledger/claim (orgCertSigHex = invite1:...)

    Note over Admin,Staff: Mode B: Pre-Configured Role Mailbox (.fsmpid)
    Admin-->>Admin: Generate shared mailbox seed + direct FSMP-ORG-CERT-v1
    Admin->>Staff: Deliver encrypted .fsmpid + passphrase
    Staff->>Relay: Import .fsmpid & POST /api/v1/ledger/claim
```

### Step-by-Step Lifecycle

1. **Phase 0 — Founding the Organization (`#<org>`):**
   - Admin opens `https://<relay>/org`, enters `<org>` and a Master Passphrase (minimum **16 characters**, e.g., 4 words, with Show/Hide Eye toggle and mandatory double-entry confirmation).
   - Browser generates `K_org_root`, mines `OrgRootClaim` (`FSMP_POW_BITS + 2`), registers it on `POST /api/v1/ledger/org-claim`, exports `<org>.fsmp-org`, and provides **5 individual `.fsmp-share` USB files** (`3-of-5` Multi-USB Shamir Kit). Organizations never rely on single-person security questions: storing the 5 shares on separate USB drives / trustees allows resetting a forgotten `.fsmp-org` passphrase from any 3 shares sequentially on `/org`.
2. **Actor 1 — Creating Mailboxes from `/org`:**
   - Admin unlocks `<org>.fsmp-org` (or reconstructs it via 3 Shamir shares) in browser memory and chooses a handle + policy (`model-a` Zero-Knowledge or `model-b` 2-of-3 legal escrow):
   - **Mode A (Personal Staff — `.fsmp-invite`):** Browser creates a single-use, time-bounded `.fsmp-invite` (`FSMP-ORG-INVITE-v1` signed by `K_org_root`) containing an ephemeral invitation keypair (`invitePkHex`/`inviteSkHex`). The Admin never learns the collaborator's private mailbox keys!
   - **Mode B (Shared Department Role, e.g. `o:info@<org>`, `o:support@<org>` — `.fsmpid`):** Browser creates a ready-to-run encrypted `.fsmpid` pre-signed with direct `FSMP-ORG-CERT-v1` (`<orgRootPkHex>:<orgCertSigHex>`).
3. **Actor 2 — Collaborator Activation:**
   - **For `.fsmp-invite`:** Collaborator opens FSMP Bridge (Android or Docker `FSMP_INVITE_FILE`), loads the `.fsmp-invite`, and the device generates a fresh `256`-bit Master Seed locally, signs the binding (`FSMP-INVITE-BIND-v1`), chains `invite1:<invitePkHex>:<expiresAtMs>:<grantSigHex>:<bindSigHex>`, claims `o:<handle>@<org>`, and prompts them to export their personal `.fsmpid` backup.
   - **For `.fsmpid`:** Collaborator/operator imports the `.fsmpid` + passphrase (`FSMP_CERT_FILE` + `FSMP_CERT_PASSPHRASE` or Android Bridge import) and connects Thunderbird / Gmail to `<handle>@<org>.o.fsmp`.
4. **Revocation / Key Rotation (`epoch + 1`):**
   - When offboarding a staff member or rotating a shared role, Admin opens `/org` and issues a fresh `.fsmp-invite` or `.fsmpid` with an incremented `claimEpoch` (`epoch > previous`), cutting off the old device on the Merkle Ledger.

---

## 3. Mandatory Security Invariants (`p:` & `o:`)

1. **Mutual Sender Anti-Spoofing (`poll_mail_queue` ↔ Merkle Ledger):** Every incoming decrypted envelope is only admitted to `Inbox` after resolving `sender_address` via `resolve_k_anon` and verifying that `sender_ed25519_pk` matches the Ledger's verified public key (including valid `K_org_root` delegation for `o:` addresses). Forged or mismatched envelopes are dropped immediately.
2. **Sender Registration Lock (`403` / `409` Guard):** If a relay rejects the local daemon's `NameClaim` with `403` (missing/invalid org cert) or `409` (already owned by another key), `fsmpd` sets `identity_error`, alerts the user, and refuses outbound `SMTP` / `/api/send` with permanent **`550 5.7.1`** rather than emitting unverifiable frames.
3. **Loopback Authentication (`FSMP_LOCAL_PASSWORD`):** When configured (`FSMP_LOCAL_PASSWORD` or generated on Android/Desktop onboarding), `127.0.0.1` IMAP (`1143`) and SMTP (`1025`) reject unauthenticated local processes (`NO` / `530 5.7.0`), matching the credential written into `.k9s`.
