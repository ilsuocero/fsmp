# The FSMP Manifesto

**Free Sovereign Mail Protocol (`FSMP`)**  
*Private, authentic, metadata-shielded correspondence is a universal human right for the new millennium.*

---

## Why We Are Replacing Legacy Email

Traditional email (`SMTP`, `IMAP`, `DNS-MX`) was designed in a smaller, friendlier internet. Half a century later, that architecture has turned personal and institutional correspondence into an open surveillance surface:

- **Your identity is rented, not owned.** Domain registrars, ICANN gatekeepers, and cloud mail providers can revoke, suspend, or silently redirect your address overnight.
- **Metadata is exposed in clear text.** Even when users bolt on PGP, relays and providers still log *who* wrote to *whom*, *when*, *how often*, and *how large* the attachments were—giving mass-surveillance engines and adversarial AI traffic-analysis models a live map of society.
- **Encryption belongs to yesterday's mathematics.** RSA and classic Diffie-Hellman exchanges captured today can be stored and broken tomorrow (*Harvest Now, Decrypt Later*).
- **Inbox state lives on someone else's server.** Multi-device synchronization still assumes a central stateful IMAP database holding your folders, drafts, and read history.

We do not need another walled-garden messaging app controlled by a single company. We need a **public, open, vendor-neutral Internet standard** built for the realities of the 21st century—and built with complete transparency about what is already shipped versus what remains on the research roadmap.

---

## The 7 Inviolable Principles of FSMP

### 1. Self-Sovereign Human-Readable Identity (`p:` and `o:`)
Every person (`p:alice` or `p:alice#vela42`) and every organization (`o:bob@acme`) derives its authority from cryptography, never solely from recurring domain rent.
- **Implemented (`v0.7.0`):** `BLAKE3` PoW claims verified via compact Merkle inclusion proofs, RFC 6962 append-only Key Transparency (`STH` + client consistency-proof pinning), Unicode confusable skeleton rejection, and Dual-Tier `o:` binding (`sovereign-pow` or optional cryptographic `.well-known` + DNS TXT anchoring).
- **Roadmap:** Cross-relay witness co-signing of Key Transparency tree heads.

### 2. Zero-Coin Fairness, Zero Speculation
Communication is a civic right, not a financial token. Name registration and first-contact anti-spam defenses use CPU/memory-hard primitives (`BLAKE3` Proof-of-Work stamps and single-use Blind Contact Passes), `Ed25519`-authenticated relay queues (`FSMP-RELAY-AUTH-v2`), and recipient `Requests` quarantine folders—with **no cryptocurrency, no wallets, no gas fees, and no financial speculation**.

### 3. Traffic-Analysis Resistance by Construction
Modern AI surveillance rarely breaks modern AEAD ciphers directly; instead, it fingerprints packet sizes, frame kinds, and attachment lengths.
- **Implemented (`v0.7.0`):**
  - All envelope, blob-manifest, delivery-receipt, CRDT, and cover-traffic frames are strictly fixed at **`4096` bytes (`FSMP02`)**, with `FrameKind` and inner length encrypted inside AEAD ciphertext and decoy-tag cover frames indistinguishable from real traffic.
  - Attachments are padded via **`PADMÉ`** and split into uniform **`262,144`-byte (`256 KiB`)** encrypted chunks bound with per-chunk AAD (`FSMP-BLOB-CHUNK-v2`).
  - Native Android clients enforce hardware screen-capture isolation (`FLAG_SECURE`).
- **Roadmap:** Multi-hop **Sphinx / Nym Mixnet** routing with randomized inter-hop Poisson delays to defeat Global Passive Adversary timing correlation.

### 4. Post-Quantum Hybrid Cryptography from Day One
Correspondence captured today must not be readable by tomorrow's quantum computers.
- **Implemented (`v0.7.0`):** Every asymmetric frame combines classical `X25519` with FIPS 203 **`ML-KEM-768`** using the **IETF CFRG `X-Wing`** combiner (`SHA3-256` with `\.//^\`), layered with **PQXDH signed rotating & one-time prekeys** (deleted immediately upon decryption for forward secrecy) and `XChaCha20-Poly1305` (`Argon2id` for local certificate backups).
- **Roadmap:** Post-quantum hybrid identity/claim signatures (**`ML-DSA-65`** / `SLH-DSA`) paired with `Ed25519`.

### 5. Zero-Knowledge Infrastructure Without Hidden Backdoors
Relays and Dead-Drop storage nodes are blind by construction: they route opaque tags and store ciphertext in SQLite WAL queues, preferring **Direct P2P → Zero-Disk Live Cut-Through → Single-Relay Offline Parking + Delete-on-ACK** so servers do not become permanent mail warehouses.
- **Model A (Default — Pure Zero-Knowledge):** Individual mailboxes (`o:alice@org`) are decryptable exclusively by the recipient's authorized keys.
- **Model B (Optional Legal Continuity — Transparent Threshold Escrow):** Where statutory law strictly mandates corporate continuity, an organization may declare an explicit threshold escrow key at the organization root (`OrgRootClaim`) rendered visibly to both sender and recipient. **Silent backdoors are impossible by protocol.**
- **Roadmap:** **OpenMLS (RFC 9420)** departmental group mailboxes (`o:legal@org`) and **FROST (RFC 9591)** distributed org-root threshold signing.

### 6. Local-First Multi-Device Ownership & The Right to Shred
Your mailbox state does not belong on an IMAP server. Your authorized devices synchronize via an encrypted, device-signed **Causal Merkle-DAG CRDT** governed by master-signed `DeviceGrant` and `DeviceRevocation` records (`v0.7.0`), preserving offline edits, folder moves, contact trust, and prekey synchronization. When you shred a message, **cryptographic shredding** destroys its per-message key material across devices and publishes a permanent tombstone so deleted mail stays gone.
- **Roadmap:** Full **OpenMLS** self-sync group ratcheting and hardware Secure Element / TPM key binding.

### 7. Eternal Public Commons
The FSMP specification (`FSMP_MANIFESTO.md`, `DESIGN_DOC.md`, and `docs/rfcs/*`) is dedicated to the **Public Domain (`CC0 1.0`)**. Reference code is dual-licensed **`MIT OR Apache-2.0`**. Anyone may audit, implement, fork, or self-host FSMP forever.

---

*Join the open effort to make private, honest, sovereign mail the default on Earth.*
