# The FSMP Manifesto

**Free Sovereign Mail Protocol (`FSMP`)**  
*Private, authentic, metadata-shielded correspondence is a universal human right for the new millennium.*

---

## Why We Are Replacing Legacy Email

Traditional email (`SMTP`, `IMAP`, `DNS-MX`) was designed in a smaller, friendlier internet. Half a century later, that architecture has turned personal and institutional correspondence into an open surveillance surface:

- **Your identity is rented, not owned.** Domain registrars, ICANN gatekeepers, and cloud mail providers can revoke, suspend, or silently redirect your address overnight.
- **Metadata is exposed in clear text.** Even when users bolt on PGP, every relay along the path still logs *who* wrote to *whom*, *when*, *how often*, and *how large* the attachments were—giving mass-surveillance engines and adversarial AI traffic-analysis models a live map of society.
- **Encryption belongs to yesterday's mathematics.** RSA and classic Diffie-Hellman exchanges captured today can be stored and broken tomorrow (*Harvest Now, Decrypt Later*).
- **Inbox state lives on someone else's server.** Multi-device synchronization still assumes a central stateful IMAP database holding your folders, drafts, and read history.

We do not need another walled-garden messaging app controlled by a single company. We need a **public, open, vendor-neutral Internet standard** built for the realities of the 21st century.

---

## The 7 Inviolable Principles of FSMP

### 1. Self-Sovereign Human-Readable Identity (`p:` and `o:`)
Every person (`p:alice` or `p:alice#vela42`) and every organization (`o:bob@acme`) derives its authority from cryptography, not DNS landlords or recurring domain rent. Identities live under user-controlled keys and hardware chips—never under a platform's terms of service.

### 2. Zero-Coin Fairness, Zero Speculation
Communication is a civic right, not a financial token. Name registration and first-contact anti-spam defenses use CPU-fair, memory-hard Proof-of-Work (`Argon2id` / `BLAKE3`) and single-use Blind Contact Passes—with **no cryptocurrency, no wallets, no gas fees, and no financial speculation**.

### 3. Total Blindness to AI Traffic-Analysis & Mass Surveillance
Modern AI surveillance rarely breaks strong AES/ChaCha20 ciphers directly; instead, it fingerprints packet sizes, timing bursts, and social graphs. FSMP blinds statistical inference at the wire layer:
- All control and envelope frames are strictly fixed at **`4096` bytes** (`FSMP01`).
- Large attachments are padded using **`PADMÉ`** and split into uniform **`262,144`-byte (`256 KiB`)** encrypted chunks.
- Routing metadata is stripped through Mixnet mixing (`Sphinx` / `Nym`) and cover traffic.
- Native mobile clients enforce hardware screen-capture isolation (`FLAG_SECURE`) to protect rendered plaintext from invasive OS-level screen scrapers.

### 4. Post-Quantum Hybrid Cryptography from Day One
Every sealed envelope combines classical elliptic-curve security with NIST-standardized post-quantum primitives (**`X-Wing`: `X25519 + ML-KEM-768`** and hybrid signatures) so correspondence captured today remains unbreakable against future quantum adversaries.

### 5. Zero-Knowledge Infrastructure Without Hidden Backdoors
Relays and Dead-Drop storage nodes are mathematically blind by construction: they route opaque tags and store ciphertext, never plaintext, subjects, sender identities, or attachment metadata.
- **Model A (Default — Pure Zero-Knowledge):** Individual mailboxes (`o:alice@org`) are decryptable exclusively by the recipient's key/chip. Operational continuity for teams is handled natively through **OpenMLS departmental mailboxes** (`o:legal@org`, `o:orders@org`).
- **Model B (Optional Legal Continuity — Transparent 3-Trustee Escrow):** Where statutory law strictly mandates corporate recovery, an organization may explicitly opt into a **3-trustee threshold escrow (`M`-of-`3`)**. That policy **must** be published inside the signed Key Transparency Tree and rendered visibly to both sender and recipient. **Silent backdoors are impossible by protocol.**

### 6. Local-First Multi-Device Ownership & The Right to Shred
Your mailbox state does not live on an IMAP server. Your authorized devices synchronize via an encrypted, peer-to-peer **Causal Merkle-DAG CRDT** powered by a private `OpenMLS` self-sync group—preserving offline edits, flags, labels, and drafts without exposing how many devices you own. When you delete a message, **cryptographic shredding** destroys its per-message symmetric key across devices so deleted mail stays truly gone.

### 7. Eternal Public Commons
The FSMP specification (`FSMP_MANIFESTO.md`, `DESIGN_DOC.md`, and `docs/rfcs/*`) is dedicated to the **Public Domain (`CC0 1.0`)**. Reference code is dual-licensed **`MIT OR Apache-2.0`**. Anyone may audit, implement, fork, or self-host FSMP forever.

---

*Join the open effort to make private, sovereign mail the default on Earth.*
