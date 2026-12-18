# The FSMP Manifesto (`v0.9.0`)

**Free Sovereign Mail Protocol (`FSMP`)**  
*Open, end-to-end encrypted, post-quantum correspondence without mail-server plaintext custody.*

> **Alpha Disclaimer:** FSMP specifications and reference implementations are experimental (`v0.9.0`) and have not yet received an independent cryptographic audit. Every principle below states both what is **implemented today** and what remains **Future work**.

---

## Why We Are Building an Open Alternative to Legacy Email

Traditional email (`SMTP`, `IMAP`, `DNS-MX`) still drives the web, yet it embeds structural weaknesses half a century old:

- **Providers custody plaintext inboxes.** Third-party mail servers store folders, attachments, and metadata in readable form unless users coordinate fragile PGP overlays.
- **Identity rests solely on rented DNS/registrars.** Providers and registrars can seize or reassign accounts without cryptographic continuity.
- **Transport uses classical cryptography.** Passive collectors can capture TLS/PGP traffic today and decrypt RSA or ECDH keys later (*Harvest Now, Decrypt Later*).
- **Sync assumes server-side folder state.** Traditional IMAP keeps a mutable state database on a single mail provider.

FSMP defines a **vendor-neutral open standard (`CC0-1.0`)** backed by dual-licensed (`MIT OR Apache-2.0`) reference crates and relays, separating naming truth from blind mail transport while staying candid about remaining gaps.

---

## The 7 Principles of FSMP

### 1. Cryptographic Domains Without a Central Gatekeeper (`*.fsmp`)
Rather than attempting a leaderless global namespace of individual aliases or trusting rented webmail providers forever, FSMP `v0.9.0` anchors names at the domain level:
- **Implemented (`v0.9.0`):** Universal `<local>@<domain>.fsmp` addresses across two syntactically disjoint classes: **Sovereign Cryptographic Domains** (`<base>-<tag4>.fsmp` where `tag4` binds 20 bits of `BLAKE3("FSMP-DOM-TAG-v1" || domain_pk)` and `base` is checked against 3,099 homoglyph-folded reserved brand skeletons), and **DNS-Anchored Domains** (`<fqdn>.fsmp`, verified via `_fsmp.<fqdn>` DNS TXT + `https://<fqdn>/.well-known/fsmp-domain.json`). On `mode = "open"` sovereign domains, the origin CDS signs only genesis (`epoch = 1`); users control `epoch > 1` rotations and `AddressRedirect` migrations even when a founder server goes offline (`frozen`).
- **Future work:** External Sigsum-style Key Transparency witness cosigning of root and domain checkpoints.

### 2. Zero-Coin Anti-Spam Fairness
Communication access must never depend on speculative tokens or financial gas fees:
- **Implemented (`v0.9.0`):** Domain roots and mailbox claims use `BLAKE3` micro-Proof-of-Work; relays isolate `priority` frames (authenticated via single-use Blind Contact Passes registered under `FSMP-RELAY-AUTH-v2`) from cold-contact `pow` frames (`FSMP-STAMP-v2`); unknown senders land in `Folder::Requests`.
- **Honest limit:** Low-difficulty `BLAKE3` PoW raises marginal cost for opportunistic bots but does **not** out-price dedicated GPU botnets; per-IP sliding rate limits, mailbox caps, pass lanes, and `1-Relay-1-CDS` probation are mandatory complements.

### 3. Uniform Framing & Minimal Server Knowledge
Traffic fingerprinting thrives on variable packet sizes and explicit plaintext frame headers:
- **Implemented (`v0.9.0`):** All `FSMP02` network frames are strictly **`4096` bytes**, hiding `FrameKind` (`MailDirect`, `BlobManifest`, `DeliveryReceipt`, `CrdtDelta`, `CoverTraffic`) and inner length inside `XChaCha20-Poly1305` ciphertext (`0xFF` cover frames carry random decoy tags). Attachments use `PADMÉ` padding + uniform **`262,144`-byte (`256 KiB`)** encrypted chunks bound with per-chunk `FSMP-BLOB-CHUNK-v2` AAD.
- **Future work:** Multi-hop **Sphinx / Nym mixnet** routing and randomized batching delays to defend against Global Passive Adversaries (GPAs) correlating ISP timing.

### 4. Post-Quantum Hybrid Confidentiality from Day One
Correspondence encrypted today must remain confidential against future quantum cryptanalysis:
- **Implemented (`v0.9.0`):** **IETF CFRG `X-Wing`** (`X25519` + FIPS 203 **`ML-KEM-768`** via `SHA3-256` with `\.//^\`) + rejecting all-zero `X25519` shared secrets, layered with **PQXDH signed & one-time prekeys** (deleted immediately on decrypt) and `XChaCha20-Poly1305` (`Argon2id` for backups).
- **Future work:** Post-quantum hybrid **Ed25519 + `ML-DSA-65`** signatures once library ecosystems standardize across Rust/Web/mobile.

### 5. Split-Plane Blind Transport Without Silent Backdoors
Identity servers must not track when mail moves, and mail relays must not hold plaintext:
- **Implemented (`v0.9.0`):** **CDS** records are strictly prohibited from storing IPs or relay routing preferences; **Transport Relays** address queues only by 32-byte `mailbox_tag` (`HRW("FSMP-TRANSPORT-v1" || mailbox_tag)`), preferring **Direct P2P (`:7790`) -> Zero-Disk Live Cut-Through -> SQLite WAL Offline Parking + Delete-on-ACK**. Enterprise `org` domains default to **Model A** (zero escrow); statutory compliance uses opt-in **Model B** escrow (`complianceAudited = true` visibly disclosed on wire and UI).
- **Future work:** **OpenMLS (RFC 9420)** team mailboxes (`team@company.it.fsmp`) and **FROST (RFC 9591)** threshold `K_domain` signing.

### 6. Local-First Multi-Device State & Right to Shred
- **Implemented (`v0.9.0`):** Authorized personal devices converge via an encrypted, device-signed **Causal Merkle-DAG CRDT** governed by master-signed `DeviceGrant` and `DeviceRevocation` records, including PQXDH prekey seed synchronization and cryptographic `ShredMessage` tombstones.
- **Future work:** Continuous `OpenMLS` self-sync ratcheting and hardware Secure Element / TPM key custody.

### 7. Eternal Public Commons
Protocol specifications (`FSMP_MANIFESTO.md`, `DESIGN_DOC.md`, `docs/adr/*`, `docs/rfcs/*`) are dedicated to the **Public Domain (`CC0 1.0`)**. Reference implementations (`crates/*`, `bins/*`, `server-node/`, `android-app/`, `desktop-tauri/`) are dual-licensed **`MIT OR Apache-2.0`**.
