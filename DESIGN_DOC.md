# FSMP Technical Architecture & Design Document (`v0.1`)

**Free Sovereign Mail Protocol (`FSMP`)**

---

## 1. Executive Summary

`FSMP` is an asynchronous, peer-to-peer, end-to-end encrypted, Post-Quantum Hybrid, and metadata-resistant communication protocol designed to replace legacy `SMTP / IMAP / DNS-MX` for both individuals (`p:`) and organizations (`o:`).

Traditional P2P messaging fails when sender and receiver are never online simultaneously, while low-latency onion routing fails against a **Global Passive Adversary (GPA)** using AI traffic-analysis on packet sizes and timing bursts. `FSMP` resolves this through a **Split-Plane Architecture**:

1. **Discovery Plane:** `libp2p` Kademlia DHT + Zero-Coin PoW Name Ledger with `16-bit` prefix-bucketed `k`-anonymous lookups and Key Transparency Merkle proofs.
2. **Metadata-Shielded Transport Plane:** Pluggable `MixTransport` supporting both the public **Nym Mixnet** and **Sovereign Sphinx Mixnodes**, carrying fixed **`4096`-byte `FSMP01` frames** with Poisson cover traffic (`0xFF`).
3. **Blind Store-and-Forward Plane:** Asynchronous Dead-Drop Swarm & Enterprise `ZK-Relay` storing uniform **`262,144`-byte (`256 KiB`) `PADMÉ`-padded** encrypted chunks (`XChaCha20-Poly1305`) so offline delivery across time zones leaks neither sender, receiver social graph, nor real attachment size.

```mermaid
flowchart TD
    Sender["FSMP Client (p: or o:)"]
    DHT["1. Discovery Plane<br/>PoW Name Ledger + libp2p Kademlia<br/>16-bit Prefix Bucket k-Anon Lookup"]
    Mix["2. Transport Plane<br/>Mixnet (Sphinx 4096 B / Nym)<br/>Exponential Delay + Cover Traffic"]
    Blobs["3. Blind Blob Plane<br/>Uniform 256 KiB Chunks (PADMÉ)<br/>XChaCha20-Poly1305 + Micro-PoW"]
    Relay["Enterprise ZK-Relay (o:) or<br/>Public Seed / Blind Relay (p:)"]
    Recv["Recipient Devices (TPM / Enclave)<br/>+ Encrypted P2P CRDT Self-Sync"]

    Sender -->|"1. Fetch k-anon prefix bucket & verify Merkle Proof"| DHT
    Sender -->|"2. Upload 256 KiB encrypted chunks (if attachments)"| Blobs
    Sender -->|"3. Send 4096 B FSMP01 Sphinx frame"| Mix
    Mix -->|"4. Deliver sealed frame (sender & IP stripped)"| Relay
    Relay -->|"5. Authenticated / anonymous pull"| Recv
    Recv -->|"6. Fetch 256 KiB chunks with jitter"| Blobs
```

---

## 2. Pillar I — Identity, Addressing (`p:` / `o:`) & Post-Quantum Hybrid Crypto

### 2.1 Human-Readable Self-Sovereign Addressing (No DNS, No Coin)
Addresses combine a namespace prefix, a human-chosen handle, and an optional deterministic mnemonic key tag (derived from the master public key) or organizational root:

```text
# Personal addresses:
p:alice
p:caio#vela42

# Organizational addresses (individual employee or team mailbox):
o:bob@acme
o:legal@acme
```

- **Zero-Coin PoW Name Ledger:** To claim a name without central registrars or cryptocurrency speculation, clients compute a memory-hard/BLAKE3 **Proof-of-Work (`NameClaim`)** over the canonical claim string and sign it with their master `Ed25519` key.
- **Light-Client Verification:** Ledger nodes maintain a deterministic binary **Merkle Tree** over sorted claims. Any smartphone verifies name-to-key bindings via a compact **`InclusionProof` (`~1 KiB`)** without downloading the full ledger.
- **Anti-Squatting Heartbeat:** Registered names require a free signed **Heartbeat** once per year and expire back to the public pool after **730 days (2 years)** of inactivity.

### 2.2 Post-Quantum Hybrid Cryptographic Suite

| Function | Primitive | Rationale |
| :--- | :--- | :--- |
| **Identity & Claim Signing** | `Ed25519` (+ `ML-DSA-65` hybrid in production certs) | Proven classical signatures paired with PQ readiness. |
| **Asynchronous Key Encapsulation** | **`X-Wing` (`X25519` + `ML-KEM-768` FIPS 203)** | One-shot asynchronous forward secrecy resilient to Harvest-Now-Decrypt-Later. |
| **Authenticated Encryption (AEAD)** | `XChaCha20-Poly1305` | 192-bit nonce prevents collisions across decentralized offline devices. |
| **Hashing, Merkle Trees & KDF** | `BLAKE3` | Streaming verification and high-speed PoW / Merkle proofs. |
| **Multi-Device & Team Groups** | **OpenMLS (RFC 9420)** | Scales `FS` and `PCS` across devices and departmental mailboxes. |

### 2.3 Dual Authentication Modes (Layer 2)
Inside the Sealed-Sender encrypted envelope, senders choose between two cryptographic authentication modes:
1. **`SignedPecGrade` (Default):** Non-repudiable `Ed25519` signature over the envelope digest (`BLAKE3`). Provides legal/audit grade proof of origin (equivalent to certified mail / PEC).
2. **`DeniableConfidential` (Opt-In):** Keyed `BLAKE3` MAC derived from the ephemeral `X-Wing` shared secret. The recipient knows with mathematical certainty who sent the message, while third parties cannot verify transferred transcripts.

---

## 3. Transport Wire Format (`FSMP01`) & AI-Resistant Anti-Spam

Every envelope or CRDT sync frame crossing the network is **strictly `4096` bytes**:

```text
+===========================================================================+
| FSMP01 FIXED-SIZE WIRE FRAME (Exact 4096 Bytes)                           |
|---------------------------------------------------------------------------|
| [0..6]    Magic ("FSMP01")                                                |
| [6]       FrameKind (0x01=Mail, 0x02=BlobPtr, 0x03=SURB, 0x04=CRDT,       |
|                      0xFF=CoverTraffic)                                   |
| [7..39]   BlindedMailboxTag (32B opaque routing queue tag)                |
| [39..41]  CoarseTtlDay (u16 BE: UTC day bucket — zero timestamp leak)     |
| [41..49]  AntiSpamPowNonce (u64 BE)                                       |
| [49..81]  BlindContactPass (32B single-use token or 0x00 for Micro-PoW)   |
| [81..4096] SealedPayload (4015B: u16_be len + X-Wing/AEAD ciphertext +    |
|                           high-entropy CSPRNG padding)                    |
+===========================================================================+
```

### Dual Zero-Knowledge Anti-Spam
Relays verify spam resistance **without ever knowing who the sender is**:
1. **1-Second Micro-PoW Stamp (Unknown Contacts):** When writing to a stranger, the sender solves a `BLAKE3` micro-PoW (`"FSMP-STAMP-v1" || header || BLAKE3(sealed_payload)`). Negligible for a human (~1s), economically ruinous for mass spammers.
2. **Single-Use Blind Contact Passes (Known Contacts):** When Alice sends or replies to Bob, her sealed envelope encloses a fresh 32-byte `reply_pass_token` whose `BLAKE3` commitment she pre-registers blindly on her relay. Bob attaches the token on reply for instant zero-PoW delivery—and the relay burns the nullifier after one use.

---

## 4. Pillar II — Multi-Device CRDT Sync & Right-to-Shred (No IMAP)

- **Device Count Concealment:** External senders encrypt to a single rotated inbox subkey (`K_inbox_epoch`) whose private key is shared strictly among the user's devices via a private **OpenMLS Self-Sync Group**. External observers cannot tell whether a user owns 1 or 10 devices.
- **Causal Merkle-DAG (`fsmp-crdt`):** Mailbox state is an append-only, device-signed, `XChaCha20-Poly1305`-encrypted DAG of `EncryptedCrdtOp` nodes tied together by parent hashes (`op_id = BLAKE3(...)`) and a **Hybrid Logical Clock (`HLC`)**:
  - `ReceiveMessage`: Idempotent message insertion keyed by `msg_id`.
  - `SetReadFlag` / `SetStarredFlag` / `MoveFolder`: Deterministic `LWW-Element-Register` resolved by `HLC` (plus thread resurfacing if a reply arrives newer than `trash_hlc`).
  - `AddLabel` / `RemoveLabel`: Add-Wins `OR-Set`.
  - `SaveDraft`: Offline-safe text merge (`Peritext` / `Loro` compatible).
  - `ShredMessage` (**Right-to-Shred**): Cryptographically erases the per-message symmetric key and plaintext payload across all synchronized devices while preserving a minimal tombstone so deleted messages never reappear during late offline merges.

---

## 5. Pillar III — Enterprise Zero-Knowledge Relay (`Model A` & `Model B`)

```mermaid
sequenceDiagram
    autonumber
    participant OrgRoot as "Org Root Key (FROST M-of-N Offline)"
    participant Ledger as "PoW Name Ledger & KT Tree"
    participant Sender as "External Sender"
    participant Mix as "Mixnet / Blind Relay"
    participant ZKR as "Enterprise ZK-Relay (HA)"
    participant Bob as "Employee Client (o:bob@acme)"

    OrgRoot->>Ledger: Sign employee cert + publish Policy (Model A or B) in KT Tree
    Bob->>Ledger: Continuously audit own KT leaf against split-view attacks
    Sender->>Ledger: k-anon 16-bit bucket lookup -> Verify Policy & Merkle Proof
    Sender->>Mix: Seal 4096 B X-Wing frame (optional Model B 3-trustee wrap if policy=B)
    Mix->>ZKR: Deliver frame (sender identity & IP invisible to Sysadmin)
    Bob->>ZKR: Pull opaque frames & decrypt locally on hardware key/enclave
```

- **Model A (Default — Pure Zero-Knowledge):** `ZK-Relay` operators see only opaque `blinded_mailbox_tag` queues, quantized arrival windows, and `256 KiB` chunk counts. Departmental continuity (`o:orders@acme`, `o:legal@acme`) uses shared **OpenMLS team mailboxes**.
- **Model B (Opt-In Legal Continuity — Transparent 3-Trustee Escrow):** When required by corporate law, an organization may publish an explicit `ModelBThresholdEscrow` policy inside its signed `NameClaim` / Key Transparency entry, containing a 3-trustee threshold key (e.g. `2-of-3`: *Management + DPO/Legal + Worker Representative*). Senders automatically wrap the message's ephemeral symmetric key to both the recipient's `X-Wing` key and the 3-trustee key, and **both sender and recipient UIs display a permanent compliance badge**. Silent escrow is cryptographically impossible.

---

## 6. Offline Shamir Recovery & Legacy SMTP Bridge

- **Verifiable Shamir Secret Sharing (`fsmp-recovery`):** Splits the 256-bit Master Seed into `N` shares with threshold `M` over `GF(2^8)` alongside a `BLAKE3` commitment and per-share authentication tag. The same engine powers both personal `3-of-5` offline account/CRDT snapshot recovery and `2-of-3` corporate Model B trustee recovery.
- **Bidirectional Legacy SMTP Bridge:** Translates between `FSMP` and traditional `SMTP` (`SPF/DKIM/DMARC/MTA-STS`), stripping internal CRDT/HLC metadata outbound, sanitizing HTML tracking pixels inbound, and enforcing a mandatory **amber Trust-Downgrade indicator** in clients whenever traffic crosses legacy `SMTP`.

---

## 7. Client Adoption Strategy & Multi-Language Implementation

1. **Multi-Language Standard Proof (Node.js + Rust):**
   - `server-node/`: Lightweight **Node.js 22** public Seed + PoW Name Ledger + Blind Zero-Knowledge Relay (`HTTP` + `WebSocket`), ready to deploy on VPS hosts such as `fsmp.robertomantega.com`.
   - `crates/*` + `bins/fsmpd`: **Rust** protocol core (`fsmp-identity`, `fsmp-wire`, `fsmp-crdt`, `fsmp-recovery`) and local daemon (`fsmpd`).
2. **Immediate Compatibility with Existing Clients (Thunderbird Desktop & Android):**
   - `fsmpd` exposes a loopback `IMAP (:1143)` / `SMTP (:1025)` bridge on `127.0.0.1`, mapping Thunderbird-valid addresses seamlessly:
     - `alice@p.fsmp` / `caio.vela42@p.fsmp` → native `p:alice` / `p:caio#vela42`
     - `bob@acme.o.fsmp` → native `o:bob@acme`
     - `user@gmail.com` / `.it` → Legacy SMTP Bridge
   - Every IMAP action (`\Seen`, `\Flagged`, `\Deleted`) translates directly into encrypted P2P CRDT operations.
3. **Embedded Native Web Dashboard (`127.0.0.1:7780`) & Roadmap to Mobile `.apk`:**
   - Exposes native `FSMP` features not present in Thunderbird (PoW claiming, `PEC` vs `Deniable` toggle, Shamir 3-share split/recover, `Right-to-Shred`, live CRDT inspection).
   - **Milestone 2:** Package `fsmpd` inside **Tauri v2** to ship one-tap `FSMP-Mail.apk` for Android (with `FLAG_SECURE` screen protection) and automated sovereign mirrors on self-hosted **Forgejo** (e.g., Raspberry Pi release vault).
