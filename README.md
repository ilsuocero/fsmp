# FSMP — Free Sovereign Mail Protocol

> **A free, open, Post-Quantum Hybrid, metadata-resistant, peer-to-peer replacement for legacy email (`SMTP / IMAP / DNS-MX`).**

[![CI](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml/badge.svg)](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml)
[![Specs: CC0-1.0](https://img.shields.io/badge/specs-CC0%201.0-blue.svg)](LICENSE-SPEC-CC0)
[![Code: MIT/Apache-2.0](https://img.shields.io/badge/code-MIT%20%2F%20Apache--2.0-green.svg)](LICENSE-MIT)

**Start here:** Read the [FSMP Manifesto](FSMP_MANIFESTO.md) for the vision and the 7 Inviolable Principles, review the **[Mailbox Creation & Recovery Workflows](docs/MAILBOX_WORKFLOWS.md)** (`p:` & `o:`), or dive into the [Technical Architecture & Design Document](DESIGN_DOC.md) and formal [RFC Specifications](docs/rfcs/0001-addressing-and-pow-ledger.md).

---

## Core Capabilities

- **Self-Sovereign Human-Readable Addresses (`p:` / `o:`):** No DNS landlords, no domain rent, and no cryptocurrency speculation. Register `p:alice` or `o:bob@acme` via CPU-fair `BLAKE3` Proof-of-Work and verify bindings via compact Merkle inclusion proofs.
- **Post-Quantum Hybrid E2E Encryption:** One-shot **`X-Wing` (`X25519` + `ML-KEM-768` FIPS 203)** encapsulation paired with `XChaCha20-Poly1305` and dual authentication modes:
  - `SignedPecGrade` (default): Non-repudiable `Ed25519` signature.
  - `DeniableConfidential` (opt-in): Ephemeral keyed-MAC deniable messaging.
- **AI & Surveillance Resistance on the Wire:** All control/envelope packets are strictly **`4096` bytes (`FSMP01`)** with `0xFF` cover traffic and `PADMÉ`-padded **`262,144`-byte (`256 KiB`)** attachment chunks—blinding traffic-analysis models.
- **Zero-IMAP Multi-Device Sync (CRDT):** Devices sync via an encrypted **Causal Merkle-DAG CRDT** (`HLC`, `LWW`, `OR-Set`, `Right-to-Shred`) over a blind relay or P2P links.
- **Enterprise Zero-Knowledge Relay:** Pure Zero-Knowledge by default (**Model A** + OpenMLS team mailboxes), with an auditable, Key-Transparency-published 3-trustee threshold option (**Model B**) where corporate law requires continuity.
- **Offline Recovery:** Verifiable `M`-of-`N` Shamir's Secret Sharing over `GF(2^8)` (`crates/fsmp-recovery`).
- **Works with Existing Mail Clients Today:** `fsmpd` runs a local loopback `127.0.0.1` `IMAP` (`1143`) + `SMTP` (`1025`) bridge compatible with **Thunderbird**, mapping `@p.fsmp` and `@<org>.o.fsmp` directly to native `p:` / `o:` addresses, plus a built-in native Web Dashboard (`:7780`).

---

## Repository Layout

```text
.
├── FSMP_MANIFESTO.md          # Vision & 7 Inviolable Principles (CC0-1.0)
├── DESIGN_DOC.md              # Full technical architecture & threat model (CC0-1.0)
├── docs/rfcs/                 # Formal protocol RFCs 0001–0005 (CC0-1.0)
├── server-node/               # Node.js 22 Seed + PoW Name Ledger + Blind ZK-Relay
├── crates/
│   ├── fsmp-identity/         # p:/o: parser, Thunderbird mapper, PoW NameClaim & Merkle verifier
│   ├── fsmp-wire/             # X-Wing PQ KEM, 4096 B FSMP01 frames, PADMÉ 256 KiB blob chunker
│   ├── fsmp-crdt/             # Encrypted Causal Merkle-DAG CRDT & Right-to-Shred engine
│   └── fsmp-recovery/         # Verifiable M-of-N Shamir Secret Sharing over GF(2^8)
├── bins/
│   └── fsmpd/                 # Client daemon: Web UI (:7780), IMAP (:1143), SMTP (:1025)
├── docker-compose.yml         # Multi-node local lab (Relay + Alice PC + Alice Phone + Bob Acme)
└── scripts/verify-lab.sh      # Automated end-to-end verification suite
```

---

## Quick Start (Docker Multi-Node Lab)

No host Rust installation is required—everything builds and runs cleanly via Docker:

```bash
# 1. Start the full 4-node FSMP lab (Node.js Blind Relay + 3 Rust client nodes)
docker compose up -d --build

# 2. Run the automated E2E verification (SMTP/IMAP loopback, PQ E2E, Zero-Knowledge audit, CRDT sync)
bash scripts/verify-lab.sh
```

Once running, open the native FSMP Web Dashboards in your browser:
- **Alice PC (`p:alice`):** http://127.0.0.1:7780 (IMAP `127.0.0.1:1143`, SMTP `127.0.0.1:1025`)
- **Alice Phone (`p:alice` — Device 2 CRDT Sync):** http://127.0.0.1:7781
- **Bob Acme (`o:bob@acme`):** http://127.0.0.1:7782 (IMAP `127.0.0.1:2143`, SMTP `127.0.0.1:2025`)
- **Public Seed & Blind ZK-Relay Health:** http://127.0.0.1:7700/health

### Connecting Mozilla Thunderbird to `alice-pc`

1. In Thunderbird, choose **Set Up an Existing Email Address** → **Configure manually**.
2. **Email Address:** `alice@p.fsmp` (or `bob@acme.o.fsmp` on ports `2143`/`2025`).
3. **Incoming (IMAP):** `127.0.0.1`, Port `1143`, Connection security: `None`, Auth: `Normal password` (any local non-empty password).
4. **Outgoing (SMTP):** `127.0.0.1`, Port `1025`, Connection security: `None`, Auth: `No authentication` (or `Normal password`).
5. Send to `bob@acme.o.fsmp` (routed natively to `o:bob@acme`) or to `someone@example.com` (routed to the Legacy SMTP Bridge boundary).

### Android Loopback Bridge (`FSMP-Bridge.apk`)

1. Download the latest `FSMP-Bridge-v*.apk` from [GitHub Releases](https://github.com/ilsuocero/fsmp/releases/latest) and install it on Android.
2. Open **FSMP Bridge**, choose the **`https://fsmp.narrasite.com`** preset (or your own self-hosted relay), and initialize your sovereign identity.
3. Export the `.k9s` profile directly into **Thunderbird for Android** (or **K-9 Mail**) to send and receive end-to-end encrypted FSMP mail over `127.0.0.1` loopback.

---

## Deploying a Public Seed & Blind ZK-Relay (`server-node`)

- **Public Testnet Seed #1:** [`https://fsmp.narrasite.com`](https://fsmp.narrasite.com) (sponsored by [Narrasite](https://narrasite.com))

See [server-node/deploy/DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md) for step-by-step instructions to deploy the Node.js Seed & Blind Relay behind Nginx + Let's Encrypt TLS (`wss://`) on your own VPS (e.g. `fsmp.narrasite.com`), and read the **[Enterprise Organization Guide](docs/ENTERPRISE_GUIDE.md)** (`fsmp-org init` / `issue`) to anchor `K_org_root` and provision `o:<user>@<org>` mailboxes.
