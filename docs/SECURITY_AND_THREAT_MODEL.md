# FSMP Cryptographic Capabilities, Threat Model & Positioning (`v0.9.0`)

> **Experimental Alpha:** FSMP `v0.9.0` has not yet undergone an external independent security audit. All claims below reflect what is implemented and verified in [docs/SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) today vs. items explicitly on [ROADMAP.md](../ROADMAP.md).

---

## 1. Core Security Mechanisms (`v0.9.0`)

- **Strict Disjoint `.fsmp` Domain Classes, Multilingual Blocklist & Anti-Phishing Badges (`ADR-0002`):**
  - **Public Community Sovereign (`<base>-<tag4>.fsmp`, `mode = "open"` ONLY):** `tag4` binds 20 bits of `BLAKE3("FSMP-DOM-TAG-v1" || domain_pk)` to the domain key (`4..=24` `[a-z]` base). `label_skeleton` + `FSMP-RESERVED-SKELETONS-v1` (**3,641 entries across 35+ languages**) blocks lookalikes of major providers, brands, and civic/institutional terms (`403`) using exact skeleton matching (allowing creative names like `postalibera`).
  - **DNS-Verified Organizational (`<fqdn>.fsmp`, `mode = "org"` ONLY):** Requires mandatory `_fsmp.<fqdn>` DNS `TXT` signed by `K_domain` (`FSMP-DOM-DNS-v2`; HTTPS `/.well-known/fsmp-domain.json` is an optional secondary reinforcement with SSRF IP filtering).
  - **Anti-Phishing Sender Class Indicators:** Clients and IMAP loopback bridges (`X-FSMP-Sender-Class`) visually distinguish amber **`Personal / Public Node`** (`personal-open`) from emerald **`Verified Org (<fqdn>)`** (`org-dns-verified`) on every received message.
  - **Locked First-Install Setup:** Fresh production relays gate normal writes (`503`) until configured via `/setup` or `npm run setup` with a single-use `0600` `setup_token`, after which `/setup` permanently returns `404`.
- **Split-Plane CDS vs. Transport Separation:**
  - `DomainRootClaim`, `MailboxClaim`, and `DomainKtLog` forbid network IPs, relay preferences, and online presence.
  - Non-custodial `open` domains require CDS signature only at `epoch = 1` (`FSMP-CDS-BIND-v1`); `epoch > 1` rotations require `prevSigHex` from the user's prior Ed25519 key (`FSMP-MAILBOX-CLAIM-v2`); founder mailbox revocation is rejected (`403`); `FROZEN` sovereign domains continue authenticating existing users and dual-signed `AddressRedirect` migrations (`FSMP-REDIRECT-v1`).
- **Per-Domain Key Transparency (`FSMP-KT-STH-v2`) & Conflict Visibility:**
  - Relays sign per-domain Merkle tree heads and serve RFC 6962 inclusion and consistency proofs (`GET /api/v1/cds/domain/:domain/kt/{sth,consistency}`).
  - Equivocation (domain root split, `epoch = 1` conflict, rollback, cross-mirror root mismatch) is persisted in `cds_conflicts` (`/api/v1/cds/conflicts`), never silently ignored, and surfaced in `fsmpd` (`/api/status` `cdsConflicts` + UI warning banner).
- **Post-Quantum Hybrid Encryption & Dual Auth Modes:**
  - **IETF `X-Wing`** (`X25519 + ML-KEM-768` via `SHA3-256` with `\.//^\`) + rejecting all-zero `X25519` secrets + PQXDH one-time prekey forward secrecy + `XChaCha20-Poly1305`.
  - **`SignedNonRepudiable`** (`Ed25519`) vs. **`DeniableConfidential`** (2-DH keyed BLAKE3 MAC `FSMP-DENIABLE-2DH-v2`) over canonical length-prefixed `FSMP-ENVELOPE-DIGEST-v2`, plus recipient-signed `SignedDeliveryReceipt`.
- **Uniform `FSMP02` `4096 B` Frames & `PADMÉ` `256 KiB` Blobs:**
  - `FrameKind` and inner length sit strictly inside AEAD ciphertext; `FSMP-BLOB-CHUNK-v2` binds `(chunk_index, total_chunks)` to block reordering/truncation.
- **Anti-DoS & Loopback Isolation:**
  - `FSMP-RELAY-AUTH-v2` protects `passes/register`, `relay/pull`, `relay/live`, `relay/ack`, `prekeys/publish`, and `/ws`.
  - `fsmpd` refuses boot without a 32-byte cryptographic seed (unless `FSMP_ALLOW_EMPTY_BOOTSTRAP=1`), stores secrets `0600` (Android Keystore AES-256-GCM on mobile), guards `:7780` against missing Bearer tokens (`401`), foreign `Host` headers (`403`), and cross-site `Origin`/`Sec-Fetch-Site` (`403`), and sanitizes IMAP/SMTP headers.

---

## 2. Threat Model, Honest Bounds & Anti-Spam Economics

| Threat Actor | Implemented Defenses (`v0.9.0`) | Honest Residual Limits / Future Work |
| :--- | :--- | :--- |
| **Passive Wire Eavesdropper / HNDL Collector** | IETF `X-Wing` (`ML-KEM-768 + X25519`), PQXDH OTKs (erased after decrypt), `4096 B` uniform frames, `256 KiB` `PADMÉ` chunks | Long-term `Ed25519` claims & relay auth remain classical until hybrid `ML-DSA-65` ships (`M3`) |
| **Malicious / Vanishing CDS Founder** | On `open` domains, `K_domain` cannot rotate `epoch > 1` or revoke existing mailboxes (`403`); HRW mirrors keep `FROZEN` domains alive indefinitely | Before `epoch = 1` settles, an equivocating genesis CDS could attempt split-view; mitigated by RFC 6962 KT checks across HRW mirrors, with **Sigsum-style external witness cosigning** planned (`M2`) |
| **Malicious / Curious Mirror or Relay** | Signed claims verified end-to-end (`MailboxClaim`, `STH`, `DeliveryReceipt`); relay sees only `mailbox_tag` and deletes on signed ACK; `/cds/conflicts` surfaces equivocation | First-contact TOFU bias remains if **all** queried mirrors collude simultaneously until external witness cosigning ships (`M2`) |
| **Sybil Domain / Mirror Flooding** | `1-Relay-1-CDS` per `originRelayPkHex` + public `/24` IPv4 (`/48` IPv6) HRW subnet deduplication + `probation` uptime burn-in + `treeSize == 0` pruning | An adversary owning multiple distinct `/24` blocks and relays can still mint domains at higher operational cost; domain-scoped reputation/blocking helps clients mitigate abuse |
| **Botnet / PoW Spammer** | Micro-PoW (`FSMP-STAMP-v2`), `priority` vs. `pow` lane isolation, single-use Blind Passes (`FSMP-RELAY-AUTH-v2`), `Requests` quarantine, per-IP rate limits, `FSMP_MAX_POW_FRAMES_PER_MAILBOX` | **CPU/GPU botnets solve low-difficulty `BLAKE3` PoW cheaply relative to phones.** PoW is an asymmetric friction layer, *not* standalone botnet immunity; pass allowlists, `pow` lane eviction, and IP/domain throttling do the heavy filtering |
| **Global Passive Adversary (GPA)** | Decoupled CDS vs. transport planes, uniform frame sizes, Direct P2P option | **No multi-hop Sphinx / Nym mixnet in `v0.9.0`.** A GPA observing ISP links at sender and relay/recipient simultaneously can correlate connection timing and attachment burst sizes |
| **Compromised Local OS / Endpoint Malware** | Loopback `Host`/`Origin`/Bearer guards, Android `FLAG_SECURE`, Keystore AES-256-GCM wrapping | Same-user OS rootkit or keylogger with debug/filesystem access can still inspect active decrypted memory; hardware TPM/StrongBox sealing is future work |

---

## 3. Positioning vs. State-Regulated Certified Mail (eIDAS / PEC)

National certified email systems derive statutory legal presumption from accredited **Qualified Trust Service Providers (QTSPs)**, government registries, and qualified timestamps under frameworks such as **EU eIDAS**.

**FSMP is not a QTSP / accredited CA and confers zero statutory legal presumption on its own.** Technically, however, FSMP provides stronger end-to-end cryptographic evidence than store-and-forward SMTP certified mail:

1. **Author Signature (`SignedNonRepudiable`):** `Ed25519` over `FSMP-ENVELOPE-DIGEST-v2` binds canonical headers, body, and `BLAKE3` digests of all decrypted attachments (`plaintext_blake3`).
2. **Recipient-Bridge Proof-of-Delivery (`SignedDeliveryReceipt`):** Signed by the **recipient's own device after real AEAD decryption** (`FSMP-DELIVERY-RECEIPT-v2`), proving endpoint decryption rather than intermediate server handoff.
3. **Composable `IdentityAttestation` Slot:** Included inside `FSMP-ENVELOPE-DIGEST-v2` so accredited external CAs or qualified timestamping authorities can bind legal identity assertions when desired.
