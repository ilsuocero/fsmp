# FSMP Protocol & Reference Implementation Roadmap

This roadmap separates what is **shipped today (`v0.9.1`)** from staged engineering and research milestones ahead. Timing is milestone-driven rather than date-driven.

---

## Milestone 1 — `v0.9.x` Baseline *(Shipped)*

- Universal `.fsmp` domains (`mode=open` `<base>-<tag4>.fsmp` vs. DNS-verified `mode=org` `<fqdn>.fsmp`) replacing pre-launch `p:`/`o:` syntax ([ADR-0001](docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md), [ADR-0002](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md), [RFC-0001](docs/rfcs/0001-addressing-and-pow-ledger.md)).
- Split-plane CDS (`1-Relay-1-CDS`, `probation -> active -> frozen / tombstoned`), **3,641 multilingual reserved skeletons** (35+ languages), First-Install `/setup` wizard & `npm run setup`, `/24` HRW mirrors, per-domain RFC 6962 Key Transparency (`FSMP-KT-STH-v2`), anti-phishing sender class badges (`X-FSMP-Sender-Class`), and non-silent `/api/v1/cds/conflicts`.
- Official RSA-4096 signed `FSMP-Mail-v0.9.1.apk` (published certificate SHA-256) and `fsmp-mail_0.9.1_amd64.deb` released on GitHub Releases, plus 8-slot public bootstrap pool and Small-World RTT+region mesh selector.
- `4096 B` `FSMP02` frames, IETF `X-Wing` (`ML-KEM-768 + X25519`), PQXDH one-time prekeys, `SignedNonRepudiable` + `2-DH DeniableConfidential`, `PADMÉ` `256 KiB` blobs, Causal Merkle-DAG CRDT, `cert2:`/`invite2:`/`org-revoke`, `Argon2id` vaults, unified `3-of-5` Shamir recovery, and loopback `IMAP`/`SMTP` bridge.
- Cross-language canonical test vectors ([tests/vectors/fsmp-v0.9-vectors.json](tests/vectors/fsmp-v0.9-vectors.json)), 4 `cargo-fuzz` harness targets, and 4-container Docker E2E verification lab.

---

## Milestone 2 — Independent Audit, KT Witnessing & Distribution *(Next)*

- **Independent Cryptographic Review & Audit:** External audit covering `crates/fsmp-wire`, `crates/fsmp-identity`, `crates/fsmp-recovery`, `server-node/src/crypto.js`, and [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md).
- **Sigsum-Style External KT Witness Cosigning:** Independent witness servers signing domain `SignedTreeHead` checkpoints so even a colluding set of HRW mirrors cannot present split views without witness equivocation proof.
- **Resilient Directory Bootstrap:** Signed multi-seed HTTPS/DNS-over-HTTPS bootstrap lists and stale-mirror failover hardening.
- **F-Droid Inclusion & Offline Signed Releases:** Reproducible F-Droid packaging ([android-app/fdroid/org.fsmp.mail.yml](android-app/fdroid/org.fsmp.mail.yml)) and published maintainer release signing fingerprints.
- **Thunderbird Autoconfig & Desktop UX:** Loopback `/autoconfig/mail/config-v1.1.xml` helper and packaged hardware keychain integration.
- **To-Do — iOS / iPadOS App & Local Bridge:** Native iOS/iPadOS application embedding the Rust `fsmpd` core (`Swift` + `UniFFI` + iOS Keychain / Secure Enclave) providing both the reference demo UI and local loopback bridge support for iPhone and iPad users.
- **To-Do — Native Integration in Third-Party Email Clients:** Provide clean SDK/FFI bindings (`fsmp-ffi`) and collaborate with upstream mail client communities so established apps worldwide can integrate FSMP natively (removing the need for a separate local IMAP/SMTP bridge).

---

## Milestone 3 — Post-Quantum Signatures & Threshold CDS Continuity

- **Hybrid Identity & Claim Signatures (`Ed25519 + ML-DSA-65`):** Upgrade `DomainRootClaim`, `MailboxClaim`, `SignedTreeHead`, `FSMP-RELAY-AUTH`, and `SignedNonRepudiable` envelopes to hybrid signatures once FIPS 204 crates/JS bindings settle cleanly across `fsmpd` and WebAssembly/Node.
- **Optional `FROST` (RFC 9591) Threshold Domain Keys:** Allow community `open` domains and enterprise `org` roots to share `K_domain` across `t-of-n` custodians instead of freezing genesis registrations if a single founder goes permanently offline.
- **Hardware Key Custody:** Android StrongBox / Keystore asymmetric wrapping and desktop TPM / Secure Enclave KEK integration.

---

## Milestone 4 — Network Metadata Anonymity & Group Messaging

- **Pluggable Sphinx / Nym Mixnet Transport:** Optional multi-hop mixnet routing with randomized inter-hop Poisson delays so transport relays and Global Passive Adversaries cannot correlate sender/recipient connection timestamps.
- **OpenMLS (RFC 9420) Group Threads & Self-Sync Ratcheting:** True continuous tree-based forward secrecy and post-compromise healing for team mailboxes (`team@company.it.fsmp`) and multi-device self-sync.
- **`libp2p` Kademlia DHT Discovery:** Decentralized peer/mirror discovery fallback alongside HTTPS relay gossip.
- **ICANN Collision Monitoring & IETF `RFC 6761` Special-Use TLD Track:** Monitor ICANN *New gTLD* Reveal Days for Name-Collision protection and, once multi-implementation adoption matures, submit an Internet-Draft seeking **`RFC 6761`** Special-Use reservation for `.fsmp` (on the `RFC 7686` `.onion` precedent for self-authenticating cryptographic namespaces) so global DNS resolvers permanently return local `NXDOMAIN`.

---

## Milestone 5 — Rich Collaboration & Explicit Non-Goals

- **Rich-Text Draft CRDT (`Loro / Peritext`):** Conflict-free concurrent rich-text draft editing across devices.
- **Explicit Non-Goal — No External Legacy `SMTP / DNS-MX` Gateway (Closed Native Network):** FSMP deliberately keeps `.fsmp` closed to native `FSMP02` traffic rather than bridging to legacy SMTP, preserving unconditional end-to-end post-quantum guarantees and avoiding trust downgrades. Legacy mail runs side-by-side as a separate account in the user's MUA. See [docs/FAQ.md](docs/FAQ.md) and [RFC-0005](docs/rfcs/0005-shamir-recovery-and-smtp-bridge.md).
