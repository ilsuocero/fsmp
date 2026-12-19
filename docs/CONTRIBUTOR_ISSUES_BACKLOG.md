# Initial Contributor Issues Backlog (`v0.9.x` — 14 Ready-to-Open Issues)

These 14 self-contained issues translate open roadmap milestones, security hardening items, and contributor onboarding improvements into concrete tasks ready to publish on GitHub.

---

### 1. Add Loopback Thunderbird Autoconfig XML Endpoint (`/autoconfig/mail/config-v1.1.xml`)
- **Labels:** `good first issue`, `help wanted`
- **Scope:** `bins/fsmpd/src/web.rs`
- **Description:** Serve an RFC-compliant Mozilla Thunderbird autoconfig XML response on loopback `127.0.0.1:7780` returning `127.0.0.1:1143` (IMAP, `plain` local loopback) and `127.0.0.1:1025` (SMTP, `plain` local loopback) for authenticated users so Thunderbird setups require even fewer clicks.
- **Acceptance:** Unit test in `bins/fsmpd/src/web.rs` verifying `Host`/`Origin` guards still apply cleanly.

### 2. Add Continuous Bounded `cargo-fuzz` Nightly / PR Smoke Workflow
- **Labels:** `good first issue`, `help wanted`
- **Scope:** `.github/workflows/`, `fuzz/`
- **Description:** `fuzz/` currently verifies compilation in `ci.yml`. Add a scheduled nightly workflow (e.g., 60s per target over `fsmp_address_parse`, `fsmp02_frame_parse`, `wire_envelope_decode`, `imap_smtp_parse`) with seed corpora derived from `tests/vectors/fsmp-v0.9-vectors.json`.

### 3. Build End-to-End Integration Test for `FSMP-DOM-DNS-v2` via Local Mock DNS/HTTPS Server
- **Labels:** `help wanted`, `good first issue`
- **Scope:** `server-node/test/`
- **Description:** Add an automated test in `server-node` exercising `/api/v1/cds/domain-verify-dns` against a local test HTTPS server + mock TXT resolver verifying both failure on mismatch (`403`) and promotion from `pending-dns` -> `active` (`dns-verified`).

### 4. Add UI Component & Regression Test for `AddressRedirect` Chain Resolution in `fsmpd`
- **Labels:** `help wanted`
- **Scope:** `bins/fsmpd/src/state.rs`, `bins/fsmpd/ui/index.html`
- **Description:** Add a loopback UI action and Rust integration test that follows a dual-signed `AddressRedirect` (`FSMP-REDIRECT-v1`) on a `FROZEN` open domain (`alice@celeste-mja2.fsmp` -> `alice@lince-<tag4>.fsmp`) automatically while pinning the key continuity proof.

### 5. Submit & Verify Upstream Reproducible Build on F-Droid (`org.fsmp.mail`)
- **Labels:** `help wanted`, `packaging`
- **Scope:** `android-app/fdroid/org.fsmp.mail.yml`, `android-app/build-apk.sh`
- **Description:** Run `fdroidserver` (`fdroid build --verbose org.fsmp.mail`) against a clean tagged commit to confirm zero timestamp/umask non-determinism between clean container builds of `FSMP-Mail-v0.9.0.apk`.

### 6. Audit & Benchmark `reserved_skeletons.txt` Coverage Against Tranco Top-10k Domains
- **Labels:** `good first issue`, `help wanted`
- **Scope:** `crates/fsmp-identity/src/reserved_skeletons.txt`, `scripts/`
- **Description:** Add a reproducible generator script documenting exact upstream sources for `FSMP-RESERVED-SKELETONS-v1` (currently 3,099 entries) and evaluate false-positive rates for benign hobbyist domain words when expanding toward 10,000 top global domains.

### 7. Implement Sigsum-Style External Key Transparency Witness Cosigning Protocol (`ADR-0002` + `RFC-0001`)
- **Labels:** `needs-crypto-review`, `help wanted`, `rfc`
- **Scope:** `docs/rfcs/0001-addressing-and-pow-ledger.md`, `crates/fsmp-identity`, `server-node/`
- **Description:** Close the "all HRW mirrors collude during first-contact TOFU" window by defining compact cosigned `SignedTreeHead` witness bundles (t-of-N independent witnesses publishing STH checkpoints) and verifying witness quorum in `fsmpd`.

### 8. Cryptographic Review: Evaluate `FSMP-DENIABLE-2DH-v2` Key-Substitution & Multi-Recipient Bounds
- **Labels:** `needs-crypto-review`
- **Scope:** `crates/fsmp-wire/src/lib.rs`, `docs/rfcs/0002-split-plane-network-and-wire.md`
- **Description:** Independently analyze `DeniableConfidential` transcript forgeability, static key reuse across `X25519`, and interactions with PQXDH one-time prekeys (including formal modeling in ProVerif / Tamarin).

### 9. Formal Symbolic Model (ProVerif / Tamarin) for `FSMP02` + `PQXDH` + `Model B` AAD Binding
- **Labels:** `needs-crypto-review`, `research`
- **Scope:** `docs/rfcs/0002-split-plane-network-and-wire.md`, `docs/SECURITY_INVARIANTS.md`
- **Description:** Write a machine-checked Tamarin or ProVerif model verifying authentication, secrecy, forward secrecy on OTK deletion, and escrow integrity (`Model B` vs `Model A`).

### 10. Draft RFC & Prototype for Hybrid `Ed25519 + ML-DSA-65` Root & Claim Signatures (`M3`)
- **Labels:** `needs-crypto-review`, `rfc`
- **Scope:** `docs/rfcs/0001-addressing-and-pow-ledger.md`, `crates/fsmp-identity`
- **Description:** Benchmark signature sizes, PoW claim compatibility, and JS (`@noble/post-quantum/ml-dsa`) vs Rust crate parity for post-quantum hybrid domain roots and KT tree heads.

### 11. Design `FROST` (`RFC 9591`) Threshold `K_domain` Continuity for Sovereign Open CDS (`M3`)
- **Labels:** `needs-crypto-review`, `rfc`
- **Scope:** `docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md`
- **Description:** Specify how an optional quorum of `t-of-n` HRW stewards can sign genesis registrations without full key reconstruction if a community open-domain founder steps down, while keeping freeze-by-default safe.

### 12. Pluggable Mixnet Transport Interface (`Sphinx / Nym`) Over `mailbox_tag` Dropboxes (`M4`)
- **Labels:** `needs-crypto-review`, `help wanted`, `rfc`
- **Scope:** `docs/rfcs/0002-split-plane-network-and-wire.md`, `bins/fsmpd`
- **Description:** Abstract `fsmpd`'s outbound relay HTTP sender behind a pluggable transport trait so traffic can route over SOCKS5/Tor or a multi-hop Nym/Sphinx mixnet to mitigate Global Passive Adversary timing correlation.

### 13. Add Multi-Relay Split-View Injection Test Harness in `verify-lab.sh`
- **Labels:** `help wanted`, `testing`
- **Scope:** `docker-compose.yml`, `scripts/verify-lab.sh`
- **Description:** Add an optional 2nd relay container (or local mock mirror) to the Docker lab that injects a rogue `epoch = 1` or divergent STH, asserting end-to-end that `/api/v1/cds/conflicts` and `fsmpd`'s `#cdsConflictBanner` light up cleanly.

### 14. Android StrongBox / Keystore Biometric Prompt Option for Unsealing Account Vault
- **Labels:** `help wanted`, `android`
- **Scope:** `android-app/app/src/main/java/org/fsmp/mail/MainActivity.java`
- **Description:** Allow users on supported Android devices to require `BiometricPrompt` / device credential gate before unsealing AES-256-GCM wrapped `fsmpd` secrets from `EncryptedSharedPreferences`/Keystore.

### 15. Build iOS / iPadOS App & Local Bridge (`Swift` + Rust `UniFFI` + Secure Enclave Keychain)
- **Labels:** `help wanted`, `mobile`, `ios`
- **Scope:** `crates/fsmp-*`, `bins/fsmpd`, new `ios-app/` directory
- **Description:** Create a native iOS/iPadOS application embedding the Rust FSMP core via `UniFFI` (storing keys/vault secrets in iOS Keychain / Secure Enclave), exposing both the reference demo UI and a local loopback bridge (`127.0.0.1`) or background sync/extension workflow (accounting for iOS background execution limits) so iPhone and iPad users can use FSMP alongside their preferred mail app.
- **Acceptance Criteria:** Cross-language `tests/vectors/fsmp-v0.9-vectors.json` parity verified on `aarch64-apple-ios`, Keychain-backed secret storage (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), onboarding via open-domain catalog, `.fsmp-vault` backup/restore, and end-to-end encrypted send/receive against a `v0.9.0` relay.
