# Changelog

All notable changes to **FSMP Mail** and the **Free Sovereign Mail Protocol (FSMP)** reference implementation are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Experimental Alpha:** FSMP has not yet undergone an independent third-party cryptographic audit. Do not use it for high-risk, legal, medical, or life-safety communications.

## [0.11.1] - 2026-12-23

### Fixed
- **Fail-Closed 2FA TOTP Verification on Domain Connect (`fsmp-admin`):** `/api/orgs/connect` now rejects missing, invalid, or mismatched `FSMP_ADMIN_TOKEN` / 6-digit TOTP codes with `HTTP 401` instead of silently saving unverified credentials when `totp_required` is `true`. On legacy `0.10.0` `org_only` servers without `/v1/ops/metrics`, it probes `/v1/invites/list` fail-closed.
- **Immediate Initial Telemetry & Clean Domain Switching (`FSMP Domain Admin`):** Connecting a domain now probes the remaining 3 daemons (`dropbox`, `ohttp`, `witness`) and displays live 4/4 `ONLINE` cards immediately. Switching domains resets stale telemetry cards, logs, and user/invite lists before loading the next domain.
- **Visible TOTP Input & Passphrase Clarity:** Moved the 6-digit TOTP field out of the collapsed `Advanced` section in **Connect Domain**, auto-focuses it when the server requires 2FA, and clarified that the **Offline vault passphrase** in the setup wizard is a new password chosen by the operator.

## [0.11.0] - 2026-12-22

### Added
- **Reusable Client SDK & C-ABI FFI Library (`fsmp-client` + `fsmp-ffi`):** Extracted pure-Rust `fsmp-client` library (`attachments`, `backup`, `client`, `config`, `engine`, `outbound`, `poller`, `types`) and published linkable `libfsmp.so` / `libfsmp.a` / `fsmp.h` / `fsmp.udl` with panic-safe C-ABI boundaries (`catch_unwind`) and host C / Python `ctypes` smoke tests.
- **Multi-Account Thunderbird Bridge (`127.0.0.1:1143` / `:1025`):** Pure-Rust RFC 5322/MIME parser & builder with attachments, per-account `AUTH PLAIN`/`LOGIN`, async Outbox delivery, and full IMAP4rev1 support (`IDLE`, `MOVE`, `COPY`, `APPEND`, `UID EXPUNGE`, `NAMESPACE`, `ID`, `BODY.PEEK`, `HEADER.FIELDS`).
- **2-Tab `FSMP Domain Admin` Console & Zero-PII Node Telemetry:** Added `/v1/ops/metrics`, `/v1/ops/gc`, and `/v1/ops/tune` across all 4 server daemons (supporting both `open_provider` Ops-only and `org_only` modes with TOTP 2FA verification), plus automatic generation of all 4 `0600` `.env` files including `FSMP_WITNESS_SEED_HEX`.
- **Automated GitHub Releases & Zero-Log Apache 2.4 / Nginx Templates:** Added `v1/docker/apache-zero-log.conf`, updated `v1/docker/nginx-zero-log.conf` and `v1/docker/compose.yml`, updated CI/Release workflows to build `.deb` packages, static VPS server tarball, SDK tarball, Android APK, and desktop bundles on tag push, and rewrote all `v0.11.0` documentation.

### Changed
- **Self-Compiling Linux Installer (`scripts/install-linux.sh`):** Added `--server` mode for compiling the 4 VPS daemons and switched Docker fallback builds to static `musl` targets to avoid host glibc mismatches.

## [0.10.0] - 2026-12-21

### Added
- **Pure-Rust Split-Plane `v1/` Architecture:** Rewrote the protocol stack into 4 isolated Rust daemons (`fsmp-directory`, `fsmp-witness`, `fsmp-dropbox`, `fsmp-ohttp`) using RFC 9476 `.fsmp.alt` addresses, hybrid post-quantum `X-Wing` (`X25519 + ML-KEM-768`), RFC 6962 Key Transparency with independent Witness cosigning, `4096 B` `FSM1` frames, and `256 KiB` PADMÉ attachment blobs.
- **Isolated `FSMP Domain Admin` Application (`org.fsmp.admin`):** Separated domain administration (offline `K_domain` vault, single-use QR invites, revocation, `<= 72h` attestations, server-verified RFC 6238 TOTP 2FA) from the `FSMP Mail` client.
- **Desktop & Android `FSMP Mail` Features:** Async encrypted Outbox, Reply/Forward, Delete, 25 MiB PADMÉ attachments, bidirectional Desktop↔Phone QR pairing, password & 3-of-5 Shamir recovery, and strict English internationalization.
- **Engineering Gates (`v1/scripts/check-rules.sh`):** Enforced `<= 500` lines per file, zero production `.unwrap()`/`.expect()`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## [0.9.2] - 2026-12-19

### Fixed
- **Multi-Relay Probation Registration (`fsmpd` — Ubuntu, Windows, macOS & Android):** `register_identity()` no longer aborts or displays `identity_error` when a non-origin mirror returns a transient `403` (`burn-in probation`, `is not registered`, `pending-dns`, `setup required`) while the authoritative origin CDS accepts the claim; origin `cds_bind_sig_hex` is now persisted across relays.
- **Cross-Relay `__domains__` KT False Positives (`server-node`):** Tracked Level-1 `__domains__` `SignedTreeHead` consistency strictly per `relayKtPkHex` (catching genuine same-relay rollback/equivocation without flagging different gossip arrival orders between independent relays).
- **Standalone Relay Tests (`server-node`):** `test/vectors.test.js` now skips cleanly outside the monorepo (while remaining strictly enforced in the monorepo and when `CI=1`).

### Changed
- **`/org` Portal UX & Open-Node Hardening:** Configured organizational relays now display a read-only **`1. Current Organizational Domain (.fsmp)`** card instead of the founding form, with the `3-of-5` Multi-USB recovery block collapsed inside `<details>`; finalized `mode = "open"` relays return `HTTP 404` on `/org`.
- **Client Onboarding Label:** Clarified in the shared Desktop/Android UI that the onboarding address field is for personal mailboxes while corporate mailboxes import `.fsmp-invite`.

### Added
- **Auto-Detecting Relay Upgrade Script:** Added `server-node/deploy/upgrade-relay.sh` (`--check` + automatic PM2 vs. Docker Compose detection without touching `data/`, `ecosystem.config.cjs`, or `compose.yml`).
- **Deploy Guards & Architecture Docs:** Hardened `setup-nginx-ssl.sh` against placeholders and active Apache/non-Nginx listeners, documented quick-install prerequisites, declared FSMP's closed native-only network and IETF `RFC 6761` track (`FAQ.md`, `RFC-0001`, `RFC-0005`, `ROADMAP.md`), and fixed CI `cargo audit` (`.cargo/audit.toml` + `taiki-e/install-action@cargo-audit`).

## [0.9.1] - 2026-12-19

### Added
- **8-Slot Public Bootstrap Seed Pool (`BOOTSTRAP_SEED_SLOT_CAPACITY = 8`):** Replaced the leftover local loopback dev placeholder with an expandable 8-slot public seed pool pre-seeded with `https://fsmp.costadelgrillo.com` and `https://fsmp.narrasite.com` (leaving 6 open slots for community growth) across `server-node`, `fsmpd`, Desktop Tauri, Android service/WebView, and web bundle defaults. Private LAN hostnames are excluded from public defaults.
- **Small-World Relay Mesh Selector:** Added RTT- and region-aware peer selection (`selectSmallWorldPeers` in `server-node` and `select_small_world_relays` in `fsmpd`) choosing the **3 lowest-latency relays across distinct `/24` subnets + 1 fastest bridge per uncovered macro-region (`eu|na|sa|ap|af|oc`)** while preserving deterministic `HRW` (`FSMP-TRANSPORT-v1` / `FSMP-MIRROR-v1`) for global `mailbox_tag` and domain mirror rendezvous.
- **Mesh Telemetry, Auto-Bootstrap & Deployment Knobs:**
  - Added `FSMP_REGION` (`eu|na|sa|ap|af|oc`) and `FSMP_ENABLE_BOOTSTRAP` configuration in `server-node/deploy/ecosystem.config.cjs` and `server-node/deploy/DEPLOY_VPS.md`.
  - Enabled automatic one-time `/api/v1/peers/announce` back-registration for public HTTPS relays.
  - Exposed `region` and `activeMeshPeers` on `/health`, `/api/v1/setup/status`, and `/api/v1/peers`, plus `relayMesh` in `fsmpd` `/api/status`.
  - Added a **`Default Public Pool`** reset button and explicit in-app relay guidance (*"Leave the default public servers as-is — only modify this list if you are connecting to a private LAN server or custom relay and know what you are doing."*) in the shared Desktop/Android UI (`bins/fsmpd/ui/index.html`).
  - Added unit and integration test coverage for Small-World selection and auto-bootstrap in both Rust (`small_world_selector_picks_three_nearest_plus_one_per_continent`) and Node (`server-node/test/server.test.js`).

### Changed
- **Documentation & Onboarding Clarity:** Updated `README.md` and `docs/INSTALL.md` to instruct users to leave the default public relay list unchanged, removed persona labels from installation headings, and explicitly clarified that the built-in Android/Desktop mail UI is a **reference / demonstration client** while the local `fsmpd` bridge remains required for traditional IMAP/SMTP clients (`127.0.0.1:1143` / `127.0.0.1:1025`).
- **Roadmap:** Added **iOS / iPadOS App & Local Bridge** to Milestone 2 in `ROADMAP.md` and Issue #15 in `docs/CONTRIBUTOR_ISSUES_BACKLOG.md`.

### Packaging Note
- The `fsmp-mail_0.9.1_amd64.deb` package is freshly built at `v0.9.1`.
- The `FSMP-Mail-v0.9.1.apk` binary carries the complete `080b366` runtime code (8-slot bootstrap pool, Small-World selector, and in-app guidance), signed offline with the official RSA-4096 release keystore (`82dbe88016d5c95a258ab038944b60027a0daa8d4a00009fdfb4f0c35bdab968`). Because it was compiled just before the manifest version bump, its internal Android version string still reports `0.9.0` (`versionCode=20`) until the next signed Android rebuild.

## [0.9.0] - 2026-12-19

### Added
- **Universal `.fsmp` Cryptographic & DNS-Verified Domains (`ADR-0002`):** Enforced strict 1:1 separation between public community domains (`<base>-<tag4>.fsmp`, `mode = "open"`) and DNS-verified organizational domains (`<fqdn>.fsmp`, `mode = "org"` with mandatory `_fsmp.<fqdn>` DNS `TXT` Proof of Ownership).
- **Split-Plane CDS, RFC 6962 Key Transparency & HRW Mirroring:** `1-Relay-1-CDS`, `K = 5` `/24`-diverse mirror replication, non-silent `/api/v1/cds/conflicts`, and non-custodial user self-rotations.
- **First-Install CDS-Relay Setup Wizard (`/setup` & `npm run setup`):** Pre-flight `FSMP_SELF_URL` mismatch checks, single-use `setup_token`, client-side browser `K_domain` generation, and permanent HTTP `404` lockout after completion.
- **Multilingual Anti-Phishing Defenses:** Expanded `FSMP-RESERVED-SKELETONS-v1` to 3,641 homoglyph-folded entries across 35+ languages and added **`Verified Org`** vs. **`Personal / Public Node`** sender badges (`X-FSMP-Sender-Class` in `imap.rs` + shared UI).
- **Enterprise DMZ Guide & 4-Tier Installation Docs:** Added `docs/INSTALL.md`, `docs/LIVE_DNS_TEST_GUIDE.md`, and zero-inbound-port DMZ/Intranet firewall topology in `docs/ENTERPRISE_GUIDE.md`.

### Security
- Updated `SECURITY.md` with GitHub Private Vulnerability Reporting as the sole disclosure channel.
- Validated Android release keystore upfront in `android-app/build-apk.sh`, published the official RSA-4096 APK signing certificate SHA-256 fingerprint, and added cleanup traps for `Cargo.lock` across build scripts.

[0.9.2]: https://github.com/ilsuocero/fsmp/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/ilsuocero/fsmp/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/ilsuocero/fsmp/releases/tag/v0.9.0
