# FSMP `v0.9.0` Launch Readiness & Consolidation Verification Report

- **Target Release:** `v0.9.0` (clean-slate universal `.fsmp` cryptographic & DNS-anchored domains + pre-launch consolidation)
- **Repository:** `/home/roby/WebNodeApp/NewEmail` (`main`)
- **Report Date:** 2026-12-18

---

## 1. Consolidation & Architecture Checklist (`✅ / ⚠️ / ❌`)

### Baseline Security Remediation (`v0.8.1` Pre-Reset Hardening)
- ✅ **Crypto core (`a13ee6b`):** `mailbox_tag` verification tied to owner `ed25519_pk`, Model B escrow AEAD AAD binding (`frame[0..40] || BLAKE3(frame[2904..4096])`), strict `Ed25519` (`verify_strict`), PQXDH key hygiene, CRDT `DeviceGrant` expiry + `ShredMessage` secret scrubbing, Shamir `threshold >= 2` & duplicate-index validation.
- ✅ **Relay hardening (`1e9a64b`):** SSRF blocking (private/loopback/CGNAT/link-local/NAT64/IPv6-mapped + no auto-redirects), gossip poisoning fixes, `FSMP-RELAY-AUTH-v2` ownership enforcement on `/passes/register`, `/relay/*`, `/prekeys/publish`, and `/ws`, and bounded `cert2:` / `invite2:` / `org-revoke` checks.
- ✅ **`fsmpd` daemon hardening (`35657d0`):** Mandatory KT STH & `org` root pinning, `SignedDeliveryReceipt` author-digest binding, IMAP/SMTP CRLF/`\0` header sanitization, strict 32-byte seed boot check, and `0600` secret file permissions.
- ✅ **Client hardening (`b5ac62f`):** Android Keystore AES-256-GCM wrapping of daemon/vault secrets (`MainActivity.java`), Android & Tauri WebView navigation restrictions, sanitized recovery UI.

### Architecture Clean-Slate: Universal `.fsmp` Domains (`ADR-0001` + `RFC-0001 v0.9.0`)
- ✅ **`ADR-0001` & `RFC-0001 v0.9.0` (`20dafb4`):** Specified universal RFC 5322 `<local>@<domain>.fsmp`, disjoint sovereign (`<base>-<tag4>.fsmp`) vs. DNS-anchored (`<fqdn>.fsmp`) domain classes, `open` vs. `org` modes, split-plane CDS vs. `mailbox_tag` transport, `/24` HRW mirroring, and non-custodial user self-rotations surviving `FROZEN` status.
- ✅ **Identity, Brand Guard & Web Core (`b37e1c9`):** Implemented `FSMP-DOM-TAG-v1` (20-bit base32 `tag4`), compiled 3,099-entry homoglyph-folded `FSMP-RESERVED-SKELETONS-v1` (`crates/fsmp-identity`, `server-node`, `android-app/web`), `DomainRootClaim`, `FSMP-CDS-BIND-v1`, `FSMP-REDIRECT-v1`, `FSMP-DOM-DNS-v2`, and synced web bundles.
- ✅ **CDS / Mirror Relay (`c29274a`):** Split-plane `/api/v1/cds/*`, `1-Relay-1-CDS`, `probation -> active -> frozen / tombstoned` domain lifecycle, per-domain RFC 6962 Key Transparency (`FSMP-KT-STH-v2`), `/24` IPv4 (`/48` IPv6) HRW mirroring (`FSMP-MIRROR-v1`), and persistent `/api/v1/cds/conflicts`.
- ✅ **Daemon, CLI, UI, Android, Tauri & Lab (`355fd82`):** Migrated `fsmpd`, `fsmp-org`, `index.html`, Android Java, Tauri desktop, `docker-compose.yml` (`celeste-mja2.fsmp` & `acme-dc73.fsmp`), and `verify-lab.sh`; added active open-domain catalog + CSPRNG random picker and `#cdsConflictBanner`.

### Architecture Refinement: Strict Open vs DNS-Verified Org Domains (`ADR-0002`)
- ✅ **Strict 1:1 Class Separation & Multilingual Blocklist:** `<base>-<tag4>.fsmp` (`4..=24` `[a-z]` base) strictly `mode = "open"` (`model-a`); `<fqdn>.fsmp` strictly `mode = "org"` with mandatory `_fsmp.<fqdn>` DNS `TXT` Proof of Ownership (`FSMP-DOM-DNS-v2`; `.well-known` optional). `FSMP-RESERVED-SKELETONS-v1` expanded from `3,099` -> **`3,641` skeletons** (+542 multilingual civic/institutional/banking/postal/police/tax/healthcare terms across 35+ languages; `postalibera` allowed).
- ✅ **First-Install CDS-Relay Setup Wizard (`/setup` & `npm run setup`):** Unconfigured production servers gate writes (`503`) behind a single-use `0600` `setup_token`, run client-side `K_domain` vault generation for `mode = "org"`, lock dedicated org servers to their own `<fqdn>.fsmp`, and permanently disable `/setup` (`404`) after completion.
- ✅ **Anti-Phishing Sender Class Badges & DMZ/Intranet Architecture:** Emits `X-FSMP-Sender-Class` (`org-dns-verified` vs `personal-open`) in IMAP headers, renders emerald **`Verified Org (<fqdn>)`** vs amber **`Personal / Public Node`** pills in both `fsmpd` and Android Web UIs, documents DMZ/Intranet zero-inbound-port topology in [`ENTERPRISE_GUIDE.md`](ENTERPRISE_GUIDE.md) and [`DEPLOY_VPS.md`](../server-node/deploy/DEPLOY_VPS.md), and provides [`LIVE_DNS_TEST_GUIDE.md`](LIVE_DNS_TEST_GUIDE.md).
- ✅ **Security Disclosure Policy (`SECURITY.md`):** Simplified to **GitHub Security Advisories** exclusively (removed fallback email placeholder).

### Phase 1: Documentation Honesty & Consistency
- ✅ **`README.md` (`9cf6ce0`):** Added top **Experimental Alpha — Not Independently Audited** banner, exact observer visibility matrix (CDS/Mirror vs. Transport Relay vs. ISP vs. GPA), **Project Status** table (*Implemented / Partial / Future Roadmap*), verified loopback clients only (**Thunderbird Desktop**, **Thunderbird/K-9 Android**, built-in FSMP UIs, RFC 3501/5321 clients — removed untested third-party webmail claims), and replaced insecure APK install instructions with `sha256sum` & `apksigner verify --print-certs`.
- ✅ **Manifesto, Design Doc, Threat Model, Guides & RFCs `0001`–`0005` (`9cf6ce0`):** Aligned every specification to `v0.9.0` code (`FSMP-KT-STH-v2`, `FSMP-STAMP-v2`, `FSMP-RELAY-AUTH-v2`, 26-byte `FSMP-BLOB-CHUNK-v2`), added explicit **Status**, **Test Vectors**, **Security Considerations**, and **Future Work** (`Sphinx/Nym` mixnet, `libp2p`, `OpenMLS`, `ML-DSA-65`, `FROST`, `Loro/Peritext`, external legacy SMTP gateway), and documented PoW economics vs. GPU botnets honestly.
- ✅ **Automated consistency grep audit:** Verified zero forbidden test-server hostnames or insecure install bypass instructions in documentation.

### Phase 2 & 4: Cryptographic Foundations, Vectors, Fuzzing & Security Invariants
- ✅ **No silent conflicts:** Divergent claims, domain splits, KT rollbacks, and cross-mirror split-views persist to `cds_conflicts` (`/api/v1/cds/conflicts`), surface in `fsmpd` (`/api/status`), and alert users (`#cdsConflictBanner`), verified by `detects_kt_rollback_and_cross_mirror_split_view_conflicts` and `server.test.js`.
- ✅ **Key Transparency verification:** Signed `FSMP-KT-STH-v2` tree heads, RFC 6962 inclusion & consistency proofs verified in Rust (`fsmp-identity`), `fsmpd`, `server-node`, `android-app/web`, and live `verify-lab.sh`.
- ✅ **Anti-spam & third-party pass protection:** PoW + mailbox-bound single-use Blind Passes + rate limits + `Requests` triage documented and tested (unauthenticated / third-party `/passes/register` rejected in `server.test.js` and `verify-lab.sh`).
- ✅ **Cross-language canonical vectors (`ed944e1`):** Deterministic [`scripts/generate-test-vectors.mjs`](../scripts/generate-test-vectors.mjs) -> [`tests/vectors/fsmp-v0.9-vectors.json`](../tests/vectors/fsmp-v0.9-vectors.json) verified across Rust (`fsmp-identity`, `fsmp-wire`), `server-node`, and `android-app/web`.
- ✅ **`cargo-fuzz` targets (`ed944e1`):** Standalone `fuzz/` workspace (`fsmp_address_parse`, `fsmp02_frame_parse`, `wire_envelope_decode`, `imap_smtp_parse`) checked via `cargo check --manifest-path fuzz/Cargo.toml --bins`.
- ✅ **Invariants matrix (`ed944e1`):** [`docs/SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) maps 14 security invariants to concrete Rust, Node, Web, and Lab E2E tests.
- ⚠️ **External KT Witness Cosigning:** Relays & clients cross-check HRW mirrors today; independent Sigsum-style external witness cosigning remains open in **Milestone 2** ([ROADMAP.md](../ROADMAP.md)).

### Phase 3: Build, Release Signing & Supply Chain
- ✅ **Repository hygiene (`6d25f58`):** Tightened `.gitignore` and verified via `git ls-files` that zero `.apk`, `.so`, `.jks`, `target/`, `dist/`, or `android-app/app/build/` build artifacts are tracked.
- ✅ **Release signing & checksums (`6d25f58`):** Updated `android-app/build-apk.sh` (`FSMP_RELEASE_MODE=1` + `FSMP_RELEASE_KEYSTORE` + `apksigner verify --verbose --print-certs` + `.sha256`), added [`scripts/release-checksums.sh`](../scripts/release-checksums.sh) (supports `minisign` / `cosign` / `gpg`), updated `release-desktop.yml` to emit `SHA256SUMS.txt`.
- ✅ **F-Droid metadata (`6d25f58`):** Added [`android-app/fdroid/org.fsmp.mail.yml`](../android-app/fdroid/org.fsmp.mail.yml) and `fastlane/metadata/android/en-US/`.
- ✅ **GitHub Actions CI & Dependabot (`6d25f58`):** Configured `ci.yml` (`cargo fmt`, `clippy -D warnings`, `cargo test`, `fuzz` check, `rustsec/audit-check`, `npm audit --omit=dev`, UI `cmp -s`, and full 4-node Docker `verify-lab.sh` + live interop) and `.github/dependabot.yml`.
- ✅ **Release signing & checksums (`v0.9.0`):** `FSMP-Mail-v0.9.0.apk` (`86449f2b3981d5be4975cda1c6b2060ba9991140c51e399afbbd75c4e3de82c9`, RSA-4096 APK v2+v3), `fsmp-mail_0.9.0_amd64.deb` (`fdc8c290928c1e971a3342257fd4ba62cb5dad0ecdafe0b40278dad81a7debec`), and `dist/SHA256SUMS.txt` generated cleanly. Official certificate SHA-256 (`82dbe88016d5c95a258ab038944b60027a0daa8d4a00009fdfb4f0c35bdab968`) published in [`README.md`](../README.md).
- ⚠️ **F-Droid upstream submission:** Pending `v0.9.0` release tag push (`android-app/fdroid/org.fsmp.mail.yml`).

### Phase 5: Contributor Readiness, Governance & Drafts
- ✅ **Contributor docs & templates (`b29c4d5`):** Updated [`CONTRIBUTING.md`](../CONTRIBUTING.md) (<10-min setup + Mermaid architecture + RFC process), added [`SECURITY.md`](../SECURITY.md), [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md), [`GOVERNANCE.md`](../GOVERNANCE.md), [`ROADMAP.md`](../ROADMAP.md), [`docs/FAQ.md`](FAQ.md), `.github/ISSUE_TEMPLATE/{bug_report,rfc_proposal,crypto_review}.md`, `.github/PULL_REQUEST_TEMPLATE.md`, and 14 ready-to-file issues in [`docs/CONTRIBUTOR_ISSUES_BACKLOG.md`](CONTRIBUTOR_ISSUES_BACKLOG.md).
- ✅ **Unpublished grant & review drafts (`b29c4d5`):** [`docs/grants/NLNET_NGI_ZERO_PROPOSAL_DRAFT.md`](grants/NLNET_NGI_ZERO_PROPOSAL_DRAFT.md) and [`docs/grants/CRYPTO_REVIEW_ANNOUNCEMENT_DRAFT.md`](grants/CRYPTO_REVIEW_ANNOUNCEMENT_DRAFT.md).
- ⚠️ **GitHub repository settings (Security Advisories & Issues):** Requires maintainer web UI toggle/publication on `github.com/ilsuocero/fsmp`.

---

## 2. Commit History (`v0.8.1` Hardening -> `v0.9.0` Consolidation)

| Commit | Scope | Summary |
| :--- | :--- | :--- |
| `a13ee6b` | Crypto crates | Enforce mailbox tag binding, Model B escrow AAD, strict Ed25519 & CRDT/Shamir guards |
| `1e9a64b` | `server-node` | Close SSRF & gossip hijack vectors, enforce pass ownership, harden org revocation |
| `35657d0` | `fsmpd` | Enforce mandatory KT/org pinning, delivery receipt binding, IMAP sanitization & 0600 storage |
| `b5ac62f` | Android / Tauri | Wrap Android secrets in Keystore, harden WebView/Tauri navigation, sanitize recovery UI |
| `20dafb4` | `ADR-0001` / `RFC-0001` | Specify `v0.9.0` `.fsmp` cryptographic & DNS-anchored domains + split-plane CDS |
| `b37e1c9` | Identity / Wire / Web | Implement `tag4`, `FSMP-RESERVED-SKELETONS-v1` (3,099), CDS claims & bundles |
| `c29274a` | `server-node` | Implement `v0.9` split-plane CDS, per-domain KT, HRW mirroring & conflict log |
| `355fd82` | `fsmpd` / Clients / Lab | Migrate daemon, `fsmp-org`, UI, Android, Tauri & Docker lab to `v0.9.0` |
| `ed944e1` | Tests / Fuzz / Invariants | Add deterministic `v0.9` vectors (`Rust`+`JS`), 4 `fuzz/` targets & `SECURITY_INVARIANTS.md` |
| `6d25f58` | CI / Supply Chain | Harden GitHub Actions CI, Dependabot, APK release signing, checksums & F-Droid metadata |
| `9cf6ce0` | Documentation | Overhaul `README`, Manifesto, Design Doc, Threat Model, Guides & RFCs `0001`–`0005` |
| `b29c4d5` | Community & Drafts | Add `CONTRIBUTING`, `SECURITY`, `CODE_OF_CONDUCT`, `GOVERNANCE`, `ROADMAP`, `FAQ`, templates, backlog & grant/review drafts |

---

## 3. Executed Verification Commands & Observed Results

1. **Docker Rust Workspace (`rust:1-bookworm`):**
   - Command: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo check --manifest-path fuzz/Cargo.toml --bins`
   - Result: **PASS** — `0` formatting diffs, `0` clippy warnings across all targets, **`42 / 42` tests passed** (`fsmp-crdt`: 5, `fsmp-identity`: 6 unit + 1 vector test, `fsmp-recovery`: 5, `fsmp-wire`: 12 unit + 1 vector test, `fsmpd`: 12 unit), and all `4` `fuzz/` binary targets compiled cleanly.
2. **Node.js CDS & Relay Test Suite (`server-node`):**
   - Command: `npm --prefix /home/roby/WebNodeApp/NewEmail/server-node test`
   - Result: **PASS** — **`5 / 5` test suites passed, `0` failed** in `12.0s` (Core `.fsmp` domains, Lifecycle & HRW `/24` Sync & Conflict Log, Enterprise & DNS-TXT-only proof & KT Consistency & Anti-DoS, `ADR-0002` strict separation + multilingual blocklist + Web `/setup` open/org + `setup-cli.js`, Canonical `v0.9.0` Test Vectors).
3. **Android Web Core & Cross-Language Parity (`android-app/web`):**
   - Offline unit + vector run (`npm --prefix .../android-app/web test`): **PASS** (`2 / 2` unit + canonical vector tests passed, `1` live test skipped without live stack, `4.76s`).
   - Live interop run against `fsmp-lab` (`FSMP_LIVE_INTEROP=1 LAB_ALICE_ADDR=alice@celeste-mja2.fsmp npm --prefix .../android-app/web test`): **PASS** — **`3 / 3` passed, `0` failed** (`1.81s` live interop).
4. **Live 4-Container Docker Compose E2E Lab (`docker compose -p fsmp-lab`):**
   - Command: `docker compose -p fsmp-lab up -d --build && ./scripts/verify-lab.sh`
   - Result: **PASS** — **All 12 E2E sections passed** (Relay/Daemons `celeste-mja2` & DNS-verified `acme.example` with real `FSMP-DOM-DNS-v2` TXT verification, `X-FSMP-Sender-Class: personal-open; domain=celeste-mja2` in IMAP `INBOX`, TCP SMTP `127.0.0.1:1025`, TCP IMAP `127.0.0.1:2143`, 4096B ZK/Delete-on-ACK, 2-DH Deniable & CRDT sync, PDF + 11.5 MiB 45-chunk PADMÉ attachments, 25 MiB oversize bounce, Federation/KT conflicts, DomainRootClaim & `mode=org`, Loopback `401`/`403`/`530`/`550` + Shamir 3-of-5 + Multi-Account isolation, `SignedDeliveryReceipt` + spoof frame drops, SQLite WAL live cut-through, PQXDH OTK deletion + device revocation + confusable `409` + RFC 6962 KT STH consistency proof).
   - Lab torn down cleanly with `docker compose -p fsmp-lab down -v` (`NONE` remaining `fsmp-*` containers).
5. **UI Asset Parity:**
   - Command: `cmp -s bins/fsmpd/ui/index.html android-app/app/src/main/assets/www/index.html && cmp -s bins/fsmpd/ui/fsmp-cert.js android-app/app/src/main/assets/www/fsmp-cert.js`
   - Result: **PASS** (`UI_PARITY_OK`).

---

## 4. Residual Known Protocol & Implementation Risks

1. **Pre-Audit Alpha Status:** Neither the specification nor the `Rust`/`JS` codebase has yet undergone an external cryptographic audit.
2. **First-Contact KT Collusion Window:** Until external Sigsum-style witness cosigning (`M2`) is implemented, first-time discovery of a domain relies on honest majority/sampling among its `K = 5` HRW mirrors.
3. **Single-Founder Open Domain Freezing:** By design (`ADR-0001`), if the founder of an `open` domain permanently shuts down their CDS, new `epoch = 1` registrations stop (`FROZEN`); existing mailboxes keep working via self-signed rotations and redirects, while opt-in `FROST` threshold keys remain on `M3`.
4. **Classical Signatures Until `M3`:** While confidentiality uses post-quantum hybrid IETF `X-Wing` (`ML-KEM-768 + X25519`), claim, STH, relay-auth, and non-repudiable envelope signatures currently use strict classical `Ed25519` until hybrid `ML-DSA-65` ships.
5. **Global Passive Adversary (GPA) Timing Correlation:** `v0.9.0` hides packet length and frame kind (`4096 B` / `256 KiB`), but does not yet include a multi-hop Sphinx/Nym mixnet (`M4`) to obfuscate ISP link timing bursts.
6. **Micro-PoW Hardware Asymmetry:** GPU/botnet attackers solve `BLAKE3` PoW cheaply relative to phones; anti-spam defense relies primarily on Blind Contact Passes, lane isolation, rate limits, `Requests` quarantine, and `1-Relay-1-CDS` probation.

---

## 5. Decisions Left to the Maintainer

1. **Android Offline Release Keystore & Fingerprint Publication:**
   - *Options:* (A) Generate an air-gapped/hardware-backed release keystore outside Git, build with `FSMP_RELEASE_MODE=1 FSMP_RELEASE_KEYSTORE=... ./android-app/build-apk.sh`, run `./scripts/release-checksums.sh`, and publish the SHA-256 certificate digest in `README.md` + GitHub Releases; or (B) rely primarily on F-Droid signing (`android-app/fdroid/org.fsmp.mail.yml`) for mobile distribution while signing Tauri Linux/macOS/Windows bundles via `.github/workflows/release-desktop.yml`.
2. **GitHub Security Advisories:**
   - Toggle **Private vulnerability reporting** ON under `github.com/ilsuocero/fsmp` -> *Settings -> Code security & analysis* (GitHub Security Advisories is the sole private reporting channel configured in [`SECURITY.md`](../SECURITY.md)).
3. **Public Issue Backlog Seeding:**
   - Choose which subset (or all 14) of the pre-written issues in [`docs/CONTRIBUTOR_ISSUES_BACKLOG.md`](CONTRIBUTOR_ISSUES_BACKLOG.md) to publish on GitHub Issues with `good first issue`, `help wanted`, and `needs-crypto-review` labels.
4. **External Audit & Grant Submissions (`docs/grants/`):**
   - Review/complete budget & entity fields in [`NLNET_NGI_ZERO_PROPOSAL_DRAFT.md`](grants/NLNET_NGI_ZERO_PROPOSAL_DRAFT.md), decide whether to cut an `v0.9.0-alpha` release tag and push `main` first, and decide when to publish [`CRYPTO_REVIEW_ANNOUNCEMENT_DRAFT.md`](grants/CRYPTO_REVIEW_ANNOUNCEMENT_DRAFT.md).
5. **Milestone 2 Execution Priority:**
   - Prioritize between **(a)** Sigsum-style external KT witness cosigning (highest cryptographic payoff for decentralized `.fsmp` domains), **(b)** upstream F-Droid reproducible build verification, or **(c)** hybrid `Ed25519 + ML-DSA-65` prototyping (`M3` pull-forward).
6. **Clean-Slate Public Relay Redeploy:**
   - Wipe & redeploy the three pre-launch test relays from scratch with `v0.9.0` (`FSMP_CDS_BASE` + `FSMP_CDS_SEED_HEX` on any designated open CDS node, strict TLS, `FSMP_ALLOW_PRIVATE_PEERS=0`, and zero access logs per [`server-node/deploy/DEPLOY_VPS.md`](../server-node/deploy/DEPLOY_VPS.md)).
