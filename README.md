# Free Sovereign Mail Protocol (`FSMP`)

> **⚠️ Experimental Alpha — Not Independently Audited**  
> The FSMP protocol specifications and this reference implementation (`v0.9.0`) have **not** yet undergone an independent cryptographic security audit. **Do not use FSMP for high-risk, confidential legal/medical, or life-safety communications.**

[![CI](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml/badge.svg)](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml)
[![Specs: CC0-1.0](https://img.shields.io/badge/specs-CC0%201.0-blue.svg)](LICENSE-SPEC-CC0)
[![Code: MIT/Apache-2.0](https://img.shields.io/badge/code-MIT%20%2F%20Apache--2.0-green.svg)](LICENSE-MIT)

---

## 1. What Is FSMP (`v0.9.0`)?

FSMP is an asynchronous, post-quantum hybrid encrypted mail protocol and reference implementation (`Rust` crates + `fsmpd` daemon, `Node.js 22` SQLite relay/CDS, Android APK, and Tauri v2 desktop app) designed as an open alternative to plaintext `SMTP / IMAP / DNS-MX`.

In **`v0.9.0`**, FSMP introduces **universal RFC 5322 `.fsmp` cryptographic domain addresses** and a strict **split-plane architecture**:

- **Universal `.fsmp` Addresses (1:1 Native == Bridge, Strict Class Separation — [ADR-0002](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md)):**
  - **Public Community / Personal domains (`mode = "open"` ONLY, `1` label before `.fsmp`):** `<local>@<base>-<tag4>.fsmp` (for example, `alice@celeste-mja2.fsmp` or `marco@faro-k4m2.fsmp`), where `<base>` is `4..=24` ASCII chars starting with `[a-z]` and `tag4` is the first 20 bits (4 lowercase RFC 4648 base32 chars) of `BLAKE3("FSMP-DOM-TAG-v1" || domain_ed25519_pk)`. A **3,641-entry multilingual** homoglyph-folded blocklist (`FSMP-RESERVED-SKELETONS-v1`, 35+ languages) blocks brands and civic/institutional terms (*bank, gov, ministry, police, municipality, tax, post*, etc.) using exact skeleton matching so creative compounds like `postalibera` remain allowed. **Never** allowed to operate as `mode = "org"`.
  - **Verified Organizational domains (`mode = "org"` ONLY, `2+` labels before `.fsmp`):** `<local>@<fqdn>.fsmp` (for example, `bob@acme.example.fsmp` or `info@company.it.fsmp`), requiring mandatory DNS `TXT` Proof of Ownership (`_fsmp.<fqdn>` signed with `FSMP-DOM-DNS-v2`; HTTPS `/.well-known/fsmp-domain.json` is an optional secondary reinforcement). **Never** allowed to operate as `mode = "open"`.
  - **Visual Anti-Phishing Sender Class Badges & Mandatory First-Install Setup:** Every client UI and loopback IMAP bridge (`X-FSMP-Sender-Class`) visibly tags incoming mail as **`Personal / Public Node`** (amber) vs **`Verified Org (<fqdn>)`** (emerald green). Fresh production `server-node` installs launch a token-protected First-Install Setup Wizard (`/setup` or `npm --prefix server-node run setup`) that permanently locks to HTTP `404` once completed.
  - **Personal open-domain onboarding:** Clients fetch active `mode = "open"` domains (`GET /api/v1/cds/domains?mode=open&status=active`) so individuals can inspect the full catalog or pick a random open domain using CSPRNG selection. On `open` domains, the founder CDS countersigns only genesis (`epoch = 1`); users own all `epoch > 1` rotations and dual-signed `AddressRedirect` migrations even if the origin CDS vanishes (`frozen` domains remain alive on HRW mirrors).
- **Split-Plane Separation (Identity/KT vs. Transport):**
  - **Cryptographic Domain Servers (CDS) & HRW Mirrors:** Maintain Level-1 domain roots (`1 Relay = max 1 Sovereign Open CDS` with burn-in `probation` -> `active` -> `frozen` or `tombstoned`), per-domain **RFC 6962 Key Transparency (`FSMP-KT-STH-v2`)**, automatic `K = 5` Rendezvous Hashing (HRW) mirroring across distinct `/24` IPv4 (`/48` IPv6) subnets (`FSMP-MIRROR-v1`), and persistent conflict evidence (`/api/v1/cds/conflicts`). CDS records never store IP endpoints or transport routing metadata.
  - **Blind Transport Relays (`mailbox_tag`):** Route strictly on opaque anonymous mailbox slots (`32-byte mailbox_tag = BLAKE3("FSMP-MBOX-TAG-v1" || ed25519_pk)`), selected via `HRW("FSMP-TRANSPORT-v1" || mailbox_tag)` or private `ContactPass` rendezvous. Relays serve `4096`-byte `FSMP02` frames (IETF **`X-Wing` = `X25519 + ML-KEM-768`** + `XChaCha20-Poly1305`) and **`262,144`-byte (`256 KiB`)** PADMÉ-padded attachment chunks (`25 MiB` max payload), preferring **Direct P2P (`:7790`) -> Zero-Disk Live Cut-Through -> Offline Parking + Delete-on-ACK**.

---

## 2. Privacy in Plain Language (What Each Server Actually Sees)

Think of an FSMP **Blind Transport Relay** like a wall of locked anonymous post-office boxes: it handles encrypted envelopes **without ever seeing your message text, subject, attachments, or who sent it**. Still, we believe in complete honesty about what *remains* visible at the network layer:

| Who Is Watching | What They **Cannot** See | What Remains Visible (Plain Language) |
| :--- | :--- | :--- |
| **Domain Directory / Mirror (CDS)** | Email bodies, subjects, attachments, when you exchange mail, which relay carries your mail, whether you are online, or your IP address. | Which `.fsmp` domains exist, public keys and addresses registered under each domain (`16`-bit prefix buckets limit bulk dumping), key-rotation numbers, and signed address migrations. |
| **Blind Transport Relay** | Message content, subjects, sender identity, attachment names/sizes (all packed into uniform `4 KB` envelopes and `256 KB` padded chunks), or even whether an envelope is real email, a read receipt, device sync, or dummy cover traffic. | Only the **anonymous destination mailbox slot** (a random-looking 32-byte ID called `mailbox_tag` — **never** your `.fsmp` email address, though contacts who already hold your public key can compute it), the **expiration day** (whole day only, never creation hour — `ttl_days`), when an envelope arrives or is picked up (and deleted right after pickup), how many `4 KB` envelopes are waiting, whether the sender is a **known contact or a first-time sender** (anti-spam lane bit `blind-pass` vs. `pow`), and your **live IP address** while connected (disk logs are disabled in our proxy templates; use a VPN/Tor to hide your IP until mixnet routing arrives). |
| **Internet Provider (ISP) / Wi-Fi** | Email content, internal structure, or encryption keys (everything travels inside TLS + post-quantum AEAD). | Which relay server IP/domain you connect to (`:443` or direct P2P `:7790`), when connections occur, and approximate data volume bursts (e.g., uploading several `256 KB` attachment chunks). |
| **Global Network Adversary (GPA)** | Plaintext content and cryptographic keys. | Could correlate *timing and volume* between a sender uploading and a recipient downloading if monitoring both sides of the Internet simultaneously. Defeating a GPA requires a multi-hop **Sphinx / Nym mixnet** (not yet in `v0.9.0`; see [ROADMAP.md](ROADMAP.md)). |

---

## 3. Quick Installation

> [!IMPORTANT]
> **Reference Client UI vs. Your Existing Email App (Why You Still Need the Local Bridge)**
> - The mail interface built into the FSMP **Android** and **Desktop** apps is provided strictly as a **reference / demonstration client** — it is **not** intended to replace mature email apps you already know and love.
> - Because the FSMP protocol specification is `CC0-1.0` Public Domain, we **eagerly look forward to native FSMP integration directly inside email clients worldwide** (Thunderbird, K-9 Mail, Apple Mail, FairEmail, Outlook, and others).
> - **Until a client integrates FSMP natively**, using FSMP inside any traditional email app via local IMAP/SMTP (`127.0.0.1:1143` / `127.0.0.1:1025`) **still requires installing and running the FSMP App / Local Bridge (`fsmpd`) on that same desktop, smartphone, or tablet** — even if you never open the built-in FSMP mail UI. The local bridge performs all post-quantum `X-Wing` encryption/decryption, Key Transparency checks, and CRDT sync directly on your device.

Full step-by-step details live in **[docs/INSTALL.md](docs/INSTALL.md)**. Pick the profile that fits you:

### 📱 1. Android App
Download and install **`FSMP-Mail-latest.apk`** from [GitHub Releases (Latest)](https://github.com/ilsuocero/fsmp/releases/latest) (or download & check from a computer first):

```bash
curl -fLO https://github.com/ilsuocero/fsmp/releases/latest/download/FSMP-Mail-latest.apk
curl -fLO https://github.com/ilsuocero/fsmp/releases/latest/download/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
```
*(Or with `wget`: `wget https://github.com/ilsuocero/fsmp/releases/latest/download/FSMP-Mail-latest.apk https://github.com/ilsuocero/fsmp/releases/latest/download/SHA256SUMS.txt`.)*

Open the app and create your `.fsmp` mailbox (or tap **Pick Random Domain**). **Leave the preconfigured public relay list at its default** — only change the server list if you are connecting to a private LAN server or custom relay and know what you are doing. *(In the background, the bridge probes the bootstrap pool, selects your **3 lowest-latency nearby relays + 1 bridge per continent**, and discovers new community relays automatically via gossip.)* *(**iOS / iPadOS App & Local Bridge:** on our [To-Do / Roadmap](ROADMAP.md) — contributors welcome!)*

### 💻 2. Desktop App & Your Favorite Mail Apps
Install the Desktop app on Ubuntu/Debian (Windows/macOS bundles are built by CI on release tags):

```bash
curl -fLO https://github.com/ilsuocero/fsmp/releases/latest/download/fsmp-mail-latest_amd64.deb
curl -fLO https://github.com/ilsuocero/fsmp/releases/latest/download/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
sudo apt install ./fsmp-mail-latest_amd64.deb
fsmp-mail
```

Use the built-in FSMP Mail interface **or** connect installed mail apps on loopback `127.0.0.1` (**Mozilla Thunderbird**, **Thunderbird / K-9 Android** with 1-click `.k9s` export, **Apple Mail**, and even the installed **Gmail App** or **Outlook App** configured in direct local IMAP/SMTP mode — *disable vendor cloud-sync options*; browser **webmail** versions cannot reach `127.0.0.1` on your device):

| Setting | Value |
| :--- | :--- |
| **Bridge Username / Email** | Native `<local>@<domain>.fsmp` (e.g., `alice@faro-k4m2.fsmp`) |
| **Bridge Password** | Per-account CSPRNG password from Dashboard / **Bridge** tab |
| **Incoming (`IMAP4rev1`)** | `127.0.0.1`, port `1143`, Security `None` (loopback only), `PLAIN` / `LOGIN` |
| **Outgoing (`ESMTP`)** | `127.0.0.1`, port `1025`, Security `None` (loopback only), `PLAIN` / `LOGIN` |

### 🌐 3A. Run a Public Community Relay (`mode = "open"`) or LAN Server

> [!TIP]
> **Help grow the open `.fsmp` network!** If you have a VPS or public web server, we strongly encourage you to install an FSMP CDS-Relay node. Every new public server automatically creates **one new free `<name>-<tag4>.fsmp` domain** for citizens worldwide and strengthens decentralized `K = 5` encrypted mirroring — while holding **zero plaintext email and zero user private keys**.

> [!IMPORTANT]
> **Quick-Install Prerequisites (Step 3A assumes all of the following):**
> - **Ubuntu / Debian** public VPS with `git`, `openssl`, and DNS `A`/`AAAA` pointing to this server
> - **Node.js `>= 22.5.0`** (with `node:sqlite`) and **`pm2`** already installed and in your `$PATH`
> - **No conflicting web server on ports `80`/`443`** if you run the Nginx TLS helper script
>
> **Different setup?** If your server runs **Apache 2.4**, already has a reverse proxy / Let's Encrypt TLS certificate, uses user-space Node 22 (`~/.local/node-v22/bin`), or runs privately on a LAN/Raspberry Pi via Docker, follow the full guide in **[docs/INSTALL.md](docs/INSTALL.md)** and **[server-node/deploy/DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md)**.

**Step 1 — Clone, install dependencies & run tests:**
```bash
git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src
cp -a ~/fsmp-src/server-node ~/fsmp-relay && cd ~/fsmp-relay
npm ci --omit=dev && npm test
```

**Step 2 — Edit `deploy/ecosystem.config.cjs` & start with PM2:**
Set `FSMP_SELF_URL` (your exact `https://...` URL), `FSMP_REGION` (`eu|na|sa|ap|af|oc`), and `FSMP_IP_HMAC_SECRET` (`openssl rand -hex 32`), then run:
```bash
pm2 start deploy/ecosystem.config.cjs --update-env && pm2 save && pm2 startup
```

**Step 3 — Enable HTTPS reverse proxy (Nginx hosts only; replace `<your-fqdn>`):**
```bash
sudo bash deploy/setup-nginx-ssl.sh <your-fqdn>
pm2 logs fsmp-relay --lines 40   # copy the single-use setup_token
```
*(Skip `setup-nginx-ssl.sh` if Apache 2.4 or another proxy is already configured — see `deploy/fsmp-relay.apache2.conf` and [DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md).)*

Open **`https://<your-fqdn>/setup`**, answer **NO (Public Community CDS-Relay)**, pick a short creative name (e.g. `faro`, `alba`, `etere`, `postalibera`), download your offline backup, and `/setup` permanently locks to HTTP `404`. *(Running privately at home on a Raspberry Pi / LAN? Use the Docker Compose template in [DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md). To check or apply future updates automatically on PM2 or Docker Compose without touching `data/`: `bash deploy/upgrade-relay.sh --check` / `bash deploy/upgrade-relay.sh`.)*

### 🏢 3B. Run a Verified Company / Organization Server (`mode = "org"`)
Deploy `server-node` in your **public DMZ** (`tcp/443` inbound → `127.0.0.1:7700`) using the exact steps above while keeping employee `fsmpd` bridges inside your **Intranet with zero inbound ports** ([DMZ/Intranet diagram](docs/ENTERPRISE_GUIDE.md)). Open `/setup`, answer **YES (Organizational CDS-Relay)**, enter your official DNS domain (e.g. `company.it`), generate `K_domain` inside your browser RAM, publish the printed `_fsmp.<fqdn>` DNS `TXT` record, click **Verify DNS TXT Ownership**, and issue mailboxes via `/org` (recipients immediately see the green **`Verified Org`** badge).

### 🧪 Developer 4-Node Protocol Test Lab (Docker)
Run the full local stack (`fsmp-relay` on `127.0.0.1:7700` plus `alice-pc`, `alice-phone`, and `bob-acme`):

```bash
npm --prefix server-node ci && npm --prefix android-app/web ci
docker compose -p fsmp-lab up -d --build
./scripts/verify-lab.sh
docker compose -p fsmp-lab down -v
```

---

## 4. Project Status (`v0.9.0`)

Every feature listed in our architecture and [Threat Model](docs/SECURITY_AND_THREAT_MODEL.md) is tracked accurately below:

| Component / Guarantee | Status (`v0.9.0`) | Evidence / Notes |
| :--- | :--- | :--- |
| Universal `.fsmp` domains (`mode=open` `<base>-<tag4>.fsmp` vs `mode=org` `<fqdn>.fsmp`) + 3,641 multilingual reserved skeletons | **Implemented** | [crates/fsmp-identity](crates/fsmp-identity/src/lib.rs), [ADR-0002](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md), [RFC-0001](docs/rfcs/0001-addressing-and-pow-ledger.md) |
| First-Install CDS-Relay Setup (`/setup` + `npm run setup`) & Anti-Phishing Sender Class badges (`X-FSMP-Sender-Class`) | **Implemented** | [server-node/src/setup-portal.js](server-node/src/setup-portal.js), [server-node/src/setup-cli.js](server-node/src/setup-cli.js), [bins/fsmpd/src/imap.rs](bins/fsmpd/src/imap.rs) |
| Split-plane CDS, `1-Relay-1-CDS`, probation/active/frozen/tombstoned lifecycle & `/24` HRW mirrors | **Implemented** | [server-node/src/server.js](server-node/src/server.js), [server-node/test/server.test.js](server-node/test/server.test.js) |
| Per-domain RFC 6962 Key Transparency (`FSMP-KT-STH-v2`), consistency pinning & non-silent `/cds/conflicts` | **Implemented** | [bins/fsmpd/src/state.rs](bins/fsmpd/src/state.rs), [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md) |
| `4096 B` `FSMP02` frames, IETF `X-Wing` (`ML-KEM-768 + X25519`), PQXDH OTKs, `256 KiB` PADMÉ blobs | **Implemented** | [crates/fsmp-wire](crates/fsmp-wire/src/lib.rs), [tests/vectors/fsmp-v0.9-vectors.json](tests/vectors/fsmp-v0.9-vectors.json) |
| `SignedNonRepudiable`, 2-DH `DeniableConfidential`, recipient `SignedDeliveryReceipt` | **Implemented** | [crates/fsmp-wire](crates/fsmp-wire/src/lib.rs), verified in Rust & JS interop tests |
| Encrypted Causal Merkle-DAG CRDT (`fsmp-crdt`), `Right-to-Shred`, `X-Wing` QR device pairing | **Implemented** | [crates/fsmp-crdt](crates/fsmp-crdt/src/lib.rs), [crates/fsmp-wire](crates/fsmp-wire/src/lib.rs) |
| `org` bounded delegations (`cert2:` / `invite2:`), `FSMP-ORG-REVOKE-v1`, opt-in Model B escrow | **Implemented** | [bins/fsmpd/src/bin/fsmp-org.rs](bins/fsmpd/src/bin/fsmp-org.rs), [server-node/src/org-portal.js](server-node/src/org-portal.js) |
| `Argon2id` `.fsmpid`/`.fsmp-vault`/`.fsmp-org` + unified `3-of-5` `.fsmp-share` recovery + Android Keystore wrapping | **Implemented** | [crates/fsmp-recovery](crates/fsmp-recovery/src/lib.rs), [MainActivity.java](android-app/app/src/main/java/org/fsmp/mail/MainActivity.java) |
| Cross-language Rust ↔ JS canonical test vectors & 4 `cargo-fuzz` harness targets | **Implemented** | [tests/vectors/fsmp-v0.9-vectors.json](tests/vectors/fsmp-v0.9-vectors.json), [fuzz/](fuzz/Cargo.toml) |
| Android APK signing with offline release key & F-Droid reproducible metadata | **Implemented / Partial** | Signed `FSMP-Mail-latest.apk` (RSA-4096, v2+v3) & published cert SHA-256 (`82dbe880...5bdab968`) below; upstream F-Droid inclusion pending release tag submission ([android-app/fdroid/](android-app/fdroid/org.fsmp.mail.yml)) |
| iOS / iPadOS App & Local Bridge + Native Upstream MUA Plugins (Thunderbird / K-9 / etc.) | **To-Do / Roadmap** | Planned in [ROADMAP.md](ROADMAP.md) & [docs/CONTRIBUTOR_ISSUES_BACKLOG.md](docs/CONTRIBUTOR_ISSUES_BACKLOG.md) |
| External independent KT witness cosigning (Sigsum-style) | **Future Roadmap** | Relays & clients cross-check HRW mirrors today; independent witness cosigning planned in M2 |
| Hybrid `Ed25519 + ML-DSA-65` signatures & `FROST` threshold `K_domain` signing | **Future Roadmap** | Signatures currently use classical strict `Ed25519`; see [ROADMAP.md](ROADMAP.md) |
| Multi-hop `Sphinx / Nym` mixnet routing, `OpenMLS` groups, `libp2p` DHT, `Loro/Peritext` | **Future Roadmap** | Explicit non-goals for `v0.9.x`; documented in [ROADMAP.md](ROADMAP.md) & RFCs |
| External legacy `SMTP / DNS-MX` gateway | **Explicit Non-Goal** | Closed native-only `.fsmp` network by design (no E2EE/PQ trust downgrades; run legacy mail side-by-side in your MUA) + long-term IETF `RFC 6761` track — see [docs/FAQ.md](docs/FAQ.md) & [RFC-0001](docs/rfcs/0001-addressing-and-pow-ledger.md) |

---

## 5. Build, Verification & Supply Chain Integrity

Never install unverified binaries or bypass Android security warnings. Verify release checksums and signing certificates before installing any artifact:

- **Verify Release Checksums:**
  ```bash
  sha256sum -c SHA256SUMS.txt
  # Or when signed with minisign / gpg:
  minisign -Vm SHA256SUMS.txt -p fsmp-release.pub
  ```
- **Verify Android APK Signature (`apksigner`):**
  ```bash
  apksigner verify --verbose --print-certs FSMP-Mail-latest.apk
  ```
  Compare the printed values against the official release signing certificate (`CN=FSMP Mail Release, O=FSMP Open Standard, C=IT`, RSA-4096, APK Signature Scheme v2 + v3):
  - **Signer #1 certificate SHA-256 digest:** `82dbe88016d5c95a258ab038944b60027a0daa8d4a00009fdfb4f0c35bdab968`
  - **Signer #1 public key SHA-256 digest:** `e7859c0f9cc1a67f773c7593790a0d0124c8b41eb765408ade1badf6bf636f6f`

  *(Note: running `./android-app/build-apk.sh` locally without `FSMP_RELEASE_KEYSTORE` creates a local development keystore strictly for personal testing; official release builds require `FSMP_RELEASE_MODE=1` and the offline release keystore.)*
- **F-Droid / Reproducible Packaging:** Reproducible recipe and Fastlane metadata live in [android-app/fdroid/org.fsmp.mail.yml](android-app/fdroid/org.fsmp.mail.yml) and [fastlane/metadata/android/en-US/](fastlane/metadata/android/en-US/short_description.txt).
- **Generate Checksums:** Maintainers run [`scripts/release-checksums.sh`](scripts/release-checksums.sh) on built `dist/` bundles.

---

## 6. Documentation Map

| Document | Scope |
| :--- | :--- |
| [docs/INSTALL.md](docs/INSTALL.md) | Complete installation guide (Android, Desktop & Mail Apps, Community VPS/LAN, Enterprise) |
| [DESIGN_DOC.md](DESIGN_DOC.md) | Engineering architecture across CDS, Wire, CRDT, Escrow, and Bridge |
| [docs/SECURITY_AND_THREAT_MODEL.md](docs/SECURITY_AND_THREAT_MODEL.md) | Threat model, honest anti-spam & KT bounds, and eIDAS/PEC legal comparison |
| [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md) | Numbered security invariants mapped directly to Rust, Node, Web & Lab tests |
| [docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md](docs/adr/0001-cryptographic-domains-and-fsmp-addressing.md) | ADR-0001: Rationale for `.fsmp` cryptographic & DNS-anchored domains |
| [docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md](docs/adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md) | ADR-0002: Strict `open` vs DNS `org` classes, mandatory `/setup`, and anti-phishing badges |
| [docs/rfcs/0001–0005](docs/rfcs/0001-addressing-and-pow-ledger.md) | Formal `CC0-1.0` specifications & [canonical v0.9.0 test vectors](tests/vectors/fsmp-v0.9-vectors.json) |
| [docs/MAILBOX_WORKFLOWS.md](docs/MAILBOX_WORKFLOWS.md) | Personal open-domain onboarding, `.fsmp-vault`, QR pairing, `AddressRedirect`, Shamir `3-of-5` |
| [docs/ENTERPRISE_GUIDE.md](docs/ENTERPRISE_GUIDE.md) | Org DNS domain setup (`acme.example.fsmp` / `company.it.fsmp`), DMZ/Intranet firewalls, `cert2:`/`invite2:`, revocation, Model B |
| [docs/LIVE_DNS_TEST_GUIDE.md](docs/LIVE_DNS_TEST_GUIDE.md) | Opt-in live deployment & real DNS `TXT` Proof of Ownership verification walkthrough |
| [server-node/deploy/DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md) | Deploying a blind transport relay or `1-Relay-1-CDS` behind Nginx / Apache 2.4 |
| [docs/FAQ.md](docs/FAQ.md) | Candid answers comparing Delta Chat, Signal, Matrix, Proton, Zooko's triangle & PoW |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md), [ROADMAP.md](ROADMAP.md) | Contributor quickstart, disclosure policy, CC0 vs. MIT/Apache-2.0 governance & M1–M5 roadmap |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Open-source cryptographic and dependency notices |
