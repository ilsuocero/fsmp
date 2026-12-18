# Free Sovereign Mail Protocol (`FSMP`)

**Private, authentic, metadata-shielded correspondence is a universal human right for the new millennium.**  
*Own your address. Encrypt against tomorrow's quantum computers. Leave zero plaintext on any server.*

[![CI](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml/badge.svg)](https://github.com/ilsuocero/fsmp/actions/workflows/ci.yml)
[![Specs: CC0-1.0](https://img.shields.io/badge/specs-CC0%201.0-blue.svg)](LICENSE-SPEC-CC0)
[![Code: MIT/Apache-2.0](https://img.shields.io/badge/code-MIT%20%2F%20Apache--2.0-green.svg)](LICENSE-MIT)

---

## Why FSMP?

Legacy email (`SMTP / IMAP / DNS-MX`) was built 50 years ago. Today, it exposes who you talk to, stores your entire inbox on third-party servers, ties your identity to rented domains, and relies on pre-quantum encryption.

**FSMP replaces that stack cleanly without asking you to become a cryptographer:**

- **You Own Your Address (`p:alice` & `o:bob@acme`):** Claim personal or company addresses directly by cryptography—no domain landlord required (with optional DNS verification for businesses) and **zero coins, tokens, or fees**.
- **Post-Quantum & Metadata-Blind by Design:** Every message uses hybrid `X-Wing` (`ML-KEM-768 + X25519`) encryption inside fixed **`4096`-byte** packets and uniform **`256 KiB`** chunks, so relays cannot read your mail or even tell a message apart from a receipt or decoy traffic.
- **No Server Mailboxes:** Direct peer-to-peer and live zero-disk delivery come first. Relays only park ciphertext while a recipient is offline, then delete it on pickup.
- **Multi-Mailbox, Blind Cloud Backup & 2-Second QR Sync:** Run personal and work mailboxes side by side, back them all up in one encrypted `.fsmp-vault` file (even Google Drive / iCloud see only random noise), and link Phone &harr; PC instantaneously via a Post-Quantum QR Code.
- **Cryptographic Proof of Sender & Delivery:** Verified sender signatures and receipts signed by the **recipient's own device after decryption**—never merely by a server.

---

## Quick Start (Up and Running in 60 Seconds)

Download the latest binaries directly from [**GitHub Releases (`latest`)**](https://github.com/ilsuocero/fsmp/releases/latest) — every link below permanently resolves to the newest stable release without Docker, accounts, or manual setup.

### Android ([`FSMP-Mail-latest.apk`](https://github.com/ilsuocero/fsmp/releases/latest/download/FSMP-Mail-latest.apk))
1. Download **[`FSMP-Mail-latest.apk`](https://github.com/ilsuocero/fsmp/releases/latest/download/FSMP-Mail-latest.apk)** directly on your Android phone and tap the downloaded file from your browser or **Files** app:
   - **No Developer Options or USB cable required.** On Android 8+, if prompted that your browser or Files app is not allowed to install unknown apps, tap **Settings &rarr; Allow from this source**, then go back and tap **Install**.
   - If Google Play Protect warns about an app downloaded outside the Play Store, tap **More details &rarr; Install anyway**.
   - **Upgrading an existing install:** simply tap the new APK and choose **Update** (or run `adb install -r FSMP-Mail-latest.apk` via USB) to upgrade safely without losing your keys.
2. Open **FSMP Mail** and choose an address (e.g. `p:alice`), scan a **QR Code** from an existing device, or restore a `.fsmp-vault` / `.fsmpid` / `.fsmp-invite`.
3. Compose, attach files (up to `25 MiB`), and read verified mail right inside the app—or back up all your mailboxes in 1 tap under **Backup**.

### Desktop ([`fsmp-mail-latest_amd64.deb`](https://github.com/ilsuocero/fsmp/releases/latest/download/fsmp-mail-latest_amd64.deb) & Tauri v2)
1. Download and install on Ubuntu / Debian (Windows & macOS bundles are built via [release-desktop.yml](.github/workflows/release-desktop.yml) on [GitHub Releases (`latest`)](https://github.com/ilsuocero/fsmp/releases/latest)):
   ```bash
   curl -fLo fsmp-mail-latest_amd64.deb https://github.com/ilsuocero/fsmp/releases/latest/download/fsmp-mail-latest_amd64.deb
   sudo apt install ./fsmp-mail-latest_amd64.deb
   fsmp-mail
   ```
2. On first launch, click **Show QR Code to Link This Device**, open **FSMP Mail** on your phone (**Identities &rarr; Send Mailboxes to Another Device**), and scan the QR code—all your `p:` and `o:` mailboxes appear on Desktop in 2 seconds.

### Organizations (`#acme`)
Companies and communities can initialize an organization (`o:member@acme`) locally in any browser using the **`/org`** portal on any FSMP relay (e.g. `https://fsmp.acme.example/org`), export `3-of-5` `.fsmp-share` admin shares, optionally bind their real DNS domain, and hand staff time-bounded `.fsmp-invite` vouchers where employees keep their own private decryption keys. See the [Enterprise Organization Guide](docs/ENTERPRISE_GUIDE.md).

---

## Connecting Traditional Clients (`Gmail`, `Mozilla Thunderbird`, `K-9 Mail`, `Outlook`)

Prefer reading and writing FSMP mail inside the mail app you already use every day? **FSMP Mail** runs an authenticated multi-account local bridge (`127.0.0.1`) in parallel with its built-in interface.

### Important: Address Format in Traditional Clients
Classic email apps enforce standard `user@domain` syntax and do not understand `p:` or `o:` prefixes directly. Whenever you log in **or enter a recipient address** inside **Gmail**, **Mozilla Thunderbird**, **K-9 Mail**, or **Outlook**, use the `.fsmp` bridge address format:

| Native FSMP Address | Address to Use in Gmail / Thunderbird / Outlook |
| :--- | :--- |
| `p:bob` | **`bob@p.fsmp`** |
| `p:bob#stel42` | **`bob.stel42@p.fsmp`** |
| `o:alice@acme` | **`alice@acme.o.fsmp`** |

### Setup Steps
1. **1-Click Import (Thunderbird & K-9 Mail):** Open **FSMP Mail &rarr; Bridge** and tap **Export All Active Mailboxes (.k9s)**, then import that file inside Thunderbird or K-9 Mail Settings.
2. **Manual Setup (Gmail App, Thunderbird, Outlook):** Add an IMAP/SMTP account using the **Bridge Email** and **Bridge Password** shown per mailbox under **Identities** or **Bridge**:
   - **Incoming (`IMAP`):** Server `127.0.0.1` &bull; Port `1143` &bull; Security `None` (local loopback only) &bull; Auth `Normal password`
   - **Outgoing (`SMTP`):** Server `127.0.0.1` &bull; Port `1025` &bull; Security `None` (local loopback only) &bull; Auth `Normal password`

*(FSMP Mail supports multiple personal `p:` and organizational `o:` accounts concurrently—each authenticates with its own Bridge Email and CSPRNG password.)*

---

## Reference App Philosophy, iOS Roadmap & Call to Client Developers

Let us be completely transparent: **writing an email client is not our goal.**

Our mission is to specify the **FSMP** open standard (`CC0-1.0`) and maintain clean, auditable cryptographic libraries ([`crates/fsmp-*`](crates/)) that anyone can embed under **`MIT OR Apache-2.0`**. The **FSMP Mail** app bundled here is intentionally **simple and rustic**—it exists as a live working demonstrator and loopback bridge so people and organizations can test real post-quantum mail today without friction.

- **On our roadmap:** An **iOS app** is currently planned so Apple users can join natively too.
- **Open invitation:** We encourage developers and maintainers of **existing email clients** (Thunderbird, K-9 Mail, mobile & desktop mail apps, and webmail suites) to integrate the FSMP crates natively into their software—replacing the temporary loopback bridge with first-class `p:` / `o:` support.

---

## Run the 4-Node Developer Lab (Docker)

Want to inspect packets, test multi-device sync, or run the automated 12-section end-to-end cryptographic test suite locally without installing Rust on your host?

```bash
docker compose up -d --build
bash scripts/verify-lab.sh
```

This spins up an isolated local `server-node` blind relay (`127.0.0.1:7700`) plus three `fsmpd` client nodes (`alice-pc`, `alice-phone`, `bob-acme`).

---

## Deep-Dive Documentation & Notices

| Document | Audience & Scope |
| :--- | :--- |
| [FSMP_MANIFESTO.md](FSMP_MANIFESTO.md) | Vision and the 7 Inviolable Principles (`CC0-1.0`) |
| [docs/MAILBOX_WORKFLOWS.md](docs/MAILBOX_WORKFLOWS.md) | Personal `p:` & organizational `o:` onboarding, `.fsmp-vault`, QR pairing, `3-of-5` `.fsmp-share` |
| [docs/ENTERPRISE_GUIDE.md](docs/ENTERPRISE_GUIDE.md) | Founding `#org`, bounded `cert2:` / `invite2:`, revocation, `Model B` escrow & DNS anchoring |
| [server-node/deploy/DEPLOY_VPS.md](server-node/deploy/DEPLOY_VPS.md) | Deploying a federated blind ZK-relay with Nginx or Apache 2.4 & mandatory security rules |
| [docs/SECURITY_AND_THREAT_MODEL.md](docs/SECURITY_AND_THREAT_MODEL.md) | Deep cryptographic breakdown, Implemented vs. Roadmap matrix, Threat Model & legal positioning |
| [DESIGN_DOC.md](DESIGN_DOC.md) & [docs/rfcs/](docs/rfcs/0001-addressing-and-pow-ledger.md) | Wire-format engineering design & formal RFCs `0001`–`0005` (`CC0-1.0`) |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Full open-source credits, attributions & `BSD-3-Clause` / `MIT` / `Apache-2.0` dependency notices |
