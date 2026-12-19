# FSMP `v0.9.0` Installation Guide

Choose the section that matches what you want to set up:

1. [Android App](#1-android-app)
2. [Desktop App & Mail Clients](#2-desktop-app--mail-clients)
3. [Public Community Relay or Home-Lab LAN Server](#3-public-community-relay-or-home-lab-lan-server)
4. [Organizational / Company Server (`mode = "org"`)](#4-organizational--company-server-mode--org)

> **⚠️ Experimental Alpha Notice:** FSMP `v0.9.0` has not yet undergone an independent cryptographic security audit. Do not use it for high-risk, legal, medical, or life-safety communications.

> **ℹ️ Reference Client UI vs. Local Bridge Requirement:**  
> The mail UI included in the FSMP **Android** and **Desktop** apps is strictly a **demonstration / reference client** — it is **not** meant to replace established email clients (`Thunderbird`, `K-9 Mail`, `Apple Mail`, `Outlook`, `Gmail App`, etc.). We **eagerly welcome native FSMP integration directly inside email clients worldwide** (the protocol spec is `CC0-1.0` Public Domain).  
> Until your email app speaks FSMP natively, reading and sending `.fsmp` mail inside a traditional client via local IMAP/SMTP (`127.0.0.1:1143` / `127.0.0.1:1025`) **still requires installing and running the FSMP App / Local Bridge (`fsmpd`) on that same desktop, smartphone, or tablet** — even if you never use the built-in FSMP client UI. *(An **iOS / iPadOS app & local bridge** is tracked on our [To-Do / Roadmap](../ROADMAP.md).)*

---

## 1. Android App

### Download & Verify (`FSMP-Mail-v0.9.1.apk`)

Download from your phone browser on [GitHub Releases (`v0.9.1`)](https://github.com/ilsuocero/fsmp/releases/tag/v0.9.1), or download and verify from a Linux/macOS terminal before transferring:

```bash
curl -fLO https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/FSMP-Mail-v0.9.1.apk
curl -fLO https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
```

*(With `wget`: `wget https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/FSMP-Mail-v0.9.1.apk https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/SHA256SUMS.txt`.)*

Verify the signing certificate (`apksigner` from Android SDK Build-Tools):
```bash
apksigner verify --verbose --print-certs FSMP-Mail-v0.9.1.apk
```
Expected official certificate values (`CN=FSMP Mail Release, O=FSMP Open Standard, C=IT`, RSA-4096, APK Signature Scheme v2 + v3):
- **Signer #1 certificate SHA-256 digest:** `82dbe88016d5c95a258ab038944b60027a0daa8d4a00009fdfb4f0c35bdab968`
- **Signer #1 public key SHA-256 digest:** `e7859c0f9cc1a67f773c7593790a0d0124c8b41eb765408ade1badf6bf636f6f`

### First-Run Setup on Android
1. Open **FSMP Mail** and **leave the preconfigured public relay list at its default** — only change the server list if you are connecting to a private LAN server (e.g. `http://fsmp.lan`) or a custom relay and know what you are doing. *(In the background, the bridge probes the bootstrap pool, selects your **3 lowest-latency nearby relays + 1 bridge per continent**, and discovers new community relays automatically via gossip.)*
2. Pick a personal address from the live list of active open `.fsmp` domains (or tap **Pick Random Domain** — e.g. `alice@faro-k4m2.fsmp`).
3. Download and keep your encrypted **`.fsmp-vault`** backup (passphrase >= 16 chars) and optional **`3-of-5` `.fsmp-share`** recovery kit somewhere safe outside the phone.

### Optional: Connect a Favorite Android Mail App (Local Loopback Only)
The built-in FSMP dashboard works immediately, and you can also connect installed Android mail apps directly to `127.0.0.1` on the same device:
- **Thunderbird for Android / K-9 Mail:** export the 1-click `.k9s` profile from the **Bridge** tab (or configure manually below).
- **Gmail App (Android) / Outlook App (Android):** use **Add account → Other (IMAP)** strictly in *local direct IMAP/SMTP* mode (see the table in Section 2). **Webmail versions** (`mail.google.com`, `outlook.live.com`) run on remote cloud servers and **cannot** reach `127.0.0.1` on your device.

---

## 2. Desktop App & Mail Clients

### Ubuntu / Debian (`.deb` Package)

```bash
curl -fLO https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/fsmp-mail_0.9.1_amd64.deb
curl -fLO https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
sudo apt install ./fsmp-mail_0.9.1_amd64.deb
fsmp-mail
```

*(With `wget`: `wget https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/fsmp-mail_0.9.1_amd64.deb https://github.com/ilsuocero/fsmp/releases/download/v0.9.1/SHA256SUMS.txt`.)*

*(For Windows / macOS builds, download the CI-built bundles from [GitHub Actions / Releases](https://github.com/ilsuocero/fsmp/releases/tag/v0.9.1) or build locally from [`desktop-tauri/`](../desktop-tauri/).)*

### Connect Installed Mail Apps (`127.0.0.1` Loopback)

You can use the built-in FSMP Mail UI **or** connect your favorite installed mail app using these exact loopback settings:

| Setting | Value |
| :--- | :--- |
| **Email / Username** | Your exact `.fsmp` address (e.g. `alice@faro-k4m2.fsmp`) |
| **Password** | Per-account CSPRNG password from the **Bridge** tab |
| **Incoming (`IMAP4rev1`)** | `127.0.0.1`, port `1143`, Security `None` (local loopback only), `Normal password` / `PLAIN` |
| **Outgoing (`ESMTP`)** | `127.0.0.1`, port `1025`, Security `None` (local loopback only), `Normal password` / `PLAIN` |

- **Supported installed desktop/mobile apps:**
  - **Mozilla Thunderbird (Desktop)** & **Thunderbird for Android / K-9 Mail** (recommended — native `.k9s` import supported and displays `X-FSMP-Sender-Class` headers).
  - **Gmail App** (Android / mobile — *Add account → Other (IMAP)*) & **Outlook App** (Desktop / mobile — choose manual direct IMAP/SMTP and disable any vendor *"Cloud Sync"* option so credentials stay strictly on `127.0.0.1`).
  - **Apple Mail** & any standard RFC 3501 / RFC 5321 mail client.
- **Not compatible by design:** Browser-based **webmail** (`Gmail Web`, `Outlook Web`, `Yahoo Web`, etc.) because those websites run on external servers that cannot reach `127.0.0.1` on your machine.

---

## 3. Public Community Relay or Home-Lab LAN Server

> **Help Grow the Open `.fsmp` Network:** If you have a VPS, cloud VM, or public server, we warmly encourage you to run a public FSMP CDS-Relay node! Under the `1-Relay-1-CDS` rule, **every new public server adds a brand-new free `<name>-<tag4>.fsmp` domain** for citizens worldwide and strengthens automatic `K = 5` encrypted mirroring across the network — while holding **zero plaintext emails and zero user private keys**.

### Option A — Public Internet VPS (`Node.js >= 22.5.0` + PM2 + HTTPS)

> **Prerequisites:** Ubuntu/Debian VPS, `git`, `openssl`, a real public FQDN with DNS `A`/`AAAA` pointing to the server, and `sudo` access if setting up a new reverse proxy.
> - **Already running Apache 2.4 or a custom reverse proxy (Caddy/Traefik/existing Nginx)?** **Do NOT run `setup-nginx-ssl.sh`** (it refuses to run when Apache or another process occupies ports `80`/`443`). Use `deploy/fsmp-relay.apache2.conf` and follow Section 5 of [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md).

**1. Install Node.js 22 LTS + PM2** *(skip if `node -v` is already `>= v22.5.0` and `pm2 -v` works)*:
```bash
ARCH="x64"   # use "arm64" on ARM64 VPS / Raspberry Pi
NODE_VER="v22.24.0"
mkdir -p ~/.local
curl -fsSL "https://nodejs.org/dist/${NODE_VER}/node-${NODE_VER}-linux-${ARCH}.tar.xz" -o /tmp/node.tar.xz
curl -fsSL "https://nodejs.org/dist/${NODE_VER}/SHASUMS256.txt" -o /tmp/SHASUMS256.txt
grep "node-${NODE_VER}-linux-${ARCH}.tar.xz" /tmp/SHASUMS256.txt | sed "s|node-${NODE_VER}-linux-${ARCH}.tar.xz|/tmp/node.tar.xz|" | sha256sum -c -
tar -xJf /tmp/node.tar.xz -C ~/.local && mv ~/.local/node-${NODE_VER}-linux-${ARCH} ~/.local/node-v22
rm -f /tmp/node.tar.xz /tmp/SHASUMS256.txt
grep -q 'node-v22/bin' ~/.bashrc || echo 'export PATH="$HOME/.local/node-v22/bin:$PATH"' >> ~/.bashrc
export PATH="$HOME/.local/node-v22/bin:$PATH"
npm install -g pm2
```

**2. Clone and install `server-node`:**
```bash
git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src
cp -a ~/fsmp-src/server-node ~/fsmp-relay
cd ~/fsmp-relay
npm ci --omit=dev && npm test
```

**3. Configure `deploy/ecosystem.config.cjs` & start with PM2:**
Edit `deploy/ecosystem.config.cjs` with **your exact `FSMP_SELF_URL`**, `FSMP_REGION` (`eu|na|sa|ap|af|oc`), and a fresh `openssl rand -hex 32` value for `FSMP_IP_HMAC_SECRET` (`ecosystem.config.cjs` auto-detects the active Node 22 binary via `process.execPath`), then run:
```bash
pm2 start deploy/ecosystem.config.cjs --update-env
pm2 save
pm2 startup    # run the printed sudo command once per server
```

**4. Enable HTTPS reverse proxy (choose your web server):**
- **Clean VPS using Nginx (replace `<your-fqdn>` with your real hostname):**
  ```bash
  sudo bash deploy/setup-nginx-ssl.sh <your-fqdn>
  ```
- **Apache 2.4 (`>= 2.4.41`) or existing reverse proxy:** do **not** run `setup-nginx-ssl.sh`; copy `deploy/fsmp-relay.apache2.conf` and follow the reverse-proxy checklist in [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md).

**5. Read the single-use `setup_token`:**
```bash
pm2 logs fsmp-relay --lines 40   # or: cat ~/fsmp-relay/data/setup_token
```

Open **`https://<your-fqdn>/setup`**, check the **Server Environment Pre-Flight** panel, paste `setup_token`, click **NO — Public Community CDS-Relay**, choose a creative fantasy domain name (`4–24` chars, `[a-z]` start, e.g. `faro`, `alba`, `etere`, `postalibera`), download your offline `.cds-backup.json` backup, and confirm `GET /setup` now returns `HTTP 404`.

### Option B — Home-Lab / Intranet LAN Relay (Docker Compose)

For a private Raspberry Pi or LAN server (`fsmp.lan`) with **no public Internet exposure**, follow Section 4 of [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md) (leave `FSMP_PEERS` empty so it operates cleanly as a local CDS + blind frame router/parker for all devices on your LAN).

### Upgrading an Existing Relay (PM2 or Docker Compose)
```bash
cd ~/fsmp-relay
bash deploy/upgrade-relay.sh --check   # exit 0=up to date, 10=update available
bash deploy/upgrade-relay.sh           # auto-detects PM2 vs Docker Compose; preserves data/ & config
```

---

## 4. Organizational / Company Server (`mode = "org"`)

Organizations, public bodies, professional firms, and associations get a **cryptographically verified `<fqdn>.fsmp` domain** (e.g. `company.it.fsmp`) displaying the emerald **`Verified Org (<fqdn>)`** anti-phishing badge on every message sent.

1. Deploy `server-node` in your **public DMZ** (`tcp/443` inbound via TLS reverse proxy → `127.0.0.1:7700`) using the exact VPS steps in Section 3 above. Corporate `fsmpd` bridges stay inside your **private Intranet** with **zero inbound firewall ports** opened into the LAN (outbound `tcp/443` HTTPS/WSS only — see full Mermaid topology in [docs/ENTERPRISE_GUIDE.md](ENTERPRISE_GUIDE.md)).
2. Open **`https://fsmp.company.it/setup`**, paste `setup_token`, and click **YES — Organizational CDS-Relay**.
3. Enter your official DNS domain (e.g. `company.it`). Your root key `K_domain` is generated **100% inside your browser RAM**; download `.fsmp-org` + the `5` `.fsmp-share` USB recovery files and store them offline / inside your Intranet.
4. Publish the printed `_fsmp.company.it` DNS `TXT` record (`v=fsmp1; domain=company.it; mode=org; pk=...; sig=...`) at your DNS registrar (`/.well-known/fsmp-domain.json` is optional).
5. Click **Verify DNS TXT Ownership & Lock Setup** (`anchorTier: "dns-verified"`, `/setup` permanently returns `404`), then open **`/org`** to issue collaborator invites (`.fsmp-invite`) and role mailboxes (`.fsmpid`).

For a real-world end-to-end DNS `TXT` walkthrough, see [docs/LIVE_DNS_TEST_GUIDE.md](LIVE_DNS_TEST_GUIDE.md) and [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md).
