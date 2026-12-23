# FSMP `v0.11.1` Installation Guide

A complete, stranger-proof guide to installing FSMP clients, setting up Thunderbird/K-9/Apple Mail, and deploying a **Public Community Node (`open_provider`)** or an **Organization Server (`org_only`)** on a Linux VPS from scratch.

> **Experimental Alpha (`v0.11.1`):** FSMP has not yet undergone an independent cryptographic audit. Do not use it for high-risk, legal, medical, or life-safety communications.

---

# Part 1 — Client Installation (Users & Administrators)

## 1.1 Desktop Linux

### Option A — Debian / Ubuntu (`.deb` from GitHub Releases)
```bash
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/fsmp-mail_0.11.1_amd64.deb
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/fsmp-admin_0.11.1_amd64.deb
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
sudo apt install -y \
  ./fsmp-mail_0.11.1_amd64.deb \
  ./fsmp-admin_0.11.1_amd64.deb
```
- Launch **FSMP Mail** from your application menu (or run `fsmp-mail`).
- Launch **FSMP Domain Admin** (only needed by domain/server operators) from your menu or `fsmp-admin ui --open-browser`.

### Option B — Any Linux Distribution (Self-Compiling, No Root Required)
Works on Ubuntu, Debian, Fedora, Arch, openSUSE, Void, Alpine, etc. Requires either `cargo` (Rust) or `docker`:
```bash
git clone https://github.com/ilsuocero/fsmp.git && cd fsmp
bash scripts/install-linux.sh --all      # installs fsmp-bridge + fsmp-admin into ~/.local/bin
# Or individually:
bash scripts/install-linux.sh --mail
bash scripts/install-linux.sh --admin
```

## 1.2 Android APK
Download **`FSMP-Mail-v0.11.1.apk`** directly on your phone from [GitHub Releases (`v0.11.1`)](https://github.com/ilsuocero/fsmp/releases/latest), or install via USB:
```bash
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/FSMP-Mail-v0.11.1.apk
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/FSMP-Mail-v0.11.1.apk.sha256
sha256sum -c FSMP-Mail-v0.11.1.apk.sha256
adb install -r ./FSMP-Mail-v0.11.1.apk
```
*(The APK is also verified against `SHA256SUMS.txt` on the release page.)*

## 1.3 Connecting Thunderbird, Apple Mail, K-9 Mail, or Evolution
You can use the built-in **FSMP Mail** UI **or** connect any standard IMAP/SMTP mail app to the local loopback bridge (while **FSMP Mail** is running on the same device):

| Setting | Value |
| :--- | :--- |
| **Username / Email** | Your full `.fsmp.alt` address (e.g., `john.doe@acme.com.fsmp.alt`) |
| **Password** | Generated per-account password from **FSMP Mail → Settings → Thunderbird / K-9 Mail Loopback Bridge** |
| **IMAP (Incoming)** | `127.0.0.1`, port **`1143`**, Connection security **`None`**, Auth **`Normal password` (`PLAIN`)** |
| **SMTP (Outgoing)** | `127.0.0.1`, port **`1025`**, Connection security **`None`**, Auth **`Normal password` (`PLAIN` or `LOGIN`)** |

> Multiple FSMP accounts share ports `1143`/`1025` simultaneously and are strictly isolated by their full `.fsmp.alt` username. Non-`.fsmp.alt` recipients sent to port `1025` are rejected fail-closed with SMTP `550`.

---

# Part 2 — Deploying a Server Node from Scratch (`open_provider` or `org_only`)

The deployment steps are identical for both policies; only the **Policy** choice in Step 2 differs:

| Policy | Who Uses It | Operator Capabilities |
| :--- | :--- | :--- |
| **`open_provider`** | Public community mail node (`example.org`) | **Zero-PII Ops only** (service health, RAM/disk/DB, logs, GC, live PoW/rate-limit tuning). Invites, revocations, attestations & user lists return **`403 Forbidden`**. Anyone can self-register in `FSMP Mail`. |
| **`org_only`** | Company / institution / family (`acme.com`) | Everything in Ops **plus** single-use QR invites, member listing, revocation, and auto-renewing `<= 72h` membership attestations (protected by `FSMP_ADMIN_TOKEN` + RFC 6238 TOTP 2FA). |

## Step 1 — Prerequisites
- A Linux VPS (Ubuntu 22.04/24.04 or Debian 12 recommended) with a public IPv4 (and optionally IPv6) address and `sudo` access.
- A domain you control (referred to below as `example.org`).
- Ports `80` and `443` reachable for Certbot TLS + HTTPS traffic. *(The 4 FSMP daemons bind strictly to `127.0.0.1:8101–8104` and are never exposed directly.)*
- Either **Nginx** or **Apache 2.4** installed (plus `certbot`).

## Step 2 — Generate Offline Vault, Witness Key, DNS & `.env` Files
Run **FSMP Domain Admin** on your **local workstation** (the offline root key `K_domain` is generated locally, never on the VPS):
```bash
fsmp-admin ui --open-browser
```
1. Open **1. New Domain Setup Wizard (Offline)**.
2. Enter your **New domain FQDN** (e.g., `example.org`).
3. Select **Node Policy**: `open_provider` (blind public node) or `org_only` (invite-only organization).
4. **Choose a new strong password** for **Offline vault passphrase** (you invent this yourself, min 8 chars — e.g., from your password manager). The wizard uses it to encrypt the new `<fqdn>.fsmp-vault` file it is about to create, and you will paste the exact same passphrase into `directory.env` in Step 5 so `fsmp-directory` can unlock the vault on startup.
5. Leave **Existing Witness PKs** empty to auto-generate a fresh Witness keypair (`W1`).
6. Click **Generate Offline Vault + DNS Records**.
7. **Scan the displayed TOTP 2FA QR code** immediately into Aegis, FreeOTP, Ente Auth, KeePassXC, or Google Authenticator.
8. Save the output note — the wizard writes these files locally under `~/.local/share/org.fsmp.admin/admin-domains/<fqdn>/`:
   - `<fqdn>.fsmp-vault` (encrypted `K_domain` vault)
   - `directory.env`, `witness.env` (already includes `FSMP_WITNESS_SEED_HEX`!), `dropbox.env`, `ohttp.env` (all mode `0600`)

> **Keep a backup** of `<fqdn>.fsmp-vault` and your vault passphrase offline. Never commit `.env` or `.fsmp-vault` files to git!

## Step 3 — Configure DNS Records
In your DNS registrar (Cloudflare, IONOS, Register.it, Namecheap, Route53, etc.), create:

1. **Four `A` records** pointing to your VPS public IP:
   - `dir.example.org` → `<VPS_IP>`
   - `w.example.org` → `<VPS_IP>`
   - `dbx.example.org` → `<VPS_IP>`
   - `ohttp.example.org` → `<VPS_IP>`
   *(Add matching `AAAA` records if your VPS has IPv6.)*

2. **One `TXT` record** at `_fsmp.example.org`:
   - Paste the exact `txt_value` printed by the wizard.
   - If your registrar limits individual TXT strings to **255 bytes** (common on IONOS / BIND), paste the printed **`Split <= 255-byte version`** (`"part1" "part2"`).
   - **DNSSEC note:** Enabling DNSSEC on `example.org` upgrades senders' verification badge to **DNSSEC `AD=1`**. If your registrar charges extra or lacks DNSSEC, FSMP still works cleanly using multi-DoH TOFU pinning.

Verify DNS propagation before running Certbot:
```bash
dig +short A dir.example.org w.example.org dbx.example.org ohttp.example.org
dig +short TXT _fsmp.example.org
```

## Step 4 — Install the 4 Server Binaries & Directories on the VPS
SSH into your VPS and create the isolated directory structure:
```bash
mkdir -p ~/fsmp-v1/{bin,data/directory,data/dropbox,data/witness,env,vaults}
chmod 700 ~/fsmp-v1/data ~/fsmp-v1/env ~/fsmp-v1/vaults
```

Install the 4 daemons using **one** of these methods:

- **Method A — Prebuilt Static Linux x86_64 Binaries (Fastest, no compiler needed on VPS):**
  ```bash
  curl -fsSL https://github.com/ilsuocero/fsmp/releases/download/v0.11.1/fsmp-server-v0.11.1-linux-x86_64.tar.gz \
    | tar -xz -C ~/fsmp-v1/bin
  chmod 0755 ~/fsmp-v1/bin/{fsmp-directory,fsmp-witness,fsmp-dropbox,fsmp-ohttp}
  ```
- **Method B — Self-compile on the VPS (no root needed; Docker builds static `musl` binaries):**
  ```bash
  git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src
  cd ~/fsmp-src
  bash scripts/install-linux.sh --server --prefix ~/fsmp-v1
  ```
- **Method C — Docker Compose:** see [Section 2.9](#optional-docker-compose-deployment) below.

## Step 5 — Upload Vault & `.env` Files
From your **local workstation**, edit the 4 generated `.env` files inside `~/.local/share/org.fsmp.admin/admin-domains/example.org/`:
- Replace `/home/USER` with the actual VPS user home path (e.g., `/home/ubuntu`).
- In `directory.env`, replace `<your-vault-passphrase>` with the passphrase you chose in Step 2.
- *(Confirm `witness.env` contains `FSMP_WITNESS_SEED_HEX=...` — the wizard inserts it automatically.)*

Upload them to the VPS and lock permissions:
```bash
scp ~/.local/share/org.fsmp.admin/admin-domains/example.org/example.org.fsmp-vault \
  USER@VPS_HOST:~/fsmp-v1/vaults/
scp ~/.local/share/org.fsmp.admin/admin-domains/example.org/*.env \
  USER@VPS_HOST:~/fsmp-v1/env/
ssh USER@VPS_HOST 'chmod 600 ~/fsmp-v1/vaults/*.fsmp-vault ~/fsmp-v1/env/*.env'
```

## Step 6 — Create & Start the 4 `systemd` Services
On the **VPS**, replace `USER` with your Linux username (`whoami`) and create the 4 unit files:
```bash
VPS_USER="$(whoami)"
for SVC in directory witness dropbox ohttp; do
  sudo tee "/etc/systemd/system/fsmp-${SVC}.service" >/dev/null <<EOF
[Unit]
Description=FSMP 0.11.1 ${SVC} service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${VPS_USER}
Group=${VPS_USER}
WorkingDirectory=/home/${VPS_USER}/fsmp-v1
EnvironmentFile=/home/${VPS_USER}/fsmp-v1/env/${SVC}.env
ExecStart=/home/${VPS_USER}/fsmp-v1/bin/fsmp-${SVC}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
done

sudo systemctl daemon-reload
sudo systemctl enable --now fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp
sleep 2   # fsmp-directory decrypts its 64 MiB Argon2id vault (~1s) before binding 8101
sudo systemctl status fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp --no-pager
```

## Step 7 — Enable Zero-Log HTTPS Reverse Proxy
Choose **either** Nginx or Apache 2.4 (do not enable both on ports `80`/`443`).

### Option A — Nginx
```bash
curl -fsSL https://raw.githubusercontent.com/ilsuocero/fsmp/main/v1/docker/nginx-zero-log.conf \
  | sudo tee /etc/nginx/sites-available/fsmp-example.org.conf >/dev/null
sudo sed -i 's/example\.org/YOUR_DOMAIN/g' /etc/nginx/sites-available/fsmp-example.org.conf
sudo ln -sf /etc/nginx/sites-available/fsmp-example.org.conf /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx \
  -d dir.YOUR_DOMAIN -d w.YOUR_DOMAIN -d dbx.YOUR_DOMAIN -d ohttp.YOUR_DOMAIN
```

### Option B — Apache 2.4
```bash
sudo a2enmod proxy proxy_http headers ssl rewrite
curl -fsSL https://raw.githubusercontent.com/ilsuocero/fsmp/main/v1/docker/apache-zero-log.conf \
  | sudo tee /etc/apache2/sites-available/fsmp-example.org.conf >/dev/null
sudo sed -i 's/example\.org/YOUR_DOMAIN/g' /etc/apache2/sites-available/fsmp-example.org.conf
sudo a2ensite fsmp-example.org.conf
sudo apache2ctl configtest && sudo systemctl reload apache2
sudo certbot --apache \
  -d dir.YOUR_DOMAIN -d w.YOUR_DOMAIN -d dbx.YOUR_DOMAIN -d ohttp.YOUR_DOMAIN
```

> **Note:** Both templates disable HTTP access logs (`access_log off` / `CustomLog /dev/null`), allow up to `8 MiB` request bodies on `dbx` and `ohttp`, set a `90s` proxy timeout, and overwrite `X-Real-IP` with the direct socket peer address so `fsmp-ohttp` can rate-limit via HMAC without ever writing client IPs to disk.

## Step 8 — Verify All 4 Services Live
From any machine:
```bash
for h in dir w dbx ohttp; do
  echo "=== $h.YOUR_DOMAIN ==="
  curl -fsS "https://${h}.YOUR_DOMAIN/v1/health" && echo
done
curl -fsS "https://dir.YOUR_DOMAIN/v1/kt/sth" && echo
```
Confirm:
- `dir`: `"ok":true`, `"policy":"open_provider"` or `"org_only"`, `"totp_required":true`, `"version":"0.11.1"`.
- `dbx`: `"ok":true`, `"pow":{"m_cost_kib":4096,"t_cost":1,"difficulty_bits":6}`.
- `w` and `ohttp`: `"ok":true`, `"version":"0.11.1"`.

> **Tip:** After restarting `fsmp-directory`, always wait `sleep 2` before running `curl` — Argon2id vault decryption takes ~1 second before port `127.0.0.1:8101` opens.

## Step 9 — Connect in `FSMP Domain Admin`
1. Open **FSMP Domain Admin** → **Setup & Connect** tab (or the initial setup view).
2. Under **2. Connect Domain**, enter your **Domain FQDN**, **Admin Token** (`FSMP_ADMIN_TOKEN` from `directory.env`), and a fresh **6-digit TOTP code** from your authenticator app (required whenever `totp_required` is `true`).
3. Click **Connect Domain** — the app switches automatically to **Managed Domains**.
4. Enter a fresh 6-digit TOTP code and click **Refresh Telemetry & Logs** to confirm all 4 services show **`ONLINE`** with RAM, SQLite DB size, disk free %, and zero-PII logs.
   - On **`open_provider`**: you can monitor telemetry, run **Dropbox GC + Vacuum**, and tune PoW / rate limits live. User listings/invites remain blocked (`403`).
   - On **`org_only`**: scroll to **Users, Revocation & QR Invites** and click **Generate One-Time Invite + QR** for your first member (e.g., `john.doe@acme.com.fsmp.alt`).

## Step 10 — Create Your First Mailbox in `FSMP Mail`
- **`open_provider`:** Open **FSMP Mail → Accounts & Setup → Public Account**, enter your chosen handle + domain (`example.org`) + OHTTP relay (`https://ohttp.example.org`), and create the mailbox.
- **`org_only`:** Open **FSMP Mail → Accounts & Setup → Organization Invite**, scan or paste the one-time invite URI from **FSMP Domain Admin**.
- Export a backup immediately (password-protected file **or** 5 passwordless Shamir files where any 3 recover your account).

---

## Optional: Docker Compose Deployment
If you prefer Docker over `systemd`, place `<fqdn>.fsmp-vault` in `v1/docker/vaults/`, export the environment variables listed in [v1/docker/compose.yml](../v1/docker/compose.yml) (e.g., in `v1/docker/.env` with `chmod 600`), and run:
```bash
docker compose -f v1/docker/compose.yml up -d --build
```
Then put Nginx or Apache 2.4 in front using Step 7 above.

---

## Updating Binaries Later (Zero Data Loss)
Use **`scripts/upgrade-server.sh`** on your Linux `x86_64` VPS — it fetches the latest release from GitHub Releases, verifies `SHA256SUMS.txt` fail-closed, backs up previous binaries to `~/fsmp-v1/bin/.prev/`, swaps atomically (zero `ETXTBSY`), restarts `systemd`, and leaves `data/`, `env/`, and `vaults/` untouched:
```bash
# Check running daemon versions vs. latest GitHub Release (read-only)
curl -fsSL https://raw.githubusercontent.com/ilsuocero/fsmp/main/scripts/upgrade-server.sh | bash -s -- --check

# Upgrade to the latest release (or pass --version v0.11.1)
curl -fsSL https://raw.githubusercontent.com/ilsuocero/fsmp/main/scripts/upgrade-server.sh | bash
```
For custom/air-gapped builds uploaded from your workstation, copy to a temporary name and atomically `mv`:
```bash
scp ~/.fsmp-deploy/bin/fsmp-directory USER@VPS_HOST:~/fsmp-v1/bin/fsmp-directory.new
ssh -t USER@VPS_HOST 'mv -f ~/fsmp-v1/bin/fsmp-directory.new ~/fsmp-v1/bin/fsmp-directory && sudo systemctl restart fsmp-directory && sleep 2 && curl -fsS https://dir.YOUR_DOMAIN/v1/health && echo'
```
*(Never use `pkill` to restart — `systemd` treats `SIGTERM` as a clean exit with `Restart=on-failure`.)*
