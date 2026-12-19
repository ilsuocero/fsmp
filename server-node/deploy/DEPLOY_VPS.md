# Deploying an FSMP CDS-Relay Server (VPS & Private LAN `v0.9.2`)

Turnkey guide to install `server-node` (**Node.js `>= 22.5.0`** with built-in `node:sqlite` WAL storage) either on a **public VPS** (behind Nginx or Apache `2.4.41+` with TLS) or on a **private Intranet / LAN server** (via Docker Compose).

A fresh server starts locked behind the **First-Install Setup Wizard** (`/setup` or `npm run setup`, protected by `<dataDir>/setup_token` mode `0600`) asking whether the node is:
- **NO — Public Community CDS-Relay (`mode = "open"`):** hosts 1 sovereign `<base>-<tag4>.fsmp` domain (e.g. `postalibera-<tag4>.fsmp`) and blind transport/mirroring.
- **YES — Organizational CDS-Relay (`mode = "org"`):** hosts CDS **exclusively** for its own DNS-verified `<fqdn>.fsmp` domain (e.g. `company.it.fsmp`, signed `_fsmp.<fqdn>` DNS `TXT` record), while still participating as a blind transport relay.

Once completed, `/setup` permanently returns **HTTP `404`**.

> **Enterprise DMZ & Intranet Positioning:** Place public `server-node` instances in your **DMZ** (`tcp/443` inbound to TLS reverse proxy → `127.0.0.1:7700`). Keep corporate `fsmpd` bridges and `.fsmp-org` vaults strictly inside the **private Intranet** with **zero inbound ports** opened to the LAN. See [docs/ENTERPRISE_GUIDE.md](../../docs/ENTERPRISE_GUIDE.md) for the full Mermaid topology and firewall matrix.

---

## 1. Prerequisites & Node.js 22 LTS + PM2 Installation

Verify whether Node.js `>= 22.5.0` with `node:sqlite` is already installed:
```bash
node -v && node -e "import('node:sqlite').then(() => console.log('node:sqlite OK'))"
```

If missing or older, install Node.js 22 LTS in user-space (`~/.local/node-v22`):
```bash
# Replace x64 with arm64 on Raspberry Pi / ARM64 servers:
ARCH="x64"   # or: ARCH="arm64"
NODE_VER="v22.24.0"
mkdir -p ~/.local
curl -fsSL "https://nodejs.org/dist/${NODE_VER}/node-${NODE_VER}-linux-${ARCH}.tar.xz" -o /tmp/node.tar.xz
curl -fsSL "https://nodejs.org/dist/${NODE_VER}/SHASUMS256.txt" -o /tmp/SHASUMS256.txt
grep "node-${NODE_VER}-linux-${ARCH}.tar.xz" /tmp/SHASUMS256.txt | sed "s|node-${NODE_VER}-linux-${ARCH}.tar.xz|/tmp/node.tar.xz|" | sha256sum -c -
tar -xJf /tmp/node.tar.xz -C ~/.local
mv ~/.local/node-${NODE_VER}-linux-${ARCH} ~/.local/node-v22
rm -f /tmp/node.tar.xz /tmp/SHASUMS256.txt
export PATH="$HOME/.local/node-v22/bin:$PATH"
echo 'export PATH="$HOME/.local/node-v22/bin:$PATH"' >> ~/.bashrc
```

For VPS deployments using PM2:
```bash
npm install -g pm2
```

---

## 2. Clone Repository & Install `server-node`

```bash
rm -rf ~/fsmp-src
git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src
cp -a ~/fsmp-src/server-node ~/fsmp-relay
cd ~/fsmp-relay
npm ci --omit=dev
npm test
```

---

## 3. Option A — Public Internet VPS via PM2 (`127.0.0.1:7700`)

1. Generate a per-server HMAC secret for IP rate-limit privacy:
   ```bash
   openssl rand -hex 32
   ```
2. Edit `~/fsmp-relay/deploy/ecosystem.config.cjs` and set **every** server-specific value accurately:
   - `interpreter`: full path to Node 22 if installed in user-space (e.g. `'/home/<user>/.local/node-v22/bin/node'`).
   - `FSMP_SELF_URL`: **exact canonical HTTPS URL of THIS server** (e.g. `'https://relay1.example.org'` — double-check you never copy another server's hostname!).
   - `FSMP_PEERS`: comma-separated HTTPS URLs of peer relays (optional — public HTTPS nodes with `FSMP_ENABLE_BOOTSTRAP=1` automatically join the 8-slot bootstrap pool and discover peers via gossip).
   - `FSMP_REGION`: macro-region/continent (`eu`, `na`, `sa`, `ap`, `af`, or `oc`) used by the **Small-World ("3 nearest by RTT + 1 per continent")** selector.
   - `FSMP_ENABLE_BOOTSTRAP`: `'1'` on public VPS nodes, **`'0'`** on isolated LAN-only nodes.
   - `FSMP_IP_HMAC_SECRET`: the 64-hex string generated above.
   - `FSMP_ALLOW_PRIVATE_PEERS`: **`'0'`** (mandatory SSRF guard in production).
   - `FSMP_TRUST_PROXY`: **`'1'`** (when behind Nginx/Apache overwriting `X-Real-IP` / `X-Forwarded-For`).
   - `FSMP_REQUIRE_SETUP`: **`'1'`**.
3. Start, persist across reboots, and read your single-use `setup_token`:
   ```bash
   cd ~/fsmp-relay
   pm2 start deploy/ecosystem.config.cjs --update-env
   pm2 save
   pm2 startup    # run the printed sudo command once per server!
   pm2 logs fsmp-relay --lines 40
   ```
   *(Copy the 64-hex `Setup Token` printed in the startup banner, or read `cat ~/fsmp-relay/data/setup_token`.)*

---

## 4. Option B — Private Intranet / LAN Server via Docker Compose (e.g. Raspberry Pi)

Use this option when a server sits exclusively on your home/office LAN (`fsmp.lan` / `.local`) with **no public Internet exposure**. It acts as a local CDS (`<base>-<tag4>.fsmp`) and blind transport relay/cut-through router for all FSMP devices inside your LAN.

> **Important LAN Rule:** Leave `FSMP_PEERS` **empty** on a LAN-only server behind NAT. Otherwise public relays cannot reach your private domain and will place it into `probation` / `frozen`. Devices connecting to a LAN-only relay must have private/local routing enabled for that LAN endpoint.

Create `~/fsmp-relay/compose.yml` (adjust `user:` to match `id -u` and `id -g` on your host):
```yaml
services:
  fsmp-relay:
    build:
      context: .
    container_name: fsmp-relay
    user: "1000:1000"   # run `id -u` and `id -g` to match host ownership
    restart: unless-stopped
    environment:
      PORT: "7700"
      HOST: "0.0.0.0"
      FSMP_POW_BITS: "14"
      FSMP_STAMP_BITS: "12"
      FSMP_TRUST_PROXY: "1"
      FSMP_SELF_URL: "http://fsmp.lan"
      FSMP_PEERS: ""
      FSMP_ENABLE_BOOTSTRAP: "0"
      FSMP_ALLOW_PRIVATE_PEERS: "1"
      FSMP_REQUIRE_SETUP: "1"
      FSMP_DATA_DIR: "/data"
    ports:
      - "127.0.0.1:7700:7700"
    volumes:
      - ./data:/data
```

Start and read the single-use `setup_token`:
```bash
mkdir -p ~/fsmp-relay/data
cd ~/fsmp-relay
docker compose up -d --build
docker logs fsmp-relay --tail 40
```

---

## 5. Reverse Proxy Templates (Nginx, Apache 2.4 & LAN HTTP)

### Mandatory Reverse-Proxy Invariants (`MUST` Checklist)
1. **Loopback Backend + Strict Public TLS:** Bind `server-node` to `127.0.0.1:7700` and terminate HTTPS/WSS on `443` with a certificate matching `FSMP_SELF_URL`.
2. **Preserve `:443` Certbot Blocks:** Never overwrite an active Certbot config without re-running `certbot`.
3. **Overwrite Forwarded IP Headers:** Overwrite `X-Real-IP` and `X-Forwarded-For` with `$remote_addr` / `%{REMOTE_ADDR}` whenever `FSMP_TRUST_PROXY=1`.
4. **Upgrade `/ws` & Allow `>= 90s` Long-Polls:** Set `proxy_read_timeout 3600s` (Nginx) or `ProxyTimeout 90` (Apache) for Zero-Disk Live Cut-Through.
5. **Zero Access Logging:** Use `access_log off;` (Nginx) or `CustomLog /dev/null combined` (Apache).
6. **Cap Request Bodies (`1–2 MiB`):** Disable `mod_pagespeed`/HTML rewriters; cap upload bodies cleanly for `256 KiB` chunks.

### Ready-to-Use Templates in `deploy/`
- **Public Nginx + Certbot:** `sudo bash deploy/setup-nginx-ssl.sh relay1.example.org` (uses `deploy/fsmp-relay.nginx.conf`).
- **Public Apache `2.4.41+`:** copy `deploy/fsmp-relay.apache2.conf` to `/etc/apache2/sites-available/relay1.example.org.conf`, enable modules (`proxy proxy_http proxy_wstunnel headers rewrite ssl`), `a2ensite`, reload, then run `certbot --apache -d relay1.example.org`.
- **LAN-only Nginx HTTP (`/etc/nginx/sites-available/fsmp`):**
  ```nginx
  map $http_upgrade $fsmp_connection_upgrade {
      default upgrade;
      ''      close;
  }

  server {
      listen 80;
      listen [::]:80;
      server_name fsmp.lan;
      access_log off;
      client_max_body_size 1M;

      location / {
          proxy_pass http://127.0.0.1:7700;
          proxy_http_version 1.1;
          proxy_set_header Host $host;
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header X-Forwarded-For $remote_addr;
          proxy_set_header Upgrade $http_upgrade;
          proxy_set_header Connection $fsmp_connection_upgrade;
          proxy_read_timeout 3600s;
      }
  }
  ```

---

## 6. First-Install Setup Wizard (`/setup` or `npm run setup`)

Open **`https://relay1.example.org/setup`** (or `http://fsmp.lan/setup` on LAN):
1. Check the **Server Environment Pre-Flight** panel: confirm `Configured FSMP_SELF_URL` matches `Browser Origin` (if not, the wizard displays an amber warning with the exact `pm2 restart ... && pm2 save` command).
2. Paste the single-use `Setup Token` from your logs.
3. Answer **Question 1 — Is this server dedicated to an organization?**
   - **NO (Public Community CDS-Relay):** choose a fantasy base name (`4–24` chars, `[a-z]` start, e.g. `postalibera` or `tester1` on LAN), click **Create Public CDS Domain & Lock Setup**, and **download the emergency `.cds-backup.json` file off the server**.
   - **YES (Organizational CDS-Relay):** enter your official DNS FQDN (e.g. `company.it`), generate `K_domain` **100% in browser RAM**, download `.fsmp-org` + 5 `.fsmp-share` USB files, publish the printed `_fsmp.<fqdn>` DNS `TXT` record, and click **Verify DNS TXT Ownership & Lock Setup**.

*(CLI alternative: `npm --prefix ~/fsmp-relay run setup -- --data-dir ~/fsmp-relay/data`.)*

---

## 7. Post-Install Verification Checklist

```bash
RELAY="https://relay1.example.org"   # or http://fsmp.lan on LAN

# 1. Health & setup lock state (must show setupCompleted: true, setupRequired: false)
curl -fsS "${RELAY}/health"

# 2. Confirm /setup is permanently disabled (must print 404)
curl -s -o /dev/null -w "GET /setup -> HTTP %{http_code}\n" "${RELAY}/setup"

# 3. Active open domains catalog (or check /api/v1/cds/domain/<fqdn> for org nodes)
curl -fsS "${RELAY}/api/v1/cds/domains?mode=open&status=active"

# 4. Federation peer list & conflict log
curl -fsS "${RELAY}/api/v1/peers"
curl -fsS "${RELAY}/api/v1/cds/conflicts"
```

For PM2 servers, run `pm2 save` once more after any env update and double-check `pm2 list` shows `fsmp-relay` as `online`.

---

## 8. Checking & Upgrading Your Relay (PM2 & Docker Compose)

Every installation includes `deploy/upgrade-relay.sh`, which auto-detects **PM2** vs. **Docker Compose** and never overwrites `data/`, `deploy/ecosystem.config.cjs`, or `compose.yml`:

```bash
cd ~/fsmp-relay

# Check if a newer release/commit is available (exit 0 = up to date, 10 = update available)
bash deploy/upgrade-relay.sh --check

# Apply upgrade, re-run tests (PM2) or rebuild image (Docker), restart, and verify /health
bash deploy/upgrade-relay.sh
```

Useful flags: `--mode pm2|docker|manual`, `--force`, `--ref <tag-or-branch>`, `--src <dir>`.
