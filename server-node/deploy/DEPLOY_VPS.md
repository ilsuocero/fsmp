# Deploying an FSMP Public Seed & Blind ZK-Relay on a VPS (`v0.7.3`)

This guide deploys the **Node.js `>= 22.5.0`** `FSMP` Seed + PoW/Key-Transparency Name Ledger + SQLite WAL Blind Zero-Knowledge Relay on an Ubuntu/Debian VPS without exposing plaintext or storing HTTP access logs.

It applies to both **Nginx** (Option A) and **Apache `2.4.41+`** (Option B), including multi-relay bidirectional federation.

---

## 1. Prerequisites & Isolated User-Space Node.js `>= 22.5.0` Setup

- **Node.js `>= 22.5.0`** (required for built-in `node:sqlite` WAL database support).
- **Zero Impact on Existing Host Services:** If `/usr/bin/node` runs an older version for unrelated applications, install Node.js 22 LTS strictly in user-space (`~/.local/node-v22`) and verify its SHA-256 checksum against the official `SHASUMS256.txt`:

```bash
mkdir -p ~/.local /tmp/fsmp-node-install && cd /tmp/fsmp-node-install
curl -fsSLO https://nodejs.org/dist/v22.24.0/node-v22.24.0-linux-x64.tar.xz
curl -fsSLO https://nodejs.org/dist/v22.24.0/SHASUMS256.txt
grep " node-v22.24.0-linux-x64.tar.xz$" SHASUMS256.txt | sha256sum -c -

rm -rf ~/.local/node-v22 && mkdir -p ~/.local/node-v22
tar -xJf node-v22.24.0-linux-x64.tar.xz -C ~/.local/node-v22 --strip-components=1
cd ~ && rm -rf /tmp/fsmp-node-install

PATH="$HOME/.local/node-v22/bin:$PATH" "$HOME/.local/node-v22/bin/npm" install -g pm2
```

- **DNS:** Create a DNS `A` (and optional `AAAA`) record pointing `<your-relay-domain>` (e.g. `fsmp.example.com`) to your VPS public IP.
- **Firewall:** Only TCP ports `80` (ACME / HTTP→HTTPS redirect) and `443` (`HTTPS` / `WSS`) need to be publicly reachable. Do **not** expose port `7700` publicly.

---

## 2. Start `server-node` as an Unprivileged User (`127.0.0.1:7700`)

```bash
cd ~/fsmp-relay
PATH="$HOME/.local/node-v22/bin:$PATH" npm ci --omit=dev
PATH="$HOME/.local/node-v22/bin:$PATH" node --test
```

Configure PM2 (recommended `max_memory_restart: '350M'`, explicit user-space `interpreter: '/home/<user>/.local/node-v22/bin/node'`, `HOST: '127.0.0.1'`, `PORT: '7700'`, and `FSMP_TRUST_PROXY: '1'`), then start and persist across host reboots without `root`:

```bash
FSMP_NODE_BIN="$HOME/.local/node-v22/bin/node" PATH="$HOME/.local/node-v22/bin:$PATH" pm2 start deploy/ecosystem.config.cjs --only fsmp-relay
PATH="$HOME/.local/node-v22/bin:$PATH" pm2 save
```

Add an unprivileged `@reboot` entry via `crontab -e` so `fsmp-relay` automatically resurrects after a VPS reboot:

```cron
@reboot PATH=/home/<user>/.local/node-v22/bin:/usr/local/bin:/usr/bin:/bin /home/<user>/.local/node-v22/bin/pm2 resurrect >/dev/null 2>&1
```

### Automatic `state.json` → `relay.sqlite` Upgrade Migration
When upgrading an existing relay from `v0.6.x` (`state.json`) to `v0.7.0+`, `RelayStorage` automatically:
1. Imports all `orgs`, `claims`, `passes`, `frames`, and `blobs` inside an atomic SQLite WAL transaction.
2. Computes Unicode confusable `skeleton_key` indices and deterministically backfills the RFC 6962 `kt_log` Key Transparency tree.
3. Renames `state.json` to `state.json.migrated` once committed. Always take a timestamped backup of `data/` before upgrading!

---

## 3. Mandatory Reverse-Proxy Requirements (`MUST` Checklist)

Every production FSMP relay behind Nginx or Apache **MUST** satisfy all six invariants below. Violating any of them silently breaks federation gossip, real-time push delivery, anti-DoS defenses, or metadata privacy.

1. **MUST #1 — Loopback Backend & Strict Public TLS (`HTTPS` + `WSS`):**
   `server-node` **MUST** bind `127.0.0.1:7700` and be exposed publicly only on port `443` with a valid TLS certificate matching the exact relay hostname (`FSMP_SELF_URL`). Federated peer sync (`syncWithPeer`) and `fsmpd` bridges enforce strict TLS verification and fail closed on hostname/certificate mismatches.
2. **MUST #2 — Preserve Certbot `443 ssl` Blocks on Config Updates:**
   **Never** overwrite `/etc/nginx/sites-available/<domain>.conf` or `/etc/apache2/sites-available/<domain>.conf` with an HTTP-only (`:80`) template without immediately re-running `sudo certbot --nginx -d <domain> --redirect` (or `--apache`). Missing a `443` server block for the exact `server_name` causes HTTPS requests to silently fall back to the host's default SSL virtual host, presenting another domain's certificate and breaking client/peer TLS validation.
3. **MUST #3 — Anti-Spoofing Client IP Overwrite (`FSMP_TRUST_PROXY=1`):**
   When `FSMP_TRUST_PROXY=1` is enabled so `server-node` reads the client IP behind a loopback reverse proxy, the proxy **MUST** strip/overwrite `X-Real-IP` / `X-Forwarded-For` using the true TCP socket address (`proxy_set_header X-Real-IP $remote_addr;` and `proxy_set_header X-Forwarded-For $remote_addr;` in Nginx; `RequestHeader unset X-Real-IP` + `RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"` in Apache 2.4). Without this overwrite, attackers can forge arbitrary IP headers to bypass rate limiters and stream caps.
4. **MUST #4 — WebSocket Upgrade on `/ws` & Long-Poll Timeout (`>= 90s`):**
   `server-node`'s WebSocket endpoint listens specifically on **`/ws`** (not `/api/v1/stream`). The reverse proxy **MUST** upgrade WebSocket handshakes on `/ws` (`wss://<domain>/ws`) and configure proxy read timeouts to **at least `90s`** (`proxy_read_timeout 3600s;` in Nginx, `ProxyTimeout 90` in Apache) so both `/ws` streams and `/api/v1/relay/live-wait` zero-disk cut-through long-polls stay open cleanly.
5. **MUST #5 — Zero-Logging Privacy Invariant:**
   HTTP access logging **MUST** be disabled on the FSMP virtual host so sender/recipient IPs and request timings are never written to disk: `access_log off;` in Nginx, or `CustomLog /dev/null combined` inside the Apache `<VirtualHost>` (overriding global Ubuntu `/etc/apache2/conf-enabled/other-vhosts-access-log.conf`).
6. **MUST #6 — Disable Body Rewriters & Cap Payload Size (`1–2 MiB`):**
   Content/HTML optimizers such as Apache `mod_pagespeed` or proxy minifiers **MUST** be disabled (`ModPagespeed off`) so the `/org` portal, JSON ledger signatures, and binary blob/frame endpoints are never altered. HTTP request bodies **MUST** be capped at `1–2 MiB` (`client_max_body_size 1M;` in Nginx; `LimitRequestBody 2097152` in Apache — FSMP encrypted blob chunks are `256 KiB` and wire frames are `4096 B`).

---

## 4. Option A: Nginx + Certbot (`HTTPS` / `WSS`)

Review [fsmp.narrasite.com.nginx.conf](fsmp.narrasite.com.nginx.conf) (which enables `limit_req_zone`, `limit_conn_zone`, `access_log off`, `/ws` `Upgrade` headers, `$remote_addr` overwrite, `proxy_read_timeout 3600s`, and `client_max_body_size 1M`) and run once with `sudo`:

```bash
sudo bash server-node/deploy/setup-nginx-ssl.sh fsmp.example.com
```

If you later overwrite the Nginx site file, always follow **MUST #2** immediately afterward:

```bash
sudo certbot --nginx -d fsmp.example.com --redirect
```

---

## 5. Option B: Apache `2.4.41+` + Certbot (`HTTPS` / `WSS`)

Use [fsmp-relay.apache2.conf](fsmp-relay.apache2.conf) when deploying alongside an existing Apache + WordPress/PHP stack (no firewall port changes needed when ports `80`/`443` are already open).

1. Replace `fsmp.example.com` in [fsmp-relay.apache2.conf](fsmp-relay.apache2.conf) with your relay hostname.
2. Enable the required Apache modules (`proxy`, `proxy_http`, `proxy_wstunnel`, `headers`, `rewrite`, `ssl`) and restart Apache (`systemctl restart apache2` is required when loading newly enabled `.so` modules for the first time):
   ```bash
   sudo a2enmod proxy proxy_http proxy_wstunnel headers rewrite ssl
   ```
3. Run the virtual host install, config test, restart, and Certbot SSL issuance inside a **single `sudo bash -c '...'` command** (so `sudo`'s password prompt does not consume subsequent pasted lines):
   ```bash
   sudo bash -c 'cp ~/fsmp-relay/deploy/fsmp-relay.apache2.conf /etc/apache2/sites-available/fsmp.example.com.conf && a2ensite fsmp.example.com.conf && apache2ctl configtest && systemctl restart apache2 && certbot --apache -d fsmp.example.com --redirect'
   ```
4. Verify Certbot preserved the `/ws` `RewriteRule` (`^/ws(.*)$ ws://127.0.0.1:7700/ws$1 [P,L]`), `CustomLog /dev/null combined`, `ModPagespeed off`, `LimitRequestBody 2097152`, and `RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"` inside `/etc/apache2/sites-available/fsmp.example.com-le-ssl.conf`.

---

## 6. Multi-Relay Bidirectional Federation & Verification Checklist

To federate two or more relays (e.g. `https://fsmp.narrasite.com` and `https://fsmp.costadelgrillo.com`), set `FSMP_SELF_URL` and comma-separated `FSMP_PEERS` symmetrically in each relay's PM2 ecosystem file and reload **only** `fsmp-relay`:

```js
FSMP_SELF_URL: 'https://relay-a.example',
FSMP_PEERS: 'https://relay-b.example',
```

### Mandatory Post-Deploy Verification

Run all five checks after any relay deployment or reverse-proxy update:

```bash
# 1. Health, SQLite WAL engine, and rate/capacity settings:
curl -fsS https://fsmp.example.com/health

# 2. Organization portal (/org) and Key Transparency Signed Tree Head:
curl -fsS -o /dev/null -w "HTTP %{http_code}\n" https://fsmp.example.com/org
curl -fsS https://fsmp.example.com/api/v1/kt/sth

# 3. Federation peer list and synced ledger Merkle root parity across relays:
curl -fsS https://fsmp.example.com/api/v1/peers

# 4. Live WebSocket TLS handshake on /ws (must print WSS_OPEN):
cd ~/fsmp-relay && ~/.local/node-v22/bin/node --input-type=module -e "
  import WebSocket from 'ws';
  const ws = new WebSocket('wss://fsmp.example.com/ws');
  ws.on('open', () => { console.log('WSS_OPEN'); ws.close(); });
  ws.on('error', (e) => { console.error(e); process.exit(1); });
"
```
