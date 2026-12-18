# Deploying an FSMP Blind Relay or Cryptographic Domain Server (VPS `v0.9.0`)

This guide deploys `server-node` (**Node.js `>= 22.5.0`** with built-in `node:sqlite` WAL storage) behind **Nginx** or **Apache `2.4.41+`** on Ubuntu/Debian.

A fresh production `server-node` starts locked behind a **First-Install Setup Wizard** (`/setup` or `npm run setup`, guarded by `<dataDir>/setup_token` mode `0600`) asking whether the node is dedicated to an organization (`mode = "org"`, `<fqdn>.fsmp` verified via DNS `TXT`) or serves as an open public community CDS-Relay (`mode = "open"`, `<base>-<tag4>.fsmp`). Once completed, `/setup` permanently returns HTTP `404`.

> **Enterprise DMZ & Intranet Positioning:** Place `server-node` in your **public DMZ** (`tcp/443` inbound to TLS reverse proxy -> `127.0.0.1:7700`). Keep corporate `fsmpd` bridges and the `.fsmp-org` admin vault strictly inside the **private Intranet** with **zero inbound ports** opened to the LAN; `fsmpd` connects outbound on `tcp/443` HTTPS/WSS using Zero-Disk Live Cut-Through when NAT blocks Direct P2P (`:7790`). See [docs/ENTERPRISE_GUIDE.md](../../docs/ENTERPRISE_GUIDE.md) for the full Mermaid topology and firewall matrix.

---

## 1. Prerequisites & Isolated User-Space Node.js `>= 22.5.0`

- Verify `node:sqlite` support (`node -e "import('node:sqlite').then(() => console.log('OK'))"`).
- Install Node.js 22 LTS into `~/.local/node-v22` verified against official `SHASUMS256.txt` if `/usr/bin/node` is older.
- Point DNS `A` / `AAAA` for your relay hostname (e.g. `relay1.example.org`) to the VPS IP and expose only ports `80` and `443` publicly (never expose `:7700`).

---

## 2. Configure `server-node` (`127.0.0.1:7700`)

```bash
cd ~/fsmp-relay/server-node
npm ci --omit=dev
npm test
```

Key environment variables for PM2 (`deploy/ecosystem.config.cjs`) or systemd:

```bash
HOST=127.0.0.1
PORT=7700
FSMP_TRUST_PROXY=1
FSMP_SELF_URL=https://relay1.example.org
FSMP_PEERS=https://relay2.example.org
FSMP_ALLOW_PRIVATE_PEERS=0
FSMP_IP_HMAC_SECRET=<64-hex-random-secret>

# Pre-configure without the interactive /setup wizard:
# Option A — Public community CDS-Relay (mode=open, 1-Relay-1-CDS):
# FSMP_CDS_BASE=postalibera
# FSMP_CDS_SEED_HEX=<64-hex-random-domain-seed>
#
# Option B — Dedicated organizational CDS-Relay (mode=org, DNS TXT verified):
# FSMP_ORG_DOMAIN=company.it
```

> **Security Note:** Never set `FSMP_ALLOW_PRIVATE_PEERS=1` in production (it disables outbound SSRF checks against RFC1918/loopback targets used only in the local Docker E2E lab). Keep `FSMP_CDS_SEED_HEX` backed up `chmod 0600`.

Start under PM2 or systemd without root and enable reboot resurrection.

---

## 3. Mandatory Reverse-Proxy Invariants (`MUST` Checklist)

1. **Loopback Backend + Strict Public TLS:** Bind `server-node` to `127.0.0.1:7700` and terminate HTTPS/WSS on `443` with a valid certificate matching `FSMP_SELF_URL`. Peers and `fsmpd` reject certificate/hostname mismatches.
2. **Preserve `:443` Certbot Blocks:** Never replace `/etc/nginx/sites-available/<host>.conf` or `/etc/apache2/sites-available/<host>.conf` without re-running `certbot --nginx` / `--apache`.
3. **Overwrite Forwarded IP Headers:** When `FSMP_TRUST_PROXY=1` is set, proxies **must** overwrite `X-Real-IP` and `X-Forwarded-For` with `$remote_addr` / `%{REMOTE_ADDR}` so attackers cannot spoof IP rate limits or `/24` HRW subnet keys.
4. **Upgrade `/ws` & Allow `>= 90s` Long-Polls:** Proxy `/ws` cleanly and set read timeouts `>= 90s` (`proxy_read_timeout 3600s` in Nginx; `ProxyTimeout 90` in Apache) so `/api/v1/relay/live/:tag` zero-disk cut-through works without timeouts.
5. **Disable HTTP Access Logging (`access_log off;` / `CustomLog /dev/null`):** Prevent client IPs and relay polling timestamps from accumulating on disk.
6. **Disable Body Rewriters & Cap Uploads (`1–2 MiB`):** Disable `mod_pagespeed`/minifiers and cap request bodies to `1–2 MiB` (`256 KiB` chunks and `4096 B` frames).

---

## 4. Multi-Relay Sync & Verification Checklist

To federate two or more public relays (`https://relay1.example.org` and `https://relay2.example.org`), configure `FSMP_SELF_URL` and `FSMP_PEERS` symmetrically and run:

```bash
# 1. Health & active local CDS domain
curl -fsS https://relay1.example.org/health

# 2. Active open domains catalog & org admin UI
curl -fsS "https://relay1.example.org/api/v1/cds/domains?mode=open&status=active"
curl -fsS -o /dev/null -w "HTTP %{http_code}\n" https://relay1.example.org/org-admin

# 3. Root domain catalog Key Transparency STH & conflict log
curl -fsS https://relay1.example.org/api/v1/cds/domain/__domains__/kt/sth
curl -fsS https://relay1.example.org/api/v1/cds/conflicts

# 4. Federation peer list
curl -fsS https://relay1.example.org/api/v1/peers
```
