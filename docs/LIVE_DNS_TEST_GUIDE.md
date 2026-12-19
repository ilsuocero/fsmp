# Live DNS Proof of Ownership Test Guide (`narrasite.com`)

This opt-in runbook walks through deploying a real **Organizational CDS-Relay (`mode = "org"`)** for **`narrasite.com`** (`narrasite.com.fsmp`), publishing a real signed `_fsmp.narrasite.com` DNS `TXT` record, verifying cryptographic ownership live, issuing `roby@narrasite.com.fsmp`, and testing anti-phishing badges against a public community mailbox.

> **Important Isolation Note:** This guide assumes a **fresh, dedicated** data directory (e.g., `/var/lib/fsmp-narrasite`) and does **not** touch any existing web containers or sites running on `narrasite.com`. `server-node` binds only to `127.0.0.1:7700` behind your TLS reverse proxy on `https://fsmp.narrasite.com` (or another dedicated subdomain).

---

## 1. Install & Start `server-node` Behind TLS (`https://fsmp.narrasite.com`)

1. Point DNS `A`/`AAAA` for `fsmp.narrasite.com` to your VPS IP (already configured if reusing an existing Certbot vhost).
2. Clone `v0.9.0`, install dependencies, and verify tests pass:
   ```bash
   export PATH="$HOME/.local/node-v22/bin:$PATH"
   rm -rf ~/fsmp-src
   git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src
   cp -a ~/fsmp-src/server-node ~/fsmp-relay
   cd ~/fsmp-relay
   npm ci --omit=dev
   npm test
   ```
3. Edit `~/fsmp-relay/deploy/ecosystem.config.cjs`:
   - `interpreter: '/home/ilsuocero/.local/node-v22/bin/node'`
   - `FSMP_SELF_URL: 'https://fsmp.narrasite.com'`
   - `FSMP_PEERS: 'https://fsmp.costadelgrillo.com'`
   - `FSMP_ALLOW_PRIVATE_PEERS: '0'`
   - `FSMP_TRUST_PROXY: '1'`
   - `FSMP_REQUIRE_SETUP: '1'`
   - `FSMP_IP_HMAC_SECRET: '<output of openssl rand -hex 32>'`
4. Start under PM2, persist across reboots, and read the single-use `setup_token`:
   ```bash
   pm2 start deploy/ecosystem.config.cjs --update-env
   pm2 save
   pm2 startup   # run the printed sudo command once if not already configured
   pm2 logs fsmp-relay --lines 40
   ```
5. Confirm Nginx terminates TLS on `443` and proxies to `http://127.0.0.1:7700` with `X-Forwarded-For` / `X-Real-IP` overwrite, `/ws` WebSocket upgrade, `proxy_read_timeout 3600s`, and `access_log off` (see [DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md)).

On first start, `server-node` prints a one-time `setup_token` (also saved `0600` at `~/fsmp-relay/data/setup_token`).

---

## 2. Complete First-Install Setup (Web `/setup` OR CLI)

### Option A — Web Wizard (`https://fsmp.narrasite.com/setup`, recommended)
1. Open `https://fsmp.narrasite.com/setup` in your browser.
2. Paste the single-use `setup_token` from the startup logs.
3. Answer Question 1: click **YES — Organizational CDS-Relay (`<fqdn>.fsmp`)**.
4. Enter `narrasite.com`, choose `model-a` (Pure Zero-Knowledge), set a 16+ char vault passphrase, and click **Generate Offline Vault & Prepare DNS TXT Record**.
   - Your `K_domain` stays **100% in browser RAM**; `narrasite.com.fsmp-org` downloads to your local machine (keep it offline / inside your Intranet!).
5. Copy the displayed `_fsmp.narrasite.com` DNS `TXT` record.

### Option B — CLI Wizard (`npm --prefix server-node run setup`)
```bash
npm --prefix server-node run setup -- \
  --data-dir /var/lib/fsmp-narrasite \
  --mode org \
  --fqdn narrasite.com \
  --out-dir ~/narrasite-fsmp-kit \
  --relay-url https://fsmp.narrasite.com
```
Move `~/narrasite-fsmp-kit/narrasite.com.org-root-material.json` off the public DMZ server to an offline/Intranet device immediately!

---

## 3. Publish `_fsmp.narrasite.com` DNS `TXT` Record

At your DNS provider for `narrasite.com`, create a `TXT` record:

| Field | Value |
| :--- | :--- |
| **Host / Name** | `_fsmp` (full name: `_fsmp.narrasite.com`) |
| **Type** | `TXT` |
| **TTL** | `300` (5 minutes for fast testing) |
| **Value** | `v=fsmp1; domain=narrasite.com; mode=org; pk=<64-hex>; sig=<128-hex>` |

*(Optional secondary reinforcement: you may also serve `https://narrasite.com/.well-known/fsmp-domain.json`, though DNS `TXT` alone is **mandatory and sufficient** under `ADR-0002`.)*

Wait for propagation and confirm locally:
```bash
dig +short TXT _fsmp.narrasite.com
```

---

## 4. Verify Live Ownership & Confirm `/setup` Is Locked (`404`)

- In `/setup`, click **Verify DNS TXT Ownership & Lock Setup**; **or** run:
```bash
curl -fsS -X POST https://fsmp.narrasite.com/api/v1/cds/domain-verify-dns \
  -H 'Content-Type: application/json' \
  -d '{"domain":"narrasite.com"}' | jq .

# Confirm dns-verified status and active domain:
curl -fsS https://fsmp.narrasite.com/api/v1/cds/domain/narrasite.com | jq '{status, anchorTier, anchorMethod}'

# Confirm /setup is permanently disabled (must return HTTP 404):
curl -s -o /dev/null -w "GET /setup -> HTTP %{http_code}\n" https://fsmp.narrasite.com/setup
```
Expected result: `"status": "active"`, `"anchorTier": "dns-verified"`, `"anchorMethod": "dns-txt"`, and `GET /setup -> HTTP 404`.

---

## 5. Issue `roby@narrasite.com.fsmp` & Verify Anti-Phishing Badges

1. Open `https://fsmp.narrasite.com/org`, unlock `narrasite.com.fsmp-org` locally in browser RAM, and issue either a collaborator `.fsmp-invite` or a role `.fsmpid` for `roby@narrasite.com.fsmp`.
2. Import into `fsmpd` / Android / Thunderbird (`127.0.0.1:1143` IMAP, `127.0.0.1:1025` SMTP).
3. Exchange a live test message with a public community mailbox (e.g., `alice@postalibera-<tag4>.fsmp`):
   - **Message from `roby@narrasite.com.fsmp`:** emerald badge **`Verified Org (narrasite.com)`** + IMAP header `X-FSMP-Sender-Class: org-dns-verified; domain=narrasite.com`.
   - **Message from `alice@postalibera-<tag4>.fsmp`:** amber badge **`Personal / Public Node`** + IMAP header `X-FSMP-Sender-Class: personal-open; domain=postalibera-<tag4>`.
