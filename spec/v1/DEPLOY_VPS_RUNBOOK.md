# FSMP `0.10.0` — VPS Clean Reset & Deployment Runbook (`fsmpmail.me` + `narrasite.com`)

> **Status:** Ready to execute when approved. Do **NOT** run against remote hosts until you confirm SSH access and DNS control.

## Step A — Uninstall Legacy `v0.9.x` Servers (Clean Slate)

Run on **each** legacy host (`fsmp.costadelgrillo.com` and `fsmp.narrasite.com` / `robertomantega.com`):

```bash
# If deployed via PM2:
pm2 delete fsmp-relay || true
pm2 save || true

# If deployed via Docker Compose:
cd /path/to/old-fsmp-relay && docker compose down -v || true

# Remove old Nginx site & data (after confirming no backup is needed):
sudo rm -f /etc/nginx/sites-enabled/fsmp-relay* /etc/nginx/sites-available/fsmp-relay*
sudo nginx -t && sudo systemctl reload nginx
# Optional full wipe:
# sudo rm -rf /path/to/old-fsmp-relay /path/to/fsmp-src
```

---

## Step B — Offline Key Generation & Feldman VSS (`fsmp-admin`)

Generate keys **offline** (on a trusted workstation, never inside a browser or DMZ JS portal):

```bash
# 1. Public Open Provider: fsmpmail.me (Model A)
export FSMP_VAULT_PASS='<strong-passphrase-for-fsmpmail>'
fsmp-admin init-domain \
  --vault ./vaults/fsmpmail.me.fsmp-vault \
  --fqdn fsmpmail.me \
  --dir-url https://dir.fsmpmail.me \
  --policy open_provider \
  --compliance model_a \
  --witness <W1_PK_HEX> \
  --witness <W2_PK_HEX> \
  --quorum 2

# Split K_domain into 3-of-5 separately encrypted guardian files:
fsmp-admin split-vss \
  --vault ./vaults/fsmpmail.me.fsmp-vault \
  --out-dir ./vss/fsmpmail.me \
  --threshold 3 \
  --guardian-pass '<g1>' --guardian-pass '<g2>' --guardian-pass '<g3>' \
  --guardian-pass '<g4>' --guardian-pass '<g5>'

# 2. Enterprise Org Domain: narrasite.com (org_only, Model B archive_required or model_a)
export FSMP_VAULT_PASS='<strong-passphrase-for-narrasite>'
fsmp-admin init-domain \
  --vault ./vaults/narrasite.com.fsmp-vault \
  --fqdn narrasite.com \
  --dir-url https://dir.narrasite.com \
  --policy org_only \
  --compliance model_a \
  --witness <W1_PK_HEX> \
  --witness <W2_PK_HEX> \
  --quorum 2
```

> Distribute `guardian-1..5.fsmp-share` to independent guardians on separate media. Never store them together with the vault.

---

## Step C — DNS + DNSSEC Records

1. Enable **DNSSEC** at your DNS registrar/provider for both `fsmpmail.me` and `narrasite.com`.
2. Add `A` / `AAAA` records pointing to the VPS IP(s):
   - `dir.fsmpmail.me`, `dbx.fsmpmail.me`, `ohttp.fsmpmail.me`, `w1.fsmpmail.me`
   - `dir.narrasite.com`, `dbx.narrasite.com`, `w2.narrasite.com` *(ideally on a separate host/operator for Witness independence!)*
3. Publish the exact TXT strings printed by `fsmp-admin init-domain`:
   - `_fsmp.fsmpmail.me` → `v=fsmp1; k=<PK>; dir=https://dir.fsmpmail.me; policy=open_provider; compliance=model_a; w=<W1>,<W2>; q=2`
   - `_fsmp.narrasite.com` → `v=fsmp1; k=<PK>; dir=https://dir.narrasite.com; policy=org_only; compliance=model_a; w=<W1>,<W2>; q=2`
4. Verify DNSSEC `AD=1` via two independent DoH resolvers before onboarding users:
   ```bash
   curl -sH 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=_fsmp.fsmpmail.me&type=TXT'
   curl -sH 'accept: application/dns-json' 'https://dns.google/resolve?name=_fsmp.fsmpmail.me&type=TXT'
   ```

---

## Step D — Start Services (`v1/docker/compose.yml`) & TLS Proxy

```bash
export FSMP_DOMAIN=fsmpmail.me
export FSMP_POLICY=open_provider
export FSMP_IP_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose -f v1/docker/compose.yml up -d --build

# Health check all 5 services:
for p in 8101 8102 8103 8104 8105; do
  curl -fsS "http://127.0.0.1:${p}/v1/health" && echo ""
done
```

Install `v1/docker/nginx-zero-log.conf` (after issuing Certbot TLS certs for each subdomain) to keep `access_log off` and terminate HTTPS cleanly.

---

## Step E — Local Thunderbird Bridge Setup

```bash
# Example: zero-DNS self-certifying profile
export FSMP_VAULT_PASS='<user-vault-pass>'
fsmp-bridge init-self-cert \
  --profile ~/.fsmp/profile.vault \
  --local mario \
  --hint rossi \
  --dropbox-url https://dbx.fsmpmail.me \
  --ohttp-url https://ohttp.fsmpmail.me \
  --local-password '<thunderbird-local-pw>'

# Run local fail-closed SMTP (550 on non-.fsmp.alt) & stable-UID IMAP4rev1:
fsmp-bridge serve \
  --profile ~/.fsmp/profile.vault \
  --db ~/.fsmp/mailbox.sqlite \
  --smtp-addr 127.0.0.1:1025 \
  --imap-addr 127.0.0.1:1143
```

Configure Thunderbird:
- **IMAP:** `127.0.0.1`, port `1143`, Security `None` (loopback only), Auth `Normal password`.
- **SMTP:** `127.0.0.1`, port `1025`, Security `None` (loopback only), Auth `Normal password` (`AUTH PLAIN`).
