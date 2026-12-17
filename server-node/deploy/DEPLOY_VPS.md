# Deploying FSMP Public Seed & Blind ZK-Relay on a VPS (`fsmp.narrasite.com`)

This guide deploys the **Node.js 22+ (`>= 22.5.0`)** `FSMP` Seed + PoW/Key-Transparency Name Ledger + SQLite WAL Blind Zero-Knowledge Relay on an Ubuntu/Debian VPS without exposing plaintext or storing HTTP access logs.

## 1. Prerequisites
- **Node.js >= 22.5.0** (required for built-in `node:sqlite` WAL database support).
  - If your system `/usr/bin/node` runs an older version for unrelated apps, install Node 22 LTS strictly in user-space (e.g., `~/.local/node-v22`) and pass `FSMP_NODE_BIN=~/.local/node-v22/bin/node` to `pm2` when starting `fsmp-relay`.
- DNS `A` record pointing `fsmp.narrasite.com` to your VPS public IPv4 address.

## 2. Start `server-node` as an Unprivileged User (`127.0.0.1:7700`)

```bash
cd server-node
npm install --omit=dev
sudo mkdir -p /var/lib/fsmp-relay && sudo chown "$USER:$USER" /var/lib/fsmp-relay

# Start via PM2 (or systemd / Docker):
npx pm2 start deploy/ecosystem.config.cjs --only fsmp-relay
npx pm2 save
```

### Automatic `state.json` → `relay.sqlite` Upgrade Migration
When upgrading an existing relay from `v0.6.x` (`state.json`) to `v0.7.0`, `RelayStorage` automatically:
1. Imports all `orgs`, `claims`, `passes`, `frames`, and `blobs` inside an atomic SQLite WAL transaction.
2. Computes Unicode confusable `skeleton_key` indices and deterministically backfills the RFC 6962 `kt_log` Key Transparency tree.
3. Renames `state.json` to `state.json.migrated` once committed. Always take a timestamped backup of `data/` before upgrading!

## 3. Configure Nginx + Let's Encrypt HTTPS/WSS (One-Time `sudo`)

Run once from your VPS terminal:

```bash
sudo bash server-node/deploy/setup-nginx-ssl.sh fsmp.narrasite.com
```

Verify health, SQLite WAL engine, and Key Transparency head:

```bash
curl -s https://fsmp.narrasite.com/health
curl -s https://fsmp.narrasite.com/api/v1/kt/sth
```
