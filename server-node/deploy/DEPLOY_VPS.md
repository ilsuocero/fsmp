# Deploying FSMP Public Seed & Blind ZK-Relay on a VPS (`fsmp.robertomantega.com`)

This guide deploys the Node.js `FSMP` Seed + PoW Name Ledger + Blind Zero-Knowledge Relay on an Ubuntu/Debian VPS without exposing plaintext or storing access logs.

## 1. DNS Setup
Create an `A` (and optionally `AAAA`) DNS record pointing `fsmp.robertomantega.com` to your VPS public IP.

## 2. Start `server-node` as an Unprivileged User (`127.0.0.1:7700`)

```bash
cd server-node
npm install --omit=dev
sudo mkdir -p /var/lib/fsmp-relay && sudo chown "$USER:$USER" /var/lib/fsmp-relay

# Start via PM2 (or systemd / Docker):
npx pm2 start deploy/ecosystem.config.cjs
npx pm2 save
```

## 3. Configure Nginx + Let's Encrypt HTTPS/WSS (One-Time `sudo`)

Run once from your VPS terminal:

```bash
sudo bash server-node/deploy/setup-nginx-ssl.sh fsmp.robertomantega.com
```

Verify health:

```bash
curl -s https://fsmp.robertomantega.com/health
```
