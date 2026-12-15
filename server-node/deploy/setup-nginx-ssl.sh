#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-fsmp.robertomantega.com}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run this script once with sudo: sudo bash $0 ${DOMAIN}"
  exit 1
fi

apt-get update -y
apt-get install -y nginx certbot python3-certbot-nginx

cp "${SCRIPT_DIR}/fsmp.robertomantega.com.nginx.conf" "/etc/nginx/sites-available/${DOMAIN}.conf"
sed -i "s/fsmp.robertomantega.com/${DOMAIN}/g" "/etc/nginx/sites-available/${DOMAIN}.conf"

ln -sf "/etc/nginx/sites-available/${DOMAIN}.conf" "/etc/nginx/sites-enabled/${DOMAIN}.conf"
nginx -t
systemctl reload nginx

certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos --register-unsafely-without-email || {
  echo "Certbot could not auto-issue yet (verify DNS A/AAAA record for ${DOMAIN} points to this VPS)."
  exit 1
}

echo "FSMP Nginx + TLS active for https://${DOMAIN} and wss://${DOMAIN}/ws"
