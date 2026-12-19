#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${DOMAIN}" ]]; then
  echo "ERROR: missing required public FQDN argument." >&2
  echo "Usage: sudo bash $0 <your-public-fqdn>  (e.g. fsmp.yourdomain.com)" >&2
  exit 1
fi

DOMAIN_LC="${DOMAIN,,}"
if [[ "${DOMAIN_LC}" == "relay1.example.org" \
   || "${DOMAIN_LC}" == "localhost" \
   || "${DOMAIN_LC}" == *.example \
   || "${DOMAIN_LC}" == *.example.org \
   || "${DOMAIN_LC}" == *.example.com \
   || "${DOMAIN_LC}" == *.example.net \
   || "${DOMAIN_LC}" == *.local \
   || "${DOMAIN_LC}" != *.* ]]; then
  echo "ERROR: '${DOMAIN}' is a placeholder or non-public hostname." >&2
  echo "Pass your real public FQDN whose DNS A/AAAA record points to this VPS." >&2
  echo "Usage: sudo bash $0 <your-public-fqdn>  (e.g. fsmp.yourdomain.com)" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run this script once with sudo: sudo bash $0 ${DOMAIN}" >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet apache2 2>/dev/null || systemctl is-active --quiet httpd 2>/dev/null; then
    echo "ERROR: Apache (apache2/httpd) is currently active on this host." >&2
    echo "Aborting so Nginx does not conflict with Apache on ports 80/443." >&2
    echo "Use the Apache template in ${SCRIPT_DIR}/fsmp-relay.apache2.conf and see ${SCRIPT_DIR}/DEPLOY_VPS.md." >&2
    exit 1
  fi
fi

if command -v ss >/dev/null 2>&1; then
  NON_NGINX_LISTEN="$(ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' | grep -v 'nginx' || true)"
  if [[ -n "${NON_NGINX_LISTEN}" ]]; then
    echo "ERROR: Ports 80/443 are already in use by a non-Nginx process:" >&2
    echo "${NON_NGINX_LISTEN}" >&2
    echo "Aborting safely. Configure your existing reverse proxy manually using ${SCRIPT_DIR}/DEPLOY_VPS.md." >&2
    exit 1
  fi
fi

apt-get update -y
apt-get install -y nginx certbot python3-certbot-nginx

cp "${SCRIPT_DIR}/fsmp-relay.nginx.conf" "/etc/nginx/sites-available/${DOMAIN}.conf"
sed -i "s/fsmp.acme.example/${DOMAIN}/g" "/etc/nginx/sites-available/${DOMAIN}.conf"

ln -sf "/etc/nginx/sites-available/${DOMAIN}.conf" "/etc/nginx/sites-enabled/${DOMAIN}.conf"
nginx -t
systemctl reload nginx

certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos --register-unsafely-without-email || {
  echo "Certbot could not auto-issue yet (verify DNS A/AAAA record for ${DOMAIN} points to this VPS)." >&2
  exit 1
}

echo "FSMP Nginx + TLS active for https://${DOMAIN} and wss://${DOMAIN}/ws"
