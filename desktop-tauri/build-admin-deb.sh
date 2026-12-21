#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
STAGE="${ROOT_DIR}/desktop-tauri/.admin-deb-stage"
trap 'rm -rf "${STAGE}" 2>/dev/null || true' EXIT

mkdir -p \
  "${DIST_DIR}" \
  "${STAGE}/DEBIAN" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/icons/hicolor/256x256/apps"

ADMIN_BIN="${HOME}/.fsmp-deploy/bin/fsmp-admin"
if [[ ! -x "${ADMIN_BIN}" ]]; then
  ADMIN_BIN="${ROOT_DIR}/v1/target/x86_64-unknown-linux-musl/release/fsmp-admin"
fi
if [[ ! -x "${ADMIN_BIN}" ]]; then
  echo "ERROR: fsmp-admin binary not found at ${ADMIN_BIN}" >&2
  exit 1
fi

cp "${ADMIN_BIN}" "${STAGE}/usr/bin/fsmp-admin"
chmod 0755 "${STAGE}/usr/bin/fsmp-admin"
cp "${ROOT_DIR}/desktop-tauri/src-tauri/icons/icon.png" \
  "${STAGE}/usr/share/icons/hicolor/256x256/apps/fsmp-admin.png"

cat > "${STAGE}/usr/share/applications/fsmp-admin.desktop" <<'EOF'
[Desktop Entry]
Name=FSMP Domain Admin
Comment=Isolated Domain Admin & Zero-PII Public Node Ops Console
Exec=/usr/bin/fsmp-admin ui --open-browser
Icon=fsmp-admin
Terminal=false
Type=Application
Categories=System;Security;Network;
EOF

cat > "${STAGE}/DEBIAN/control" <<'EOF'
Package: fsmp-admin
Version: 0.11.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: FSMP Open Standard <maintainers@fsmp.example>
Description: FSMP Domain Admin - Organization & Zero-PII Public Node Ops Console
 Dedicated administration tool strictly separated from the FSMP Mail client.
 Supports offline K_domain vault initialization, Witness env generation,
 single-use org invites, member revocation, server-verified RFC 6238 TOTP 2FA,
 and zero-PII resource/log telemetry & live tuning for open_provider nodes.
EOF

dpkg-deb --build --root-owner-group "${STAGE}" "${DIST_DIR}/fsmp-admin_0.11.0_amd64.deb"
cp -f "${DIST_DIR}/fsmp-admin_0.11.0_amd64.deb" "${DIST_DIR}/fsmp-admin-latest_amd64.deb"
ls -lh "${DIST_DIR}/fsmp-admin_0.11.0_amd64.deb" "${DIST_DIR}/fsmp-admin-latest_amd64.deb"
