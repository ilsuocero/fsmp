#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
CARGO_CACHE="${FSMP_DESKTOP_CARGO_CACHE:-${HOME}/.cache/fsmp-cargo-desktop}"
DEB_STAGE="${ROOT_DIR}/desktop-tauri/.deb-stage"

trap 'rm -rf "${DEB_STAGE}" "${ROOT_DIR}/Cargo.lock" "${ROOT_DIR}/desktop-tauri/src-tauri/Cargo.lock" 2>/dev/null || true' EXIT

mkdir -p "${DIST_DIR}" "${CARGO_CACHE}/cargo-home" "${CARGO_CACHE}/target"

if [[ "${SKIP_TAURI_BUILD:-0}" == "1" && -x "${DIST_DIR}/fsmp-mail-desktop" ]]; then
  echo "=== 1. Skipping Tauri compile (SKIP_TAURI_BUILD=1, reusing dist/fsmp-mail-desktop) ==="
else
  echo "=== 1. Compiling FSMP Mail Desktop (Tauri v2) inside rust:1-bookworm ==="
  HOST_UID="$(id -u)"
  HOST_GID="$(id -g)"
  docker run --rm \
    -v "${ROOT_DIR}:/work" \
    -v "${CARGO_CACHE}:/cargo-cache" \
    -e HOST_UID="${HOST_UID}" \
    -e HOST_GID="${HOST_GID}" \
    rust:1-bookworm \
    bash -euo pipefail -c '
      trap '\''rm -f /work/Cargo.lock /work/desktop-tauri/src-tauri/Cargo.lock; chown -R "${HOST_UID}:${HOST_GID}" /work/dist 2>/dev/null || true'\'' EXIT
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq --no-install-recommends \
        libwebkit2gtk-4.1-dev \
        libgtk-3-dev \
        libayatana-appindicator3-dev \
        librsvg2-dev \
        patchelf \
        pkg-config \
        >/dev/null

      export CARGO_HOME=/cargo-cache/cargo-home
      export CARGO_TARGET_DIR=/cargo-cache/target

      cd /work/desktop-tauri/src-tauri
      cargo build --release
      strip /cargo-cache/target/release/fsmp-mail-desktop -o /work/dist/fsmp-mail-desktop
      chmod 0755 /work/dist/fsmp-mail-desktop
    '
fi

echo "=== 2. Building Debian Installer Package (.deb) ==="
rm -rf "${DEB_STAGE}"
mkdir -p \
  "${DEB_STAGE}/DEBIAN" \
  "${DEB_STAGE}/usr/bin" \
  "${DEB_STAGE}/usr/lib/fsmp-mail" \
  "${DEB_STAGE}/usr/share/applications" \
  "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps"

cp "${DIST_DIR}/fsmp-mail-desktop" "${DEB_STAGE}/usr/bin/fsmp-mail"
chmod 0755 "${DEB_STAGE}/usr/bin/fsmp-mail"

# Bundle static x86_64-unknown-linux-musl fsmp-bridge 0.10.0 binary
BRIDGE_BIN="${HOME}/.fsmp-deploy/bin/fsmp-bridge"
if [[ ! -x "${BRIDGE_BIN}" ]]; then
  BRIDGE_BIN="${ROOT_DIR}/v1/target/x86_64-unknown-linux-musl/release/fsmp-bridge"
fi
cp "${BRIDGE_BIN}" "${DEB_STAGE}/usr/lib/fsmp-mail/fsmp-bridge"
chmod 0755 "${DEB_STAGE}/usr/lib/fsmp-mail/fsmp-bridge"
cp "${ROOT_DIR}/desktop-tauri/src-tauri/icons/icon.png" "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps/fsmp-mail.png"

cat > "${DEB_STAGE}/usr/share/applications/fsmp-mail.desktop" <<'EOF'
[Desktop Entry]
Name=FSMP Mail
Comment=Post-Quantum Zero-Knowledge Sovereign Multi-Mailbox Client
Exec=/usr/bin/fsmp-mail
Icon=fsmp-mail
Terminal=false
Type=Application
Categories=Network;Email;
StartupWMClass=fsmp-mail-desktop
EOF

cat > "${DEB_STAGE}/DEBIAN/control" <<'EOF'
Package: fsmp-mail
Version: 0.10.0
Section: mail
Priority: optional
Architecture: amd64
Maintainer: FSMP Open Standard <maintainers@fsmp.example>
Depends: libwebkit2gtk-4.1-0, libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1
Description: FSMP Mail - Free Sovereign Mail Protocol Desktop Client & Bridge
 Zero-knowledge Post-Quantum (X-Wing ML-KEM-768 + X25519) multi-mailbox
 mail client with 1-click encrypted cloud backup, QR device pairing, and
 concurrent loopback IMAP/SMTP bridge (127.0.0.1:1143 / :1025).
EOF

dpkg-deb --build --root-owner-group "${DEB_STAGE}" "${DIST_DIR}/fsmp-mail_0.10.0_amd64.deb"
cp -f "${DIST_DIR}/fsmp-mail_0.10.0_amd64.deb" "${DIST_DIR}/fsmp-mail-latest_amd64.deb"
rm -rf "${DEB_STAGE}"
rm -f "${ROOT_DIR}/desktop-tauri/src-tauri/Cargo.lock"
ls -lh "${DIST_DIR}/fsmp-mail-desktop" "${DIST_DIR}/fsmp-mail_0.10.0_amd64.deb" "${DIST_DIR}/fsmp-mail-latest_amd64.deb"
