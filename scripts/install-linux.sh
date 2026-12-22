#!/usr/bin/env bash
set -euo pipefail

# Universal self-compiling installer for ANY Linux distribution
# (Ubuntu, Debian, Fedora, Arch, openSUSE, Void, NixOS, Alpine, etc.).
# Installs into $HOME/.local by default (zero root privileges required).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${HOME}/.local"
BUILD_MAIL=0
BUILD_ADMIN=0
BUILD_SERVER=0
USE_DOCKER=0

while (( $# > 0 )); do
  case "$1" in
    --mail)   BUILD_MAIL=1 ;;
    --admin)  BUILD_ADMIN=1 ;;
    --server) BUILD_SERVER=1 ;;
    --all)    BUILD_MAIL=1; BUILD_ADMIN=1 ;;
    --docker) USE_DOCKER=1 ;;
    --prefix)
      shift
      PREFIX="${1:?--prefix requires a directory path}"
      ;;
    -h|--help)
      cat <<'EOF'
Usage: bash scripts/install-linux.sh [OPTIONS]

Options:
  --all           Build and install both FSMP Mail and FSMP Domain Admin (default)
  --mail          Build and install only FSMP Mail (fsmp-bridge)
  --admin         Build and install only FSMP Domain Admin (fsmp-admin)
  --server        Build and install the 4 VPS daemons (directory, witness, dropbox, ohttp)
  --prefix DIR    Install prefix (default: $HOME/.local)
  --docker        Compile inside rust:1-bookworm container instead of host cargo
  -h, --help      Show this help
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
  shift
done

if (( BUILD_MAIL == 0 && BUILD_ADMIN == 0 && BUILD_SERVER == 0 )); then
  BUILD_MAIL=1
  BUILD_ADMIN=1
fi

PKGS=()
BINS=()
if (( BUILD_MAIL == 1 )); then PKGS+=(-p fsmp-bridge); BINS+=(fsmp-bridge); fi
if (( BUILD_ADMIN == 1 )); then PKGS+=(-p fsmp-admin); BINS+=(fsmp-admin); fi
if (( BUILD_SERVER == 1 )); then
  PKGS+=(-p fsmp-directory -p fsmp-witness -p fsmp-dropbox -p fsmp-ohttp)
  BINS+=(fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp)
fi

if (( USE_DOCKER == 0 )) && command -v cargo >/dev/null 2>&1; then
  echo "=== Compiling with host cargo (${BINS[*]}) ==="
  (cd "${ROOT_DIR}/v1" && cargo build --release "${PKGS[@]}")
  BIN_SRC="${ROOT_DIR}/v1/target/release"
elif command -v docker >/dev/null 2>&1; then
  ARCH="$(uname -m)"
  case "${ARCH}" in
    x86_64|aarch64)
      MUSL_TARGET="${ARCH}-unknown-linux-musl"
      CC_VAR="CC_${ARCH}_unknown_linux_musl"
      ;;
    *)
      echo "ERROR: Unsupported architecture for static musl Docker build: ${ARCH}" >&2
      exit 1
      ;;
  esac
  echo "=== Compiling static musl binaries inside Docker rust:1-bookworm (${MUSL_TARGET}: ${BINS[*]}) ==="
  CARGO_CACHE="${HOME}/.cache/fsmp-cargo"
  mkdir -p "${CARGO_CACHE}"
  docker run --rm \
    -v "${ROOT_DIR}:/work" \
    -v "${CARGO_CACHE}:/cargo" \
    -e CARGO_HOME=/cargo \
    -e HOST_UID="$(id -u)" \
    -e HOST_GID="$(id -g)" \
    -e MUSL_TARGET="${MUSL_TARGET}" \
    -e CC_VAR="${CC_VAR}" \
    rust:1-bookworm \
    bash -euo pipefail -c "
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq --no-install-recommends musl-tools >/dev/null
      rustup target add \"\${MUSL_TARGET}\"
      export \"\${CC_VAR}=musl-gcc\"
      cd /work/v1
      cargo build --release --target \"\${MUSL_TARGET}\" ${PKGS[*]}
      chown -R \"\${HOST_UID}:\${HOST_GID}\" \"/work/v1/target/\${MUSL_TARGET}/release\"
    "
  BIN_SRC="${ROOT_DIR}/v1/target/${MUSL_TARGET}/release"
else
  echo "ERROR: Neither 'cargo' nor 'docker' found." >&2
  echo "Install Rust via https://rustup.rs and re-run this script:" >&2
  echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
  exit 1
fi

mkdir -p \
  "${PREFIX}/bin" \
  "${PREFIX}/share/applications" \
  "${PREFIX}/share/icons/hicolor/256x256/apps"

ICON_SRC="${ROOT_DIR}/desktop-tauri/src-tauri/icons/icon.png"

if (( BUILD_MAIL == 1 )); then
  install -m 0755 "${BIN_SRC}/fsmp-bridge" "${PREFIX}/bin/fsmp-bridge"
  if [[ -f "${ICON_SRC}" ]]; then
    install -m 0644 "${ICON_SRC}" "${PREFIX}/share/icons/hicolor/256x256/apps/fsmp-mail.png"
  fi
  cat > "${PREFIX}/share/applications/fsmp-mail.desktop" <<EOF
[Desktop Entry]
Name=FSMP Mail
Comment=Post-Quantum Sovereign Multi-Mailbox Client & Local Bridge
Exec=${PREFIX}/bin/fsmp-bridge app --data-dir ${HOME}/.local/share/org.fsmp.mail --open-browser
Icon=fsmp-mail
Terminal=false
Type=Application
Categories=Network;Email;
EOF
  echo "Installed FSMP Mail -> ${PREFIX}/bin/fsmp-bridge"
fi

if (( BUILD_ADMIN == 1 )); then
  install -m 0755 "${BIN_SRC}/fsmp-admin" "${PREFIX}/bin/fsmp-admin"
  if [[ -f "${ICON_SRC}" ]]; then
    install -m 0644 "${ICON_SRC}" "${PREFIX}/share/icons/hicolor/256x256/apps/fsmp-admin.png"
  fi
  cat > "${PREFIX}/share/applications/fsmp-admin.desktop" <<EOF
[Desktop Entry]
Name=FSMP Domain Admin
Comment=Isolated Domain Admin & Zero-PII Public Node Ops Console
Exec=${PREFIX}/bin/fsmp-admin ui --open-browser
Icon=fsmp-admin
Terminal=false
Type=Application
Categories=System;Security;Network;
EOF
  echo "Installed FSMP Domain Admin -> ${PREFIX}/bin/fsmp-admin"
fi

if (( BUILD_SERVER == 1 )); then
  for sb in fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp; do
    install -m 0755 "${BIN_SRC}/${sb}" "${PREFIX}/bin/${sb}"
  done
  echo "Installed FSMP Server daemons -> ${PREFIX}/bin/{fsmp-directory,fsmp-witness,fsmp-dropbox,fsmp-ohttp}"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${PREFIX}/share/applications" >/dev/null 2>&1 || true
fi

echo ""
echo "Done! Ensure ${PREFIX}/bin is on your PATH."
if (( BUILD_MAIL == 1 )); then
  echo "  Launch FSMP Mail:         fsmp-bridge app --data-dir ~/.local/share/org.fsmp.mail --open-browser"
fi
if (( BUILD_ADMIN == 1 )); then
  echo "  Launch FSMP Domain Admin: fsmp-admin ui --open-browser"
fi
if (( BUILD_SERVER == 1 )); then
  echo "  Follow docs/INSTALL.md to configure systemd, .env files, DNS records, and Nginx/Apache TLS."
fi
