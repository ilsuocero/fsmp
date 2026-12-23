#!/usr/bin/env bash
set -euo pipefail

# FSMP v1 Rust server daemon upgrader (zero data loss).
# Downloads the 4 static musl binaries (directory, witness, dropbox, ohttp)
# from GitHub Releases, verifies SHA-256 against SHA256SUMS.txt, backs up
# previous binaries to ${PREFIX}/bin/.prev/, performs atomic swaps, and
# restarts systemd units without touching data/, env/, or vaults/.

REPO="ilsuocero/fsmp"
PREFIX="${HOME}/fsmp-v1"
TARGET_TAG=""
CHECK_ONLY=0
NO_RESTART=0
BINS=(fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp)

usage() {
  cat <<'EOF'
Usage: bash scripts/upgrade-server.sh [OPTIONS]

Options:
  --check           Show running daemon versions vs. latest GitHub Release (read-only)
  --version TAG     Upgrade to a specific release tag (e.g. v0.11.1; default: latest)
  --prefix DIR      FSMP server directory (default: $HOME/fsmp-v1)
  --no-restart      Replace binaries only; do not restart systemd services
  -h, --help        Show this help
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --check)      CHECK_ONLY=1 ;;
    --no-restart) NO_RESTART=1 ;;
    --version)
      shift
      TARGET_TAG="${1:?--version requires a release tag (e.g. v0.11.1)}"
      ;;
    --prefix)
      shift
      PREFIX="${1:?--prefix requires a directory path}"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

resolve_latest_tag() {
  local api_json tag
  api_json="$(curl -fsSL -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/${REPO}/releases/latest")"
  tag="$(printf '%s\n' "${api_json}" \
    | grep -m1 '"tag_name"' \
    | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
  if [[ -z "${tag}" ]]; then
    echo "ERROR: Could not resolve latest release tag from GitHub." >&2
    exit 1
  fi
  printf '%s' "${tag}"
}

print_local_health() {
  local pair svc port resp
  for pair in "directory:8101" "witness:8102" "dropbox:8103" "ohttp:8104"; do
    svc="${pair%%:*}"
    port="${pair##*:}"
    if resp="$(curl -fsS --max-time 3 "http://127.0.0.1:${port}/v1/health" 2>/dev/null)"; then
      echo "  fsmp-${svc} (:${port}): ${resp}"
    else
      echo "  fsmp-${svc} (:${port}): unreachable"
    fi
  done
}

if [[ -z "${TARGET_TAG}" ]]; then
  TARGET_TAG="$(resolve_latest_tag)"
fi

if (( CHECK_ONLY == 1 )); then
  echo "Latest GitHub Release: ${TARGET_TAG}"
  echo "Running local FSMP daemons:"
  print_local_health
  exit 0
fi

ARCH="$(uname -m)"
if [[ "${ARCH}" != "x86_64" ]]; then
  echo "ERROR: Prebuilt static tarballs are only published for x86_64 (detected: ${ARCH})." >&2
  echo "Self-compile instead:" >&2
  echo "  git clone https://github.com/${REPO}.git ~/fsmp-src && cd ~/fsmp-src" >&2
  echo "  bash scripts/install-linux.sh --server --prefix ${PREFIX}" >&2
  exit 1
fi

if [[ ! -d "${PREFIX}/bin" ]]; then
  echo "ERROR: ${PREFIX}/bin does not exist. Run initial install first (see docs/INSTALL.md)." >&2
  exit 1
fi

TARBALL="fsmp-server-${TARGET_TAG}-linux-x86_64.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TARGET_TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== Upgrading FSMP server binaries in ${PREFIX}/bin to ${TARGET_TAG} ==="
echo "Downloading ${TARBALL} and SHA256SUMS.txt..."
curl -fsSL "${BASE_URL}/${TARBALL}" -o "${TMP_DIR}/${TARBALL}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
SUM_LINE="$(grep -E "[[:space:]]${TARBALL}$" "${TMP_DIR}/SHA256SUMS.txt" | head -n1 || true)"
if [[ -z "${SUM_LINE}" ]]; then
  echo "ERROR: Entry for ${TARBALL} missing from SHA256SUMS.txt (fail-closed abort)." >&2
  exit 1
fi
printf '%s\n' "${SUM_LINE}" > "${TMP_DIR}/check.sha256"
(cd "${TMP_DIR}" && sha256sum -c check.sha256)

echo "Extracting tarball..."
tar -xzf "${TMP_DIR}/${TARBALL}" -C "${TMP_DIR}"
for b in "${BINS[@]}"; do
  if [[ ! -f "${TMP_DIR}/${b}" ]]; then
    echo "ERROR: Archive missing expected binary '${b}' (fail-closed abort)." >&2
    exit 1
  fi
done

echo "Backing up previous binaries -> ${PREFIX}/bin/.prev/ and swapping atomically..."
mkdir -p "${PREFIX}/bin/.prev"
for b in "${BINS[@]}"; do
  if [[ -f "${PREFIX}/bin/${b}" ]]; then
    cp -f "${PREFIX}/bin/${b}" "${PREFIX}/bin/.prev/${b}"
  fi
  install -m 0755 "${TMP_DIR}/${b}" "${PREFIX}/bin/${b}.new"
  mv -f "${PREFIX}/bin/${b}.new" "${PREFIX}/bin/${b}"
done

if (( NO_RESTART == 1 )); then
  echo "Binaries updated (--no-restart set). Restart systemd services when ready."
  exit 0
fi

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files fsmp-directory.service >/dev/null 2>&1; then
  echo "Restarting systemd services..."
  sudo systemctl restart fsmp-directory fsmp-witness fsmp-dropbox fsmp-ohttp
  sleep 2
  echo "Post-upgrade health check:"
  print_local_health
else
  echo "systemctl unit fsmp-directory.service not found; restart daemons manually."
fi

echo "Done! data/, env/, and vaults/ were left untouched."
