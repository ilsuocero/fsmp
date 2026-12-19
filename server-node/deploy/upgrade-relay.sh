#!/usr/bin/env bash
set -euo pipefail

# FSMP CDS-Relay Auto-Detecting Upgrade Script
# Checks for newer versions and safely upgrades PM2 or Docker Compose installs
# without ever touching data/, deploy/ecosystem.config.cjs, or compose.yml.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELAY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC_DIR="${FSMP_SRC_DIR:-${HOME}/fsmp-src}"
REPO_URL="${FSMP_REPO_URL:-https://github.com/ilsuocero/fsmp.git}"
TARGET_REF="${FSMP_UPGRADE_REF:-origin/main}"
MODE="auto"
CHECK_ONLY=0
FORCE=0

usage() {
  cat <<'EOF'
Usage: bash deploy/upgrade-relay.sh [options]

Options:
  --check                  Check if an update is available (exit 0=up to date, 10=update available)
  --mode auto|pm2|docker|manual
                           Override automatic installation-type detection (default: auto)
  --force                  Re-sync and restart even if installed commit matches target
  --ref <git-ref>          Target git ref (default: origin/main)
  --repo <url>             Git repository URL (default: https://github.com/ilsuocero/fsmp.git)
  --src <dir>              Local source checkout dir (default: ~/fsmp-src)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --force) FORCE=1; shift ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --ref) TARGET_REF="${2:-}"; shift 2 ;;
    --repo) REPO_URL="${2:-}"; shift 2 ;;
    --src) SRC_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "${MODE}" in
  auto|pm2|docker|manual) ;;
  *) echo "ERROR: invalid --mode '${MODE}' (expected auto|pm2|docker|manual)" >&2; exit 2 ;;
esac

# Prefer user-space Node 22 + PM2 if installed.
if [[ -d "${HOME}/.local/node-v22/bin" ]]; then
  export PATH="${HOME}/.local/node-v22/bin:${PATH}"
fi

read_pkg_version() {
  local pkg_file="$1"
  if [[ -f "${pkg_file}" ]]; then
    grep -m1 '"version"' "${pkg_file}" | sed -E 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || echo "unknown"
  else
    echo "unknown"
  fi
}

detect_mode() {
  if [[ "${MODE}" != "auto" ]]; then
    echo "${MODE}"
    return
  fi
  if [[ -f "${RELAY_DIR}/compose.yml" || -f "${RELAY_DIR}/docker-compose.yml" ]]; then
    echo "docker"
    return
  fi
  if command -v docker >/dev/null 2>&1 && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx 'fsmp-relay'; then
    echo "docker"
    return
  fi
  if command -v pm2 >/dev/null 2>&1 && pm2 jlist 2>/dev/null | grep -q '"name":"fsmp-relay"'; then
    echo "pm2"
    return
  fi
  echo "manual"
}

DETECTED_MODE="$(detect_mode)"

echo "=== FSMP CDS-Relay Upgrade Helper ==="
echo "Relay dir:     ${RELAY_DIR}"
echo "Source dir:    ${SRC_DIR}"
echo "Install mode:  ${DETECTED_MODE}"
echo "Target ref:    ${TARGET_REF}"

if [[ ! -d "${SRC_DIR}/.git" ]]; then
  if [[ "${CHECK_ONLY}" == "1" ]]; then
    echo "Source checkout missing at ${SRC_DIR} — cloning for version check..."
  fi
  mkdir -p "$(dirname "${SRC_DIR}")"
  git clone "${REPO_URL}" "${SRC_DIR}"
else
  git -C "${SRC_DIR}" fetch --all --tags --prune
fi

INSTALLED_VER="$(read_pkg_version "${RELAY_DIR}/package.json")"
COMMIT_MARKER="${RELAY_DIR}/.fsmp-installed-commit"
INSTALLED_SHA=""
if [[ -f "${COMMIT_MARKER}" ]]; then
  INSTALLED_SHA="$(tr -d '[:space:]' < "${COMMIT_MARKER}")"
fi

TARGET_SHA="$(git -C "${SRC_DIR}" rev-parse "${TARGET_REF}")"
TARGET_SHORT="${TARGET_SHA:0:7}"
TARGET_VER="$(git -C "${SRC_DIR}" show "${TARGET_REF}:server-node/package.json" 2>/dev/null | grep -m1 '"version"' | sed -E 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || echo "unknown")"

echo "Installed:     v${INSTALLED_VER}${INSTALLED_SHA:+ (${INSTALLED_SHA:0:7})}"
echo "Available:     v${TARGET_VER} (${TARGET_SHORT})"

UPDATE_AVAILABLE=0
if [[ -z "${INSTALLED_SHA}" ]]; then
  # Fall back to source-file checksum comparison if marker does not exist yet.
  SRC_CHECK_TMP="$(mktemp -d)"
  trap 'rm -rf "${SRC_CHECK_TMP}"' EXIT
  git -C "${SRC_DIR}" archive "${TARGET_REF}" server-node/src server-node/package.json | tar -x -C "${SRC_CHECK_TMP}"
  if ! diff -rq "${RELAY_DIR}/src" "${SRC_CHECK_TMP}/server-node/src" >/dev/null 2>&1 \
     || ! cmp -s "${RELAY_DIR}/package.json" "${SRC_CHECK_TMP}/server-node/package.json"; then
    UPDATE_AVAILABLE=1
  fi
  rm -rf "${SRC_CHECK_TMP}"
elif [[ "${INSTALLED_SHA}" != "${TARGET_SHA}" ]]; then
  UPDATE_AVAILABLE=1
fi

if [[ "${UPDATE_AVAILABLE}" == "1" ]]; then
  echo ""
  echo ">>> Update available! Pending commits:"
  if [[ -n "${INSTALLED_SHA}" ]] && git -C "${SRC_DIR}" cat-file -e "${INSTALLED_SHA}^{commit}" 2>/dev/null; then
    git -C "${SRC_DIR}" log --oneline "${INSTALLED_SHA}..${TARGET_SHA}" -- server-node/ | head -n 20 || true
  else
    git -C "${SRC_DIR}" log --oneline -n 5 "${TARGET_SHA}" -- server-node/ || true
  fi
else
  echo ">>> Relay is already up to date."
fi

if [[ "${CHECK_ONLY}" == "1" ]]; then
  if [[ "${UPDATE_AVAILABLE}" == "1" ]]; then
    exit 10
  fi
  exit 0
fi

if [[ "${UPDATE_AVAILABLE}" == "0" && "${FORCE}" == "0" ]]; then
  echo "Nothing to upgrade (pass --force to re-sync and restart)."
  exit 0
fi

echo ""
echo "=== Applying upgrade to ${RELAY_DIR} (preserving data/ and local configs) ==="
git -C "${SRC_DIR}" checkout --detach "${TARGET_SHA}" >/dev/null 2>&1 || git -C "${SRC_DIR}" checkout "${TARGET_REF}" >/dev/null

LOCK_CHANGED=0
if [[ ! -f "${RELAY_DIR}/package-lock.json" ]] || ! cmp -s "${RELAY_DIR}/package-lock.json" "${SRC_DIR}/server-node/package-lock.json"; then
  LOCK_CHANGED=1
fi

mkdir -p "${RELAY_DIR}/src" "${RELAY_DIR}/test" "${RELAY_DIR}/deploy"
cp -a "${SRC_DIR}/server-node/src/." "${RELAY_DIR}/src/"
cp -a "${SRC_DIR}/server-node/test/." "${RELAY_DIR}/test/"
cp -f "${SRC_DIR}/server-node/package.json" "${SRC_DIR}/server-node/package-lock.json" "${SRC_DIR}/server-node/Dockerfile" "${RELAY_DIR}/"
for f in upgrade-relay.sh setup-nginx-ssl.sh fsmp-relay.nginx.conf fsmp-relay.apache2.conf DEPLOY_VPS.md; do
  if [[ -f "${SRC_DIR}/server-node/deploy/${f}" ]]; then
    cp -f "${SRC_DIR}/server-node/deploy/${f}" "${RELAY_DIR}/deploy/${f}"
  fi
done
chmod +x "${RELAY_DIR}/deploy/upgrade-relay.sh" "${RELAY_DIR}/deploy/setup-nginx-ssl.sh" 2>/dev/null || true

# Note: data/, deploy/ecosystem.config.cjs, and compose.yml are NEVER overwritten.
echo "${TARGET_SHA}" > "${COMMIT_MARKER}"

case "${DETECTED_MODE}" in
  docker)
    echo "=== Rebuilding & restarting Docker Compose service (fsmp-relay) ==="
    (cd "${RELAY_DIR}" && docker compose up -d --build)
    ;;
  pm2)
    if [[ "${LOCK_CHANGED}" == "1" || ! -d "${RELAY_DIR}/node_modules" ]]; then
      echo "=== Installing updated Node dependencies ==="
      (cd "${RELAY_DIR}" && npm ci --omit=dev)
    fi
    echo "=== Running server-node test suite ==="
    (cd "${RELAY_DIR}" && npm test)
    echo "=== Restarting PM2 process (fsmp-relay) ==="
    pm2 restart fsmp-relay
    pm2 save
    ;;
  manual)
    if [[ "${LOCK_CHANGED}" == "1" || ! -d "${RELAY_DIR}/node_modules" ]]; then
      (cd "${RELAY_DIR}" && npm ci --omit=dev)
    fi
    echo "=== Files updated. Restart your server process manually to activate v${TARGET_VER} (${TARGET_SHORT}). ==="
    exit 0
    ;;
esac

HEALTH_PORT="${PORT:-7700}"
sleep 2
echo ""
echo "=== Post-upgrade health check (http://127.0.0.1:${HEALTH_PORT}/health) ==="
if command -v curl >/dev/null 2>&1; then
  curl -fsS "http://127.0.0.1:${HEALTH_PORT}/health" && echo "" || echo "WARNING: health endpoint did not respond yet; check logs."
else
  echo "curl not installed; check service status manually."
fi
echo "Upgrade complete: v${TARGET_VER} (${TARGET_SHORT}) [${DETECTED_MODE}]"
