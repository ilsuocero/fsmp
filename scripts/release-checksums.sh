#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${1:-${ROOT_DIR}/dist}"

if [[ ! -d "${DIST_DIR}" ]]; then
  echo "ERROR: release directory not found: ${DIST_DIR}" >&2
  exit 1
fi

cd "${DIST_DIR}"
mapfile -t ARTIFACTS < <(find . -maxdepth 1 -type f \( \
  -name '*.apk' -o -name '*.deb' -o -name '*.AppImage' -o \
  -name '*.tar.gz' -o -name '*.zip' -o -name '*.msi' -o \
  -name '*.exe' -o -name '*.dmg' \
\) | sed 's|^\./||' | sort)

if [[ "${#ARTIFACTS[@]}" -eq 0 ]]; then
  echo "ERROR: no release artifacts found in ${DIST_DIR}" >&2
  exit 1
fi

sha256sum "${ARTIFACTS[@]}" > SHA256SUMS.txt
echo "Wrote ${DIST_DIR}/SHA256SUMS.txt:"
cat SHA256SUMS.txt

if [[ -n "${FSMP_MINISIGN_SEC:-}" ]] && command -v minisign >/dev/null 2>&1; then
  minisign -Sm SHA256SUMS.txt -s "${FSMP_MINISIGN_SEC}"
  echo "Signed SHA256SUMS.txt -> SHA256SUMS.txt.minisig"
fi

if [[ -n "${FSMP_GPG_KEY_ID:-}" ]] && command -v gpg >/dev/null 2>&1; then
  gpg --batch --yes --armor --detach-sign -u "${FSMP_GPG_KEY_ID}" -o SHA256SUMS.txt.asc SHA256SUMS.txt
  echo "Signed SHA256SUMS.txt -> SHA256SUMS.txt.asc"
fi

if [[ -n "${FSMP_COSIGN_KEY:-}" ]] && command -v cosign >/dev/null 2>&1; then
  cosign sign-blob --yes --key "${FSMP_COSIGN_KEY}" --output-signature SHA256SUMS.txt.sig SHA256SUMS.txt
  echo "Signed SHA256SUMS.txt -> SHA256SUMS.txt.sig"
fi
