#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${ROOT}/.." && pwd)"
MAX_LINES=500
FAIL=0

echo "=== [1/5] Checking <= ${MAX_LINES} lines per file under v1/ ==="
while IFS= read -r -d '' f; do
  lines="$(wc -l < "${f}")"
  if (( lines > MAX_LINES )); then
    echo "FAIL: ${f#${REPO_ROOT}/} has ${lines} lines (limit ${MAX_LINES})"
    FAIL=1
  fi
done < <(find "${ROOT}" -path "${ROOT}/target" -prune -o \
  -type f \( -name '*.rs' -o -name '*.sh' -o -name '*.toml' -o -name '*.yml' -o -name '*.yaml' -o -name 'Dockerfile' \) \
  -print0)

if (( FAIL != 0 )); then
  exit 1
fi
echo "OK: all files under v1/ are <= ${MAX_LINES} lines."

echo "=== [2/5] Checking zero .unwrap()/.expect() in production code ==="
UNWRAP_HITS=0
while IFS= read -r -d '' f; do
  case "${f}" in
    */tests/*|*/crates/fsmp-tests/*) continue ;;
  esac
  # Strip lines from #[cfg(test)] to EOF before scanning.
  hits="$(awk '/#\[cfg\(test\)\]/{exit} {print NR ": " $0}' "${f}" \
    | grep -E '\.(unwrap|expect)\(' || true)"
  if [[ -n "${hits}" ]]; then
    echo "FAIL: unwrap/expect in production code ${f#${REPO_ROOT}/}:"
    echo "${hits}"
    UNWRAP_HITS=1
  fi
done < <(find "${ROOT}" -path "${ROOT}/target" -prune -o -type f -name '*.rs' -print0)

if (( UNWRAP_HITS != 0 )); then
  exit 1
fi
echo "OK: zero production unwrap()/expect() calls."

if [[ "${CHECK_STATIC_ONLY:-0}" == "1" ]]; then
  echo "Static checks passed (CHECK_STATIC_ONLY=1)."
  exit 0
fi

CARGO_CACHE="${HOME}/.cache/fsmp-cargo"
mkdir -p "${CARGO_CACHE}"
RUST_CI_IMAGE="fsmp-rust-ci:1"

ensure_ci_image() {
  if ! docker image inspect "${RUST_CI_IMAGE}" >/dev/null 2>&1; then
    echo "Building ${RUST_CI_IMAGE} (rust:1-bookworm + rustfmt + clippy)..."
    docker build -t "${RUST_CI_IMAGE}" - <<'EOF'
FROM rust:1-bookworm
RUN rustup component add rustfmt clippy
EOF
  fi
}

run_cargo() {
  if command -v cargo >/dev/null 2>&1; then
    (cd "${ROOT}" && cargo "$@")
  else
    ensure_ci_image
    docker run --rm -u "$(id -u):$(id -g)" \
      -v "${REPO_ROOT}":/work \
      -v "${CARGO_CACHE}":/cargo \
      -e CARGO_HOME=/cargo \
      -w /work/v1 \
      "${RUST_CI_IMAGE}" cargo "$@"
  fi
}

echo "=== [3/5] cargo fmt --all -- --check ==="
run_cargo fmt --all -- --check

echo "=== [4/5] cargo clippy --workspace --all-targets -- -D warnings ==="
run_cargo clippy --workspace --all-targets -- -D warnings

echo "=== [5/5] cargo test --workspace ==="
run_cargo test --workspace

echo "=== ALL FSMP v1.0 CHECKS PASSED ==="
