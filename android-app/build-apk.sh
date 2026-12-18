#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${ROOT_DIR}/android-app"
SRC_MAIN="${APP_DIR}/app/src/main"
BUILD_DIR="${APP_DIR}/app/build"
DIST_DIR="${ROOT_DIR}/dist"
KEYSTORE_DIR="${APP_DIR}/keystore"
SDK_CACHE="${FSMP_ANDROID_SDK_CACHE:-${HOME}/.cache/fsmp-android-sdk}"
NDK_CACHE="${FSMP_ANDROID_NDK_CACHE:-${HOME}/.cache/fsmp-android-ndk}"
CARGO_CACHE="${FSMP_ANDROID_CARGO_CACHE:-${HOME}/.cache/fsmp-cargo-android}"
APK_OUT="${DIST_DIR}/FSMP-Mail-v0.9.0.apk"
APK_LATEST_OUT="${DIST_DIR}/FSMP-Mail-latest.apk"

trap 'rm -rf "${BUILD_DIR}" "${ROOT_DIR}/Cargo.lock" 2>/dev/null || true' EXIT

mkdir -p "${BUILD_DIR}/jni/lib/arm64-v8a" "${DIST_DIR}" "${KEYSTORE_DIR}" "${SDK_CACHE}" "${NDK_CACHE}" "${CARGO_CACHE}"

echo "=== 0. Syncing shared FSMP Mail web UI assets from bins/fsmpd/ui ==="
cp "${ROOT_DIR}/bins/fsmpd/ui/index.html" "${SRC_MAIN}/assets/www/index.html"
cp "${ROOT_DIR}/bins/fsmpd/ui/fsmp-cert.js" "${SRC_MAIN}/assets/www/fsmp-cert.js"

echo "=== 1. Resolving & Validating APK signing keystore ==="
RELEASE_MODE="${FSMP_RELEASE_MODE:-0}"
KEYSTORE_FILE="${FSMP_RELEASE_KEYSTORE:-}"
KEY_ALIAS="${FSMP_RELEASE_KEY_ALIAS:-}"
KS_PASS="${FSMP_RELEASE_KS_PASS:-}"
KEY_PASS="${FSMP_RELEASE_KEY_PASS:-}"

if [[ -n "${KEYSTORE_FILE}" ]]; then
  if [[ ! -f "${KEYSTORE_FILE}" ]]; then
    echo "ERROR: Keystore file not found: ${KEYSTORE_FILE}" >&2
    exit 1
  fi
  if [[ ! -r "${KEYSTORE_FILE}" ]]; then
    echo "ERROR: Keystore file is not readable: ${KEYSTORE_FILE}" >&2
    exit 1
  fi
  if [[ -z "${KEY_ALIAS}" || -z "${KS_PASS}" || -z "${KEY_PASS}" ]]; then
    echo "ERROR: FSMP_RELEASE_KEYSTORE requires non-empty FSMP_RELEASE_KEY_ALIAS, FSMP_RELEASE_KS_PASS, and FSMP_RELEASE_KEY_PASS." >&2
    exit 1
  fi
  mkdir -p "${BUILD_DIR}"
  cp -f "${KEYSTORE_FILE}" "${BUILD_DIR}/signing-keystore.jks"
  CONTAINER_KS="/work/android-app/app/build/signing-keystore.jks"
else
  if [[ "${RELEASE_MODE}" == "1" ]]; then
    echo "ERROR: FSMP_RELEASE_MODE=1 forbids local dev/alpha keystore generation; supply FSMP_RELEASE_KEYSTORE." >&2
    exit 1
  fi
  echo "WARNING: Using local development keystore (${KEYSTORE_DIR}/fsmp-alpha.jks); NOT for public releases."
  if [[ ! -f "${KEYSTORE_DIR}/fsmp-alpha.jks" ]]; then
    docker run --rm -v "${KEYSTORE_DIR}:/ks" eclipse-temurin:17-jdk-jammy \
      keytool -genkeypair -v \
        -keystore /ks/fsmp-alpha.jks \
        -storepass fsmpalpha2026 \
        -keypass fsmpalpha2026 \
        -alias fsmpalpha \
        -keyalg RSA -keysize 2048 -validity 3650 \
        -dname "CN=FSMP Local Dev, O=FSMP Open Standard, C=IT"
  fi
  KEY_ALIAS="fsmpalpha"
  KS_PASS="fsmpalpha2026"
  KEY_PASS="fsmpalpha2026"
  CONTAINER_KS="/work/android-app/keystore/fsmp-alpha.jks"
fi

echo "=== 2. Ensuring Android NDK r26d is cached on /home (preserving symlinks via unzip) ==="
if [[ ! -L "${NDK_CACHE}/android-ndk-r26d/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ]]; then
  echo "Downloading & extracting Android NDK r26d into ${NDK_CACHE} (on /home, not /)..."
  rm -rf "${NDK_CACHE}/android-ndk-r26d"
  curl -fsSL https://dl.google.com/android/repository/android-ndk-r26d-linux.zip -o "${NDK_CACHE}/ndk.zip"
  unzip -q "${NDK_CACHE}/ndk.zip" -d "${NDK_CACHE}"
  rm -f "${NDK_CACHE}/ndk.zip"
fi

echo "=== 3. Cross-Compiling Rust fsmpd for aarch64-linux-android ==="
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
docker run --rm \
  -v "${ROOT_DIR}:/work" \
  -v "${NDK_CACHE}:/ndk:ro" \
  -v "${CARGO_CACHE}:/cargo-cache" \
  -e HOST_UID="${HOST_UID}" \
  -e HOST_GID="${HOST_GID}" \
  rust:1-bookworm \
  bash -euo pipefail -c '
    trap '\''rm -f /work/Cargo.lock; chown -R "${HOST_UID}:${HOST_GID}" /work/android-app/app/build /work/dist 2>/dev/null || true'\'' EXIT
    export CARGO_HOME=/cargo-cache/cargo-home
    export CARGO_TARGET_DIR=/cargo-cache/target
    rustup target add aarch64-linux-android

    TOOLCHAIN="/ndk/android-ndk-r26d/toolchains/llvm/prebuilt/linux-x86_64/bin"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${TOOLCHAIN}/aarch64-linux-android24-clang"
    export CC_aarch64_linux_android="${TOOLCHAIN}/aarch64-linux-android24-clang"
    export AR_aarch64_linux_android="${TOOLCHAIN}/llvm-ar"

    cd /work
    cargo build --release --target aarch64-linux-android -p fsmpd

    mkdir -p /work/android-app/app/build/jni/lib/arm64-v8a
    "${TOOLCHAIN}/llvm-strip" \
      /cargo-cache/target/aarch64-linux-android/release/fsmpd \
      -o /work/android-app/app/build/jni/lib/arm64-v8a/libfsmpd.so
    chmod 0755 /work/android-app/app/build/jni/lib/arm64-v8a/libfsmpd.so
    ls -lh /work/android-app/app/build/jni/lib/arm64-v8a/libfsmpd.so
  '

echo "=== 4. Building & Signing FSMP-Mail-v0.9.0.apk ==="
docker run --rm \
  -v "${ROOT_DIR}:/work" \
  -v "${SDK_CACHE}:/sdk" \
  -e HOST_UID="${HOST_UID}" \
  -e HOST_GID="${HOST_GID}" \
  -e SIGN_KS="${CONTAINER_KS}" \
  -e SIGN_ALIAS="${KEY_ALIAS}" \
  -e SIGN_KS_PASS="${KS_PASS}" \
  -e SIGN_KEY_PASS="${KEY_PASS}" \
  eclipse-temurin:17-jdk-jammy \
  bash -euo pipefail -c '
    trap '\''chown -R "${HOST_UID}:${HOST_GID}" /work/android-app/app/build /work/dist 2>/dev/null || true'\'' EXIT
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq --no-install-recommends curl unzip zip >/dev/null

    if [[ ! -f /sdk/platforms/android-34/android.jar || ! -f /sdk/build-tools/34.0.0/apksigner ]]; then
      mkdir -p /sdk/cmdline-tools
      curl -fsSL https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -o /tmp/cmdtools.zip
      rm -rf /sdk/cmdline-tools/latest /sdk/cmdline-tools/cmdline-tools
      unzip -q /tmp/cmdtools.zip -d /sdk/cmdline-tools
      mv /sdk/cmdline-tools/cmdline-tools /sdk/cmdline-tools/latest
      rm -f /tmp/cmdtools.zip
      yes | /sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/sdk --licenses >/dev/null || true
      /sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/sdk "platforms;android-34" "build-tools;34.0.0"
    fi

    BT="/sdk/build-tools/34.0.0"
    PLATFORM="/sdk/platforms/android-34/android.jar"
    MAIN="/work/android-app/app/src/main"
    BLD="/work/android-app/app/build"

    rm -rf "${BLD}/res_compiled" "${BLD}/gen" "${BLD}/classes" "${BLD}/dex"
    mkdir -p "${BLD}/res_compiled" "${BLD}/gen" "${BLD}/classes" "${BLD}/dex"

    "${BT}/aapt2" compile --dir "${MAIN}/res" -o "${BLD}/res_compiled/res.zip"
    "${BT}/aapt2" link \
      -I "${PLATFORM}" \
      --manifest "${MAIN}/AndroidManifest.xml" \
      -A "${MAIN}/assets" \
      --java "${BLD}/gen" \
      -o "${BLD}/unaligned.apk" \
      "${BLD}/res_compiled/res.zip"

    javac --release 11 \
      -classpath "${PLATFORM}" \
      -d "${BLD}/classes" \
      "${BLD}/gen/org/fsmp/mail/R.java" \
      "${MAIN}/java/org/fsmp/mail/BootReceiver.java" \
      "${MAIN}/java/org/fsmp/mail/FsmpKeepaliveJobService.java" \
      "${MAIN}/java/org/fsmp/mail/FsmpBridgeService.java" \
      "${MAIN}/java/org/fsmp/mail/MainActivity.java"

    "${BT}/d8" --lib "${PLATFORM}" --min-api 24 --output "${BLD}/dex" $(find "${BLD}/classes" -name "*.class")

    cp "${BLD}/unaligned.apk" "${BLD}/with_bins.apk"
    (cd "${BLD}/dex" && zip -q "${BLD}/with_bins.apk" classes.dex)
    (cd "${BLD}/jni" && zip -q -0 "${BLD}/with_bins.apk" lib/arm64-v8a/libfsmpd.so)

    "${BT}/zipalign" -f -p 4 "${BLD}/with_bins.apk" "${BLD}/aligned.apk"
    "${BT}/apksigner" sign \
      --ks "${SIGN_KS}" \
      --ks-pass "pass:${SIGN_KS_PASS}" \
      --key-pass "pass:${SIGN_KEY_PASS}" \
      --ks-key-alias "${SIGN_ALIAS}" \
      --out /work/dist/FSMP-Mail-v0.9.0.apk \
      "${BLD}/aligned.apk"

    "${BT}/apksigner" verify --verbose --print-certs /work/dist/FSMP-Mail-v0.9.0.apk
  '

cp -f "${APK_OUT}" "${APK_LATEST_OUT}"
(cd "${DIST_DIR}" && sha256sum "$(basename "${APK_OUT}")" > "$(basename "${APK_OUT}").sha256")
rm -rf "${BUILD_DIR}"
rm -f "${ROOT_DIR}/Cargo.lock"
ls -lh "${APK_OUT}" "${APK_OUT}.sha256" "${APK_LATEST_OUT}"
cat "${APK_OUT}.sha256"
