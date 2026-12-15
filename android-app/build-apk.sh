#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${ROOT_DIR}/android-app"
WEB_DIR="${APP_DIR}/web"
SRC_MAIN="${APP_DIR}/app/src/main"
BUILD_DIR="${APP_DIR}/app/build"
DIST_DIR="${ROOT_DIR}/dist"
KEYSTORE_DIR="${APP_DIR}/keystore"
SDK_CACHE="${FSMP_ANDROID_SDK_CACHE:-${HOME}/.cache/fsmp-android-sdk}"
APK_OUT="${DIST_DIR}/FSMP-Mail-v0.2.0-alpha.apk"

echo "=== 1. Bundling Post-Quantum JS Core + Mobile UI ==="
(cd "${WEB_DIR}" && npm install --no-audit --no-fund && npm run build)

mkdir -p "${BUILD_DIR}/res_compiled" "${BUILD_DIR}/gen" "${BUILD_DIR}/classes" "${BUILD_DIR}/dex" "${DIST_DIR}" "${KEYSTORE_DIR}" "${SDK_CACHE}"

echo "=== 2. Generating alpha signing keystore (if missing) ==="
if [[ ! -f "${KEYSTORE_DIR}/fsmp-alpha.jks" ]]; then
  docker run --rm -v "${KEYSTORE_DIR}:/ks" eclipse-temurin:17-jdk-jammy \
    keytool -genkeypair -v \
      -keystore /ks/fsmp-alpha.jks \
      -storepass fsmpalpha2026 \
      -keypass fsmpalpha2026 \
      -alias fsmpalpha \
      -keyalg RSA -keysize 2048 -validity 3650 \
      -dname "CN=FSMP Alpha, O=FSMP Open Standard, C=IT"
fi

echo "=== 3. Building & Signing FSMP-Mail-v0.2.0-alpha.apk (SDK cached on /home) ==="
docker run --rm \
  -v "${ROOT_DIR}:/work" \
  -v "${SDK_CACHE}:/sdk" \
  eclipse-temurin:17-jdk-jammy \
  bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq --no-install-recommends curl unzip zip >/dev/null

    if [[ ! -f /sdk/platforms/android-34/android.jar || ! -f /sdk/build-tools/34.0.0/apksigner ]]; then
      echo "Downloading minimal Android 34 SDK into /sdk (cached on /home)..."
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
      "${MAIN}/java/org/fsmp/mail/MainActivity.java"

    "${BT}/d8" --lib "${PLATFORM}" --min-api 24 --output "${BLD}/dex" $(find "${BLD}/classes" -name "*.class")

    cp "${BLD}/unaligned.apk" "${BLD}/with_dex.apk"
    (cd "${BLD}/dex" && zip -q "${BLD}/with_dex.apk" classes.dex)

    "${BT}/zipalign" -f -p 4 "${BLD}/with_dex.apk" "${BLD}/aligned.apk"
    "${BT}/apksigner" sign \
      --ks /work/android-app/keystore/fsmp-alpha.jks \
      --ks-pass pass:fsmpalpha2026 \
      --key-pass pass:fsmpalpha2026 \
      --ks-key-alias fsmpalpha \
      --out /work/dist/FSMP-Mail-v0.2.0-alpha.apk \
      "${BLD}/aligned.apk"

    "${BT}/apksigner" verify --verbose /work/dist/FSMP-Mail-v0.2.0-alpha.apk
    chown "$(stat -c %u:%g /work)" /work/dist/FSMP-Mail-v0.2.0-alpha.apk
  '

ls -lh "${APK_OUT}"
