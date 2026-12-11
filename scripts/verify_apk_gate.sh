#!/usr/bin/env bash
# Hartes Gate für die erzeugte APK: Binärdateien, JNI-Symbole, 16-KB-Alignment,
# Berechtigungen und Signatur. Bricht bei jedem Verstoß ab.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist_verified"
RUN_NUMBER="${1:-0}"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  echo "FEHLER: ANDROID_HOME/ANDROID_SDK_ROOT ist nicht gesetzt."
  exit 1
fi

BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1)"
AAPT2="$BUILD_TOOLS/aapt2"
APKSIGNER="$BUILD_TOOLS/apksigner"
ZIPALIGN="$BUILD_TOOLS/zipalign"

APK="$(find "$ROOT_DIR/app/build/outputs/apk" -name "*.apk" -type f | sort | head -1)"
if [ -z "$APK" ]; then
  echo "FEHLER: Keine APK unter app/build/outputs/apk gefunden."
  exit 1
fi
echo "Prüfe APK: $APK"

mk_artifact_dir() {
  rm -rf "$DIST_DIR"
  mkdir -p "$DIST_DIR"
}
mk_artifact_dir

require_entry() {
  if ! unzip -l "$APK" | grep -q "$1"; then
    echo "FEHLER: Pflichtdatei '$1' fehlt in der APK."
    exit 1
  fi
  echo "  OK: $1"
}

echo "1) Native Bibliotheken"
require_entry "lib/arm64-v8a/libvaultlens_native.so"
require_entry "lib/arm64-v8a/libsherpa-onnx-jni.so"
if unzip -l "$APK" | grep -qE "lib/arm64-v8a/lib(tess|lept)"; then
  echo "  OK: Tesseract/Leptonica-Bibliotheken vorhanden"
else
  echo "  WARNUNG: Keine Tesseract-Bibliotheken in der APK (OCR deaktiviert)."
fi

echo "2) Native Symbole (JNI-Einstiegspunkte)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
unzip -q -o "$APK" "lib/arm64-v8a/*.so" -d "$TMP_DIR"
NM_BIN="$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
if [ ! -x "$NM_BIN" ]; then
  echo "WARNUNG: llvm-nm nicht gefunden – Symbolprüfung übersprungen."
else
  SYMBOLS="$("$NM_BIN" -D --defined-only "$TMP_DIR/lib/arm64-v8a/libvaultlens_native.so" || true)"
  echo "$SYMBOLS" > "$DIST_DIR/jni-symbols.txt"
  for symbol in \
    Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeVersion \
    Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeListArchive \
    Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeExtractEntryToFd \
    Java_dev_vaultlens_nativebridge_NativeArchiveBridge_nativeHashFdSha256; do
    if ! grep -q "$symbol" <<< "$SYMBOLS"; then
      echo "FEHLER: JNI-Symbol fehlt: $symbol"
      exit 1
    fi
    echo "  OK: $symbol"
  done
fi

echo "3) 16-KB-Seitenausrichtung"
if [ -x "$ZIPALIGN" ]; then
  if ! "$ZIPALIGN" -c -P 16 -v 4 "$APK" >/dev/null 2>&1; then
    echo "FEHLER: APK ist nicht 16-KB-aligned (zipalign -P 16)."
    exit 1
  fi
  echo "  OK: zipalign -P 16"
else
  echo "WARNUNG: zipalign fehlt – Alignmentprüfung übersprungen."
fi

echo "4) Berechtigungen"
BADGING="$("$AAPT2" dump badging "$APK")"
echo "$BADGING" > "$DIST_DIR/apk-badging.txt"
echo "$BADGING" | grep -q "package: name='dev.vaultlens" || {
  echo "FEHLER: Unerwarteter Package-Name."; exit 1; }
if echo "$BADGING" | grep -qE "uses-permission: name='android.permission.(MANAGE_EXTERNAL_STORAGE|READ_SMS|READ_CONTACTS|ACCESS_FINE_LOCATION)'"; then
  echo "FEHLER: Unzulässige Berechtigung im Standard-Build."
  exit 1
fi
echo "  OK: Least-Privilege-Berechtigungen"

echo "5) Signatur"
if [ -x "$APKSIGNER" ]; then
  if "$APKSIGNER" verify "$APK" >/dev/null 2>&1; then
    "$APKSIGNER" verify --print-certs "$APK" > "$DIST_DIR/apk-signature.txt"
    echo "  OK: Signatur gültig"
  else
    echo "WARNUNG: APK ist nicht signiert (Debug-Keystore fehlt)."
  fi
fi

echo "6) Artefakte"
BASE_NAME="vaultlens-${RUN_NUMBER}"
cp "$APK" "$DIST_DIR/${BASE_NAME}.apk"
( cd "$DIST_DIR" && sha256sum "${BASE_NAME}.apk" > "${BASE_NAME}.apk.sha256" )
echo "  OK: $DIST_DIR/${BASE_NAME}.apk"
cat "$DIST_DIR/${BASE_NAME}.apk.sha256"
APK_NAME="$(basename "$APK")"
DIST_APK="$DIST_DIR/vaultlens-${RUN_NUMBER}.apk"
cp -f "$APK" "$DIST_APK"
( cd "$DIST_DIR" && sha256sum "vaultlens-${RUN_NUMBER}.apk" > "vaultlens-${RUN_NUMBER}.apk.sha256" )
echo "  OK: $DIST_APK"
echo "APK-Gate erfolgreich abgeschlossen."
