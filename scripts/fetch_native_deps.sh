#!/usr/bin/env bash
# Lädt und verifiziert die nativen Quellen/Pakete für libvaultlens_native.so
# und die sherpa-onnx-Integration. Reproduzierbar über feste Versionen und,
# wenn vorhanden, SHA-256-Prüfsummen.
set -euo pipefail

LIBARCHIVE_VERSION="${1:-3.8.11}"
SHERPA_ONNX_VERSION="${2:-v2.0.3}"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
THIRD_PARTY="$ROOT_DIR/third_party"
SHERPA_DIR="$ROOT_DIR/engine-ai/third_party/sherpa-onnx"
LIBARCHIVE_DIR="$THIRD_PARTY/libarchive"
mkdir -p "$THIRD_PARTY" "$SHERPA_DIR/jniLibs/arm64-v8a" "$SHERPA_DIR/kotlin-api"

verify_sha256() {
  local file="$1" expected="$2"
  if [ -z "$expected" ]; then
    echo "  (keine SHA-256-Erwartung hinterlegt – überspringe Prüfung)"
    return 0
  fi
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "FEHLER: SHA-256-Mismatch für $file"
    echo "  erwartet: $expected"
    echo "  erhalten: $actual"
    rm -f "$file"
    exit 1
  fi
  echo "  SHA-256 OK: $actual"
}

# ---------------------------------------------------------------------------
# 1) libarchive (BSD-2-Clause) – Quelltext für den NDK-Build
# ---------------------------------------------------------------------------
if [ ! -f "$LIBARCHIVE_DIR/CMakeLists.txt" ]; then
  echo "Lade libarchive v${LIBARCHIVE_VERSION} ..."
  TMP_TAR="$THIRD_PARTY/libarchive-${LIBARCHIVE_VERSION}.tar.gz"
  # Optional: erwarteten Hash über Umgebungsvariable pinnen (CI-Empfehlung).
  EXPECTED="${LIBARCHIVE_SHA256:-}"
  # Release-Asset ist der Regelfall; codeload dient als Ausweichweg, falls das
  # Asset (z. B. bei älteren Tags) nicht angehängt ist.
  if ! curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/libarchive/libarchive/releases/download/v${LIBARCHIVE_VERSION}/libarchive-${LIBARCHIVE_VERSION}.tar.gz" \
      -o "$TMP_TAR"; then
    echo "  Release-Asset nicht verfügbar – nutze codeload-Quellarchiv."
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://codeload.github.com/libarchive/libarchive/tar.gz/refs/tags/v${LIBARCHIVE_VERSION}" \
      -o "$TMP_TAR"
  fi
  verify_sha256 "$TMP_TAR" "$EXPECTED"
  rm -rf "$LIBARCHIVE_DIR"
  mkdir -p "$LIBARCHIVE_DIR"
  tar -xzf "$TMP_TAR" --strip-components=1 -C "$LIBARCHIVE_DIR" || {
    echo "FEHLER: libarchive-Archiv nicht entpackbar: $TMP_TAR"; exit 1;
  }
  rm -f "$TMP_TAR"
  echo "libarchive bereit: $LIBARCHIVE_DIR"
else
  echo "libarchive bereits vorhanden: $LIBARCHIVE_DIR"
fi

# ---------------------------------------------------------------------------
# 2) sherpa-onnx (Apache-2.0) – Android arm64-v8a Shared Libraries + Kotlin-API
# ---------------------------------------------------------------------------
if [ ! -f "$SHERPA_DIR/jniLibs/arm64-v8a/libsherpa-onnx-jni.so" ]; then
  echo "Lade sherpa-onnx ${SHERPA_ONNX_VERSION} (Android) ..."
  TMP_BZ2="$THIRD_PARTY/sherpa-onnx-${SHERPA_ONNX_VERSION}-android.tar.bz2"
  TMP_EXTRACT="$THIRD_PARTY/_sherpa_tmp"
  rm -rf "$TMP_EXTRACT"
  mkdir -p "$TMP_EXTRACT"

  curl -fsSL --retry 3 --retry-delay 2 \
    "https://github.com/k2-fsa/sherpa-onnx/releases/download/${SHERPA_ONNX_VERSION}/sherpa-onnx-${SHERPA_ONNX_VERSION}-android.tar.bz2" \
    -o "$TMP_BZ2"
  verify_sha256 "$TMP_BZ2" "${SHERPA_ONNX_SHA256:-}"
  tar -xjf "$TMP_BZ2" -C "$TMP_EXTRACT"

  # Nur arm64-v8a übernehmen (Samsung Galaxy S10 / Galaxy-S10-Duos).
  find "$TMP_EXTRACT" -type f -path "*/arm64-v8a/*.so" -exec cp -f {} "$SHERPA_DIR/jniLibs/arm64-v8a/" \;
  # Die Kotlin-API liegt nicht im Android-Binärarchiv, sondern im Quellbaum
  # (sherpa-onnx/kotlin-api). Beide Pakete stammen aus demselben Tag.
  SRC_TAR="$THIRD_PARTY/sherpa-onnx-${SHERPA_ONNX_VERSION}-src.tar.gz"
  SRC_DIR="$THIRD_PARTY/_sherpa_src"
  rm -rf "$SRC_DIR"
  mkdir -p "$SRC_DIR"
  if ! curl -fsSL --retry 3 --retry-delay 2 \
      "https://codeload.github.com/k2-fsa/sherpa-onnx/tar.gz/refs/tags/${SHERPA_ONNX_VERSION}" \
      -o "$SRC_TAR"; then
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://codeload.github.com/k2-fsa/sherpa-onnx/tar.gz/refs/heads/master" \
      -o "$SRC_TAR"
  fi
  tar -xzf "$SRC_TAR" -C "$SRC_DIR"
  find "$SRC_DIR" -type f -path "*/sherpa-onnx/kotlin-api/*.kt" -exec cp -f {} "$SHERPA_DIR/kotlin-api/" \;
  rm -rf "$SRC_DIR" "$SRC_TAR"

  if [ ! -f "$SHERPA_DIR/jniLibs/arm64-v8a/libsherpa-onnx-jni.so" ]; then
    echo "FEHLER: libsherpa-onnx-jni.so nicht im Archiv gefunden."
    find "$TMP_EXTRACT" -maxdepth 5 -type f | head -50
    exit 1
  fi
  if ! ls "$SHERPA_DIR/kotlin-api"/*.kt >/dev/null 2>&1; then
    echo "FEHLER: Kotlin-API (com.k2fsa.sherpa.onnx) nicht im Archiv gefunden."
    exit 1
  fi

  rm -rf "$TMP_EXTRACT" "$TMP_BZ2"
  echo "sherpa-onnx bereit: $SHERPA_DIR"
else
  echo "sherpa-onnx arm64-v8a bereits vorhanden."
fi

echo "Native Abhängigkeiten erfolgreich bereitgestellt."
