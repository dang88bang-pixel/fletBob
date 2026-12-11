#!/usr/bin/env bash
# CI-Hilfsskript: druckt die tatsächlichen öffentlichen Signaturen der
# eingebundenen Fremdbibliotheken. Nötig, weil die genauen API-Formen
# (libaums, apksig, Tink, SQLCipher, Biometric) ohne lokale Toolchain nicht
# verifizierbar sind. Ausgabe wird als Issue-Kommentar veröffentlicht.
set -uo pipefail

CACHE="${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
OUT_DIR="/tmp/apiprobe"
mkdir -p "$OUT_DIR"

find_jar() { find "$CACHE" -type f -name "$1" -print -quit 2>/dev/null; }

aar_classes() {
  local aar="$1"
  [ -z "$aar" ] && return 1
  local out="$OUT_DIR/$(basename "$aar" .aar)"
  mkdir -p "$out"
  unzip -o -q "$aar" classes.jar -d "$out" 2>/dev/null || return 1
  echo "$out/classes.jar"
}

dump() {
  local jar="$1"; shift
  [ -z "$jar" ] && { echo "!! JAR fehlt"; return; }
  echo "### $(basename "$jar")"
  local class
  for class in "$@"; do
    echo "--- $class"
    javap -classpath "$jar" "$class" 2>&1 | head -70
  done
}

LIBANUMS="$(find_jar 'libaums-0.10.0*.jar')"
[ -z "$LIBANUMS" ] && LIBANUMS="$(find_jar 'libaums-*.jar')"
APKSIG="$(find_jar 'apksig-8.7.3.jar')"
BCPROV="$(find_jar 'bcprov-jdk18on-1.80.jar')"
TINK_JAR="$(aar_classes "$(find_jar 'tink-android-1.15.0.aar')")"
SQLCIPHER_JAR="$(aar_classes "$(find_jar 'sqlcipher-android-4.21.0.aar')")"
BIOMETRIC_JAR="$(aar_classes "$(find_jar 'biometric-1.4.0.aar')")"

echo "## libaums"
dump "$LIBANUMS" \
  com.github.mjdev.libaums.driver.BlockDeviceDriver \
  com.github.mjdev.libaums.UsbMassStorageDevice \
  com.github.mjdev.libaums.partition.Partition

echo "## apksig"
dump "$APKSIG" \
  'com.android.apksig.ApkVerifier$Result' \
  'com.android.apksig.ApkVerifier$Result$SignerInfo'

echo "## Tink"
dump "$TINK_JAR" com.google.crypto.tink.aead.AesGcmJce

echo "## SQLCipher"
dump "$SQLCIPHER_JAR" net.zetetic.database.sqlcipher.SQLiteDatabase | head -60

echo "## Biometric"
dump "$BIOMETRIC_JAR" 'androidx.biometric.BiometricPrompt$CryptoObject' | head -40

echo "## BouncyCastle"
dump "$BCPROV" org.bouncycastle.crypto.generators.Argon2BytesGenerator

echo "## Android MtpConstants"
javap -classpath "$SDK/platforms/android-35/android.jar" -constants android.mtp.MtpConstants 2>&1 | grep -i "format\|object_handle" | head -40

echo "## sherpa-onnx Kotlin-API"
if [ -d engine-ai/third_party/sherpa-onnx/kotlin-api ]; then
  ls engine-ai/third_party/sherpa-onnx/kotlin-api
  grep -h "fun \|class " engine-ai/third_party/sherpa-onnx/kotlin-api/OfflineRecognizer.kt 2>/dev/null | head -40
else
  echo "!! Kotlin-API fehlt"
fi
