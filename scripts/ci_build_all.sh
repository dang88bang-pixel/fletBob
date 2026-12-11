#!/usr/bin/env bash
# CI-Gesamtlauf: Abhängigkeiten, Kompilieren, JVM-Tests, bei Erfolg APK + Gate.
# Alles landet in ci.log (wird als Issue-Kommentar veröffentlicht).
set -uo pipefail

LOG="ci.log"
: > "$LOG"

step() {
  local name="$1"; shift
  echo "" | tee -a "$LOG"
  echo "=============== $name ===============" | tee -a "$LOG"
  ( "$@" ) 2>&1 | tee -a "$LOG"
  local rc=${PIPESTATUS[0]}
  echo "--- $name exit=$rc" | tee -a "$LOG"
  return "$rc"
}

# Die sherpa-onnx-Kotlin-API und libarchive-Quellen müssen vor dem ersten
# Kompilieren vorliegen (engine-ai bindet sie als zusätzliche Quellverzeichnisse ein).
step "Natives Abhängigkeitspaket" bash scripts/fetch_native_deps.sh
DEPS_RC=$?

step "Kompilieren" gradle --continue --console=plain :app:compileStandardDebugKotlin
COMPILE_RC=$?

step "JVM-Unit-Tests" gradle --continue --console=plain testDebugUnitTest
TEST_RC=$?

BUILD_RC=99
GATE_RC=99
if [ "$DEPS_RC" -eq 0 ] && [ "$COMPILE_RC" -eq 0 ] && [ "$TEST_RC" -eq 0 ]; then
  step "APK bauen" gradle --console=plain assembleStandardDebug
  BUILD_RC=$?
  if [ "$BUILD_RC" -eq 0 ]; then
    step "APK-Gate" bash scripts/verify_apk_gate.sh "${GITHUB_RUN_NUMBER:-0}"
    GATE_RC=$?
  fi
fi

echo "" | tee -a "$LOG"
echo "ZUSAMMENFASSUNG deps=$DEPS_RC compile=$COMPILE_RC test=$TEST_RC build=$BUILD_RC gate=$GATE_RC" | tee -a "$LOG"

[ "$DEPS_RC" -eq 0 ] && [ "$COMPILE_RC" -eq 0 ] && [ "$TEST_RC" -eq 0 ] && [ "$BUILD_RC" -eq 0 ] && [ "$GATE_RC" -eq 0 ]
