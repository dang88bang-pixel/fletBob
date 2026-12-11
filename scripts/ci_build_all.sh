#!/usr/bin/env bash
# CI-Gesamtlauf: Kompilieren, JVM-Tests, bei Erfolg APK bauen und Gate prüfen.
# Alles landet in ci.log (wird als Issue-Kommentar veröffentlicht).
set -uo pipefail

LOG="ci.log"
: > "$LOG"

step() {
  local name="$1"; shift
  echo "" | tee -a "$LOG"
  echo "=============== $name ===============" | tee -a "$LOG"
  set +e
  ( "$@" ) 2>&1 | tee -a "$LOG"
  local rc=${PIPESTATUS[0]}
  set -e
  echo "--- $name exit=$rc" | tee -a "$LOG"
  return "$rc"
}

step "Kompilieren" gradle --continue --console=plain :app:compileStandardDebugKotlin
COMPILE_RC=$?

step "JVM-Unit-Tests" gradle --continue --console=plain testDebugUnitTest
TEST_RC=$?

BUILD_RC=99
GATE_RC=99
if [ "$COMPILE_RC" -eq 0 ] && [ "$TEST_RC" -eq 0 ]; then
  step "Natives Abhängigkeitspaket" bash scripts/fetch_native_deps.sh
  step "APK bauen" gradle --console=plain assembleStandardDebug
  BUILD_RC=$?
  step "APK-Gate" bash scripts/verify_apk_gate.sh "${GITHUB_RUN_NUMBER:-0}"
  GATE_RC=$?
fi

echo "" | tee -a "$LOG"
echo "ZUSAMMENFASSUNG compile=$COMPILE_RC test=$TEST_RC build=$BUILD_RC gate=$GATE_RC" | tee -a "$LOG"

[ "$COMPILE_RC" -eq 0 ] && [ "$TEST_RC" -eq 0 ] && [ "$BUILD_RC" -eq 0 ] && [ "$GATE_RC" -eq 0 ]
