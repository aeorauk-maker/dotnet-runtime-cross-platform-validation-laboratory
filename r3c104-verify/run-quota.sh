#!/usr/bin/env bash
# R3-V5-C-104 — replay the inotify watch-quota exhaustion from the moved-tree leak.
# Builds the shipped 11.0.1 and repaired-v11.0.1 quota probes and runs both.
# Requirements: Linux, root, .NET SDK 11.0.101, python3, setpriv.
# The probe sizes the attacker tree to 88% of fs.inotify.max_user_watches and then
# adds a second tree to exhaust the quota. It removes its own trees at the end.
# On the measured runner (max_user_watches=655360) this creates 576,577 directories.
# All data is synthetic; no real service or credential. Usage:
#   sudo bash run-quota.sh
#   sudo R3_LAB=/path/to/r3-c104 R3_OUT=/tmp/r3-quota bash run-quota.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABROOT="${R3_LAB:-$SCRIPT_DIR/LAB}"
if [ -d "$LABROOT/r3c104/app" ] && [ -d "$LABROOT/r2c104/fix" ]; then LAB="$LABROOT"; else
  echo "FATAL: lab root with r3c104/ and r2c104/ not found under $LABROOT"; exit 2; fi
OUT="${R3_OUT:-/tmp/r3c104-quota-repro}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FAIL=0
say() { printf '%s\n' "$*"; }
pass() { say "PASS $*"; }
fail() { say "FAIL $*"; FAIL=1; }

[ "$(uname -s)" = "Linux" ] || { echo "FATAL: Linux required"; exit 2; }
[ "$(id -u)" = "0" ] || { echo "FATAL: run as root (setpriv uid lab)"; exit 2; }
for x in dotnet python3 setpriv; do command -v "$x" >/dev/null 2>&1 || { echo "FATAL: $x missing"; exit 2; }; done
dotnet --list-sdks | grep -q '^11\.0\.101 ' || { echo "FATAL: .NET SDK 11.0.101 not found"; exit 2; }
say "R3-C104-QUOTA start=$STAMP max_user_watches=$(cat /proc/sys/fs/inotify/max_user_watches 2>/dev/null || echo unknown) out=$OUT"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
WORK="$OUT/work"; rm -rf "$WORK"; mkdir -p "$WORK/out-shipped" "$WORK/out-fixed"
DOTNET_ROOT="${DOTNET_ROOT:-$(dirname "$(readlink -f "$(command -v dotnet)")")}"
export DOTNET_ROOT DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_CLI_HOME="$WORK/dotnet-home" HOME="$WORK/home"
mkdir -p "$DOTNET_CLI_HOME" "$HOME"

dotnet build "$LAB/r3c104/app/r3c104.csproj" -c Release -p:LabTfm=net11.0 -o "$WORK/out-shipped" >"$OUT/build-shipped.log" 2>&1 \
  || { fail "build quota shipped"; tail -25 "$OUT/build-shipped.log"; exit 2; }
dotnet build "$LAB/r3c104/app/r3c104.csproj" -c Release -p:LabTfm=net11.0 -p:SrcDir="$LAB/r2c104/fix" -o "$WORK/out-fixed" >"$OUT/build-fixed.log" 2>&1 \
  || { fail "build quota fixed"; tail -25 "$OUT/build-fixed.log"; exit 2; }
pass "quota probes built"

say "== shipped 11.0.1 quota probe (creates the tree at 88% of max_user_watches) =="
dotnet "$WORK/out-shipped/r3c104.dll" shipped quota >"$OUT/quota-shipped.txt" 2>"$OUT/quota-shipped.stderr"
rc=$?
[ "$rc" -eq 0 ] && pass "quota shipped exit 0" || fail "quota shipped exit $rc"
grep -q '^quota_ok=true$' "$OUT/quota-shipped.txt" && pass "shipped quota_ok=true" || fail "shipped quota probe failed"
grep -qE 'result=rep=False .*quotaErrors=[1-9][0-9]* .*markerSeen=False .*ok=True' "$OUT/quota-shipped.txt" \
  && pass "shipped: quota errors raised and post-exhaustion marker missed" || fail "shipped quota outcome pattern missing"
grep -A1 -q 'The configured user limit' "$OUT/quota-shipped.txt" && pass "shipped: Error carries the inotify user-limit message" || fail "shipped limit error message missing"

say "== repaired v11.0.1 source quota probe =="
dotnet "$WORK/out-fixed/r3c104.dll" fixed quota >"$OUT/quota-fixed.txt" 2>"$OUT/quota-fixed.stderr"
rc=$?
[ "$rc" -eq 0 ] && pass "quota fixed exit 0" || fail "quota fixed exit $rc"
grep -q '^quota_ok=true$' "$OUT/quota-fixed.txt" && pass "fixed quota_ok=true" || fail "fixed quota probe failed"
grep -qE 'result=rep=True .*quotaErrors=0 .*markerSeen=True .*ok=True' "$OUT/quota-fixed.txt" \
  && pass "fixed: no quota error and post-move marker delivered" || fail "fixed quota outcome pattern missing"

rm -rf "$WORK"
say "R3-C104-QUOTA end=$(date -u +%Y%m%dT%H%M%SZ) failures=$FAIL out=$OUT"
if [ "$FAIL" -eq 0 ]; then say "R3_C104_QUOTA_OK"; exit 0; else say "R3_C104_QUOTA_FAILED"; exit 1; fi
