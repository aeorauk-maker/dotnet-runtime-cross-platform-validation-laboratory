#!/usr/bin/env bash
# R3-V5-C-104 — from-zero replay of the Linux .NET 11 FileSystemWatcher moved-folder fault.
# Runs the shipped 11.0.1 build and the locally repaired v11.0.1 source build through
# the 24-arm harness (N=20 each) and checks the decisive arm plus the negative controls.
# Requirements: Linux x86_64, root (the lab uses setpriv with synthetic uids 21001-21003
# and 0700 folders), .NET SDK 11.0.101, setpriv. No Docker, no network, no real user.
# All data is synthetic. Usage:
#   sudo bash repro.sh                    # PACKET layout: LAB/ next to this script
#   sudo R3_LAB=/path/to/r3-c104 bash repro.sh   # repo layout: r2c104/ under R3_LAB
#   R3_N=20 R3_OUT=/tmp/r3-c104-repro sudo -E bash repro.sh
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABROOT="${R3_LAB:-$SCRIPT_DIR/LAB}"
if [ -d "$LABROOT/r2c104/app" ]; then LAB="$LABROOT/r2c104"; elif [ -d "$LABROOT/app" ]; then LAB="$LABROOT"; else
  echo "FATAL: lab not found under $LABROOT"; exit 2; fi
OUT="${R3_OUT:-/tmp/r3c104-repro}"
N="${R3_N:-20}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
FAIL=0

say() { printf '%s\n' "$*"; }
pass() { say "PASS $*"; }
fail() { say "FAIL $*"; FAIL=1; }
hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

[ "$(uname -s)" = "Linux" ] || { echo "FATAL: Linux required (inotify)"; exit 2; }
[ "$(id -u)" = "0" ] || { echo "FATAL: run as root (synthetic uid lab)"; exit 2; }
command -v setpriv >/dev/null 2>&1 || { echo "FATAL: setpriv missing"; exit 2; }
command -v dotnet >/dev/null 2>&1 || { echo "FATAL: dotnet missing"; exit 2; }
dotnet --list-sdks | grep -q '^11\.0\.101 ' || { echo "FATAL: .NET SDK 11.0.101 not found"; exit 2; }
for f in "$LAB/app/r2c104.csproj" "$LAB/app/Program.cs" "$LAB/src/FileSystemWatcher.Linux.cs" "$LAB/fix/FileSystemWatcher.Linux.cs"; do
  [ -f "$f" ] || { echo "FATAL: missing $f"; exit 2; }
done

say "R3-C104-REPRO start=$STAMP lab=$LAB trials=$N out=$OUT"
[ "$(hash_file "$LAB/src/FileSystemWatcher.Linux.cs")" = "3ac694dab8f6578511a1f66f6a02445804d339ebef6b949992a16c7bc03dcf90" ] \
  && pass "v11.0.1 FileSystemWatcher.Linux.cs SHA-256" || fail "v11.0.1 source hash mismatch"
[ "$(hash_file "$LAB/fix/FileSystemWatcher.Linux.cs")" = "342260a24981a53661d6eb64843330392c6ee64866e4f2826018257d1ec02733" ] \
  && pass "repaired FileSystemWatcher.Linux.cs SHA-256" || fail "repaired source hash mismatch"
if [ -f "$LAB/src-main/FileSystemWatcher.Linux.cs" ]; then
  [ "$(hash_file "$LAB/src-main/FileSystemWatcher.Linux.cs")" = "4444c565b5809008c55f1b9271d812a47006112b6f7eff0bef52af157c0fc6f9" ] \
    && pass "dotnet/runtime main watcher source SHA-256" || fail "main source hash mismatch"
fi

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
case "$OUT" in /|/tmp) echo "FATAL: refusing OUT=$OUT"; exit 2;; esac
WORK="$OUT/work"
rm -rf "$WORK"
mkdir -p "$WORK/out-shipped" "$WORK/out-fixed"
cp -R "$LAB" "$WORK/lab"
LAB="$WORK/lab"

DOTNET_ROOT="${DOTNET_ROOT:-$(dirname "$(readlink -f "$(command -v dotnet)")")}"
export DOTNET_ROOT DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_CLI_HOME="$WORK/dotnet-home" HOME="$WORK/home"
mkdir -p "$DOTNET_CLI_HOME" "$HOME"

say "== building shipped 11.0.1 harness =="
dotnet build "$LAB/app/r2c104.csproj" -c Release -p:LabTfm=net11.0 -o "$WORK/out-shipped" >"$OUT/build-shipped.log" 2>&1 \
  || { fail "build shipped"; tail -25 "$OUT/build-shipped.log"; exit 2; }
say "== building repaired v11.0.1 source harness =="
dotnet build "$LAB/app/r2c104.csproj" -c Release -p:LabTfm=net11.0 -p:SrcDir="$LAB/fix" -o "$WORK/out-fixed" >"$OUT/build-fixed.log" 2>&1 \
  || { fail "build fixed"; tail -25 "$OUT/build-fixed.log"; exit 2; }
pass "harnesses built"
sha256sum "$WORK/out-shipped/r2c104.dll" "$WORK/out-fixed/r2c104.dll" > "$OUT/built-dlls.sha256" 2>/dev/null || \
  shasum -a 256 "$WORK/out-shipped/r2c104.dll" "$WORK/out-fixed/r2c104.dll" > "$OUT/built-dlls.sha256"

say "== shipped 11.0.1, 24 arms x $N =="
dotnet "$WORK/out-shipped/r2c104.dll" shipped "$N" >"$OUT/arms-shipped.txt" 2>"$OUT/arms-shipped.stderr"
rc=$?
[ "$rc" -eq 0 ] && pass "shipped harness exit 0" || fail "shipped harness exit $rc"
grep -q '^arms not as expected: 0$' "$OUT/arms-shipped.txt" && pass "shipped all arms as expected" || fail "shipped arms mismatch"
grep -q 'fswSha256=adcd712521e36abe22e1ffb4148d9ec14d4a8d66f1572df5fe7e24f2b0d3678a' "$OUT/arms-shipped.txt" \
  && pass "served FileSystemWatcher.dll SHA-256 11.0.1" || fail "served assembly hash mismatch"
grep -A1 'ATTACK  archive ' "$OUT/arms-shipped.txt" | grep -q 'order approved by cfo 20/20' \
  && pass "decisive shipped arm: archived marker booked as cfo approval" || fail "decisive shipped arm missing"
grep -A1 'CONTROL nomove' "$OUT/arms-shipped.txt" | grep -q 'Permission denied 20/20' \
  && pass "negative control: mallory cannot write the live cfo folder" || fail "nomove control missing"
grep -A1 'CONTROL nosub' "$OUT/arms-shipped.txt" | grep -q 'nothing 20/20' \
  && pass "control: IncludeSubdirectories=false is safe" || fail "nosub control missing"
grep -A1 'CONTROL depth1' "$OUT/arms-shipped.txt" | grep -q 'nothing 20/20' \
  && pass "control: direct child is removed" || fail "depth1 control missing"
grep -A1 'CONTROL rootmove-single' "$OUT/arms-shipped.txt" | grep -q 'nothing 20/20' \
  && pass "control: single-watcher root move stops" || fail "rootmove-single control missing"
grep -A1 'ATTACK  pay ' "$OUT/arms-shipped.txt" | grep -q 'rent 500 from cfo.s account + rent 500 from cfo.s account 20/20' \
  && pass "downstream: duplicate cfo payment" || fail "pay arm missing"
grep -A1 'ATTACK  withdraw ' "$OUT/arms-shipped.txt" | grep -q 'contract.pdf withdrawn by cfo 20/20' \
  && pass "downstream: cfo contract withdrawal" || fail "withdraw arm missing"
grep -A1 'HONEST  cfo' "$OUT/arms-shipped.txt" | grep -q 'order approved by cfo 20/20' \
  && pass "honest cfo approval preserved" || fail "honest cfo arm missing"

say "== repaired v11.0.1 source, 24 arms x $N =="
dotnet "$WORK/out-fixed/r2c104.dll" fixed "$N" >"$OUT/arms-fixed.txt" 2>"$OUT/arms-fixed.stderr"
rc=$?
[ "$rc" -eq 0 ] && pass "fixed harness exit 0" || fail "fixed harness exit $rc"
grep -q '^arms not as expected: 0$' "$OUT/arms-fixed.txt" && pass "fixed all arms as expected" || fail "fixed arms mismatch"
grep -A1 'ATTACK  archive ' "$OUT/arms-fixed.txt" | grep -q 'nothing 20/20' \
  && pass "repair: archived marker no longer booked as cfo approval" || fail "repair arm missing"
grep -A1 'HONEST  cfo' "$OUT/arms-fixed.txt" | grep -q 'order approved by cfo 20/20' \
  && pass "repair preserves honest cfo approval" || fail "repair honest arm missing"
grep -A1 'HONEST  alice' "$OUT/arms-fixed.txt" | grep -q 'small order approved by alice 20/20' \
  && pass "repair preserves honest alice approval" || fail "repair alice arm missing"

# Leave no lab state outside OUT; only remove the subdirs this run used.
rm -rf /tmp/r2c104/shipped /tmp/r2c104/fixed
rmdir /tmp/r2c104 2>/dev/null || true
rm -rf "$WORK/lab" "$WORK/out-shipped" "$WORK/out-fixed"
say "R3-C104-REPRO end=$(date -u +%Y%m%dT%H%M%SZ) failures=$FAIL out=$OUT"
if [ "$FAIL" -eq 0 ]; then say "R3_C104_REPRO_OK"; exit 0; else say "R3_C104_REPRO_FAILED"; exit 1; fi
