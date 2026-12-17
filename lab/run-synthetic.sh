#!/bin/bash
# E19 Q18 synthetic served-bits arm: side-by-side native-library extraction cache,
# macOS keychain ACL and peer SecCode checks. Inert; synthetic secrets only.
set -u

ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"
mkdir -p build feed out10 out11
PASS=0
fail=0

say() { printf '%s\n' "$*"; }
die() { say "FATAL: $*"; exit 1; }
check_eq() {
  local label="$1" got="$2" want="$3"
  if [ "$got" = "$want" ]; then
    say "CHECK_PASS $label"
    PASS=$((PASS + 1))
  else
    say "CHECK_FAIL $label got=[$got] want=[$want]"
    fail=$((fail + 1))
  fi
}
check_contains() {
  local label="$1" pat="$2" file="$3"
  if grep -qF -- "$pat" "$file" 2>/dev/null; then
    say "CHECK_PASS $label"
    PASS=$((PASS + 1))
  else
    say "CHECK_FAIL $label missing=[$pat] file=[$file]"
    fail=$((fail + 1))
  fi
}

say "### E19 Q18 synthetic served-bits run"
say "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "github_run=${GITHUB_RUN_ID:-unknown} attempt=${GITHUB_RUN_ATTEMPT:-unknown}"
say "github_ref=${GITHUB_REF:-unknown} sha=${GITHUB_SHA:-unknown}"
sw_vers
uname -a
say "ImageOS=${ImageOS:-unknown} ImageVersion=${ImageVersion:-unknown}"
say "HOME=$HOME"

: "${DOTNET11:?DOTNET11 is required}"
: "${DOTNET10:?DOTNET10 is required}"
"$DOTNET11" --info > build/dotnet11-info.txt 2>&1 || die "dotnet11 --info failed"
"$DOTNET10" --info > build/dotnet10-info.txt 2>&1 || die "dotnet10 --info failed"
say "--- SDK 11.0.101 ---"
sed -n '1,45p' build/dotnet11-info.txt
say "--- SDK 10.0.405 ---"
sed -n '1,45p' build/dotnet10-info.txt

# ---------- native payloads ----------
say "--- compile native libraries and controls ---"
clang -dynamiclib -O2 -o build/libq18probe.dylib src/q18probe.c || die "legit dylib compile failed"
clang -dynamiclib -O2 -o build/libq18_attacker_kc.dylib src/q18_attacker_kc.c -framework Security -framework CoreFoundation || die "kc payload compile failed"
clang -dynamiclib -O2 -o build/libq18_peer.dylib src/q18_peer.c || die "peer payload compile failed"
clang -O2 -o build/q18_kc_control src/q18_kc_control.c -framework Security -framework CoreFoundation || die "control compile failed"
clang -O2 -o build/q18_fake src/q18_fake.c || die "fake compile failed"
clang -O2 -o build/peer_verify src/peer_verify.c -framework Security -framework CoreFoundation || die "peer_verify compile failed"
shasum -a 256 build/libq18probe.dylib build/libq18_attacker_kc.dylib build/libq18_peer.dylib build/q18_kc_control build/q18_fake build/peer_verify | tee build/native-hashes.txt

# ---------- native package ----------
say "--- pack local native package ---"
"$DOTNET10" pack src/Q18ProbeNative/Q18ProbeNative.csproj -c Release -o feed \
  -p:Q18LegitLib="$ROOT/build/libq18probe.dylib" > build/pack.log 2>&1 || { cat build/pack.log; die "dotnet pack failed"; }
sed "s|__FEED__|$ROOT/feed|g" nuget.config.template > nuget.config
ls -la feed

# ---------- publish and sign both served trains ----------
say "--- publish net11.0 / 11.0.1 ---"
"$DOTNET11" restore src/Q18Probe/Q18Probe.csproj --configfile "$ROOT/nuget.config" -r osx-arm64 \
  -p:TargetFramework=net11.0 -p:AssemblyName=Q18Probe11 > build/restore11.log 2>&1 || { cat build/restore11.log; die "restore net11 failed"; }
"$DOTNET11" publish src/Q18Probe/Q18Probe.csproj -c Release -r osx-arm64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:TargetFramework=net11.0 -p:AssemblyName=Q18Probe11 -o "$ROOT/out11" --no-restore \
  > build/publish11.log 2>&1 || { cat build/publish11.log; die "publish net11 failed"; }

say "--- publish net10.0 / 10.0.16 ---"
"$DOTNET10" restore src/Q18Probe/Q18Probe.csproj --configfile "$ROOT/nuget.config" -r osx-arm64 \
  -p:TargetFramework=net10.0 -p:AssemblyName=Q18Probe10 > build/restore10.log 2>&1 || { cat build/restore10.log; die "restore net10 failed"; }
"$DOTNET10" publish src/Q18Probe/Q18Probe.csproj -c Release -r osx-arm64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:TargetFramework=net10.0 -p:AssemblyName=Q18Probe10 -o "$ROOT/out10" --no-restore \
  > build/publish10.log 2>&1 || { cat build/publish10.log; die "publish net10 failed"; }

codesign --force --sign - --options runtime --entitlements entitlements.plist \
  --identifier com.q18.probe11 "$ROOT/out11/Q18Probe11" || die "codesign 11 failed"
codesign --force --sign - --options runtime --entitlements entitlements.plist \
  --identifier com.q18.probe10 "$ROOT/out10/Q18Probe10" || die "codesign 10 failed"

for pair in "11:$ROOT/out11/Q18Probe11:com.q18.probe11" "10:$ROOT/out10/Q18Probe10:com.q18.probe10"; do
  train=${pair%%:*}
  rest=${pair#*:}
  app=${rest%%:*}
  expected_id=${rest##*:}
  say "--- signed app $train ---"
  shasum -a 256 "$app" | tee "build/app-$train-sha.txt"
  codesign --verify --strict --verbose=2 "$app" > "build/codesign-verify-$train.txt" 2>&1
  app_verify_rc=$?
  cat "build/codesign-verify-$train.txt"
  check_eq "codesign-verify-$train" "$app_verify_rc" "0"
  codesign -dvvv "$app" 2>&1 | tee "build/codesign-$train.txt"
  codesign -d --entitlements :- "$app" 2>&1 | tee "build/entitlements-$train.txt"
  codesign -d -r- "$app" 2>&1 | tee "build/requirement-$train.txt"
  grep -q "Identifier=$expected_id" "build/codesign-$train.txt" || { say "CHECK_FAIL identifier-$train"; fail=$((fail + 1)); }
  grep -q 'runtime)' "build/codesign-$train.txt" || { say "CHECK_FAIL runtime-$train"; fail=$((fail + 1)); }
done

run_train() {
  local train="$1" app="$2" secret="$3" expected_fw="$4"
  local appname kc log ctrl log2 cache extracted orig cdhash req rc pid app_pid fake_pid peer_out fake_out peer_rc fake_rc
  appname=$(basename "$app")
  kc="$ROOT/build/q18-$train.keychain"
  say "================ TRAIN $train app=$app ================"

  # Fresh default $HOME/.net extraction cache.
  rm -rf "$HOME/.net/$appname"
  log="$ROOT/build/fresh-$train.log"
  "$app" > "$log" 2>&1
  rc=$?
  say "fresh_rc=$rc"
  cat "$log"
  check_eq "fresh-rc-$train" "$rc" "0"
  check_contains "fresh-legit-$train" "Q18_PROBE=LEGIT_LIB" "$log"
  check_contains "framework-$train" "$expected_fw" "$log"
  local host_sha
  host_sha=$(shasum -a 256 "$app" | awk '{print $1}')
  local app_host_sha
  app_host_sha=$(sed -n 's/^Q18_HOST_SHA256=//p' "$log" | tr '[:upper:]' '[:lower:]')
  check_eq "host-sha-app-$train" "$app_host_sha" "$host_sha"

  cache=$(find "$HOME/.net/$appname" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1)
  if [ -z "$cache" ]; then say "FATAL: no extraction cache for $appname"; fail=$((fail + 1)); return; fi
  extracted=$(find "$cache" -name 'libq18probe.dylib' -type f 2>/dev/null | head -1)
  if [ -z "$extracted" ]; then say "FATAL: no extracted libq18probe.dylib in $cache"; fail=$((fail + 1)); return; fi
  say "cache_dir=$cache"
  say "extracted_lib=$extracted"
  ls -ld "$HOME/.net" "$HOME/.net/$appname" "$cache"
  ls -la "$cache" | head -80
  shasum -a 256 "$extracted" | tee "build/extracted-legit-$train.txt"
  check_eq "extracted-legit-sha-$train" "$(shasum -a 256 "$extracted" | awk '{print $1}')" "$(shasum -a 256 build/libq18probe.dylib | awk '{print $1}')"
  cp "$extracted" "build/orig-extracted-$train.dylib"

  # Synthetic keychain item whose ACL trusts only the signed app.
  rm -f "$kc"
  security create-keychain -p q18pass "$kc" > "build/keychain-setup-$train.log" 2>&1
  local kc_rc=$?
  security set-keychain-settings -lut 21600 "$kc" >> "build/keychain-setup-$train.log" 2>&1 || kc_rc=$?
  security unlock-keychain -p q18pass "$kc" >> "build/keychain-setup-$train.log" 2>&1 || kc_rc=$?
  security add-generic-password -a q18acct -s q18svc -w "$secret" -T "$app" "$kc" >> "build/keychain-setup-$train.log" 2>&1 || kc_rc=$?
  say "--- keychain setup rc=$kc_rc ---"
  cat "build/keychain-setup-$train.log"
  check_eq "keychain-setup-$train" "$kc_rc" "0"

  # Negative control: identical keychain API from a process that is not the signed app.
  ctrl="$ROOT/build/control-$train.log"
  Q18_KEYCHAIN="$kc" Q18_KC_PASS=q18pass Q18_KC_SVC=q18svc Q18_KC_ACCT=q18acct \
    "$ROOT/build/q18_kc_control" "$kc" q18pass > "$ctrl" 2>&1
  say "--- untrusted standalone control ---"
  cat "$ctrl"
  check_contains "control-open-$train" "Q18_CONTROL_KC_OPEN_STATUS=0" "$ctrl"
  check_contains "control-unlock-$train" "Q18_CONTROL_KC_UNLOCK_STATUS=0" "$ctrl"
  check_contains "control-denied-$train" "Q18_CONTROL_KC_FIND_STATUS=-25293" "$ctrl"
  if grep -q 'Q18_CONTROL_KC_SECRET=' "$ctrl"; then
    say "CHECK_FAIL control-secret-$train unexpected secret"; fail=$((fail + 1))
  else
    say "CHECK_PASS control-secret-absent-$train"; PASS=$((PASS + 1))
  fi

  # Tampered cache: replace the extracted native library with the payload.
  cp "$ROOT/build/libq18_attacker_kc.dylib" "$extracted"
  say "--- tampered extracted library ---"
  shasum -a 256 "$extracted" | tee "build/extracted-attacker-$train.txt"
  local tamper_log="$ROOT/build/tamper-$train.log"
  Q18_KEYCHAIN="$kc" Q18_KC_PASS=q18pass Q18_KC_SVC=q18svc Q18_KC_ACCT=q18acct \
    "$app" > "$tamper_log" 2>&1
  rc=$?
  say "tamper_rc=$rc"
  cat "$tamper_log"
  check_eq "tamper-rc-$train" "$rc" "0"
  check_contains "tamper-probe-$train" "Q18_PROBE=ATTACKER_KC_LIB" "$tamper_log"
  check_contains "attacker-self-$train" "Q18_ATTACKER_SECCODE_SELF_STATUS=0" "$tamper_log"
  check_contains "attacker-id-$train" "Q18_ATTACKER_IDENTIFIER=com.q18.probe$train" "$tamper_log"
  check_contains "attacker-valid-$train" "Q18_ATTACKER_SELF_VALIDITY=0" "$tamper_log"
  check_contains "attacker-kc-$train" "Q18_KC_FIND_STATUS=0" "$tamper_log"
  check_contains "attacker-secret-$train" "Q18_KC_SECRET=$secret" "$tamper_log"
  check_contains "attacker-host-sha-$train" "Q18_HOST_SHA256=$(echo "$host_sha" | tr '[:lower:]' '[:upper:]')" "$tamper_log"
  codesign --verify --strict "$app" > "build/verify-after-$train.txt" 2>&1
  local verify_rc=$?
  say "codesign_verify_after_tamper_rc=$verify_rc"
  cat "build/verify-after-$train.txt"
  check_eq "codesign-after-$train" "$verify_rc" "0"
  check_eq "host-sha-after-$train" "$(shasum -a 256 "$app" | awk '{print $1}')" "$host_sha"
  codesign -dvvv "$app" 2>&1 | tee "build/codesign-after-$train.txt"

  # Peer SecCode consumer: a separate process validates the app's requirement against the hijacked PID.
  cp "$ROOT/build/libq18_peer.dylib" "$extracted"
  req=$(sed -n 's/^# designated => //p; s/^designated => //p' "build/requirement-$train.txt" | head -1)
  if [ -z "$req" ]; then say "FATAL: no designated requirement for $app"; fail=$((fail + 1)); return; fi
  say "peer_requirement=$req"
  peer_out="$ROOT/build/peer-app-$train.log"
  Q18_KEYCHAIN="$kc" Q18_KC_PASS=q18pass Q18_KC_SVC=q18svc Q18_KC_ACCT=q18acct \
    "$app" > "$peer_out" 2>&1 &
  app_pid=$!
  pid=""
  for i in $(seq 1 30); do
    pid=$(grep -o 'Q18_PEER_PAYLOAD_RUNNING pid=[0-9]*' "$peer_out" 2>/dev/null | tail -1 | grep -o '[0-9]*$')
    [ -n "$pid" ] && break
    kill -0 "$app_pid" 2>/dev/null || break
    sleep 1
  done
  say "hijacked_pid=$pid"
  check_contains "peer-hijacked-pid-$train" "Q18_PEER_PAYLOAD_RUNNING pid=" "$peer_out"
  "$ROOT/build/peer_verify" "$pid" "$req" > "build/peer-check-$train.log" 2>&1
  peer_rc=$?
  say "--- peer check of hijacked app pid=$pid rc=$peer_rc ---"
  cat "build/peer-check-$train.log"
  check_contains "peer-accept-$train" "Q18_PEER_CHECK_STATUS=0" "build/peer-check-$train.log"
  wait "$app_pid" 2>/dev/null
  say "--- hijacked app output ---"
  cat "$peer_out"
  check_contains "peer-app-probe-$train" "Q18_PROBE=ATTACKER_LIB" "$peer_out"

  # Negative peer control: an unrelated process checked against the same requirement.
  fake_out="$ROOT/build/peer-fake-$train.log"
  "$ROOT/build/q18_fake" > "$fake_out" 2>&1 &
  fake_pid=$!
  local fpid=""
  for i in $(seq 1 10); do
    fpid=$(grep -o 'Q18_FAKE_PID=[0-9]*' "$fake_out" 2>/dev/null | tail -1 | grep -o '[0-9]*$')
    [ -n "$fpid" ] && break
    sleep 1
  done
  "$ROOT/build/peer_verify" "$fpid" "$req" > "build/peer-fake-check-$train.log" 2>&1
  fake_rc=$?
  say "--- peer check of unrelated process pid=$fpid rc=$fake_rc ---"
  cat "build/peer-fake-check-$train.log"
  check_contains "peer-deny-$train" "Q18_PEER_CHECK_STATUS=-67050" "build/peer-fake-check-$train.log"
  check_eq "peer-deny-rc-$train" "$fake_rc" "2"
  wait "$fake_pid" 2>/dev/null

  # Repair controls: restore the legit extracted library, then delete the cache and re-extract.
  cp "$ROOT/build/libq18probe.dylib" "$extracted"
  local repair_log="$ROOT/build/repair-$train.log"
  "$app" > "$repair_log" 2>&1
  rc=$?
  say "repair_restore_rc=$rc"
  cat "$repair_log"
  check_contains "repair-restore-$train" "Q18_PROBE=LEGIT_LIB" "$repair_log"

  rm -rf "$HOME/.net/$appname"
  local reextract_log="$ROOT/build/reextract-$train.log"
  "$app" > "$reextract_log" 2>&1
  rc=$?
  say "repair_reextract_rc=$rc"
  cat "$reextract_log"
  check_contains "repair-reextract-$train" "Q18_PROBE=LEGIT_LIB" "$reextract_log"
}

run_train 11 "$ROOT/out11/Q18Probe11" "Q18_SYNTHETIC_SECRET_11_0_1" ".NET 11.0.1"
run_train 10 "$ROOT/out10/Q18Probe10" "Q18_SYNTHETIC_SECRET_10_0_16" ".NET 10.0.16"

say "================ SUMMARY ================"
say "PASS=$PASS FAIL=$fail"
say "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
exit "$fail"
