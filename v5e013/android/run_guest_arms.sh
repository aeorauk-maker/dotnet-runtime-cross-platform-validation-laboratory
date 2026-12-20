#!/bin/bash
# V5-E013 Round 2: inert Android-emulator guest attacker against the default
# dotnet-dsrouter android-emu runtime listener. Runs on the GitHub/Aeora
# ubuntu-latest host after the Android emulator action boots the guest.
set -uo pipefail

ROOT=/tmp/e013
export PATH="$PATH:$HOME/.dotnet/tools"
export DOTNET_ROOT=/usr/share/dotnet
WS="${GITHUB_WORKSPACE:-$(pwd)}"

echo "GUEST_HOST_DATE=$(date -u +%FT%TZ)"
echo "GUEST_HOST_HOSTNAME=$(uname -a)"
echo "GUEST_HOST_ID=$(id)"
echo "GUEST_ADB_ID=$(adb shell id 2>&1 | tr -d '\r')"
echo "GUEST_PRODUCT=$(adb shell getprop ro.product.model 2>&1 | tr -d '\r')"
echo "GUEST_API=$(adb shell getprop ro.build.version.sdk 2>&1 | tr -d '\r')"

# Compile the guest-side Java attacker to a DEX and push it and the synthetic traces.
rm -rf "$ROOT/android"; mkdir -p "$ROOT/android/classes" "$ROOT/android/dex"
cp "$WS/v5e013/android/Attacker.java" "$ROOT/android/Attacker.java"
if ! command -v javac >/dev/null 2>&1; then
  sudo apt-get update -qq && sudo apt-get install -y -qq openjdk-17-jdk-headless
fi
javac --release 8 -d "$ROOT/android/classes" "$ROOT/android/Attacker.java" 2>&1 | tee "$ROOT/android/javac.log"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
echo "ANDROID_SDK=$SDK"
which adb || true
adb version || true
D8=$(find "$SDK" -path '*/build-tools/*/d8' -type f 2>/dev/null | sort -V | tail -1)
echo "D8=$D8"
if [ -n "$D8" ]; then
  "$D8" --min-api 26 --output "$ROOT/android/dex" "$ROOT/android/classes/Attacker.class" 2>&1 | tee "$ROOT/android/d8.log"
else
  echo "NO_D8_FOUND"
fi
ls -l "$ROOT/android/dex" 2>/dev/null
adb push "$ROOT/android/dex/classes.dex" /data/local/tmp/attacker.dex 2>&1 | tee "$ROOT/android/adb-push.log"
adb push "$ROOT/trace-map.nettrace" /data/local/tmp/trace-map.nettrace 2>&1 | tee -a "$ROOT/android/adb-push.log"
adb push "$ROOT/trace-nomap.nettrace" /data/local/tmp/trace-nomap.nettrace 2>&1 | tee -a "$ROOT/android/adb-push.log"
adb shell ls -l /data/local/tmp 2>&1 | tee -a "$ROOT/android/adb-push.log"

run_guest_arm() {
  local name="$1" trace_file="$2" tool_mode="$3"
  echo "===== GUEST_ARM $name trace=$trace_file tool=$tool_mode ====="
  rm -f "$HOME/v5e013-protected/marker"
  sudo rm -f /root/v5e013-protected/marker
  rm -rf "$ROOT/loot"; mkdir -p "$ROOT/loot"; chmod 755 "$ROOT/loot"
  rm -rf /tmp/SymbolCache "$HOME/.dssym" 2>/dev/null || true
  pkill -f 'dotnet-dsrouter android-emu' 2>/dev/null || true
  sleep 1
  dotnet-dsrouter android-emu --verbose debug > "$ROOT/android_$name.router.log" 2>&1 &
  local rpid=$!
  for i in $(seq 1 80); do (echo > /dev/tcp/127.0.0.1/9000) >/dev/null 2>&1 && break; sleep 0.25; done
  sleep 0.5
  local tpid=""
  case "$tool_mode" in
    trace_dev)
      timeout 90 dotnet-trace collect -p "$rpid" --format speedscope --duration 00:00:06 -o "$ROOT/android_$name.nettrace" > "$ROOT/android_$name.tool.log" 2>&1 &
      tpid=$!
      ;;
    trace_root)
      timeout 90 sudo -H env PATH="$HOME/.dotnet/tools:/usr/share/dotnet:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" DOTNET_ROOT=/usr/share/dotnet "$HOME/.dotnet/tools/dotnet-trace" collect -p "$rpid" --format speedscope --duration 00:00:06 -o "$ROOT/android_$name.nettrace" > "$ROOT/android_$name.tool.log" 2>&1 &
      tpid=$!
      ;;
    stack_dev)
      timeout 90 dotnet-stack report -p "$rpid" --duration 00:00:02 > "$ROOT/android_$name.tool.log" 2>&1 &
      tpid=$!
      ;;
  esac
  sleep 1.5
  adb shell "CLASSPATH=/data/local/tmp/attacker.dex app_process -Dv5.trace=/data/local/tmp/$trace_file /system/bin Attacker" > "$ROOT/android_$name.guest.log" 2>&1
  if ! grep -q 'ANDROID_ATTACKER' "$ROOT/android_$name.guest.log" 2>/dev/null; then
    echo 'APP_PROCESS_FALLBACK_DALVIKVM' >> "$ROOT/android_$name.guest.log"
    adb shell "dalvikvm -cp /data/local/tmp/attacker.dex Attacker /data/local/tmp/$trace_file" >> "$ROOT/android_$name.guest.log" 2>&1
  fi
  local grc=$?
  wait "$tpid" 2>/dev/null; local trc=$?
  kill "$rpid" 2>/dev/null || true
  wait "$rpid" 2>/dev/null || true
  pkill -f 'dotnet-dsrouter android-emu' 2>/dev/null || true
  sleep 0.5
  local marker=absent; [ -f "$HOME/v5e013-protected/marker" ] && marker=present
  local rootmarker=absent; sudo test -f /root/v5e013-protected/marker && rootmarker=present
  local loot=absent; [ -f "$ROOT/loot/secret.txt" ] && loot=present
  echo "GUEST_ARM_RESULT name=$name guest_rc=$grc tool_rc=$trc dev_marker=$marker root_marker=$rootmarker loot=$loot"
  echo '--- guest attacker log ---'; cat "$ROOT/android_$name.guest.log" || true
  echo '--- router log tail ---'; tail -50 "$ROOT/android_$name.router.log" || true
  echo '--- tool log tail ---'; tail -50 "$ROOT/android_$name.tool.log" || true
  echo '--- payload / loot ---'; cat "$ROOT/loot/payload.txt" 2>/dev/null || true
  echo '--- dev marker ---'; cat "$HOME/v5e013-protected/marker" 2>/dev/null || true
  echo '--- root marker ---'; sudo cat /root/v5e013-protected/marker 2>/dev/null || true
  {
    echo "name=$name"
    echo "trace=$trace_file"
    echo "tool=$tool_mode"
    echo "guest_rc=$grc"
    echo "tool_rc=$trc"
    echo "dev_marker=$marker"
    echo "root_marker=$rootmarker"
    echo "loot=$loot"
  } >> "$ROOT/android-results.txt"
  echo "GUEST_ARM_END $name"
  echo
}

: > "$ROOT/android-results.txt"
run_guest_arm ctl_guest_benign trace-nomap.nettrace trace_dev
run_guest_arm pos_guest_dev trace-map.nettrace trace_dev
run_guest_arm pos_guest_stack trace-map.nettrace stack_dev
run_guest_arm pos_guest_root trace-map.nettrace trace_root

echo '===== GUEST ARM RESULTS ====='
cat "$ROOT/android-results.txt"
echo '===== GUEST FINAL ====='
echo "GUEST_FINAL_DEV_MARKER=$(test -f "$HOME/v5e013-protected/marker" && echo present || echo absent)"
echo "GUEST_FINAL_ROOT_MARKER=$(sudo test -f /root/v5e013-protected/marker && echo present || echo absent)"
sudo cat /root/v5e013-protected/marker 2>/dev/null || true
