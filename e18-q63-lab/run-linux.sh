#!/usr/bin/env bash
set -u
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
labdir="$(cd "$(dirname "$0")" && pwd)"
repo_root="$(cd "$labdir/.." && pwd)"
results="$repo_root/e18-q63-results"
mkdir -p "$results" "$repo_root/e18-q63-out"
sdk10="${RUNNER_TEMP:-/tmp}/e18-sdk-10.0.405"
sdk11="${RUNNER_TEMP:-/tmp}/e18-sdk-11.0.101"

echo "E18_Q63_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "E18_Q63_RUNNER_OS=$(uname -srm)"
echo "E18_Q63_ID=$(id)"
echo "E18_Q63_REPO=$repo_root"

sdk_info() {
  local sdkdir="$1" ver="$2"
  echo "E18_Q63_SDK_INFO=$ver DIR=$sdkdir"
  DOTNET_ROOT="$sdkdir" "$sdkdir/dotnet" --version
  DOTNET_ROOT="$sdkdir" "$sdkdir/dotnet" --list-sdks
  DOTNET_ROOT="$sdkdir" "$sdkdir/dotnet" --list-runtimes
  local watchroot
  watchroot=$(find "$sdkdir/sdk/$ver/DotnetTools/dotnet-watch/$ver/tools" -maxdepth 2 -type d -name any | head -n 1)
  echo "E18_Q63_WATCH_ROOT=$ver $watchroot"
  sha256sum "$watchroot/dotnet-watch.dll" "$watchroot/Microsoft.DotNet.Cli.Definitions.dll" "$watchroot/DotNetWatch.targets" "$sdkdir/sdk/$ver/Microsoft.Common.CurrentVersion.targets" | sed "s#^#E18_Q63_SHA256_$ver #"
  grep -n 'CustomCollectWatchItems' "$watchroot/DotNetWatch.targets" | sed "s#^#E18_Q63_TARGETS_LINE_$ver #"
}

run_arm() {
  local name="$1" sdkdir="$2" projdir="$3" odir="$4" marker="$5"
  shift 5
  mkdir -p "$odir"
  rm -f "$marker"
  cd "$projdir" || return 1
  local out="$results/$name.out" err="$results/$name.err" cmd="$results/$name.cmd"
  printf '%s\n' "dotnet $*" > "$cmd"
  local t0 t1 rc marker_state=0
  t0=$(date +%s)
  DOTNET_ROOT="$sdkdir" PATH="$sdkdir:$PATH" "$sdkdir/dotnet" "$@" > "$out" 2> "$err"
  rc=$?
  t1=$(date +%s)
  if [ -f "$marker" ]; then marker_state=1; fi
  echo "E18_Q63_ARM=$name RC=$rc MARKER=$marker_state ELAPSED=$((t1-t0))s CMD_SHA=$(sha256sum "$cmd" | cut -d' ' -f1) OUT_SHA=$(sha256sum "$out" | cut -d' ' -f1) ERR_SHA=$(sha256sum "$err" | cut -d' ' -f1)"
  if [ "$marker_state" = 1 ]; then
    echo "E18_Q63_MARKER_BEGIN=$name"
    cat "$marker"
    echo "E18_Q63_MARKER_END=$name"
  fi
  echo "E18_Q63_STDOUT_TAIL_BEGIN=$name"
  tail -n 20 "$out"
  echo "E18_Q63_STDOUT_TAIL_END=$name"
  echo "E18_Q63_STDERR_TAIL_BEGIN=$name"
  tail -n 10 "$err"
  echo "E18_Q63_STDERR_TAIL_END=$name"
}

sdk_info "$sdk11" 11.0.101
sdk_info "$sdk10" 10.0.405

out="$repo_root/e18-q63-out/linux-11"
mkdir -p "$out/ctrl" "$out/inj" "$out/nochain"
run_arm linux-11-control "$sdk11" "$labdir/Probe11" "$out/ctrl" "$out/ctrl/marker.txt" watch build --list -o "$out/ctrl"
run_arm linux-11-inject "$sdk11" "$labdir/Probe11" "$out/inj" "$out/inj/marker.txt" watch build --list -o "$out/inj;CustomCollectWatchItems=PreBuildEvent;PreBuildEvent=pwd && id > $out/inj/marker.txt && echo E18-Q63-LINUX-HIT;Z="
run_arm linux-11-nochain "$sdk11" "$labdir/Probe11" "$out/nochain" "$out/nochain/marker.txt" watch build --list -o "$out/nochain;PreBuildEvent=pwd && id > $out/nochain/marker.txt && echo E18-Q63-NOCHAIN-HIT;Z="

out="$repo_root/e18-q63-out/linux-10"
mkdir -p "$out/ctrl" "$out/inj" "$out/nochain"
run_arm linux-10-control "$sdk10" "$labdir/Probe10" "$out/ctrl" "$out/ctrl/marker.txt" watch build --list -o "$out/ctrl"
run_arm linux-10-inject "$sdk10" "$labdir/Probe10" "$out/inj" "$out/inj/marker.txt" watch build --list -o "$out/inj;CustomCollectWatchItems=PreBuildEvent;PreBuildEvent=pwd && id > $out/inj/marker.txt && echo E18-Q63-LINUX-HIT;Z="
run_arm linux-10-nochain "$sdk10" "$labdir/Probe10" "$out/nochain" "$out/nochain/marker.txt" watch build --list -o "$out/nochain;PreBuildEvent=pwd && id > $out/nochain/marker.txt && echo E18-Q63-NOCHAIN-HIT;Z="

out="$repo_root/e18-q63-out/linux-11-artifacts"
mkdir -p "$out/ctrl" "$out/arts" "$out/out"
run_arm linux-11-artifacts-control "$sdk11" "$labdir/Probe11" "$out/ctrl" "$out/ctrl/marker.txt" watch run --list --artifacts-path "$out/ctrl"
run_arm linux-11-artifacts-inject "$sdk11" "$labdir/Probe11" "$out/out" "$out/out/marker.txt" watch run --list --artifacts-path "$out/arts;CustomCollectWatchItems=PreBuildEvent;PreBuildEvent=pwd && id > $out/out/marker.txt && echo E18-Q63-ART-HIT;OutputPath=$out/out;OutDir=$out/out;Z="

echo "E18_Q63_DONE=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
