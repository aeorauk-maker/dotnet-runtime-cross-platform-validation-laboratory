#!/usr/bin/env bash
# E41 Q16 inert DataSet TypeLimiter typed-null probe (Linux public runner).
# Synthetic and inert only. No real target, credential, customer data, production
# system or external service is used. Only the public Aeora runner is used.
set -u

WS="${GITHUB_WORKSPACE:-$(pwd)}"
OUT="$WS/e41-q16/out"
mkdir -p "$OUT"
exec > >(tee "$OUT/run-console.log") 2>&1

echo "E41_Q16_LINUX_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "RUNNER_OS=${RUNNER_OS:-} RUNNER_ARCH=${RUNNER_ARCH:-} RUN_ID=${GITHUB_RUN_ID:-} JOB=${GITHUB_JOB:-}"
uname -a
id
echo "--- dotnet --info ---"
dotnet --info
echo "--- dotnet --list-sdks ---"
dotnet --list-sdks
echo "--- dotnet --list-runtimes ---"
dotnet --list-runtimes

cd "$WS/e41-q16/Q16Probe" || exit 1
echo "--- source hashes ---"
sha256sum Program.cs Q16Probe.csproj ../Q16Gadget/Gadget.cs ../Q16Gadget/Q16Gadget.csproj > "$OUT/source-sha256.txt" 2>&1 || true

echo "--- build ---"
dotnet build Q16Probe.csproj -c Release -v minimal
BUILD_RC=$?
echo "BUILD_RC=$BUILD_RC"
if [ "$BUILD_RC" -ne 0 ]; then
  echo "E41_Q16_LINUX_END=BUILD_FAIL"
  exit "$BUILD_RC"
fi

pass=0
fail=0
for tfm in net10.0 net11.0; do
  dll="bin/Release/$tfm/Q16Probe.dll"
  echo "===== RUNTIME $tfm ====="
  if [ ! -f "$dll" ]; then
    echo "MISSING_DLL=$dll"
    fail=$((fail + 1))
    continue
  fi
  dotnet "$dll" --mode info > "$OUT/info-$tfm.txt" 2>&1
  for arm in A B C D E F G H I J K L M N; do
    adir="$OUT/arm-$tfm-$arm"
    mkdir -p "$adir"
    dotnet "$dll" --mode arm --arm "$arm" --base "$adir" > "$OUT/arm-$tfm-$arm.txt" 2>&1
    if grep -q "ARM_RESULT=PASS" "$OUT/arm-$tfm-$arm.txt"; then
      pass=$((pass + 1))
    else
      fail=$((fail + 1))
      echo "ARM_FAIL $tfm $arm"
    fi
  done
  dotnet "$dll" --mode scan-tpa > "$OUT/scan-tpa-$tfm.txt" 2>&1
  dotnet "$dll" --mode scan-shared > "$OUT/scan-shared-$tfm.txt" 2>&1
done

echo "ARMS_PASS=$pass ARMS_FAIL=$fail"

cd "$OUT" || exit 1
find . -type f ! -name 'run-console.log' ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS 2>/dev/null || true
echo "E41_Q16_LINUX_END=$([ "$fail" -eq 0 ] && echo OK || echo ARM_FAIL)"
if [ "$fail" -ne 0 ]; then
  exit 1
fi
