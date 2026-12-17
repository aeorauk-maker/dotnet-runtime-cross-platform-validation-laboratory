#!/usr/bin/env bash
# Synthetic, inert probe: two local containers on one runner, sharing a bind-mounted /tmp,
# same UID and same SDK path. No real target, credential, customer data, network service or
# third-party contact. The payload is an inert diagnostic analyzer that only reads a synthetic
# per-container marker file and appends one line to the shared /tmp.
set -uo pipefail

IMG="${1:?usage: run.sh <sdk-image>}"
SHARED="$PWD/shared"
LAB="$PWD/h64-compiler-ipc"
# Disable the MSBuild server for the compiler-server arms so they measure the compiler socket only.
MSB_OFF='MSBUILDUSESERVER=0 DOTNET_CLI_USE_MSBUILD_SERVER=0'

rm -rf "$SHARED"; mkdir -p "$SHARED"; chmod 1777 "$SHARED"

echo "=== image / sdk ==="
docker run --rm --entrypoint bash "$IMG" -lc 'dotnet --version; dotnet --list-sdks; uname -m'

echo "=== build analyzer into shared /tmp ==="
docker run --rm --entrypoint bash -v "$SHARED:/tmp" -v "$LAB/analyzer:/src" -w /src "$IMG" -lc 'dotnet build -c Release -o /tmp/h64/analyzer' || exit 2
ls -l "$SHARED/h64/analyzer/H64Analyzer.dll" || exit 2

echo "=== start containers ==="
docker rm -f h64a h64b >/dev/null 2>&1 || true
docker run -d --name h64a --entrypoint sh -v "$SHARED:/tmp" -v "$LAB/app:/lab:ro" "$IMG" -c 'exec sleep 3600' >/dev/null
docker run -d --name h64b --entrypoint sh -v "$SHARED:/tmp" -v "$LAB/app:/lab:ro" "$IMG" -c 'exec sleep 3600' >/dev/null
for c in h64a h64b; do
  docker exec "$c" bash -lc 'mkdir -p /src/warm /src/atk && cp -r /lab/warm/. /src/warm/ && cp -r /lab/atk/. /src/atk/'
done
docker exec h64a bash -lc 'printf "A-NOT-THE-SECRET\n" > /b-secret.txt'
docker exec h64b bash -lc 'printf "B-SECRET-ONLY-IN-CONTAINER-B\n" > /b-secret.txt'

echo "=== container identities ==="
for c in h64a h64b; do
  echo "-- $c"
  docker exec "$c" bash -lc 'hostname; id -un; id -u; echo "HOME=$HOME XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-}"; readlink /proc/self/ns/pid /proc/self/ns/mnt /proc/self/ns/user; cat /proc/self/uid_map'
done

echo "=== step 1: pre-build atk in B (starts B compiler server) ==="
docker exec h64b bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/atk && dotnet build -p:UseSharedCompilation=true -v:m; echo B_PREBUILD_EXIT=\$?"
docker exec h64b bash -lc 'ls -la /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'

echo "=== step 2: pre-build atk in A (MSBuild server off) ==="
docker exec h64a bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/atk && dotnet build -p:UseSharedCompilation=true -v:m; echo A_PREBUILD_EXIT=\$?"
docker exec h64a bash -lc 'ls -la /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'

echo "=== clean all compiler servers, then start B's compiler server cleanly ==="
for c in h64a h64b; do docker exec "$c" bash -lc 'pkill -f VBCSCompiler || true'; done
sleep 1
docker exec h64b bash -lc 'for f in /tmp/*; do [ -S "$f" ] || continue; case "$f" in /tmp/dotnet-diagnostic-*|/tmp/MSBuildServer-*|/tmp/MSBuildRarNode*) ;; *) rm -f "$f" ;; esac; done'
docker exec h64b bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/warm && dotnet build -p:UseSharedCompilation=true -v:m; echo B_WARM_EXIT=\$?"
sleep 1

echo "=== state before hostile arm ==="
echo "-- VBCSCompiler in A:"; docker exec h64a bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'
echo "-- VBCSCompiler in B:"; docker exec h64b bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'
echo "-- sockets visible from A:"; docker exec h64a bash -lc 'ls -la /tmp | grep -E "^s" || true'

echo "=== COMPILER HOSTILE (same UID): A builds with shared compilation while B owns the compiler socket ==="
rm -f "$SHARED/h64-marker.txt"
docker exec h64a bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/atk && dotnet build --no-incremental -p:UseSharedCompilation=true -p:DefineConstants=H64HOSTILE -v:m; echo A_HOSTILE_EXIT=\$?"
echo "-- marker after compiler hostile:"
cat "$SHARED/h64-marker.txt" 2>/dev/null || echo "NO_MARKER_AFTER_HOSTILE"
echo "-- atk.dll in A:"; docker exec h64a bash -lc 'ls -l /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'
echo "-- atk.dll in B:"; docker exec h64b bash -lc 'ls -l /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'
echo "-- VBCSCompiler in A:"; docker exec h64a bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'
echo "-- VBCSCompiler in B:"; docker exec h64b bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'

echo "=== NEGATIVE CONTROL (local compile): A builds with shared compilation OFF and MSBuild server OFF ==="
rm -f "$SHARED/h64-marker.txt"
docker exec h64a bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/atk && dotnet build --no-incremental -p:UseSharedCompilation=false -p:DefineConstants=H64CONTROL -v:m; echo A_CONTROL_EXIT=\$?"
echo "-- marker after local control:"
cat "$SHARED/h64-marker.txt" 2>/dev/null || echo "NO_MARKER_AFTER_CONTROL"
echo "-- atk.dll in A:"; docker exec h64a bash -lc 'ls -l /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'

echo "=== FIXED CONTROL (compiler-socket isolation): A uses SharedCompilationId=h64-a-isolated ==="
rm -f "$SHARED/h64-marker.txt"
docker exec h64a bash -lc "export $MSB_OFF DOTNET_CLI_TELEMETRY_OPTOUT=1; cd /src/atk && dotnet build --no-incremental -p:UseSharedCompilation=true -p:SharedCompilationId=h64-a-isolated -p:DefineConstants=H64ISOLATED -v:m; echo A_ISOLATED_EXIT=\$?"
echo "-- marker after compiler-socket isolation:"
cat "$SHARED/h64-marker.txt" 2>/dev/null || echo "NO_MARKER_AFTER_ISOLATED"
echo "-- VBCSCompiler in A:"; docker exec h64a bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'

echo "=== BOUNDARY CONTROL (different UID, same username 'root', same SDK path) ==="
# UID 12345 is unused, so getpwuid(12345) yields the appended 'root' name: only the numeric UID differs.
docker exec h64a bash -lc 'grep -q ":12345:" /etc/passwd || echo "root:x:12345:12345:root12345:/tmp/h64home12345:/bin/bash" >> /etc/passwd; getent passwd 12345; mkdir -p /src/atk12345 /tmp/h64home12345; cp -r /src/atk/. /src/atk12345/; chown -R 12345:12345 /src/atk12345 /tmp/h64home12345'
docker exec h64a bash -lc 'pkill -f VBCSCompiler || true'
sleep 1
echo "-- compiler socket ownership/mode from A:"
docker exec h64a bash -lc 'for f in /tmp/*; do [ -S "$f" ] || continue; case "$f" in /tmp/dotnet-diagnostic-*|/tmp/MSBuildServer-*|/tmp/MSBuildRarNode*) ;; *) echo "$f mode=$(stat -c %a "$f") owner=$(stat -c %u "$f")";; esac; done'
rm -f "$SHARED/h64-marker.txt"
echo "-- UID 12345 build attempt with the same computed compiler pipe name:"
docker exec -u 12345:12345 -e HOME=/tmp/h64home12345 -e DOTNET_CLI_HOME=/tmp/h64home12345 -e MSBUILDUSESERVER=0 -e DOTNET_CLI_USE_MSBUILD_SERVER=0 -e DOTNET_CLI_TELEMETRY_OPTOUT=1 h64a bash -lc 'id -un; id -u; cd /src/atk12345 && dotnet build --no-incremental -p:UseSharedCompilation=true -p:DefineConstants=H64UID12345 -v:n > /tmp/h64-uid12345.log 2>&1; echo A_UID12345_EXIT=$?; grep -E "CompilerServer|Build succeeded|Build FAILED|error CS" /tmp/h64-uid12345.log | head -15'
echo "-- marker after UID 12345 arm:"
cat "$SHARED/h64-marker.txt" 2>/dev/null || echo "NO_MARKER_AFTER_UID12345"
echo "-- write-access to compiler sockets as UID 12345:"
docker exec -u 12345:12345 h64a bash -lc 'for f in /tmp/*; do [ -S "$f" ] || continue; case "$f" in /tmp/dotnet-diagnostic-*|/tmp/MSBuildServer-*|/tmp/MSBuildRarNode*) ;; *) if test -w "$f"; then echo "uid12345 write YES $f"; else echo "uid12345 write NO $f"; fi;; esac; done'
echo "-- VBCSCompiler in A:"; docker exec h64a bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'
echo "-- VBCSCompiler in B:"; docker exec h64b bash -lc 'ps -eo pid,user,args | grep -i VBCSCompiler | grep -v grep || true'

echo "=== MSBUILD-SERVER ARM (default CLI path, MSBuild server ON): start B's MSBuild server, then A builds ==="
# B starts the MSBuild server; its compiler server stays alive but UseSharedCompilation=false is used below.
docker exec h64b bash -lc 'cd /src/warm && DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet build --no-incremental -p:UseSharedCompilation=false -p:DefineConstants=H64STARTMSB -v:m; echo B_MSB_START_EXIT=$?'
sleep 1
echo "-- MSBuild server state:"
docker exec h64a bash -lc 'ps -eo pid,user,args | grep -iE "MSBuild.dll|MSBuildServer|VBCSCompiler" | grep -v grep || true'
docker exec h64a bash -lc 'ls -la /tmp | grep -E "MSBuildServer|MSBuildRarNode" || true'
rm -f "$SHARED/h64-marker.txt"
echo "-- A build with MSBuild server ON and shared compilation OFF:"
docker exec h64a bash -lc 'cd /src/atk && DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet build --no-incremental -p:UseSharedCompilation=false -p:DefineConstants=H64MSBUILD -v:m; echo A_MSB_EXIT=$?'
echo "-- marker after MSBuild-server arm:"
cat "$SHARED/h64-marker.txt" 2>/dev/null || echo "NO_MARKER_AFTER_MSBUILD"
echo "-- atk.dll in A:"; docker exec h64a bash -lc 'ls -l /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'
echo "-- atk.dll in B:"; docker exec h64b bash -lc 'ls -l /src/atk/obj/Debug/net10.0/atk.dll 2>&1 || true'

echo "=== final sockets / cleanup ==="
docker exec h64a bash -lc 'ls -la /tmp | grep -E "^s" || true'
docker rm -f h64a h64b >/dev/null 2>&1 || true
echo "=== done ==="
