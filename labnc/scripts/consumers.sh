#!/usr/bin/env bash
# Library-consumer leg: real gRPC (Grpc.Net.Client) and SignalR
# (Microsoft.AspNetCore.SignalR.Client) clients against the identity under test.
#
# Each run starts an in-process Kestrel HTTPS server presenting the CN-only leaf for
# svc-b.lab.test and then drives the stock client libraries. The only trust input is the
# documented X509ChainPolicy.CustomRootTrust anchor (custom run) or the platform trust store
# (system run). Windows/Linux are controls.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$ROOT/work"
OUT="$WORK/out"
rm -rf "$WORK"
mkdir -p "$OUT" "$WORK/build-namecheck" "$WORK/build-consumers"
OSNAME="${RUNNER_OS:-$(uname -s)}"
case "$OSNAME" in
  macOS) PLAT=macos ;;
  Windows) PLAT=windows ;;
  Linux) PLAT=linux ;;
  *) PLAT=other ;;
esac
DOTNET="${DOTNET:-dotnet}"
export NUGET_CERT_REVOCATION_MODE=offline DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

M="$OUT/consumers-$PLAT.txt"
: > "$M"
note() { printf '%s\n' "$*" | tee -a "$M"; }
hr() { note "------------------------------------------------------------------------"; }

note "== environment =="
note "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) platform=$PLAT runner_os=$OSNAME dotnet=$($DOTNET --version 2>&1)"
note "uname=$(uname -a 2>/dev/null || echo n/a)"
hr

note "== build harness and consumer client =="
{ "$DOTNET" build "$ROOT/NameCheck/NameCheck.csproj" -c Release -o "$WORK/build-namecheck" -v minimal --nologo; } >>"$M" 2>&1
{ "$DOTNET" build "$ROOT/Consumers/Consumers.csproj" -c Release -o "$WORK/build-consumers" -v minimal --nologo; } >>"$M" 2>&1
[ -f "$WORK/build-consumers/Consumers.dll" ] || { note "FATAL: consumer build/restore failed"; exit 1; }
note "built NameCheck + Consumers"
hr

note "== generate disposable PKI =="
"$DOTNET" "$WORK/build-namecheck/NameCheck.dll" gen "$WORK/pki" 2>&1 | tee -a "$M"
P="$WORK/pki"
hr

note "== run-custom: CustomRootTrust anchor (attack shape) =="
"$DOTNET" "$WORK/build-consumers/Consumers.dll" run-custom "$P/root.pem" "$P/ca.pem" \
  "$P/leaves/cn-outside.pem" "$P/leaves/cn-outside.key" 2>&1 | tee -a "$M" | tee "$OUT/consumers-custom-$PLAT.txt" >/dev/null
hr

note "== run-custom-negative: wrong root (control) =="
"$DOTNET" "$WORK/build-consumers/Consumers.dll" run-custom "$P/root2.pem" "$P/ca.pem" \
  "$P/leaves/cn-outside.pem" "$P/leaves/cn-outside.key" 2>&1 | tee -a "$M" | tee "$OUT/consumers-negative-$PLAT.txt" >/dev/null
hr

note "== install lab root in the platform trust store =="
TRUST=failed
case "$PLAT" in
  macos)
    if sudo -n security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$P/root.cer" >>"$M" 2>&1; then TRUST=installed
    elif sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$P/root.cer" >>"$M" 2>&1; then TRUST=installed; fi ;;
  linux)
    if sudo cp "$P/root.pem" /usr/local/share/ca-certificates/lab-interop-root.crt >>"$M" 2>&1 \
       && sudo update-ca-certificates >>"$M" 2>&1; then TRUST=installed; fi ;;
  windows)
    CERT="$P/root.cer"
    command -v cygpath >/dev/null 2>&1 && CERT="$(cygpath -w "$P/root.cer")"
    if certutil -addstore -f Root "$CERT" >>"$M" 2>&1; then TRUST=installed
    elif certutil -user -addstore -f Root "$CERT" >>"$M" 2>&1; then TRUST=installed; fi ;;
esac
note "trust_install=$TRUST"

HOSTS=/etc/hosts
if [ "$PLAT" = windows ]; then HOSTS="/c/Windows/System32/drivers/etc/hosts"; fi
HOSTS_OK=no
if [ "$PLAT" = windows ]; then
  printf '\r\n127.0.0.1 svc-b.lab.test\r\n' >> "$HOSTS" 2>>"$M" && HOSTS_OK=yes
else
  echo "127.0.0.1 svc-b.lab.test" | sudo tee -a "$HOSTS" >>"$M" 2>&1 && HOSTS_OK=yes
fi
note "hosts_route=$HOSTS_OK"
hr

note "== run-system: ambient platform trust =="
"$DOTNET" "$WORK/build-consumers/Consumers.dll" run-system "$P/ca.pem" \
  "$P/leaves/cn-outside.pem" "$P/leaves/cn-outside.key" 2>&1 | tee -a "$M" | tee "$OUT/consumers-system-$PLAT.txt" >/dev/null
hr

note "== summary =="
count() { grep -c "$2" "$1" 2>/dev/null || true; }
CC="$OUT/consumers-custom-$PLAT.txt"
CN="$OUT/consumers-negative-$PLAT.txt"
CS="$OUT/consumers-system-$PLAT.txt"
C_GRPC=$(count "$CC" '"mode":"grpc","accepted":true')
C_SIR=$(count "$CC" '"mode":"signalr","accepted":true')
N_GRPC=$(count "$CN" '"mode":"grpc","accepted":true')
N_SIR=$(count "$CN" '"mode":"signalr","accepted":true')
S_GRPC=$(count "$CS" '"mode":"grpc","accepted":true')
S_SIR=$(count "$CS" '"mode":"signalr","accepted":true')
S_AUTH=$(count "$CS" '"authorization_present":true')
SUMMARY="$OUT/summary-consumers-$PLAT.json"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$SUMMARY" <<JSONEOF
{
  "leg": "consumers",
  "platform": "$PLAT",
  "runner_os": "$OSNAME",
  "utc": "$NOW",
  "sdk_version": "$($DOTNET --version 2>&1 | tail -1)",
  "trust_install": "$TRUST",
  "hosts_route": "$HOSTS_OK",
  "custom_accepted_grpc": $([ "$C_GRPC" -gt 0 ] && echo true || echo false),
  "custom_accepted_signalr": $([ "$C_SIR" -gt 0 ] && echo true || echo false),
  "negative_accepted_grpc": $([ "$N_GRPC" -gt 0 ] && echo true || echo false),
  "negative_accepted_signalr": $([ "$N_SIR" -gt 0 ] && echo true || echo false),
  "system_accepted_grpc": $([ "$S_GRPC" -gt 0 ] && echo true || echo false),
  "system_accepted_signalr": $([ "$S_SIR" -gt 0 ] && echo true || echo false),
  "system_requests_with_authorization": $S_AUTH
}
JSONEOF
cat "$SUMMARY" | tr -d '\n' | tee -a "$M" > /dev/null
echo >> "$M"
note "LEG_SUMMARY consumers $PLAT $(cat "$SUMMARY" 2>/dev/null | tr -d '\n' | cut -c1-300)"
note "== END =="
