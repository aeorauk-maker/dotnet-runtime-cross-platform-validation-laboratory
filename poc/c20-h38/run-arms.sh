#!/usr/bin/env bash
set -euo pipefail

C20_DIR=/tmp/c20
DOTNET="${C20_DOTNET:-/opt/c20/dotnet/dotnet}"
APP="${C20_APP:-/opt/c20/app/C20KerberosPool.dll}"
export KRB5_CONFIG="$C20_DIR/krb5.conf"

echo "C20_RUN_ENV utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) kernel=$(uname -srm)"
echo "C20_DOTNET_VERSION $("$DOTNET" --version)"
echo "C20_KRB5_CONFIG_SHA256 $(sha256sum "$C20_DIR/krb5.conf" | cut -d' ' -f1)"

for arm in single_alice_off single_bob_off same_alice_on_v1 switch_off_v1 switch_on_v1 switch_clear_v1 switch_on_v2 switch_clear_v2; do
  trace="$C20_DIR/krb5-trace-$arm.log"
  : > "$trace"
  echo "===== C20_ARM $arm BEGIN ====="
  set +e
  env C20_RUN_ID="${C20_RUN_ID:?}" C20_MODE="$arm" C20_SERVER="sql.example.local,1433" \
    KRB5_CONFIG="$C20_DIR/krb5.conf" KRB5_TRACE="$trace" \
    "$DOTNET" "$APP"
  rc=$?
  set -e
  echo "C20_ARM_EXIT arm=$arm rc=$rc"
  # The MIT krb5 trace distinguishes a fresh TGS request from a pool checkout.
  tgs=$(grep -c 'TGS request' "$trace" 2>/dev/null || true)
  echo "C20_TGS_REQUEST_COUNT arm=$arm count=$tgs"
  echo "===== C20_ARM $arm END ====="
done

echo "C20_ALL_ARMS_DONE utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
