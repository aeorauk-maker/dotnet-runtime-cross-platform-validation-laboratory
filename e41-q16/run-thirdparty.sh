#!/usr/bin/env bash
# E41 Q16 third-party / Microsoft-shipped NuGet package metadata scan.
# Synthetic and inert. Metadata-only scan; no package code is executed.
# No real target, credential, customer data or production system is used.
set -u

WS="${GITHUB_WORKSPACE:-$(pwd)}"
OUT="$WS/e41-q16/out-thirdparty"
PKGS="${RUNNER_TEMP:-/tmp}/e41-q16-pkgs"
mkdir -p "$OUT"
rm -rf "$PKGS"
mkdir -p "$PKGS"
exec > >(tee "$OUT/run-console.log") 2>&1

echo "E41_Q16_THIRDPARTY_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "RUNNER_OS=${RUNNER_OS:-} RUNNER_ARCH=${RUNNER_ARCH:-} RUN_ID=${GITHUB_RUN_ID:-} JOB=${GITHUB_JOB:-}"
uname -a
dotnet --info
dotnet --list-sdks
dotnet --list-runtimes

cd "$WS/e41-q16/Q16Probe" || exit 1
dotnet build Q16Probe.csproj -c Release -f net11.0 -v minimal
BUILD_RC=$?
echo "BUILD_RC=$BUILD_RC"
if [ "$BUILD_RC" -ne 0 ]; then
  echo "E41_Q16_THIRDPARTY_END=BUILD_FAIL"
  exit "$BUILD_RC"
fi
DLL="bin/Release/net11.0/Q16Probe.dll"

PACKAGES=(
  Npgsql
  MySqlConnector
  MySql.Data
  Oracle.ManagedDataAccess.Core
  Microsoft.Data.SqlClient
  System.Data.SQLite.Core
  System.Data.Odbc
  System.Data.OleDb
  FirebirdSql.Data.FirebirdClient
  Microsoft.Data.Sqlite
  Snowflake.Data
  StackExchange.Redis
  MongoDB.Driver
  Dapper
  Hangfire.Core
  Serilog
  NLog
  Microsoft.EntityFrameworkCore
  Newtonsoft.Json
  Azure.Storage.Blobs
  Microsoft.Identity.Client
  Microsoft.IdentityModel.Tokens
  Google.Protobuf
  Grpc.Net.Client
  RabbitMQ.Client
  YamlDotNet
  BouncyCastle.Cryptography
  Polly
  CsvHelper
  AngleSharp
  MailKit
)
printf '%s\n' "${PACKAGES[@]}" > "$OUT/packages-requested.txt"

FETCH="$WS/e41-q16/pkgfetch"
rm -rf "$FETCH"
dotnet new console --framework net11.0 --name PkgFetch --output "$FETCH" > "$OUT/pkg-new.log" 2>&1
if [ ! -f "$FETCH/PkgFetch.csproj" ]; then
  echo "PKG_NEW_FAIL"
  cat "$OUT/pkg-new.log"
  echo "E41_Q16_THIRDPARTY_END=PKG_NEW_FAIL"
  exit 1
fi

for p in "${PACKAGES[@]}"; do
  if dotnet add "$FETCH/PkgFetch.csproj" package "$p" > "$OUT/add-$p.log" 2>&1; then
    echo "PKG_ADD_OK $p"
  else
    echo "PKG_ADD_FAIL $p"
    tail -6 "$OUT/add-$p.log" || true
  fi
done

dotnet list "$FETCH/PkgFetch.csproj" package > "$OUT/pkg-listing.txt" 2>&1 || true
dotnet restore "$FETCH/PkgFetch.csproj" --packages "$PKGS" > "$OUT/pkg-restore.log" 2>&1
echo "PKG_RESTORE_RC=$?"
find "$PKGS" -mindepth 1 -maxdepth 2 -type d | sort | sed "s#^$PKGS/##" > "$OUT/pkgs-dirs.txt" 2>/dev/null || true
echo "PKG_DIR_COUNT=$(find "$PKGS" -mindepth 2 -maxdepth 2 -type d | wc -l)"

echo "--- metadata scan over restored packages ---"
dotnet "$DLL" --mode scan-meta --root "$PKGS" > "$OUT/scan-packages-meta.txt" 2>&1
SCAN_RC=$?
echo "SCANMETA_RC=$SCAN_RC"

echo "--- ILSpy decompilation of metadata Null candidates (best effort) ---"
export DOTNET_ROLL_FORWARD=Major
if dotnet tool install --global ilspycmd > "$OUT/ilspy-install.log" 2>&1; then
  export PATH="$PATH:$HOME/.dotnet/tools"
  mkdir -p "$OUT/decompiled"
  count=0
  grep '^NULLMEMBER' "$OUT/scan-packages-meta.txt" | awk -F'\t' 'NF>=6 {print $4 "\t" $3}' | sort -u | head -150 | while IFS=$'\t' read -r type rel; do
    dll="$PKGS/$rel"
    [ -f "$dll" ] || continue
    safe=$(printf '%s' "$type" | tr '/+' '__' | tr -cd 'A-Za-z0-9_.-')
    [ -n "$safe" ] || safe="type"
    timeout 90 ilspycmd -t "$type" "$dll" > "$OUT/decompiled/$safe.cs" 2>&1 || true
  done
  echo "DECOMPILED_FILES=$(find "$OUT/decompiled" -type f | wc -l)"
else
  echo "ILSPY_INSTALL_FAIL"
  tail -8 "$OUT/ilspy-install.log" || true
fi

cd "$OUT" || exit 1
find . -type f ! -name 'run-console.log' ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS 2>/dev/null || true
echo "E41_Q16_THIRDPARTY_END=OK"
exit 0
