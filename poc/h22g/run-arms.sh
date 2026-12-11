#!/usr/bin/env bash
# H22 G inert runner: antiforgery consumer matrix on shipped ASP.NET Core 10.0.16 / 11.0.1.
# One factor per leg: the shipped runtime/ASP.NET shared framework train; config = token middleware on/off.
# Loopback only, no external network, no files, no secrets.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/out"

curl -sSL https://dot.net/v1/dotnet-install.sh -o /tmp/di-h22g.sh; chmod +x /tmp/di-h22g.sh
for v in 10.0.16 11.0.1; do
  d="$ROOT/.dn-$v"
  [ -x "$d/dotnet" ] || bash /tmp/di-h22g.sh --runtime dotnet --version "$v" --install-dir "$d" --no-path >"/tmp/i-$v-net.log" 2>&1 || true
  bash /tmp/di-h22g.sh --runtime aspnetcore --version "$v" --install-dir "$d" --no-path >"/tmp/i-$v-asp.log" 2>&1 || true
done

for v in 10.0.16 11.0.1; do
  d="$ROOT/.dn-$v"
  [ -x "$d/dotnet" ] || { echo "H22G|train=$v|BLOCKED-runtime"; continue; }
  echo "H22G|train=$v|installed=$(DOTNET_ROOT="$d" "$d/dotnet" --list-runtimes 2>/dev/null | awk '/Microsoft\.(NETCore|AspNetCore)\.App/{print $1"="$2}' | tr '\n' ',')"
  if [ "$v" = "10.0.16" ]; then rf=Disable; else rf=LatestMajor; fi
  for cfg in auto useantiforgery; do
    if [ "$cfg" = "useantiforgery" ]; then ua=1; else ua=0; fi
    echo "H22G|train=$v|config=$cfg|begin"
    H22G_USE_ANTIFORGERY="$ua" DOTNET_ROOT="$d" DOTNET_MULTILEVEL_LOOKUP=0 DOTNET_ROLL_FORWARD="$rf" \
      "$d/dotnet" "$OUT/h22g.dll" > "$ROOT/h22g-$v-$cfg.txt" 2>&1
    echo "H22G|train=$v|config=$cfg|rc=$?|lines=$(wc -l < "$ROOT/h22g-$v-$cfg.txt")"
    grep -E '^(HDR|CASE)\|' "$ROOT/h22g-$v-$cfg.txt" || true
  done
done
