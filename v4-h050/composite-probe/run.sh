#!/usr/bin/env bash
set -euo pipefail
echo "== environment =="
uname -a
openssl version || true
echo "== build/run net11.0 =="
dotnet build -c Release -f net11.0
dotnet run -c Release -f net11.0 --no-build
echo "== build/run net10.0 =="
dotnet build -c Release -f net10.0
dotnet run -c Release -f net10.0 --no-build
