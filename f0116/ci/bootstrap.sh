#!/bin/bash
# Build the x64 lab (stock Kestrel 10.0.16 + 11.0.1, unmodified Envoy 1.40.2, Traefik 3.5) and assemble W for the GitHub-hosted runner.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=${W:-$PWD/work}
echo "== host: $(uname -a)"; date -u
echo "== W=$W"
mkdir -p "$W"/{bin,cl,conf,logs,results,provenance,srv/bin/Release,yarp/bin/Release/net10.0}
echo "== docker build lab image"
docker build -t f0116-lab:latest -f "$ROOT/dockerfiles/Dockerfile.lab" "$ROOT/dockerfiles" >/dev/null
echo "== publish server (net10.0 with SDK 10.0.405, net11.0 with SDK 11.0.101)"
rm -rf /tmp/f0116-build && mkdir -p /tmp/f0116-build
docker run --rm -v "$ROOT/src:/src" -v /tmp/f0116-build:/out -w /src mcr.microsoft.com/dotnet/sdk:10.0.405 sh -c 'DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet publish srv.csproj -c Release -f net10.0 -p:TargetFrameworks=net10.0 -o /out/net10' >"$W/provenance/publish-net10.log" 2>&1 || { tail -40 "$W/provenance/publish-net10.log"; exit 1; }
docker run --rm -v "$ROOT/src:/src" -v /tmp/f0116-build:/out -w /src mcr.microsoft.com/dotnet/sdk:11.0.101 sh -c 'DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet publish srv.csproj -c Release -f net11.0 -p:TargetFrameworks=net11.0 -o /out/net11' >"$W/provenance/publish-net11.log" 2>&1 || { tail -40 "$W/provenance/publish-net11.log"; exit 1; }
cp -R /tmp/f0116-build/net10/. "$W/srv/bin/Release/net10.0/"
cp -R /tmp/f0116-build/net11/. "$W/srv/bin/Release/net11.0/"
echo "== publish YARP 2.3.0"
docker run --rm -v "$ROOT/yarp:/src" -v /tmp/f0116-build:/out -w /src mcr.microsoft.com/dotnet/sdk:10.0.405 sh -c 'DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet publish yarp.csproj -c Release -f net10.0 -o /out/yarp' >"$W/provenance/publish-yarp.log" 2>&1 || { tail -60 "$W/provenance/publish-yarp.log"; exit 1; }
cp -R /tmp/f0116-build/yarp/. "$W/yarp/bin/Release/net10.0/"
echo "== extract Envoy 1.40.2 and Traefik 3.5"
docker create --name f0116-x-envoy f0116-lab:latest >/dev/null
docker cp f0116-x-envoy:/usr/local/bin/envoy "$W/bin/envoy140"
docker rm f0116-x-envoy >/dev/null
docker pull -q traefik:v3.5 >/dev/null
docker create --name f0116-x-traefik traefik:v3.5 >/dev/null
docker cp f0116-x-traefik:/usr/local/bin/traefik "$W/bin/traefik"
docker rm f0116-x-traefik >/dev/null
echo "== assemble work dir"
cp "$ROOT"/src/{atk4.py,atk5.py,users.py,chain.py,gwonly_inside.sh} "$W/cl/"
cp "$ROOT"/gwonly/gwonly.py "$W/cl/"
cp "$ROOT"/old/up_final.py "$W/"
cp "$ROOT"/src/{inside.sh,gwup.sh} "$W/"
cp "$ROOT"/src/{envoy-defaulth2c.yaml,envoy-edge.yaml,traefik.yaml,traefik-dyn.yaml,haproxy.cfg} "$W/conf/"
cp "$ROOT"/runners/{runlocal.sh,run_gwonly.sh} "$W/"
cp "$ROOT"/src/chain.py "$W/cl/"
chmod +x "$W"/runlocal.sh "$W"/run_gwonly.sh "$W"/inside.sh "$W"/gwup.sh "$W/cl/gwonly_inside.sh"
echo "== provenance"
{
  echo "date_utc: $(date -u +%FT%TZ)"
  echo "host: $(uname -a)"
  echo "arch: $(uname -m)"
  echo "docker_server: $(docker version --format '{{.Server.Version}}')"
  docker image inspect --format 'image f0116-lab:latest id={{.Id}} created={{.Created}}' f0116-lab:latest
  docker image inspect --format 'image envoyproxy/envoy:v1.40.2 id={{.Id}} arch={{.Architecture}} created={{.Created}}' envoyproxy/envoy:v1.40.2
  docker image inspect --format 'image traefik:v3.5 id={{.Id}} arch={{.Architecture}} created={{.Created}}' traefik:v3.5
  echo "== runtimes and Kestrel hashes inside f0116-lab (x64)"
  docker run --rm f0116-lab:latest sh -c 'uname -m; dotnet --list-runtimes; sha256sum /usr/share/dotnet/shared/Microsoft.AspNetCore.App/10.0.16/Microsoft.AspNetCore.Server.Kestrel.Core.dll /usr/share/dotnet/shared/Microsoft.AspNetCore.App/11.0.1/Microsoft.AspNetCore.Server.Kestrel.Core.dll'
  echo "== binaries"
  sha256sum "$W/bin/envoy140" "$W/bin/traefik" "$W/yarp/bin/Release/net10.0/yarp.dll"
} > "$W/provenance/hashes.txt"
cat "$W/provenance/hashes.txt"
