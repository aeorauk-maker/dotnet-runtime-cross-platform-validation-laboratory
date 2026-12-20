#!/usr/bin/env bash
# V5-E019 R1: inert NRBF/preserialized-resource differential and data-only package chain.
# All payloads are inert markers; every path is under /tmp; no real target or data.
set -uo pipefail

P="$(cd "$(dirname "$0")" && pwd)"
OUT=/tmp/e019
rm -rf "$OUT"
mkdir -p "$OUT/feed" "$OUT/pkg-fr/contentFiles/any/any" "$OUT/pkg-neutral/contentFiles/any/any"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1

echo "=== VERSIONS ==="
dotnet --version
dotnet --list-runtimes | sort | head -20

echo "=== BUILD GEN ==="
dotnet build "$P/gen/Gen.csproj" -c Release --nologo -v m || exit 10
GEN="dotnet $P/gen/bin/Release/net11.0/Gen.dll"
EVIL_ASM="EvilLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"
$GEN resources "$OUT/Evil.resources" "$EVIL_ASM" "EvilLib.Evil" || exit 11
$GEN corepatch "$OUT/Evil.resources" "$OUT/EvilCore.resources" || exit 12
$GEN resx "$OUT/Resources.fr.resx" "$EVIL_ASM" "EvilLib.Evil" "Logo" || exit 13
$GEN resx "$OUT/Resources.neutral.resx" "$EVIL_ASM" "EvilLib.Evil" "Logo" || exit 14
$GEN nrbfhex "$EVIL_ASM" "EvilLib.Evil"

echo "=== BUILD CONSUMER ==="
EvilResourcesPath="$OUT/Evil.resources" EvilCoreResourcesPath="$OUT/EvilCore.resources" \
  dotnet build "$P/consumer/Consumer.csproj" -c Release --nologo -v m || exit 15
CONSUMER="$P/consumer/bin/Release/net11.0/Consumer.dll"
$GEN manifest "$P/consumer/bin/Release/net11.0/Consumer.dll" || true
$GEN manifest "$P/consumer/bin/Release/net11.0/EvilLib.dll" || true

run_arm() {
  local name="$1"; shift
  local marker="$OUT/marker-$name.txt"
  rm -f "$marker"
  echo "=== ARM $name ==="
  ( cd "$OUT" && E019_MARKER="$marker" "$@" ) 2>&1 | tee "$OUT/arm-$name.log"
  echo "ARM_RESULT $name marker=$([ -f "$marker" ] && echo yes || echo no)"
  grep -E "EXCEPTION=|GETOBJECT_TYPE=|GETSTRING_|EVIL_|SWITCH\[|MARKER_AFTER=" "$OUT/arm-$name.log" || true
}

run_arm default dotnet "$CONSUMER" object
run_arm benign dotnet "$CONSUMER" benign
run_arm getstring_evil dotnet "$CONSUMER" getstring_evil
echo "=== BUILD DENY-CUSTOM CONSUMER ==="
EvilResourcesPath="$OUT/Evil.resources" EvilCoreResourcesPath="$OUT/EvilCore.resources" dotnet build "$P/consumer/Consumer.csproj" -c Release --nologo -v m -p:DenyCustom=true -p:BaseOutputPath=bin-deny/ || exit 16
DENY="$P/consumer/bin-deny/Release/net11.0/Consumer.dll"
run_arm allowcustom_false dotnet "$DENY" object
run_arm core_reader dotnet "$CONSUMER" core

echo "=== BUILD DATA-ONLY PACKAGES ==="
cp "$OUT/Resources.fr.resx" "$OUT/pkg-fr/contentFiles/any/any/Resources.fr.resx"
cp "$OUT/Resources.neutral.resx" "$OUT/pkg-neutral/contentFiles/any/any/Resources.resx"
cp "$P/data-pkg/Contoso.DataOnly.nuspec" "$OUT/pkg-fr/Contoso.DataOnly.nuspec"
cp "$P/data-pkg-neutral/Contoso.DataOnlyNeutral.nuspec" "$OUT/pkg-neutral/Contoso.DataOnlyNeutral.nuspec"
( cd "$OUT/pkg-fr" && zip -q -r "$OUT/feed/Contoso.DataOnly.1.0.0.nupkg" . ) || exit 20
( cd "$OUT/pkg-neutral" && zip -q -r "$OUT/feed/Contoso.DataOnlyNeutral.1.0.0.nupkg" . ) || exit 21

echo "=== RESTORE + BUILD PKGCONSUMER (satellite chain) ==="
dotnet restore "$P/pkgconsumer/PkgConsumer.csproj" \
  --source "$OUT/feed" --source https://api.nuget.org/v3/index.json --nologo -v m || exit 22
dotnet build "$P/pkgconsumer/PkgConsumer.csproj" -c Release --no-restore --nologo -v m || exit 23
PKG="$P/pkgconsumer/bin/Release/net11.0/PkgConsumer.dll"
find "$P/pkgconsumer/bin/Release/net11.0" -maxdepth 2 -type f | sort || true
$GEN manifest "$P/pkgconsumer/bin/Release/net11.0/PkgConsumer.dll" || true
for f in $(find "$P/pkgconsumer/bin/Release/net11.0" -name '*.resources.dll' | sort); do
  echo "SATELLITE $f"
  $GEN manifest "$f" || true
done

for c in fr fr-FR; do
  marker="$OUT/marker-pkg-$c.txt"
  rm -f "$marker"
  echo "=== ARM package-$c ==="
  ( cd "$OUT" && E019_MARKER="$marker" dotnet "$PKG" "$c" ) 2>&1 | tee "$OUT/arm-pkg-$c.log"
  echo "ARM_RESULT package-$c marker=$([ -f "$marker" ] && echo yes || echo no)"
  grep -E "EXCEPTION=|GETOBJECT_TYPE=|EVIL_|SWITCH\[|MARKER_|NEUTRAL_LOGO=" "$OUT/arm-pkg-$c.log" || true
done


echo "=== NET10 PACKAGE ARM (SDK 10.0.405, runtime 10.0.16) ==="
( cd "$P/pkgconsumer10" && dotnet --version && dotnet restore PkgConsumer10.csproj --source "$OUT/feed" --source https://api.nuget.org/v3/index.json --nologo -v m && dotnet build PkgConsumer10.csproj -c Release --no-restore --nologo -v m ) || exit 24
PKG10="$P/pkgconsumer10/bin/Release/net10.0/PkgConsumer10.dll"
marker10="$OUT/marker-pkg10-fr.txt"; rm -f "$marker10"
echo "=== ARM package-net10-fr ==="
( cd "$OUT" && E019_MARKER="$marker10" dotnet "$PKG10" fr ) 2>&1 | tee "$OUT/arm-pkg10-fr.log"
echo "ARM_RESULT package-net10-fr marker=$([ -f "$marker10" ] && echo yes || echo no)"
grep -E "EXCEPTION=|GETOBJECT_TYPE=|EVIL_|SWITCH\[|MARKER_|NEUTRAL_LOGO=" "$OUT/arm-pkg10-fr.log" || true

echo "=== CONTROL: neutral package .resx collides with app Resources.resx ==="
dotnet restore "$P/pkgconsumer/PkgConsumer.csproj" -p:UseNeutralPackage=true \
  --source "$OUT/feed" --source https://api.nuget.org/v3/index.json --nologo -v m || exit 30
dotnet build "$P/pkgconsumer/PkgConsumer.csproj" -c Release --no-restore -p:UseNeutralPackage=true \
  --nologo -v m > "$OUT/collision.log" 2>&1
COLLISION_EXIT=$?
echo "COLLISION_EXIT=$COLLISION_EXIT"
grep -E "error|duplicate|CS1508|MSB3577|already" "$OUT/collision.log" | head -20 || true
tail -20 "$OUT/collision.log" || true

echo "=== DONE R1 ==="
