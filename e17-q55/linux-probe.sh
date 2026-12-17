#!/usr/bin/env bash
# E17 Q55 - synthetic/inert dotnet publish --manifest path-injection probe.
# Runs only on an Aeora public GitHub runner. No external target, real
# credential, customer data or production system is contacted or used.
set -u

OUT="${GITHUB_WORKSPACE:-$(pwd)}/e17-q55/out"
mkdir -p "$OUT"
exec > >(tee "$OUT/linux-probe.log") 2>&1

LAB="${RUNNER_TEMP:-/tmp}/e17-q55"
failures=0

echo "E17_Q55_LINUX_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "RUNNER_OS=${RUNNER_OS:-} RUNNER_ARCH=${RUNNER_ARCH:-} RUN_ID=${GITHUB_RUN_ID:-} JOB=${GITHUB_JOB:-}"
uname -a
id

echo "--- dotnet --info ---"
dotnet --info
echo "--- dotnet --list-sdks ---"
dotnet --list-sdks

sdk_root_for() {
  dotnet --list-sdks | awk -v v="$1" '$1 == v {
    line = $0
    sub(/^[^[]*\[/, "", line)
    sub(/\].*$/, "", line)
    print line
    exit
  }'
}

echo "--- served-bit hashes ---"
for v in 11.0.101 10.0.405; do
  root="$(sdk_root_for "$v")"
  if [ -z "$root" ] || [ ! -d "$root/$v" ]; then
    echo "SDK_MISSING=$v"
    failures=$((failures + 1))
    continue
  fi
  echo "SDK_DIR[$v]=$root/$v"
  for f in dotnet.dll Microsoft.DotNet.Cli.Definitions.dll Microsoft.DotNet.Cli.Utils.dll Microsoft.DotNet.ProjectTools.dll; do
    p="$root/$v/$f"
    if [ -f "$p" ]; then
      sha256sum "$p"
    else
      echo "MISSING=$p"
      failures=$((failures + 1))
    fi
  done
done

rm -rf "$LAB"
mkdir -p "$LAB"

make_project() {
  local dir="$1" tfm="$2" version="$3" extra="${4:-}"
  mkdir -p "$dir"
  cat > "$dir/global.json" <<EOF
{"sdk":{"version":"$version","rollForward":"disable"}}
EOF
  cat > "$dir/Probe.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$tfm</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    $extra
  </PropertyGroup>
</Project>
EOF
  printf 'System.Console.WriteLine("E17 Q55 inert probe");\n' > "$dir/Program.cs"
  printf '<StoreArtifacts />\n' > "$dir/valid.xml"
}

# run_arm name dir marker command...
run_arm() {
  local name="$1" dir="$2" marker="$3" expect="$4"
  shift 4
  local log="$OUT/$name.log"
  local ver
  echo "--- ARM $name expect_marker=$expect"
  printf 'CMD:'
  printf ' %q' "$@"
  printf '\nDIR=%s\n' "$dir"
  ver="$(cd "$dir" && dotnet --version 2>&1)"
  printf '%s\n' "$ver" > "$OUT/$name.sdk-version.txt"
  (cd "$dir" && "$@") > "$log" 2>&1
  local rc=$?
  local marker_path
  marker_path="$(find "$dir" -type d -name "$marker" -print -quit 2>/dev/null || true)"
  local present="ABSENT"
  if [ -n "$marker_path" ]; then present="PRESENT"; fi
  echo "ARM=$name SDK_VERSION=$ver RC=$rc MARKER=$present EXPECT=$expect LOG_SHA256=$(sha256sum "$log" | awk '{print $1}')"
  if [ "$present" != "$expect" ]; then
    failures=$((failures + 1))
  fi
  if [ -n "$marker_path" ]; then
    echo "MARKER_PATH=$marker_path"
    ls -ld "$marker_path" || true
  fi
  echo "EVENT_LINES_BEGIN"
  grep -n -A2 -E 'PreBuildEvent:|PostBuildEvent:' "$log" | head -20 || true
  echo "EVENT_LINES_END"
}

for spec in "11.0.101 net11.0 11" "10.0.405 net10.0 10"; do
  set -- $spec
  version="$1"; tfm="$2"; n="$3"

  base="$LAB/$n"

  # 1. Benign control: documented --manifest path, no injected property.
  make_project "$base/control" "$tfm" "$version"
  run_arm "${n}-control" "$base/control" "E17M${n}CONTROL" "ABSENT" \
    dotnet publish -c Release --manifest valid.xml --verbosity normal

  # 2. Direct injection of one quoted argv value.
  make_project "$base/direct" "$tfm" "$version"
  direct="valid.xml;PreBuildEvent=mkdir E17M${n}DIRECT;PostBuildEvent=whoami;X="
  run_arm "${n}-direct" "$base/direct" "E17M${n}DIRECT" "PRESENT" \
    dotnet publish -c Release --manifest "$direct" --verbosity normal

  # 3. Missing first manifest path: the command must still execute before the
  #    publish later fails opening the manifest.
  make_project "$base/missing" "$tfm" "$version"
  missing="missing.xml;PreBuildEvent=mkdir E17M${n}MISSING;PostBuildEvent=whoami;X="
  run_arm "${n}-missing" "$base/missing" "E17M${n}MISSING" "PRESENT" \
    dotnet publish -c Release --manifest "$missing" --verbosity normal

  # 4. Negative control that the same text in the project property is data,
  #    not an MSBuild command-line global property.
  make_project "$base/prop" "$tfm" "$version" \
    "<TargetManifestFiles>valid.xml;PreBuildEvent=mkdir E17M${n}PROP;PostBuildEvent=whoami;X=</TargetManifestFiles>"
  run_arm "${n}-prop" "$base/prop" "E17M${n}PROP" "ABSENT" \
    dotnet publish -c Release --verbosity normal

  # 5. Path-component injection: the --manifest argument is the ordinary
  #    literal valid.xml; the injected segments live only in the directory
  #    path that GetFullPath resolves.
  badname="proj;PreBuildEvent=mkdir E17M${n}PATH;PostBuildEvent=whoami;X="
  badproj="$base/path/$badname"
  make_project "$badproj" "$tfm" "$version"
  run_arm "${n}-path" "$badproj" "E17M${n}PATH" "PRESENT" \
    dotnet publish -c Release --manifest valid.xml --verbosity normal
done

echo "--- summary ---"
for f in "$OUT"/*.log; do
  if [ "$(basename "$f")" = "linux-probe.log" ]; then
    continue
  fi
  printf 'LOG %s %s\n' "$(sha256sum "$f" | awk '{print $1}')" "$(basename "$f")"
done

# linux-probe.log is the live tee target and is excluded from the self-hash
# manifest; its integrity comes from the GitHub artifact zip digest, and its
# final SHA-256 is recorded after download.
(cd "$OUT" && find . -type f ! -name SHA256SUMS.txt ! -name linux-probe.log -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS.txt)
echo "E17_Q55_LINUX_FAILURES=$failures"
echo "E17_Q55_LINUX_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# The synthetic project directory is under the runner temp directory; remove
# it after the observations have been copied into the workspace logs.
if [ -n "${LAB:-}" ] && [ "${LAB}" = "${RUNNER_TEMP:-/tmp}/e17-q55" ]; then
  rm -rf "$LAB"
fi

[ "$failures" -eq 0 ]
