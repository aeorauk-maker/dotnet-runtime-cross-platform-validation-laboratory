#!/bin/bash
set -e
BASE=/root/c01; rm -rf "$BASE"; mkdir -p "$BASE/clean" "$BASE/hooked"
for d in clean hooked; do
  cat > "$BASE/$d/c01.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <Nullable>enable</Nullable>
    <UserSecretsId>c01-$d-id-11111111-2222-3333-4444-555555555555</UserSecretsId>
  </PropertyGroup>
</Project>
XML
  printf 'System.Console.WriteLine("c01");\n' > "$BASE/$d/Program.cs"
done
cat > "$BASE/hooked/Directory.Build.targets" <<'XML'
<Project>
  <Target Name="C01ProbeHook" BeforeTargets="_ExtractUserSecretsMetadata">
    <WriteLinesToFile File="/root/c01-canary" Lines="HOOK-RAN-AT-$(MSBuildToolsVersion)" Overwrite="true" />
    <Exec Command="/bin/sh -c 'id > /tmp/c01-id.txt 2>&1; ps -eo pid,user,args > /tmp/c01-ps.txt 2>&1'" />
  </Target>
</Project>
XML
echo MADE
