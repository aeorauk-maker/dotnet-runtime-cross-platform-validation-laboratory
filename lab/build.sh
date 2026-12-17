#!/usr/bin/env bash
# E21 Q26 inert probe build. Runs inside the official mcr.microsoft.com/dotnet/sdk:11.0.101
# image on an Aeora public GitHub-hosted runner. No external input, target, secret or customer data.
set -euxo pipefail

cd /lab
rm -rf app-src app out
mkdir -p app-src out

cat > app-src/CrashProbe.csproj <<'EOF'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <AssemblyName>CrashProbe</AssemblyName>
    <RootNamespace>CrashProbe</RootNamespace>
    <InvariantGlobalization>true</InvariantGlobalization>
  </PropertyGroup>
</Project>
EOF

cat > app-src/Program.cs <<'EOF'
using System;
using System.Threading;

Console.WriteLine($"CrashProbe pid={Environment.ProcessId}");
Thread.Sleep(1500);
Console.WriteLine("CrashProbe done");
EOF

/usr/share/dotnet/dotnet publish app-src/CrashProbe.csproj -c Release -o /lab/app --nologo
/usr/share/dotnet/dotnet --info > /lab/out/build-dotnet-info.txt
sha256sum /lab/app/CrashProbe.dll /lab/app/CrashProbe.runtimeconfig.json | tee /lab/out/build-app-hashes.txt
ls -la /lab/app | tee /lab/out/build-app-listing.txt
