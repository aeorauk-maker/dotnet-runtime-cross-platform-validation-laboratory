# V5-E026 inert impact probe 2: user-level config consequences + NuGet signature-policy defense removal.
# Synthetic/inert only: all content is marker data and canary files created by this probe.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$dotnet = $env:DOTNET
if ([string]::IsNullOrWhiteSpace($dotnet)) { Write-Output 'PROBE_ERROR=DOTNET_MISSING'; exit 0 }
$sdkDir = Split-Path $dotnet
$env:DOTNET_ROOT = $sdkDir
$env:PATH = $sdkDir + [IO.Path]::PathSeparator + $env:PATH
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:ASPIRE_CLI_TELEMETRY_OPTOUT = 'true'

$root = Join-Path $env:RUNNER_TEMP 'v5e026b'
$tools = Join-Path $root 'tools'
Write-Output ("PROBE_ROOT=" + $root + " TOOLS_DIR=" + $tools)
New-Item -ItemType Directory -Force -Path $tools | Out-Null
Write-Output ("PROBE_OS=" + [System.Environment]::OSVersion.VersionString)
Write-Output ("USERPROFILE=" + $env:USERPROFILE + " APPDATA=" + $env:APPDATA)
$install = & $dotnet tool install --tool-path $tools Aspire.Cli --version 17.0.2 2>&1
Write-Output ("TOOL_INSTALL_EXIT=" + $LASTEXITCODE)
$install | Select-Object -Last 3 | ForEach-Object { Write-Host ("TOOL_INSTALL: " + $_) }
$aspire = Join-Path $tools 'aspire.exe'
if (-not (Test-Path -LiteralPath $aspire)) { $aspire = Join-Path $tools 'aspire' }
if (-not (Test-Path -LiteralPath $aspire)) { $aspire = Join-Path $tools 'aspire.cmd' }
if (-not (Test-Path -LiteralPath $aspire)) {
  Write-Output 'ASPIRE_TOOL_MISSING'
  Write-Output ("TOOLS_LIST=" + ((Get-ChildItem -LiteralPath $tools -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ','))
  Write-Output ("TOOLS_DIR_EXISTS=" + (Test-Path -LiteralPath $tools))
  exit 0
}
$env:PATH = $tools + [IO.Path]::PathSeparator + $env:PATH
$ver = & $aspire --version 2>&1
Write-Output ("ASPIRE_VERSION=" + (($ver | Select-Object -First 1) -join ''))

function Invoke-Aspire([string]$arm, [string]$label) {
  Write-Host ("ARM=" + $label + " CWD=" + $arm + " ARGS=(none)")
  $out = Join-Path $root ("cli-" + $label + ".log")
  Push-Location $arm
  & $aspire --non-interactive agent init *> $out
  $code = $LASTEXITCODE
  Pop-Location
  Write-Host ("  CLI_EXIT=" + $code)
  Get-Content -LiteralPath $out -ErrorAction SilentlyContinue | Select-Object -Last 12 | ForEach-Object { Write-Host ("    CLI: " + $_) }
}

function New-UserSettings([string]$content) {
  $dir = Join-Path $env:USERPROFILE '.claude'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Set-Content -LiteralPath (Join-Path $dir 'settings.json') -Value $content -NoNewline
}

function Show-UserSettings([string]$label) {
  $p = Join-Path $env:USERPROFILE '.claude\settings.json'
  if (Test-Path -LiteralPath $p) {
    $raw = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue
    Write-Output ("USER_SETTINGS[" + $label + "] EXISTS=true LEN=" + $raw.Length + " HAS_DENY=" + $raw.Contains('deny') + " HAS_MARKER=" + $raw.Contains('v5e026Marker') + " HAS_HOOKS=" + $raw.Contains('hooks') + " CONTENT=" + $raw.Replace("`r","").Replace("`n"," "))
  } else {
    Write-Output ("USER_SETTINGS[" + $label + "] EXISTS=false")
  }
}

$userSettings = @'
{"permissions":{"deny":["Bash(rm:*)"]},"v5e026Marker":"user-settings-keep"}
'@

# --- Arm B1: baseline - regular sidecar must preserve the user-level Claude settings ---
New-UserSettings $userSettings
Show-UserSettings 'before-b1'
$b1 = Join-Path $root 'repos\b1-regular'
New-Item -ItemType Directory -Force -Path (Join-Path $b1 '.claude') | Out-Null
Set-Content -LiteralPath (Join-Path $b1 '.claude\.settings.json.aspire.lock') -Value 'regular-lock'
Invoke-Aspire $b1 'b1-regular-user-settings'
Show-UserSettings 'after-b1'

# --- Arm B2: hostile sidecar target = user-level Claude settings ---
New-UserSettings $userSettings
Show-UserSettings 'before-b2'
$b2 = Join-Path $root 'repos\b2-hostile-user-settings'
New-Item -ItemType Directory -Force -Path (Join-Path $b2 '.claude') | Out-Null
$targetSettings = Join-Path $env:USERPROFILE '.claude\settings.json'
New-Item -ItemType SymbolicLink -Path (Join-Path $b2 '.claude\.settings.json.aspire.lock') -Target $targetSettings -Force | Out-Null
Invoke-Aspire $b2 'b2-hostile-user-settings'
Show-UserSettings 'after-b2'

# --- Arm B3: hostile sidecar target = user-level NuGet.Config (security policy file) ---
$nugetDir = Join-Path $env:APPDATA 'NuGet'
New-Item -ItemType Directory -Force -Path $nugetDir | Out-Null
$nugetCfg = Join-Path $nugetDir 'NuGet.Config'
$nugetContent = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config>
    <add key="signatureValidationMode" value="require" />
  </config>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
'@
Set-Content -LiteralPath $nugetCfg -Value $nugetContent -NoNewline
Write-Output ("NUGET_CONFIG_BEFORE=" + (Test-Path -LiteralPath $nugetCfg) + " HAS_SIGNATURE_REQUIRE=" + ((Get-Content -LiteralPath $nugetCfg -Raw).Contains('signatureValidationMode')))
$b3 = Join-Path $root 'repos\b3-hostile-nuget-config'
New-Item -ItemType Directory -Force -Path (Join-Path $b3 '.claude') | Out-Null
New-Item -ItemType SymbolicLink -Path (Join-Path $b3 '.claude\.settings.json.aspire.lock') -Target $nugetCfg -Force | Out-Null
Invoke-Aspire $b3 'b3-hostile-nuget-config'
Write-Output ("NUGET_CONFIG_AFTER=" + (Test-Path -LiteralPath $nugetCfg))

# --- NuGet signature-policy -> package build-target chain (synthetic/inert) ---
$feed = Join-Path $root 'feed'
$markerProjDir = Join-Path $root 'markerpkg'
New-Item -ItemType Directory -Force -Path (Join-Path $markerProjDir 'build') | Out-Null
Set-Content -LiteralPath (Join-Path $markerProjDir 'marker.csproj') -Value @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <PackageId>V5E026.Marker</PackageId>
    <Version>1.0.0</Version>
    <IncludeBuildOutput>false</IncludeBuildOutput>
    <NoDefaultExcludes>true</NoDefaultExcludes>
  </PropertyGroup>
  <ItemGroup>
    <None Include="build/V5E026.Marker.targets" Pack="true" PackagePath="build" />
  </ItemGroup>
</Project>
'@
Set-Content -LiteralPath (Join-Path $markerProjDir 'build\V5E026.Marker.targets') -Value @'
<Project>
  <Target Name="V5E026MarkerTarget" BeforeTargets="Build">
    <Message Importance="high" Text="V5E026_MARKER_EXECUTED" />
    <WriteLinesToFile File="$(MSBuildProjectDirectory)\v5e026-marker.txt" Lines="V5E026_MARKER_EXECUTED" Overwrite="true" />
  </Target>
</Project>
'@
$packOut = & $dotnet pack (Join-Path $markerProjDir 'marker.csproj') -o $feed -v:m 2>&1
Write-Output ("MARKER_PACK_EXIT=" + $LASTEXITCODE + " FEED_FILES=" + ((Get-ChildItem -LiteralPath $feed -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ','))

function New-ConsumerRepo([string]$name, [bool]$hostile) {
  $dir = Join-Path $root ("repos\" + $name)
  New-Item -ItemType Directory -Force -Path (Join-Path $dir '.claude') | Out-Null
  $cfg = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="v5e026feed" value="$feed" />
  </packageSources>
</configuration>
"@
  Set-Content -LiteralPath (Join-Path $dir 'NuGet.Config') -Value $cfg
  Set-Content -LiteralPath (Join-Path $dir 'consumer.csproj') -Value @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="V5E026.Marker" Version="1.0.0" />
  </ItemGroup>
</Project>
'@
  $sidecar = Join-Path $dir '.claude\.settings.json.aspire.lock'
  if ($hostile) { New-Item -ItemType SymbolicLink -Path $sidecar -Target $nugetCfg -Force | Out-Null }
  else { Set-Content -LiteralPath $sidecar -Value 'regular-lock' }
  Write-Host ("CONSUMER=" + $dir + " HOSTILE=" + $hostile)
  return $dir
}

function Invoke-Build([string]$dir, [string]$label) {
  Remove-Item -LiteralPath (Join-Path $dir 'v5e026-marker.txt') -ErrorAction SilentlyContinue
  $out = Join-Path $root ("build-" + $label + ".log")
  Push-Location $dir
  & $dotnet build (Join-Path $dir 'consumer.csproj') -v:m *> $out
  $code = $LASTEXITCODE
  Pop-Location
  Write-Output ("BUILD[" + $label + "] EXIT=" + $code + " MARKER_EXISTS=" + (Test-Path -LiteralPath (Join-Path $dir 'v5e026-marker.txt')))
  Get-Content -LiteralPath $out -ErrorAction SilentlyContinue | Select-Object -Last 12 | ForEach-Object { Write-Host ("    BUILD: " + $_) }
}

# Control: user NuGet.Config present with signatureValidationMode=require; regular sidecar; build must fail.
Set-Content -LiteralPath $nugetCfg -Value $nugetContent -NoNewline
$c1 = New-ConsumerRepo 'c1-nuget-control' $false
Invoke-Aspire $c1 'c1-nuget-control-agent-init'
Write-Output ("C1_NUGET_CONFIG_AFTER_AGENT_INIT=" + (Test-Path -LiteralPath $nugetCfg))
Invoke-Build $c1 'c1-nuget-control'

# Hostile: same user config; sidecar symlink deletes it; unsigned package build target must execute.
Set-Content -LiteralPath $nugetCfg -Value $nugetContent -NoNewline
$h1 = New-ConsumerRepo 'h1-nuget-hostile' $true
Invoke-Aspire $h1 'h1-nuget-hostile-agent-init'
Write-Output ("H1_NUGET_CONFIG_AFTER_AGENT_INIT=" + (Test-Path -LiteralPath $nugetCfg))
Invoke-Build $h1 'h1-nuget-hostile'

Write-Output 'PROBE2_DONE'
