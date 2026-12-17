# E17 Q55 - synthetic/inert dotnet publish --manifest path-injection probe.
# Runs only on an Aeora public GitHub runner. No external target, real
# credential, customer data or production system is contacted or used.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$out = Join-Path $env:GITHUB_WORKSPACE 'e17-q55\out'
[System.IO.Directory]::CreateDirectory([string]$out) | Out-Null

$lab = Join-Path $env:RUNNER_TEMP 'e17-q55'
if (Test-Path -LiteralPath $lab) {
    Remove-Item -LiteralPath $lab -Recurse -Force
}
[System.IO.Directory]::CreateDirectory([string]$lab) | Out-Null

$script:failures = 0

Write-Host "E17_Q55_WINDOWS_START=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host "RUNNER_OS=$env:RUNNER_OS RUNNER_ARCH=$env:RUNNER_ARCH RUN_ID=$env:GITHUB_RUN_ID JOB=$env:GITHUB_JOB"
Write-Host "IDENTITY=$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) USERNAME=$env:USERNAME"
Write-Host "PWD=$((Get-Location).Path)"

$info = & dotnet --info 2>&1 | Out-String
$info | Set-Content -LiteralPath (Join-Path $out 'dotnet-info.txt') -Encoding utf8
Write-Host $info
$sdkList = & dotnet --list-sdks 2>&1 | Out-String
$sdkList | Set-Content -LiteralPath (Join-Path $out 'dotnet-list-sdks.txt') -Encoding utf8
Write-Host $sdkList

function Get-SdkRoot {
    param([string]$Version)
    $pattern = '^' + [regex]::Escape($Version) + '\s+\[(.+)\]$'
    foreach ($line in (& dotnet --list-sdks)) {
        if ($line -match $pattern) {
            return $Matches[1]
        }
    }
    return $null
}

$hashLines = @()
foreach ($v in @('11.0.101', '10.0.405')) {
    $root = Get-SdkRoot -Version $v
    if (-not $root) {
        Write-Host "SDK_MISSING=$v"
        $script:failures++
        continue
    }
    $sdkDir = Join-Path $root $v
    Write-Host "SDK_DIR[$v]=$sdkDir"
    foreach ($f in @('dotnet.dll', 'Microsoft.DotNet.Cli.Definitions.dll', 'Microsoft.DotNet.Cli.Utils.dll', 'Microsoft.DotNet.ProjectTools.dll')) {
        $p = Join-Path $sdkDir $f
        if (Test-Path -LiteralPath $p) {
            $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
            $line = "$h  $($p -replace '\\', '/')"
            Write-Host $line
            $hashLines += $line
        } else {
            Write-Host "MISSING=$p"
            $script:failures++
        }
    }
}
$hashLines | Set-Content -LiteralPath (Join-Path $out 'sdk-hashes.txt') -Encoding ascii

function New-ProbeProject {
    param([string]$Dir, [string]$Tfm, [string]$Sdk, [string]$Extra = '')
    [System.IO.Directory]::CreateDirectory([string]$Dir) | Out-Null
    $global = '{"sdk":{"version":"' + $Sdk + '","rollForward":"disable"}}'
    Set-Content -LiteralPath (Join-Path $Dir 'global.json') -Value $global -Encoding ascii
    $csproj = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$Tfm</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    $Extra
  </PropertyGroup>
</Project>
"@
    Set-Content -LiteralPath (Join-Path $Dir 'Probe.csproj') -Value $csproj -Encoding utf8
    Set-Content -LiteralPath (Join-Path $Dir 'Program.cs') -Value 'System.Console.WriteLine("E17 Q55 inert probe");' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $Dir 'valid.xml') -Value '<StoreArtifacts />' -Encoding utf8
}

function Invoke-Arm {
    param(
        [string]$Name,
        [string]$Dir,
        [string]$Marker,
        [string]$Expect,
        [string[]]$DotnetArgs
    )
    $log = Join-Path $out ($Name + '.log')
    Write-Host "--- ARM $Name expect_marker=$Expect"
    Write-Host ("CMD: dotnet " + ($DotnetArgs -join ' '))
    Write-Host "DIR=$Dir"
    Push-Location -LiteralPath $Dir
    $ver = (& dotnet --version 2>&1 | Out-String).Trim()
    $raw = (& dotnet @DotnetArgs 2>&1 | Out-String)
    $rc = $LASTEXITCODE
    Pop-Location
    Set-Content -LiteralPath $log -Value $raw -Encoding utf8
    Set-Content -LiteralPath (Join-Path $out ($Name + '.sdk-version.txt')) -Value $ver -Encoding ascii
    $found = Get-ChildItem -LiteralPath $Dir -Recurse -Directory -Filter $Marker -ErrorAction SilentlyContinue | Select-Object -First 1
    $present = if ($found) { 'PRESENT' } else { 'ABSENT' }
    $logHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $log).Hash.ToLowerInvariant()
    Write-Host "ARM=$Name SDK_VERSION=$ver RC=$rc MARKER=$present EXPECT=$Expect LOG_SHA256=$logHash"
    if ($present -ne $Expect) {
        $script:failures++
    }
    if ($found) {
        Write-Host "MARKER_PATH=$($found.FullName)"
    }
    Write-Host 'EVENT_LINES_BEGIN'
    Select-String -LiteralPath $log -Pattern 'PreBuildEvent:|PostBuildEvent:' -Context 0,2 -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Host $_.Line
            $_.Context.PostContext | ForEach-Object { Write-Host $_ }
        }
    Write-Host 'EVENT_LINES_END'
}

$trains = @(
    @{ Sdk = '11.0.101'; Tfm = 'net11.0'; N = '11' },
    @{ Sdk = '10.0.405'; Tfm = 'net10.0'; N = '10' }
)

foreach ($t in $trains) {
    $sdk = $t.Sdk
    $tfm = $t.Tfm
    $n = $t.N
    $base = Join-Path $lab $n

    # 1. Benign control: documented --manifest path, no injected property.
    $controlDir = Join-Path $base 'control'
    New-ProbeProject -Dir $controlDir -Tfm $tfm -Sdk $sdk
    Invoke-Arm -Name "$n-control" -Dir $controlDir -Marker "E17MW${n}CONTROL" -Expect 'ABSENT' -DotnetArgs @('publish', '-c', 'Release', '--manifest', 'valid.xml', '--verbosity', 'normal')

    # 2. Direct injection of one quoted argv value.
    $directDir = Join-Path $base 'direct'
    New-ProbeProject -Dir $directDir -Tfm $tfm -Sdk $sdk
    $direct = "valid.xml;PreBuildEvent=mkdir E17MW${n}DIRECT;PostBuildEvent=whoami;X="
    Invoke-Arm -Name "$n-direct" -Dir $directDir -Marker "E17MW${n}DIRECT" -Expect 'PRESENT' -DotnetArgs @('publish', '-c', 'Release', '--manifest', $direct, '--verbosity', 'normal')

    # 3. Missing first manifest path: the command must still execute before the
    #    publish later fails opening the manifest.
    $missingDir = Join-Path $base 'missing'
    New-ProbeProject -Dir $missingDir -Tfm $tfm -Sdk $sdk
    $missing = "missing.xml;PreBuildEvent=mkdir E17MW${n}MISSING;PostBuildEvent=whoami;X="
    Invoke-Arm -Name "$n-missing" -Dir $missingDir -Marker "E17MW${n}MISSING" -Expect 'PRESENT' -DotnetArgs @('publish', '-c', 'Release', '--manifest', $missing, '--verbosity', 'normal')

    # 4. Negative control that the same text in the project property is data,
    #    not an MSBuild command-line global property.
    $propDir = Join-Path $base 'prop'
    $prop = "<TargetManifestFiles>valid.xml;PreBuildEvent=mkdir E17MW${n}PROP;PostBuildEvent=whoami;X=</TargetManifestFiles>"
    New-ProbeProject -Dir $propDir -Tfm $tfm -Sdk $sdk -Extra $prop
    Invoke-Arm -Name "$n-prop" -Dir $propDir -Marker "E17MW${n}PROP" -Expect 'ABSENT' -DotnetArgs @('publish', '-c', 'Release', '--verbosity', 'normal')

    # 5. Path-component injection: the --manifest argument is the ordinary
    #    literal valid.xml; the injected segments live only in the directory
    #    path that GetFullPath resolves.
    $badName = "proj;PreBuildEvent=mkdir E17MW${n}PATH;PostBuildEvent=whoami;X="
    $badProj = Join-Path (Join-Path $base 'path') $badName
    New-ProbeProject -Dir $badProj -Tfm $tfm -Sdk $sdk
    Invoke-Arm -Name "$n-path" -Dir $badProj -Marker "E17MW${n}PATH" -Expect 'PRESENT' -DotnetArgs @('publish', '-c', 'Release', '--manifest', 'valid.xml', '--verbosity', 'normal')
}

Write-Host '--- summary ---'
$files = Get-ChildItem -LiteralPath $out -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object Name
$lines = foreach ($f in $files) {
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLowerInvariant()
    "$h  $($f.Name)"
}
$lines | Set-Content -LiteralPath (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
$lines | ForEach-Object { Write-Host "FILE $_" }
Write-Host "E17_Q55_WINDOWS_FAILURES=$script:failures"
Write-Host "E17_Q55_WINDOWS_END=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"

if ($lab -and (Test-Path -LiteralPath $lab) -and ($lab -like (Join-Path $env:RUNNER_TEMP 'e17-q55'))) {
    Remove-Item -LiteralPath $lab -Recurse -Force
}

if ($script:failures -gt 0) { exit 1 } else { exit 0 }
