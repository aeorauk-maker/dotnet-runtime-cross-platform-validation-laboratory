$ErrorActionPreference = 'Continue'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$labdir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $labdir
$results = Join-Path $repoRoot 'e18-q63-results'
New-Item -ItemType Directory -Force -Path $results, (Join-Path $repoRoot 'e18-q63-out') | Out-Null
$sdk10 = Join-Path $env:RUNNER_TEMP 'e18-sdk-10.0.405'
$sdk11 = Join-Path $env:RUNNER_TEMP 'e18-sdk-11.0.101'

Write-Output ("E18_Q63_START=" + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
Write-Output ("E18_Q63_RUNNER_OS=" + [System.Environment]::OSVersion.VersionString + " " + $env:ImageOS)
Write-Output ("E18_Q63_ID=" + [System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
Write-Output ("E18_Q63_REPO=" + $repoRoot)

function Show-SdkInfo([string]$sdkDir, [string]$ver) {
  Write-Output ("E18_Q63_SDK_INFO=" + $ver + " DIR=" + $sdkDir)
  $dotnet = Join-Path $sdkDir 'dotnet.exe'
  $env:DOTNET_ROOT = $sdkDir
  & $dotnet --version
  & $dotnet --list-sdks
  & $dotnet --list-runtimes
  $w = Get-ChildItem -Path (Join-Path $sdkDir ("sdk\" + $ver + "\DotnetTools\dotnet-watch")) -Recurse -Filter 'dotnet-watch.dll' | Select-Object -First 1
  if (-not $w) { throw "dotnet-watch.dll not found for $ver" }
  $watchDir = $w.Directory.FullName
  Write-Output ("E18_Q63_WATCH_ROOT=" + $ver + " " + $watchDir)
  $files = @(
    $w.FullName,
    (Join-Path $watchDir 'Microsoft.DotNet.Cli.Definitions.dll'),
    (Join-Path $watchDir 'DotNetWatch.targets'),
    (Join-Path $sdkDir ("sdk\" + $ver + "\Microsoft.Common.CurrentVersion.targets"))
  )
  foreach ($f in $files) {
    $h = (Get-FileHash -Algorithm SHA256 -Path $f).Hash.ToLowerInvariant()
    Write-Output ("E18_Q63_SHA256_" + $ver + " " + $h + " " + $f)
  }
  Select-String -Path (Join-Path $watchDir 'DotNetWatch.targets') -Pattern 'CustomCollectWatchItems' | ForEach-Object {
    Write-Output ("E18_Q63_TARGETS_LINE_" + $ver + " " + $_.LineNumber + ":" + $_.Line.Trim())
  }
}

function Run-Arm([string]$name, [string]$sdkDir, [string]$projectDir, [string]$outDir, [string]$marker, [string[]]$dotnetArgs) {
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  Remove-Item -Force -ErrorAction SilentlyContinue $marker
  Push-Location $projectDir
  $dotnet = Join-Path $sdkDir 'dotnet.exe'
  $env:DOTNET_ROOT = $sdkDir
  $env:PATH = $sdkDir + ';' + $env:PATH
  $out = Join-Path $results ($name + '.out')
  $err = Join-Path $results ($name + '.err')
  $cmd = Join-Path $results ($name + '.cmd')
  Set-Content -Path $cmd -Value ('dotnet ' + ($dotnetArgs -join ' ')) -Encoding utf8
  $t0 = Get-Date
  & $dotnet @dotnetArgs 1> $out 2> $err
  $rc = $LASTEXITCODE
  $t1 = Get-Date
  Pop-Location
  $markerState = if (Test-Path $marker) { 1 } else { 0 }
  $cmdHash = (Get-FileHash -Algorithm SHA256 -Path $cmd).Hash.ToLowerInvariant()
  $outHash = (Get-FileHash -Algorithm SHA256 -Path $out).Hash.ToLowerInvariant()
  $errHash = (Get-FileHash -Algorithm SHA256 -Path $err).Hash.ToLowerInvariant()
  Write-Output ("E18_Q63_ARM=" + $name + " RC=" + $rc + " MARKER=" + $markerState + " ELAPSED=" + [int]($t1 - $t0).TotalSeconds + "s CMD_SHA=" + $cmdHash + " OUT_SHA=" + $outHash + " ERR_SHA=" + $errHash)
  if ($markerState -eq 1) {
    Write-Output ("E18_Q63_MARKER_BEGIN=" + $name)
    if ((Get-Item $marker).Length -eq 0) { Write-Output '(empty marker file)' } else { Get-Content $marker }
    Write-Output ("E18_Q63_MARKER_END=" + $name)
  }
  Write-Output ("E18_Q63_STDOUT_TAIL_BEGIN=" + $name)
  Get-Content $out -Tail 20
  Write-Output ("E18_Q63_STDOUT_TAIL_END=" + $name)
  Write-Output ("E18_Q63_STDERR_TAIL_BEGIN=" + $name)
  Get-Content $err -Tail 10
  Write-Output ("E18_Q63_STDERR_TAIL_END=" + $name)
}

Show-SdkInfo $sdk11 '11.0.101'
Show-SdkInfo $sdk10 '10.0.405'

$out = Join-Path $repoRoot 'e18-q63-out\windows-11'
New-Item -ItemType Directory -Force -Path (Join-Path $out 'ctrl'), (Join-Path $out 'inj'), (Join-Path $out 'nochain') | Out-Null
Run-Arm 'windows-11-control' $sdk11 (Join-Path $labdir 'Probe11') (Join-Path $out 'ctrl') (Join-Path $out 'ctrl\marker.txt') @('watch','build','--list','-o',(Join-Path $out 'ctrl'))
$inj = (Join-Path $out 'inj') + ';CustomCollectWatchItems=PreBuildEvent;PreBuildEvent=whoami && cd && copy NUL marker.txt && echo E18-Q63-WIN-HIT;Z='
Run-Arm 'windows-11-inject' $sdk11 (Join-Path $labdir 'Probe11') (Join-Path $out 'inj') (Join-Path $out 'inj\marker.txt') @('watch','build','--list','-o',$inj)
$nochain = (Join-Path $out 'nochain') + ';PreBuildEvent=whoami && cd && copy NUL marker.txt && echo E18-Q63-WIN-NOCHAIN-HIT;Z='
Run-Arm 'windows-11-nochain' $sdk11 (Join-Path $labdir 'Probe11') (Join-Path $out 'nochain') (Join-Path $out 'nochain\marker.txt') @('watch','build','--list','-o',$nochain)

$out = Join-Path $repoRoot 'e18-q63-out\windows-10'
New-Item -ItemType Directory -Force -Path (Join-Path $out 'ctrl'), (Join-Path $out 'inj'), (Join-Path $out 'nochain') | Out-Null
Run-Arm 'windows-10-control' $sdk10 (Join-Path $labdir 'Probe10') (Join-Path $out 'ctrl') (Join-Path $out 'ctrl\marker.txt') @('watch','build','--list','-o',(Join-Path $out 'ctrl'))
$inj = (Join-Path $out 'inj') + ';CustomCollectWatchItems=PreBuildEvent;PreBuildEvent=whoami && cd && copy NUL marker.txt && echo E18-Q63-WIN-HIT;Z='
Run-Arm 'windows-10-inject' $sdk10 (Join-Path $labdir 'Probe10') (Join-Path $out 'inj') (Join-Path $out 'inj\marker.txt') @('watch','build','--list','-o',$inj)
$nochain = (Join-Path $out 'nochain') + ';PreBuildEvent=whoami && cd && copy NUL marker.txt && echo E18-Q63-WIN-NOCHAIN-HIT;Z='
Run-Arm 'windows-10-nochain' $sdk10 (Join-Path $labdir 'Probe10') (Join-Path $out 'nochain') (Join-Path $out 'nochain\marker.txt') @('watch','build','--list','-o',$nochain)

Write-Output ("E18_Q63_DONE=" + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
