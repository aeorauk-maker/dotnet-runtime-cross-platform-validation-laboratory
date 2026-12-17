# E41 Q16 inert DataSet TypeLimiter typed-null probe (Windows public runner).
# Synthetic and inert only. No real target, credential, customer data, production
# system or external service is used. Only the public Aeora runner is used.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$ws = $env:GITHUB_WORKSPACE
$out = Join-Path $ws 'e41-q16\out'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try { Start-Transcript -Path (Join-Path $out 'run-console.log') -Force | Out-Null } catch { }

Write-Host "E41_Q16_WINDOWS_START=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Host "RUNNER_OS=$env:RUNNER_OS RUNNER_ARCH=$env:RUNNER_ARCH RUN_ID=$env:GITHUB_RUN_ID JOB=$env:GITHUB_JOB"
Write-Host "IDENTITY=$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) USERNAME=$env:USERNAME"
& dotnet --info
& dotnet --list-sdks
& dotnet --list-runtimes

Set-Location (Join-Path $ws 'e41-q16\Q16Probe')
Write-Host '--- source hashes ---'
$src = @('Program.cs', 'Q16Probe.csproj', '..\Q16Gadget\Gadget.cs', '..\Q16Gadget\Q16Gadget.csproj')
$srcLines = foreach ($f in $src) {
  if (Test-Path -LiteralPath $f) {
    $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLowerInvariant()
    "$h  $f"
  }
}
$srcLines | Set-Content -LiteralPath (Join-Path $out 'source-sha256.txt') -Encoding utf8

Write-Host '--- build ---'
$buildOut = & dotnet build Q16Probe.csproj -c Release -v minimal 2>&1 | Out-String
Write-Host $buildOut
$buildRc = $LASTEXITCODE
Write-Host "BUILD_RC=$buildRc"
if ($buildRc -ne 0) {
  Write-Host 'E41_Q16_WINDOWS_END=BUILD_FAIL'
  try { Stop-Transcript | Out-Null } catch { }
  exit $buildRc
}

$pass = 0
$fail = 0
foreach ($tfm in @('net10.0', 'net11.0')) {
  $dll = Join-Path (Get-Location) "bin\Release\$tfm\Q16Probe.dll"
  Write-Host "===== RUNTIME $tfm ====="
  if (-not (Test-Path -LiteralPath $dll)) {
    Write-Host "MISSING_DLL=$dll"
    $fail++
    continue
  }
  $infoOut = & dotnet $dll --mode info 2>&1 | Out-String
  Set-Content -LiteralPath (Join-Path $out "info-$tfm.txt") -Value $infoOut -Encoding utf8
  foreach ($arm in @('A','B','C','D','E','F','G','H','I','J','K','L','M','N')) {
    $adir = Join-Path $out "arm-$tfm-$arm"
    New-Item -ItemType Directory -Force -Path $adir | Out-Null
    $armFile = Join-Path $out "arm-$tfm-$arm.txt"
    $armOut = & dotnet $dll --mode arm --arm $arm --base $adir 2>&1 | Out-String
    Set-Content -LiteralPath $armFile -Value $armOut -Encoding utf8
    if (Select-String -LiteralPath $armFile -Pattern 'ARM_RESULT=PASS' -Quiet) {
      $pass++
    } else {
      $fail++
      Write-Host "ARM_FAIL $tfm $arm"
    }
  }
  $tpaOut = & dotnet $dll --mode scan-tpa 2>&1 | Out-String
  Set-Content -LiteralPath (Join-Path $out "scan-tpa-$tfm.txt") -Value $tpaOut -Encoding utf8
  $sharedOut = & dotnet $dll --mode scan-shared 2>&1 | Out-String
  Set-Content -LiteralPath (Join-Path $out "scan-shared-$tfm.txt") -Value $sharedOut -Encoding utf8
}

Write-Host "ARMS_PASS=$pass ARMS_FAIL=$fail"
$manifest = Join-Path $out 'SHA256SUMS.txt'
$lines = Get-ChildItem -LiteralPath $out -Recurse -File |
  Where-Object { $_.Name -ne 'run-console.log' -and $_.Name -ne 'SHA256SUMS.txt' } |
  Sort-Object FullName |
  ForEach-Object {
    $rel = $_.FullName.Substring($out.Length).TrimStart('\')
    "$((Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant())  $rel"
  }
$lines | Set-Content -LiteralPath $manifest -Encoding utf8

Write-Host "E41_Q16_WINDOWS_END=$(if ($fail -eq 0) { 'OK' } else { 'ARM_FAIL' })"
try { Stop-Transcript | Out-Null } catch { }
if ($fail -ne 0) { exit 1 }
