$ErrorActionPreference = 'Stop'
Write-Host "PROBE|TAG=v5-h079-r2"
Write-Host "PROBE|OS=$([System.Environment]::OSVersion.VersionString)"
Write-Host "PROBE|CLR=$([System.Environment]::Version)"
dotnet --info | Select-String -Pattern '^Version:|Microsoft\.NETCore\.App' | ForEach-Object { Write-Host "PROBE|SDK=$($_.Line.Trim())" }
$dir = Join-Path $PSScriptRoot 'harness'
dotnet build $dir -c Release -v minimal
if ($LASTEXITCODE -ne 0) { throw "build failed rc=$LASTEXITCODE" }
dotnet list $dir package | Select-String -Pattern 'NuGet\.Protocol' | ForEach-Object { Write-Host "PROBE|PKG=$($_.Line.Trim())" }
$exe = Join-Path $dir 'bin\Release\net472\v5h079r2harness.exe'
Write-Host "PROBE|EXE_EXISTS=$(Test-Path $exe)"
& $exe
Write-Host "PROBE|EXIT=$LASTEXITCODE"
