# Builds the lab's DLLs on this machine and says how. Never fails the job: what could not be built is listed in dll.json with the reason.
# MixCli.dll = Microsoft's C++/CLI compiler. Mix.dll = the hand-made fallback. Conv.dll = an ordinary managed library.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Pwsh, [string]$Python = 'python')
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null; $Out = (Resolve-Path $Out).Path; $r = [ordered]@{ Built = @(); Failed = @() }
function Try-Build([string]$Name, [scriptblock]$Do) { try { & $Do; if (-not (Test-Path "$Out/$Name.dll")) { throw 'the build ended without a DLL' }; $r.Built += $Name; Write-Host "built $Name.dll" } catch { $r.Failed += "${Name}: $($_.Exception.Message)"; Write-Host "::warning::$Name.dll was not built: $($_.Exception.Message)" } }
function Add-Library([string]$Name, [string]$Code) { Set-Content -Path "$Out/$Name.cs" -Value $Code; $o = & $Pwsh -NoProfile -NonInteractive -Command "Add-Type -Path '$Out/$Name.cs' -OutputAssembly '$Out/$Name.dll' -OutputType Library" 2>&1; if (-not (Test-Path "$Out/$Name.dll")) { throw "$o" } }
Try-Build 'Conv' { Add-Library 'Conv' (Get-Content -Raw "$PSScriptRoot/Conv.cs") }
Try-Build 'MixCli' {
    if (-not $IsWindows) { throw 'needs Visual Studio' }
    $w = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"; if (-not (Test-Path $w)) { throw 'Visual Studio is not installed' }
    $vs = & $w -latest -products * -requires Microsoft.VisualStudio.Component.VC.CLI.Support -property installationPath | Select-Object -First 1; if (-not $vs) { throw 'the C++/CLI component is missing on this image' }
    $b = Join-Path $Out 'cli'; New-Item -ItemType Directory -Force $b | Out-Null; Copy-Item "$PSScriptRoot/MixCli.vcxproj", "$PSScriptRoot/base.cpp", "$PSScriptRoot/native.cpp", "$PSScriptRoot/mark.h" $b
    $log = & "$vs\MSBuild\Current\Bin\MSBuild.exe" "$b\MixCli.vcxproj" /restore /nologo /v:minimal /p:Configuration=Release /p:Platform=x64 "/p:OutDir=$b\bin\" 2>&1; $log | Select-Object -Last 25 | Out-Host
    if (-not (Test-Path "$b\bin\MixCli.dll")) { throw "MSBuild failed: $(($log | Where-Object { $_ -match 'error' } | Select-Object -First 1))" }
    if (-not (Test-Path "$b\bin\Ijwhost.dll")) { throw 'Ijwhost.dll is missing, .NET cannot load the result' }
    Copy-Item "$b\bin\MixCli.dll", "$b\bin\Ijwhost.dll" $Out }      # Ijwhost.dll belongs to every C++/CLI library for .NET and has to lie beside it
Try-Build 'Mix' {
    Add-Library 'Mix_il' 'public class Base { }'
    $cc = Get-Command x86_64-w64-mingw32-gcc, gcc -CommandType Application -ErrorAction Ignore | Select-Object -First 1; if (-not $cc) { throw 'no MinGW compiler on this image' }
    $o = & $Python "$PSScriptRoot/mk.py" $Out $cc.Source 2>&1; if ($LASTEXITCODE) { Remove-Item "$Out/Mix.dll" -ErrorAction Ignore; throw "$o" } }
$r | ConvertTo-Json | Set-Content "$Out/dll.json"
exit 0
