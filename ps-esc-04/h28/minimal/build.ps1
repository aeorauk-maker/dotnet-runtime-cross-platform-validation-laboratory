# Builds the H28 payloads with the shell under test. Marker-only code.
param([Parameter(Mandatory)][string]$Shell, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$isCore = (Split-Path $Shell -Leaf) -match '^pwsh'
function Compile([string]$Name, [string]$Source, [string]$TypeName) {
    $dll = Join-Path $Out "$Name.dll"; Remove-Item -LiteralPath $dll -Force -ErrorAction Ignore
    $src = Join-Path $Out "$Name.cs"; Copy-Item -LiteralPath $Source -Destination $src -Force
    $output = & $Shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Add-Type -Path '$src' -OutputAssembly '$dll' -OutputType Library" 2>&1
    if (-not (Test-Path $dll)) { throw "did not build $Name.dll with $Shell : $($output -join ' ')" }
    $verify = & $Shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { `$a=[Reflection.Assembly]::LoadFrom('$dll'); if (-not `$a.GetType('$TypeName')) { exit 3 } } catch { exit 4 }" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "built $Name.dll but type $TypeName is missing: $($verify -join ' ')" }
}
Compile 'Conv' (Join-Path $PSScriptRoot 'Conv.cs') 'E'
if ($isCore) { Compile 'Shadow' (Join-Path $PSScriptRoot 'Shadow.cs') 'E3' }
