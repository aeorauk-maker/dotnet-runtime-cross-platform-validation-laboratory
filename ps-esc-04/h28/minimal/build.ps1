# Builds the H28 payloads with the shell under test. Marker-only code.
param([Parameter(Mandatory)][string]$Shell, [Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
$refs = 'System.Runtime', 'System.ComponentModel.TypeConverter', 'System.ComponentModel.Primitives', 'System.ObjectModel'
function Compile([string]$Name, [string]$Source, [bool]$ExtraRefs) {
    $dll = Join-Path $Out "$Name.dll"; Remove-Item -LiteralPath $dll -Force -ErrorAction Ignore
    $src = Join-Path $Out "$Name.cs"; Copy-Item -LiteralPath $Source -Destination $src -Force
    if ($ExtraRefs) { & $Shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Add-Type -Path '$src' -OutputAssembly '$dll' -OutputType Library -ReferencedAssemblies $($refs -join ',')" 2>&1 | Out-Null }
    else { & $Shell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Add-Type -Path '$src' -OutputAssembly '$dll' -OutputType Library" 2>&1 | Out-Null }
    if (-not (Test-Path $dll)) { throw "did not build $Name.dll with $Shell" }
}
$isCore = (Split-Path $Shell -Leaf) -match '^pwsh'
Compile 'Conv' (Join-Path $PSScriptRoot 'Conv.cs') $isCore
if ($isCore) { Compile 'Shadow' (Join-Path $PSScriptRoot 'Shadow.cs') $isCore }
