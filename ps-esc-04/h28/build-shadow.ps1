# Builds the managed shadow payload that the client names in HostInfo and adds it to dll.json.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Pwsh)
$ErrorActionPreference = 'Stop'; $Out = (Resolve-Path $Out).Path
$src = Join-Path $PSScriptRoot 'minimal\Shadow.cs'; $dll = Join-Path $Out 'Shadow.dll'
Remove-Item -LiteralPath $dll -Force -ErrorAction Ignore
& $Pwsh -NoProfile -NonInteractive -Command "Add-Type -Path '$src' -OutputAssembly '$dll' -OutputType Library -ReferencedAssemblies System.Runtime, System.ComponentModel.TypeConverter, System.ComponentModel.Primitives, System.ObjectModel" 2>&1 | Out-Host
if (-not (Test-Path $dll)) { throw 'Shadow.dll did not build' }
$j = Get-Content -Raw (Join-Path $Out 'dll.json') | ConvertFrom-Json
if ('Shadow' -notin @($j.Built)) { $j.Built = @($j.Built) + 'Shadow' }
$j | ConvertTo-Json | Set-Content (Join-Path $Out 'dll.json')
"built $(Join-Path $Out 'Shadow.dll')"
