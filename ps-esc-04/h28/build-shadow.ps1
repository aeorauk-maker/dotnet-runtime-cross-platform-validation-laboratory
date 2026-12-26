# Builds the managed shadow payload that the client names in HostInfo and adds it to dll.json.
param([Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Pwsh)
$ErrorActionPreference = 'Stop'; $Out = (Resolve-Path $Out).Path
$src = Join-Path $PSScriptRoot 'minimal\Shadow.cs'; $dll = Join-Path $Out 'Shadow.dll'
Remove-Item -LiteralPath $dll -Force -ErrorAction Ignore
$output = & $Pwsh -NoProfile -NonInteractive -Command "Add-Type -Path '$src' -OutputAssembly '$dll' -OutputType Library" 2>&1
if (-not (Test-Path $dll)) { throw "Shadow.dll did not build: $($output -join ' ')" }
$verify = & $Pwsh -NoProfile -NonInteractive -Command "try { `$a=[Reflection.Assembly]::LoadFrom('$dll'); if (-not `$a.GetType('E3') -or -not `$a.GetType('Environment')) { exit 3 } } catch { exit 4 }" 2>&1
if ($LASTEXITCODE -ne 0) { throw "Shadow.dll is missing E3/Environment: $($verify -join ' ')" }
$j = Get-Content -Raw (Join-Path $Out 'dll.json') | ConvertFrom-Json
if ('Shadow' -notin @($j.Built)) { $j.Built = @($j.Built) + 'Shadow' }
$j | ConvertTo-Json | Set-Content (Join-Path $Out 'dll.json')
"built $(Join-Path $Out 'Shadow.dll')"
