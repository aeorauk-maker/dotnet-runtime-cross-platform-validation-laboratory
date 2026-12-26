param(
    [Parameter(Mandatory = $true)][string]$Dest
)

# Fetch the two public Gallery packages into a private directory and verify the
# SHA-256 of each package exactly as recorded in the round-1 evidence.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force -Path $Dest | Out-Null

$packages = @(
    @{ Name = 'PSScriptAnalyzer'; Version = '1.25.0'; Sha256 = '14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60' },
    @{ Name = 'Az.Tools.Validator'; Version = '0.1.0'; Sha256 = 'a818b003931f736922077c50013f8b1adb4c31454ced18e9d05849c33b4af651' }
)

foreach ($p in $packages) {
    $dir = Join-Path $Dest "$($p.Name)\$($p.Version)"
    $manifest = Join-Path $dir "$($p.Name).psd1"
    if (Test-Path -LiteralPath $manifest) {
        "MODULE_PRESENT $($p.Name) $($p.Version)"
        continue
    }
    $zip = Join-Path $env:RUNNER_TEMP "$($p.Name)-$($p.Version).zip"
    & curl.exe -fsSL --retry 3 -o $zip "https://www.powershellgallery.com/api/v2/package/$($p.Name)/$($p.Version)"
    if ($LASTEXITCODE -ne 0) { throw "curl failed for $($p.Name)" }
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "MODULE_HASH $($p.Name) $($p.Version) sha256=$hash expected=$($p.Sha256)"
    if ($hash -ne $p.Sha256) { throw "hash mismatch for $($p.Name)" }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
    if (-not (Test-Path -LiteralPath $manifest)) { throw "manifest missing for $($p.Name)" }
    "MODULE_READY $($p.Name) $($p.Version)"
}
