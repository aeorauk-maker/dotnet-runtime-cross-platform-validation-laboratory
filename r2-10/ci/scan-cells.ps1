param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Label,
    [Parameter(Mandatory = $true)][string]$Checkers
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$here = (Get-Location).Path
$files = Join-Path $Root 'r2-10\ci\files'
if (-not (Test-Path -LiteralPath $files)) { $files = Join-Path $Root 'r2-10/ci/files' }
$pssa = Join-Path $Checkers 'PSScriptAnalyzer\1.25.0\PSScriptAnalyzer.psd1'
$az = Join-Path $Checkers 'Az.Tools.Validator\0.1.0\Az.Tools.Validator.psd1'
"SCAN|label=$Label|root=$Root|files=$files|pwd=$here|pid=$PID"
Import-Module $pssa -Force
Import-Module $az -Force
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SCAN_SESSIONMODE=$($env:WC_SESSIONMODE)"

$cells = @(
    @{ Name = 'pssa-default'; Kind = 'pssa'; File = 'evil.psm1'; Expect = 'marker' },
    @{ Name = 'pssa-ps1-default'; Kind = 'pssa'; File = 'ctl-ps1.ps1'; Expect = 'no-marker' },
    @{ Name = 'pssa-novalue'; Kind = 'pssa'; File = 'ctl-novalue.psm1'; Expect = 'no-marker' },
    @{ Name = 'pssa-honest'; Kind = 'pssa'; File = 'ctl-honest.psm1'; Expect = 'no-marker' },
    @{ Name = 'az-path'; Kind = 'azpath'; File = 'evil-az.ps1'; Expect = 'marker' },
    @{ Name = 'az-string'; Kind = 'azstring'; File = 'evil-az.ps1'; Expect = 'marker' },
    @{ Name = 'az-novalue'; Kind = 'azpath'; File = 'ctl-novalue-az.ps1'; Expect = 'no-marker' },
    @{ Name = 'az-honest'; Kind = 'azpath'; File = 'ctl-honest-az.ps1'; Expect = 'no-marker' }
)
foreach ($cell in $cells) {
    for ($i = 1; $i -le 3; $i++) {
        $mk = Join-Path $env:RUNNER_TEMP "r2-10-$Label-$($cell.Name)-$i.txt"
        Remove-Item -LiteralPath $mk -Force -ErrorAction SilentlyContinue
        $env:MK = $mk
        $target = Join-Path $files $cell.File
        $findings = ''
        $status = ''
        switch ($cell.Kind) {
            'pssa' {
                try { $r = @(Invoke-ScriptAnalyzer -Path $target -ErrorAction Continue); $findings = @($r).Count; $status = 'ok' } catch { $status = 'ERR ' + $_.Exception.Message }
            }
            'azpath' {
                try { $r = Test-AzScript -Path $target; $status = [string]$r.Status } catch { $status = 'ERR ' + $_.Exception.Message }
            }
            'azstring' {
                try { $t = [IO.File]::ReadAllText($target); $r = Test-AzScript -Script $t; $status = [string]$r.Status } catch { $status = 'ERR ' + $_.Exception.Message }
            }
        }
        "CELL|label=$Label|cell=$($cell.Name)|run=$i|expect=$($cell.Expect)|findings=$findings|status=$status|marker=$(Test-Path -LiteralPath $mk)"
    }
}
"SCAN_DONE label=$Label"
