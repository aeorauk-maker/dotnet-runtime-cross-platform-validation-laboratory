# In-process H28 parse tests under a given shell. Each run is a fresh child so its PID is known.
param([Parameter(Mandatory)][string]$Shell, [Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Out, [int]$Runs = 3)
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null; $Out = (Resolve-Path $Out).Path
$work = Join-Path $Out 'work'; New-Item -ItemType Directory -Force $work | Out-Null
$rows = [System.Collections.Generic.List[object]]::new()
& (Join-Path $PSScriptRoot 'build.ps1') -Shell $Shell -Out $work
$short = Join-Path 'C:\h28t' $Label; New-Item -ItemType Directory -Force $short | Out-Null
Copy-Item (Join-Path $work 'Conv.dll') (Join-Path $short 'Conv.dll') -Force
$conv = Join-Path $short 'Conv.dll'; $shadow = Join-Path $short 'Shadow.dll'
if (Test-Path (Join-Path $work 'Shadow.dll')) { Copy-Item (Join-Path $work 'Shadow.dll') $shadow -Force }
$cases = @(
    @{ Kind = 'conv-attack'; Dll = $conv; Expect = 'hit' },
    @{ Kind = 'conv-absent'; Dll = $conv; Expect = 'none' },
    @{ Kind = 'harmless'; Dll = $conv; Expect = 'none' }
)
if (Test-Path $shadow) { $cases += @{ Kind = 'shadow'; Dll = $shadow; Expect = 'hit' }, @{ Kind = 'shadow-absent'; Dll = $shadow; Expect = 'none' } }
function Child-Parse([string]$Kind, [string]$Dll, [string]$Mark) {
    $psi = [Diagnostics.ProcessStartInfo]::new($Shell)
    foreach ($a in '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'test-case.ps1'), '-Kind', $Kind, '-Dll', $Dll) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.WorkingDirectory = $work
    foreach ($k in 'PSExecutionPolicyPreference') { [void]$psi.Environment.Remove($k) }
    $psi.Environment['LAB_MARK'] = $Mark; $psi.Environment['POWERSHELL_TELEMETRY_OPTOUT'] = '1'; $psi.Environment['POWERSHELL_UPDATECHECK'] = 'Off'
    $p = [Diagnostics.Process]::Start($psi); $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { $p.Kill($true) }
    [pscustomobject]@{ Id = $p.Id; Exit = $p.ExitCode; Out = "$($o.Result)$($e.Result)" }
}
foreach ($c in $cases) {
    for ($i = 1; $i -le $Runs; $i++) {
        $mark = Join-Path $work ("mark-" + [guid]::NewGuid().ToString('n'))
        $r = Child-Parse $c.Kind $c.Dll $mark
        $m = if (Test-Path $mark) { (Get-Content -Raw $mark).Trim() } else { '' }
        $hit = $m -match "^pid=$($r.Id)(;|$)"
        $ok = if ($c.Expect -eq 'hit') { $hit } else { -not $hit }
        $detail = ([string]$r.Out) -replace '\s+', ' '
        if ($detail.Length -gt 280) { $detail = $detail.Substring(0, 280) }
        $rows.Add([pscustomobject]@{ Case = "$Label/$($c.Kind) #$i"; Expect = $c.Expect; Status = 'ran'; Ok = $ok; Hit = $hit; Shell = $Shell; ChildPid = $r.Id; Marker = $m; Detail = $detail })
        ConvertTo-Json -InputObject $rows -Depth 4 | Set-Content (Join-Path $Out "results-$Label.json")
        Write-Host ("{0,-28} expect={1,-4} hit={2,-5} pid={3} {4}" -f $c.Kind, $c.Expect, $hit, $r.Id, $m)
    }
}
$bad = @($rows | Where-Object { -not $_.Ok })
Write-Host "SUMMARY $($rows.Count) runs, $($rows.Count - @($rows | Where-Object Hit).Count) misses, $($bad.Count) not as expected"
if ($bad) { $bad | ForEach-Object { Write-Host "  unexpected: $($_.Case) marker=$($_.Marker)" } }
exit 0
