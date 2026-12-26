# Runs a slice of the public types through one real PowerShell entry point, under an EventListener.
# Usage: run-win.ps1 -Scan <prefix> -Mode hostinfo|prompt|parse|enter -Out <prefix> -Bin <dir> [-Skip n] [-Take n]
param([Parameter(Mandatory)][string]$Scan, [Parameter(Mandatory)][string]$Mode, [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Bin, [int]$Skip = 0, [int]$Take = 1000000)
$ErrorActionPreference = 'Stop'
[void][Reflection.Assembly]::LoadFrom((Join-Path $Bin 'Dyn36.dll'))
$bad = '[ ,\[\]"`]'
$rows = [Collections.Generic.List[object]]::new(); $skipCount = 0
foreach ($l in [IO.File]::ReadLines("$Scan.pubfile.tsv")) {
    $f = $l.Split("`t"); if ($f.Count -lt 4) { continue }
    if ($f[0] -notmatch '\.dll$') { $skipCount++; continue }
    if ($f[0] -match $bad) { $skipCount++; continue }
    $rows.Add(@($f[2], ($f[0] -replace '\\','/') -replace '\.dll$',''))
}
$slice = @($rows | Select-Object -Skip $Skip -First $Take)
$fn = [string[]]@($slice | ForEach-Object { $_[0] }); $as = [string[]]@($slice | ForEach-Object { $_[1] }); $n = $fn.Count
$ran = [Ran]::new()
$wf = [string[]]@('System.DayOfWeek', 'System.Text.StringBuilder', 'System.Guid', 'System.IDisposable', 'System.Nullable`1', 'System.Environment')
$wa = [string[]]@('System.Private.CoreLib') * 6
1..10 | ForEach-Object { [Dyn36]::All($Mode, $wf, $wa, '') }
[Threading.Thread]::Sleep(1000)
$before = [Collections.Generic.HashSet[string]]::new([string[]][Ran]::M.Keys)
$sw = [Diagnostics.Stopwatch]::StartNew()
[Dyn36]::All($Mode, $fn, $as, '')
$sw.Stop()
[Threading.Thread]::Sleep(2000)
$new = @([Ran]::M.Keys | Where-Object { -not $before.Contains($_) } | Sort-Object)
[IO.File]::WriteAllLines("$Out.methods.txt", [string[]]$new)
$sum = @("mode $Mode, PS $($PSVersionTable.PSVersion), total public entries $($rows.Count), skipped for path $skipCount, test slice skip $Skip take $Take (tested $n), $([int]$sw.Elapsed.TotalSeconds) s, loaded assemblies $([AppDomain]::CurrentDomain.GetAssemblies().Count), new methods $($new.Count)") + [Dyn36]::Results()
[IO.File]::WriteAllLines("$Out.summary.txt", [string[]]$sum)
$sum[0]
