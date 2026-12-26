# Runs every mode over every public type from the scan, in bounded chunks, merges the method traces and analyses them.
param([Parameter(Mandatory)][string]$Scan, [Parameter(Mandatory)][string]$Bin, [Parameter(Mandatory)][string]$Out, [Parameter(Mandatory)][string]$Pwsh, [int]$Chunk = 4000, [string]$Modes = 'hostinfo,prompt,parse,enter', [string]$Python = 'python')
$ErrorActionPreference = 'Stop'; New-Item -ItemType Directory -Force $Out | Out-Null; $Out = (Resolve-Path $Out).Path
$total = @(Get-Content "$Scan.pubfile.tsv").Count
$global = [System.Collections.Generic.List[string]]::new()
$global.Add("public entries in scan: $total")
foreach ($mode in $Modes.Split(',')) {
    $dir = Join-Path $Out $mode; New-Item -ItemType Directory -Force $dir | Out-Null
    $chunks = [System.Collections.Generic.List[string]]::new(); $fail = 0; $ran = 0
    for ($skip = 0; $skip -lt $total; $skip += $Chunk) {
        $tag = "{0}-{1:0000000}" -f $mode, $skip
        $prefix = Join-Path $dir $tag
        $log = & $Pwsh -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'run-win.ps1') -Scan $Scan -Mode $mode -Out $prefix -Bin $Bin -Skip $skip -Take $Chunk 2>&1 | Out-String
        Set-Content -LiteralPath (Join-Path $dir "$tag.log") -Value $log
        if ($LASTEXITCODE) { $fail++; $global.Add("$tag exit $LASTEXITCODE") } else { $ran++ }
        if (Test-Path "$prefix.methods.txt") { $chunks.Add("$prefix.methods.txt") }
    }
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($c in $chunks) { foreach ($line in [IO.File]::ReadLines($c)) { [void]$set.Add($line) } }
    $merged = Join-Path $dir "$mode.methods.txt"
    [IO.File]::WriteAllLines($merged, [string[]]$set)
    $a = & $Python (Join-Path $PSScriptRoot 'analyse-win.py') $Scan $mode $merged (Join-Path $dir $mode) 2>&1 | Out-String
    Set-Content -LiteralPath (Join-Path $dir "$mode.analyse.txt") -Value $a
    $global.Add("$mode chunks ran $ran failed $fail, unique executed methods $($set.Count)")
    $global.Add(($a -replace '\s+', ' ').Trim())
}
$global | Set-Content (Join-Path $Out 'global-summary.txt')
$global
