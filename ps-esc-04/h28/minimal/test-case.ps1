# One parse. The type name in the text is chosen by the caller; the payload only writes a marker.
param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Dll)
$d = $Dll -replace '\.dll$',''
$path = $d.Replace('\','/')
switch ($Kind) {
    'conv-attack'  { $text = "#requires -Modules ([E, $path]::A)" }
    'conv-absent'  { $text = "#requires -Modules ([E, $path-absent]::A)" }
    'harmless'     { $text = "#requires -Modules ([DayOfWeek]::Monday)" }
    'shadow'       { $text = "`$x = [E3, $path]::A" }
    'shadow-absent' { $text = "`$x = [E3, $path-absent]::A" }
    default { throw "unknown kind $Kind" }
}
$e = $null; $t = $null
$null = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$t, [ref]$e)
"CHILD_PID=$PID"
"parser errors: $(@($e).Count)"
foreach ($x in @($e)) { "  $($x.Message)" }
if ($Kind -like 'shadow*') { $ErrorView = 'ConciseView'; try { throw 'hello' } catch { $_ | Out-Default } }
