$e = $null
[System.Management.Automation.Language.Parser]::ParseFile('/lab/eop-esc416-r2/run-windows.ps1', [ref]$null, [ref]$e) | Out-Null
if ($e.Count -eq 0) { 'SYNTAX_OK' } else { $e | ForEach-Object { 'ERR line ' + $_.Extent.StartLineNumber + ': ' + $_.Message } }
