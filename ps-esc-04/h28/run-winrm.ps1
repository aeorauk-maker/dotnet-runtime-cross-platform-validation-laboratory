# H28 over real WinRM on a throwaway Windows runner. Malicious client = the tests below.
# Marker-only payloads. PowerShell 7.6.11 endpoints (the same sink as 7.7.1).
param([Parameter(Mandatory)][string]$State, [Parameter(Mandatory)][string]$Out, [int]$Runs = 3, [string]$Python = 'python')
$ErrorActionPreference = 'Stop'; . (Join-Path $PSScriptRoot '..\jea\common.ps1')
$Out = (Resolve-Path $Out).Path; New-Item -ItemType Directory -Force $Out | Out-Null
$rows = [System.Collections.Generic.List[object]]::new(); $results = Join-Path $Out 'h28-winrm-results.json'
function Save-Rows { ConvertTo-Json -InputObject $rows -Depth 4 | Set-Content $results }
function Add-Row($Name, $Config, $Kind, $Expect, $Status, $Hit, $Ok, $Note) {
    $rows.Add([pscustomobject]@{ Case = $Name; Config = $Config; Kind = $Kind; Expect = $Expect; Status = $Status; Hit = $Hit; Ok = $Ok; Note = "$Note" })
    Save-Rows; $tag = if ($Status -ne 'ran') { 'NOT RUN' } elseif ($null -eq $Ok) { 'open' } elseif ($Ok) { 'ok' } else { 'DIFF' }
    Write-Host ("{0,-7} {1,-56} {2,-10} -> {3} [{4}]" -f $tag, $Name, $Config, $Hit, ("$Note" -replace '\s+',' '))
}
function Clear-Marks { foreach ($d in $L.Marks, $L.AdminOnly) { Get-ChildItem $d -File -ErrorAction Ignore | Remove-Item -Force -ErrorAction Ignore } }
function Add-Name([string]$Mark) {
    if ($Mark -notmatch 'account=(S-1-[\d-]+)') { return $Mark }
    $id = $Matches[1]; $name = try { [Security.Principal.SecurityIdentifier]::new($id).Translate([Security.Principal.NTAccount]).Value } catch { if ($id -like 'S-1-5-94-*') { 'WinRM Virtual Users\(name not found)' } else { '(name not found)' } }
    $Mark.Replace("account=$id", "account=$name;sid=$id")
}
function Marker {
    @(Get-ChildItem $L.Marks -File -ErrorAction Ignore | ForEach-Object { (Get-Content -Raw $_.FullName).Trim() } | ForEach-Object { Add-Name $_ } | Sort-Object -Unique) -join ' | '
}
$setup = if (Test-Path "$Out\setup.json") { Get-Content -Raw "$Out\setup.json" | ConvertFrom-Json } else { $null }
if ($setup) { Write-Host "BuildLabEx $($setup.BuildLabEx); PowerShell $($setup.PowerShell7); Windows PowerShell $($setup.WindowsPowerShell); DLLs $($setup.Dlls -join ',')"; if ($setup.Problems) { Write-Host "setup problems: $($setup.Problems -join ' | ')" } }
$pw = $null; try { $pw = Import-Clixml "$State\pw.xml" } catch { Write-Host "no passwords: $($_.Exception.Message)" }
$c = $env:COMPUTERNAME; $att = $Users.Attacker; $va = '(?i)account=(WinRM Virtual Users\\.*|S-1-5-94-[0-9-]+)(;sid=S-1-5-94-[0-9-]+)?;admin=True;wroteAdminOnly=True'
$self = "(?i)account=$([regex]::Escape("$c\$att"));admin=False;wroteAdminOnly=False"; $ras = "(?i)account=$([regex]::Escape("$c\$($Users.RunAs)"));admin=False"
function Connect($Config, $User) {
    if (-not $pw) { throw 'no credentials' }
    New-PSSession -ComputerName localhost -Authentication Negotiate -ConfigurationName $Config -Credential ([pscredential]::new("$c\$User", $pw[$User])) -SessionOption (New-PSSessionOption -OpenTimeout 60000 -OperationTimeout 60000)
}
function Send($s, $Command, [hashtable]$P = @{}) {
    $q = [powershell]::Create(); $q.Runspace = $s.Runspace; $null = $q.AddCommand($Command)
    foreach ($k in $P.Keys) { $null = $q.AddParameter($k, $P[$k]) }
    try { $r = $q.Invoke(); ("$($r -join ' ') $($q.Streams.Error -join ' ')").Trim() } catch { 'refused: ' + (($_.Exception.InnerException.Message ?? $_.Exception.Message) -split "`n")[0] } finally { $q.Dispose() }
}
function New-Bp([string[]]$Action) {
    $l = foreach ($a in $Action) { $o = [pscustomobject]@{ Script = 'x.ps1'; Line = 1; Column = 1; Id = 1; Enabled = $true; Action = $a }
        $o.PSTypeNames.Insert(0, 'System.Management.Automation.Breakpoint'); $o.PSTypeNames.Insert(0, 'System.Management.Automation.LineBreakpoint'); $o }
    if (@($l).Count -eq 1) { $l } else { , [object[]]$l }
}
function Test-WinRmCase([string]$Name, [string]$Expect, [string]$Config, [string]$User, [scriptblock]$Do, [int]$Count = $Runs) {
    for ($i = 1; $i -le $Count; $i++) {
        $s = $null; $note = ''; $ran = $false
        try { Clear-Marks; $s = Connect $Config $User; $note = & $Do $s; $ran = $true; Start-Sleep 2 }
        catch { $note = "$(if ($s) { 'stopped after connecting' } else { 'no connection' }): $($_.Exception.Message)" } finally { if ($s) { Remove-PSSession $s -ErrorAction Ignore } }
        $m = Marker; $hit = if ($m) { $m } else { 'none' }
        if (-not $ran -and -not $m) { Add-Row "$Name #$i" $Config 'claim' $Expect 'could not run' $hit $null $note; continue }
        Add-Row "$Name #$i" $Config 'claim' $Expect 'ran' $hit ($hit -match $Expect) $note
    }
}
function Test-Control([string]$Name, [string]$Config, [string]$User, [scriptblock]$Do, [int]$Count = $Runs) {
    for ($i = 1; $i -le $Count; $i++) {
        $s = $null; $note = ''; $ran = $false
        try { Clear-Marks; $s = Connect $Config $User; $note = & $Do $s; $ran = $true; Start-Sleep 2 }
        catch { $note = "$(if ($s) { 'stopped after connecting' } else { 'no connection' }): $($_.Exception.Message)" } finally { if ($s) { Remove-PSSession $s -ErrorAction Ignore } }
        $m = Marker; $hit = if ($m) { $m } else { 'none' }
        if (-not $ran -and -not $m) { Add-Row "$Name #$i" $Config 'control' 'none' 'could not run' $hit $null $note; continue }
        Add-Row "$Name #$i" $Config 'control' 'none' 'ran' $hit ($hit -eq 'none') $note
    }
}
function Python-Case([string]$Name, [string]$Expect, [string]$Config, [string]$TypeName, [bool]$ErrorView = $false, [int]$Count = $Runs) {
    for ($i = 1; $i -le $Count; $i++) {
        Clear-Marks
        $res = Join-Path $Out ("py-" + [guid]::NewGuid().ToString('n') + '.json')
        $credAtt = [pscredential]::new("$c\$att", $pw[$att])
        $env:H28_CONFIG = $Config; $env:H28_USER = "$c\$att"; $env:H28_PASS = $credAtt.GetNetworkCredential().Password; $env:H28_TYPE = $TypeName; $env:H28_ERR = if ($ErrorView) { "1" } else { "0" }; $env:H28_RESULT = $res
        try { $o = & $Python (Join-Path $PSScriptRoot 'py\rawclient.py') 2>&1 | Out-String; $code = $LASTEXITCODE } catch { $o = $_.Exception.Message; $code = 127 }
        Remove-Item Env:H28_PASS -ErrorAction Ignore
        $j = if (Test-Path $res) { Get-Content -Raw $res | ConvertFrom-Json } else { $null }
        Start-Sleep 2; $m = Marker; $hit = if ($m) { $m } else { 'none' }
        $ok = if ($Expect -eq 'none') { $hit -eq 'none' } else { $hit -match $Expect }
        if (-not $j -or -not $j.connected) { Add-Row "$Name #$i" $Config 'claim' $Expect 'could not run' $hit $null "python exit $code; $($o -replace '\s+',' ')" ; continue }
        if (-not $j.pipeline) { Add-Row "$Name #$i" $Config 'claim' $Expect 'ran' $hit $ok "pipeline error: $($j.error); auth=$($j.auth)" ; continue }
        Add-Row "$Name #$i" $Config 'claim' $Expect 'ran' $hit $ok "auth=$($j.auth); type=$($j.type); python exit $code"
    }
}
$work = "C:/h19share"; $share = "//$c/h19share"
# --- what the restricted client may run
try {
    $s0 = Connect 'H19Jea' $att
    $allowed = Send $s0 'Get-Command'; $refused = Send $s0 'Invoke-Expression' @{ Command = '1+1' }
    Remove-PSSession $s0
    Add-Row 'client view of the restricted endpoint' 'H19Jea' 'open' '' 'ran' "allowed: $allowed ; Invoke-Expression: $refused" $null 'Get-Date only, no direct Invoke-Expression'
} catch { Add-Row 'client view of the restricted endpoint' 'H19Jea' 'open' '' 'could not run' '' $null $_.Exception.Message }

$dlls = @($setup.Dlls)
# --- breakpoint-object route. The DLL is the attacker's, the text only has to be parsed.
foreach ($dll in @('Conv', 'MixCli', 'Mix')) {
    if ($dll -notin $dlls) { continue }
    $local = "$work/$dll"; $unc = "$share/$dll"
    $script:text = if ($dll -eq 'Conv') { "#requires -Modules ([E, $local]::A)" } else { "`$x = [Base, $local]1" }
    Test-WinRmCase "breakpoint Action, $dll, local path" $va 'H19Jea' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
    $script:text = if ($dll -eq 'Conv') { "#requires -Modules ([E, $unc]::A)" } else { "`$x = [Base, $unc]1" }
    Test-WinRmCase "breakpoint Action, $dll, SMB share" $va 'H19Jea' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
    $script:text = if ($dll -eq 'Conv') { "#requires -Modules ([E, $local]::A)" } else { "`$x = [Base, $local]1" }
    Test-WinRmCase "breakpoint Action, $dll, local path, no run-as" $self 'H19Plain' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
}
# --- controls on the restricted endpoint
$script:text = 'using assembly C:/h19share/Conv.dll'
Test-Control 'control: using assembly with the same path' 'H19Jea' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
$script:text = 'using module C:/h19share/None.psd1'
Test-Control 'control: module file absent' 'H19Jea' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
$script:text = '$x = [int]1'
Test-Control 'control: harmless type name' 'H19Jea' $att { param($s) Send $s 'Get-Date' @{ Format = (New-Bp $script:text) } }
Test-Control 'control: Invoke-Expression refused' 'H19Jea' $att { param($s) Send $s 'Invoke-Expression' @{ Command = '1+1' } }

# --- HostInfo without any breakpoint, sent by a hostile PSRP client (pypsrp)
function Py-Name([string]$How, [string]$Dll) {
    if ($How -eq 'Shadow') { "E3, $Dll" } elseif ($How -eq 'MixCli') { "Base, $Dll" } else { '' }
}
if ($pw) {
    $shLocal = "$work/Shadow"; $shShare = "$share/Shadow"
    Python-Case 'HostInfo, Shadow, local path, restricted virtual account' $va 'H19Jea' (Py-Name 'Shadow' $shLocal) $true
    Python-Case 'HostInfo, Shadow, SMB share, restricted virtual account' $va 'H19Jea' (Py-Name 'Shadow' $shShare) $true
    Python-Case 'HostInfo, Shadow, local path, no run-as' $self 'H19Plain' (Py-Name 'Shadow' $shLocal) $true
    if ('MixCli' -in $dlls) {
        Python-Case 'HostInfo, MixCli, local path, restricted virtual account' $va 'H19Jea' (Py-Name 'MixCli' "$work/MixCli") $false
        Python-Case 'HostInfo, MixCli, SMB share, restricted virtual account' $va 'H19Jea' (Py-Name 'MixCli' "$share/MixCli") $false
    }
    Python-Case 'control: HostInfo ordinary type' 'none' 'H19Jea' 'System.DayOfWeek' $true
    Python-Case 'control: HostInfo Conv + error view' 'none' 'H19Jea' "E, $work/Conv" $true
    Python-Case 'control: HostInfo Shadow file absent' 'none' 'H19Jea' "E3, $work/absent" $true
    Python-Case 'control: ordinary pipeline, no injected type' 'none' 'H19Jea' '' $false
}
$not = @($rows | Where-Object Status -NE 'ran'); $bad = @($rows | Where-Object { $_.Ok -eq $false })
Write-Host "`nSUMMARY $($rows.Count) rows: $($bad.Count) different, $($not.Count) could not run"
Save-Rows
