# Puts the machine back. Safe to run more than once, and after a failed setup. Keeps the backups if anything could not be restored.
param([Parameter(Mandatory)][string]$State, [string]$Out)
$ErrorActionPreference = 'Continue'; . $PSScriptRoot/common.ps1
if (-not $IsWindows) { throw 'Windows only' }
$problems = [Collections.Generic.List[string]]::new(); $restored = $true
function Step([string]$What, [scriptblock]$Do) { try { & $Do } catch { $problems.Add("${What}: $($_.Exception.Message)") } }   # one failed step never stops the others
$before = if (Test-Path "$State\before.json") { Get-Content -Raw "$State\before.json" | ConvertFrom-Json }   # absent = setup never changed WinRM
if ($before) {
    foreach ($n in $Configs) { if (Test-Path "$WsKey\Plugin\$n") { Step "endpoint $n" { Unregister-PSSessionConfiguration -Name $n -Force -NoServiceRestart -WarningAction SilentlyContinue -ErrorAction Stop } } }
    foreach ($n in $Configs51) { if (Test-Path "$WsKey\Plugin\$n") { Step "endpoint $n" { powershell.exe -NoProfile -NonInteractive -Command "Unregister-PSSessionConfiguration -Name $n -Force -NoServiceRestart -WarningAction SilentlyContinue" 2>&1 | Out-Null } } }
    Get-ChildItem $SessionConfig51 -Filter 'H19*.pssc' -ErrorAction Ignore | Remove-Item -Force -ErrorAction Ignore
    Step 'stop WinRM' { Stop-Service WinRM -Force -ErrorAction Stop }
    # The WSMAN key itself is never deleted: a .reg file does not hold the key's permissions. Only what setup added is removed, then the old values are written back.
    if ($before.Plugins -and (Test-Path "$State\wsman.reg") -and (Test-Path "$State\winrm.reg")) {
        Step 'added endpoints' { Get-ChildItem "$WsKey\Plugin" -ErrorAction Stop | Where-Object PSChildName -NotIn $before.Plugins | Remove-Item -Recurse -Force -ErrorAction Stop }
        Step 'added listeners' { Get-ChildItem "$WsKey\Listener" -ErrorAction Ignore | Where-Object PSChildName -NotIn $before.Listeners | Remove-Item -Recurse -Force -ErrorAction Stop
            if (-not $before.ListenerRoot -and (Test-Path "$WsKey\Listener")) { Remove-Item "$WsKey\Listener" -Force -Confirm:$false -ErrorAction Stop } }
        # Registering an endpoint with a virtual account moves WinRM to its own process and to LocalSystem (CustomShellCommands.cs, MoveWinRmToIsolatedServiceHost)
        $type = if ($before.Service.ServiceType -eq 'Share Process') { 'share' } else { 'own' }
        $start = switch ($before.Service.StartMode) { 'Auto' { if ($before.Delayed) { 'delayed-auto' } else { 'auto' } } 'Disabled' { 'disabled' } default { 'demand' } }
        foreach ($a in @('type=', $type), @('obj=', $before.Service.StartName), @('start=', $start)) { sc.exe config WinRM @a | Out-Null; if ($LASTEXITCODE) { $problems.Add("sc.exe config WinRM $a returned $LASTEXITCODE") } }
        if ($before.Privileges) { Step 'service privileges' { Set-ItemProperty $SvcKey RequiredPrivileges ([string[]]$before.Privileges) -Type MultiString -ErrorAction Stop } }
        foreach ($k in $RegKeys.Keys) { reg.exe import "$State\$k.reg" 2>&1 | Out-Null; if ($LASTEXITCODE) { $problems.Add("import of $k.reg returned $LASTEXITCODE, see the comparison below") } }
    } else { $restored = $false; $problems.Add('the registry backup is not there, WinRM settings were not restored') }
    Step 'token policy' { $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ($null -eq $before.TokenPolicy) { Remove-ItemProperty $k LocalAccountTokenFilterPolicy -ErrorAction Ignore } else { Set-ItemProperty $k LocalAccountTokenFilterPolicy ([int]$before.TokenPolicy) -Type DWord -ErrorAction Stop } }
    foreach ($r in $before.Firewall) { Step "firewall rule $($r.Name)" { Set-NetFirewallRule -Name $r.Name -Enabled $r.Enabled -Profile $r.Profile -RemoteAddress $r.Remote -ErrorAction Stop } }
    Step 'added firewall rules' { Get-NetFirewallRule -Name 'WINRM-*' -ErrorAction Ignore | Where-Object Name -NotIn @($before.Firewall.Name) | Remove-NetFirewallRule -ErrorAction Stop }
    Step 'plug-in folders' { $new = @(Get-ChildItem C:\Windows\System32\PowerShell -Directory -ErrorAction Ignore | Where-Object FullName -NotIn $before.PluginDirs)
        for ($i = 0; $new -and $i -lt 10; $i++) { $new | Where-Object { Test-Path $_.FullName } | Remove-Item -Recurse -Force -ErrorAction Ignore; if (-not ($new | Where-Object { Test-Path $_.FullName })) { break }; Start-Sleep 2 }   # host processes need a moment to end
        if (-not $before.PluginRoot -and (Test-Path C:\Windows\System32\PowerShell)) { Remove-Item C:\Windows\System32\PowerShell -Force -Confirm:$false -ErrorAction Stop } }
    if ($before.Service.State -eq 'Running') { Step 'start WinRM' { Start-Service WinRM -ErrorAction Stop } }
}
if (Test-Path "$State\audit.csv") { auditpol.exe /restore /file:"$State\audit.csv" | Out-Null; if ($LASTEXITCODE) { $problems.Add('the audit policy was not restored') } }
if (Get-SmbShare -Name $L.ShareName -ErrorAction Ignore) { Step 'share' { Remove-SmbShare -Name $L.ShareName -Force -ErrorAction Stop } }
$names = @($Users.Values)
Step 'profiles' { Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { $_.LocalPath -and $_.LocalPath -notin @($before.Profiles) -and (Split-Path $_.LocalPath -Leaf) -match ('^((' + ($names -join '|') + ')(\.|$)|WinRM VA_)') } | Remove-CimInstance -ErrorAction Stop }
foreach ($b in $DriveRoots) { Step "user drives in $b" {
    Get-ChildItem $b -Recurse -Directory -Force -ErrorAction Ignore | Where-Object Name -Match ('(^|_)(' + ($names -join '|') + ')$') | Remove-Item -Recurse -Force -ErrorAction Stop
    if ($before -and $b -notin @($before.DriveRoots) -and (Test-Path $b) -and -not (Get-ChildItem $b -Recurse -File -Force)) { Remove-Item -Recurse -Force -LiteralPath $b -ErrorAction Stop } } }
foreach ($u in $names) { if (Get-LabSid $u) { net.exe user $u /delete | Out-Null; if ($LASTEXITCODE) { $problems.Add("account $u was not deleted") } } }
Remove-Item -Force "$State\pw.xml" -ErrorAction Ignore
foreach ($p in $L.Root, $L.Share, $CapModule) { if (Test-Path $p) { Step $p { Remove-Item -Recurse -Force -LiteralPath $p -ErrorAction Stop } } }

# --- look again, instead of trusting the steps above
$left = @($names | Where-Object { Get-LabSid $_ }) + @(Get-SmbShare -Name $L.ShareName -ErrorAction Ignore | ForEach-Object Name) + @($L.Root, $L.Share, $CapModule | Where-Object { Test-Path $_ }) + @(Get-ChildItem $SessionConfig51 -Filter 'H19*.pssc' -ErrorAction Ignore | ForEach-Object FullName) +
        @(foreach ($b in $DriveRoots) { Get-ChildItem $b -Recurse -Directory -Force -ErrorAction Ignore | Where-Object Name -Match ('(^|_)(' + ($names -join '|') + ')$') | ForEach-Object FullName })
$diff = @(); $svc = Get-CimInstance Win32_Service -Filter "Name='WinRM'" | Select-Object StartMode, State, ServiceType, StartName
if ($before) {
    $left += @(Get-ChildItem "$WsKey\Plugin" | Where-Object PSChildName -NotIn $before.Plugins | ForEach-Object { "endpoint $($_.PSChildName)" }) + @(Get-ChildItem C:\Windows\System32\PowerShell -Directory -ErrorAction Ignore | Where-Object FullName -NotIn $before.PluginDirs | ForEach-Object FullName)
    foreach ($n in 'StartMode', 'State', 'ServiceType', 'StartName') { if ($svc.$n -ne $before.Service.$n) { $restored = $false; $problems.Add("WinRM $n is '$($svc.$n)', was '$($before.Service.$n)'") } }
    foreach ($k in $RegKeys.Keys) { reg.exe export $RegKeys[$k] "$State\$k-after.reg" /y | Out-Null
        if ($LASTEXITCODE) { $restored = $false; $problems.Add("could not read $k again") } else { $diff += @(Compare-Object @(Get-RegNames "$State\$k.reg") @(Get-RegNames "$State\$k-after.reg") | ForEach-Object { "$($_.SideIndicator) $($_.InputObject -replace ' #[0-9A-F]{8}$')" }) } }
    if ($diff -like '<=*') { $restored = $false }   # an old value is missing or changed. Added values alone are only reported.
}
Write-Host "WinRM now: $($svc.State), $($svc.StartMode), $($svc.StartName), $($svc.ServiceType). Registry entries that differ from before (<= lost, => added): $(if ($diff) { "$($diff.Count)`n  " + (($diff | Select-Object -First 30) -join "`n  ") } else { 'none' })"
Write-Host "Left behind: $(if ($left) { $left -join ', ' } else { 'nothing' }). Problems: $(if ($problems) { "`n  " + ($problems -join "`n  ") } else { 'none' })"
if ($Out) { New-Item -ItemType Directory -Force $Out | Out-Null; [ordered]@{ Service = $svc; Restored = $restored; RegistryDifferences = $diff; LeftBehind = $left; Problems = $problems } | ConvertTo-Json -Depth 4 | Set-Content "$Out\teardown.json" }
if ($restored -and -not $left -and -not $diff) { if (Test-Path $State) { Remove-Item -Recurse -Force -LiteralPath $State -ErrorAction Ignore } }
elseif (Test-Path $State) { Write-Warning "not everything is as before, the backups stay in $State" }
if ($left -or -not $restored) { exit 1 }
exit 0
