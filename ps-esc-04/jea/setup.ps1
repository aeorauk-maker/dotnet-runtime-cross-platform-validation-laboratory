# Run elevated, with the pwsh.exe under test. Creates throwaway users, folders and restricted endpoints on THIS machine only.
# -Set tab: only the TabExpansion2 endpoints (PowerShell 7 and Windows PowerShell 5.1) and one user. -Set main: everything else, with a share.
# -Out receives setup.json: what was created, what failed. run.ps1 uses it to say which cases could not run.
param([Parameter(Mandatory)][string]$State, [Parameter(Mandatory)][string]$Out, [ValidateSet('tab', 'main')][string]$Set = 'main', [string]$Dll)
$ErrorActionPreference = 'Stop'; . $PSScriptRoot/common.ps1
if (-not $IsWindows) { throw 'Windows only' }
if (-not [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run this elevated' }
$people = if ($Set -eq 'tab') { @($Users.Attacker) } else { @($Users.Values) }
if (Test-Path "$State\before.json") { throw "an earlier setup was not undone: run teardown.ps1 -State $State first" }   # a second backup would save the changed machine
foreach ($u in $Users.Values) { if (Get-LabSid $u) { throw "account $u exists already, not touching it" } }
New-Item -ItemType Directory -Force $State, $Out | Out-Null
icacls.exe $State /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' | Out-Null
$log = [ordered]@{ Set = $Set; Finished = $false; Endpoints = @(); Problems = @(); BuildLabEx = "$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').BuildLabEx)"; PowerShell7 = "$($PSVersionTable.PSVersion)"; WindowsPowerShell = '' }
function Save-Log { $log | ConvertTo-Json -Depth 4 | Set-Content "$Out\setup.json" }
function Add-Problem([string]$Text) { $log.Problems += $Text; Write-Warning $Text; Save-Log }
Save-Log
try {
    # --- keep what teardown needs to put back. before.json comes last: without it teardown knows that nothing was changed yet.
    foreach ($k in $RegKeys.Keys) { reg.exe export $RegKeys[$k] "$State\$k.reg" /y | Out-Null
        if ($LASTEXITCODE -or -not (Test-Path "$State\$k.reg") -or @(Get-RegNames "$State\$k.reg").Count -lt 5) { throw "backup of $k failed, nothing changed yet" } }
    auditpol.exe /backup /file:"$State\audit.csv" | Out-Null; if ($LASTEXITCODE) { throw 'backup of the audit policy failed, nothing changed yet' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='WinRM'"; if (-not $svc) { throw 'no WinRM service' }
    $before = [ordered]@{ Service = $svc | Select-Object StartMode, State, ServiceType, StartName
        Delayed = (Get-ItemProperty $SvcKey).DelayedAutostart; Privileges = @((Get-ItemProperty $SvcKey).RequiredPrivileges)
        TokenPolicy = (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).LocalAccountTokenFilterPolicy
        Plugins = @(Get-ChildItem "$WsKey\Plugin" | ForEach-Object PSChildName)
        ListenerRoot = Test-Path "$WsKey\Listener"
        Listeners = @(Get-ChildItem "$WsKey\Listener" -ErrorAction Ignore | ForEach-Object PSChildName)
        Firewall = @(Get-NetFirewallRule -Name 'WINRM-*' -ErrorAction Ignore | ForEach-Object { @{ Name = $_.Name; Enabled = "$($_.Enabled)"; Profile = "$($_.Profile)"; Remote = @(($_ | Get-NetFirewallAddressFilter).RemoteAddress) } })
        PluginRoot = Test-Path C:\Windows\System32\PowerShell
        PluginDirs = @(Get-ChildItem C:\Windows\System32\PowerShell -Directory -ErrorAction Ignore | ForEach-Object FullName)
        DriveRoots = @($DriveRoots | Where-Object { Test-Path $_ })
        Profiles = @(Get-CimInstance Win32_UserProfile | ForEach-Object LocalPath) }
    if (-not $before.Plugins) { throw 'the list of endpoints is empty, not a normal WinRM configuration, nothing changed yet' }
    $before | ConvertTo-Json -Depth 5 | Set-Content "$State\before.json"
    # --- users: no admin rights, random passwords that are never printed
    $c = $env:COMPUTERNAME; $sid = @{}; $pw = @{}
    try { Import-Module Microsoft.PowerShell.LocalAccounts -UseWindowsPowerShell -WarningAction SilentlyContinue } catch { Add-Problem "LocalAccounts module: $($_.Exception.Message)" }
    $group = ([Security.Principal.SecurityIdentifier]'S-1-5-32-545').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    foreach ($u in $people) {
        $plain = 'aA1!' + [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)); $pw[$u] = ConvertTo-SecureString $plain -AsPlainText -Force
        try { New-LocalUser -Name $u -Password $pw[$u] -Description 'throwaway lab user' | Out-Null }
        catch { if (-not (Get-LabSid $u)) { $o = ([ADSI]"WinNT://$c,computer").Create('User', $u); $o.SetPassword($plain); $o.SetInfo() } }   # the way PowerShell's own CI creates its test user
        $plain = $null; $sid[$u] = Get-LabSid $u
        if ($sid[$u] -notlike 'S-1-5-21-*') { throw "could not create $u" }
        try { ([ADSI]"WinNT://$c/$group,group").Add("WinNT://$c/$u,user") } catch { }   # fails if the user is a member already, both ways are fine
    }
    $pw | Export-Clixml "$State\pw.xml"      # DPAPI protected, only for the account that runs the lab
    # --- folders and the "attacker's" share, holding two text files. Only marks is writable for others.
    $everyone = '*S-1-1-0'
    foreach ($d in $L.Root, $L.Marks, $L.AdminOnly, $L.Share, "$($L.Share)\Widget") { New-Item -ItemType Directory -Force $d | Out-Null }
    foreach ($a in @($L.Root, 'RX'), @($L.Share, 'RX'), @($L.Marks, 'M'), @($L.AdminOnly, '')) {
        $more = if ($a[1]) { '/grant', "${everyone}:(OI)(CI)$($a[1])" } else { @() }
        icacls.exe $a[0] /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' @more | Out-Null; if ($LASTEXITCODE) { throw "icacls failed on $($a[0])" } }
    $f = Get-PayloadFiles; Set-Content "$($L.Share)\Widget\Widget.psd1" $f.Manifest; Set-Content "$($L.Share)\Widget\strings.psd1" $f.Strings
    $log.Dlls = @(); $log.DllsNotBuilt = @()
    if ($Dll) { if (Test-Path "$Dll\dll.json") { $j = Get-Content -Raw "$Dll\dll.json" | ConvertFrom-Json; $log.DllsNotBuilt = @($j.Failed); foreach ($n in $j.Built) { try { Copy-Item "$Dll\$n.dll" $L.Share; if ($n -eq 'MixCli') { Copy-Item "$Dll\Ijwhost.dll" $L.Share }; $log.Dlls += $n } catch { $log.DllsNotBuilt += "${n}: could not be copied, $($_.Exception.Message)" } } } else { $log.DllsNotBuilt = @('all: build.ps1 left no dll.json') } }
    if ($Set -eq 'main') {
    $world = ([Security.Principal.SecurityIdentifier]'S-1-1-0').Translate([Security.Principal.NTAccount]).Value
    try { New-SmbShare -Name $L.ShareName -Path $L.Share -ReadAccess $world | Out-Null }
    catch { net.exe share "$($L.ShareName)=$($L.Share)" "/grant:$world,READ" | Out-Null; if ($LASTEXITCODE) { Add-Problem "no share: $($_.Exception.Message)" } }
    auditpol.exe /set /subcategory:"{0CCE9224-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null   # File Share: records which account opens the share
    if ($LASTEXITCODE) { Add-Problem 'auditing of the share could not be switched on' }
    }
    $who = "$c\$($Users.Attacker)"; $sddl = "O:NSG:BAD:P$(($people | Where-Object { $_ -ne $Users.RunAs } | ForEach-Object { "(A;;GX;;;$($sid[$_]))" }) -join '')(A;;GA;;;BA)"
    if ($Set -eq 'tab') {      # Windows PowerShell registers its own endpoints. Whatever happens here does not stop the PowerShell 7 part, and the other way round.
        try { powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PSScriptRoot\reg51.ps1" -Root $L.Root -Sddl $sddl -Account $who -Report "$State\reg51.txt" 2>&1 | Out-Host
            foreach ($r in Get-Content "$State\reg51.txt") { if ($r -match '^OK (.+)$') { $log.Endpoints += $Matches[1] } elseif ($r -match '^VERSION (.+)$') { $log.WindowsPowerShell = $Matches[1] } else { Add-Problem "Windows PowerShell: $r" } }
        } catch { Add-Problem "Windows PowerShell part: $($_.Exception.Message)" }
        Save-Log
    }
    # --- remoting, reachable from this machine only
    Enable-PSRemoting -SkipNetworkProfileCheck -Force -WarningAction SilentlyContinue -ErrorAction Continue | Out-Null
    Get-NetFirewallRule -Name 'WINRM-*' -ErrorAction Ignore | Disable-NetFirewallRule
    if (-not (Test-Path "C:\Windows\System32\PowerShell\$($PSVersionTable.GitCommitId)\pwrshplugin.dll")) { throw 'Enable-PSRemoting did not install the endpoint plug-in' }
    # --- endpoints. One visible command. h19att has the role, h19norole may connect but has none.
    New-PSRoleCapabilityFile -Path "$($L.Root)\ops.psrc" -VisibleCmdlets 'Get-Date'
    $role = @{ $who = @{ RoleCapabilityFiles = "$($L.Root)\ops.psrc" } }
    if ($Set -eq 'tab') {
        New-PSRoleCapabilityFile -Path "$($L.Root)\tab.psrc" -VisibleCmdlets 'Get-Date' -VisibleFunctions 'TabExpansion2'
        New-PSSessionConfigurationFile "$($L.Root)\tab.pssc"    -SessionType RestrictedRemoteServer -RunAsVirtualAccount -VisibleCmdlets 'Get-Date' -VisibleFunctions 'TabExpansion2'
        New-PSSessionConfigurationFile "$($L.Root)\tabcap.pssc" -SessionType RestrictedRemoteServer -RunAsVirtualAccount -RoleDefinitions @{ $who = @{ RoleCapabilityFiles = "$($L.Root)\tab.psrc" } }
        New-PSSessionConfigurationFile "$($L.Root)\notab.pssc"  -SessionType RestrictedRemoteServer -RunAsVirtualAccount -VisibleCmdlets 'Get-Date'
        $file = [ordered]@{ H19Tab7 = 'tab'; H19Tab7Cap = 'tabcap'; H19No7 = 'notab' }
    } else {
        New-PSSessionConfigurationFile "$($L.Root)\jea.pssc"        -SessionType RestrictedRemoteServer -RunAsVirtualAccount -RoleDefinitions $role
        New-PSSessionConfigurationFile "$($L.Root)\drive.pssc"      -SessionType RestrictedRemoteServer -RunAsVirtualAccount -RoleDefinitions $role -MountUserDrive
        New-PSSessionConfigurationFile "$($L.Root)\plain.pssc"      -SessionType RestrictedRemoteServer -VisibleCmdlets 'Get-Date'
        New-PSSessionConfigurationFile "$($L.Root)\plaindrive.pssc" -SessionType RestrictedRemoteServer -VisibleCmdlets 'Get-Date' -MountUserDrive
        $file = [ordered]@{ H19Jea = 'jea'; H19Drive = 'drive'; H19Plain = 'plain'; H19RunAs = 'plain'; H19RunDrive = 'plaindrive' }   # most important first
    }
    foreach ($n in $file.Keys) {
        $p = "$($L.Root)\$($file[$n]).pssc"; $x = @{}; if ($n -like 'H19Run*') { $x.RunAsCredential = [pscredential]::new("$c\$($Users.RunAs)", $pw[$Users.RunAs]) }
        try { if (-not (Test-PSSessionConfigurationFile $p)) { throw "invalid file $p" }
            Register-PSSessionConfiguration -Name $n -Path $p @x -SecurityDescriptorSddl $sddl -Force -WarningAction SilentlyContinue | Out-Null
            if (-not (Test-Path "$WsKey\Plugin\$n")) { throw 'not in the registry afterwards' }
            $log.Endpoints += $n; Save-Log } catch { Add-Problem "endpoint ${n}: $($_.Exception.Message)" }
    }
    Get-PSSessionConfiguration -Name 'H19*' -ErrorAction Continue | Format-List Name, PSVersion, SessionType, RunAsVirtualAccount, RunAsUser, Permission | Out-String | Write-Host
    $log.Finished = $true
} catch { Add-Problem "setup stopped: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
finally {
    if (Test-Path "$State\before.json") {      # also after a failure: endpoints that are ready stay usable, and WinRM is not open to the network
        try { Get-NetFirewallRule -Name 'WINRM-*' -ErrorAction Ignore | Disable-NetFirewallRule } catch { Add-Problem "firewall: $($_.Exception.Message)" }
        if ($log.Endpoints) { try { Restart-Service WinRM -Force } catch { Add-Problem "WinRM did not restart: $($_.Exception.Message)" } }
    }
    Save-Log
}
Write-Host "Endpoints ready: $(if ($log.Endpoints) { $log.Endpoints -join ', ' } else { 'NONE' }). Problems: $($log.Problems.Count)"
if (-not $log.Endpoints) { exit 1 }
exit 0
