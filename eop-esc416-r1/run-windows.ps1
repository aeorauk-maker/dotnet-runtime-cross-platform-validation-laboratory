# EOP-416 R1 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates a
# synthetic low-privilege local account (eop416user), a real LocalSystem
# SCM service hosting a modeled SID-authorization broker (stock
# System.Security.Principal.Windows.SecurityIdentifier(string) path), a
# synthetic target service, synthetic canary files and a synthetic registry
# value. All secrets are synthetic. Nothing here touches a real service,
# credential, customer data or production system.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop416'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop416user'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Rounds = 20
$AdminToken = 'SYNTH-EOP416-ADMIN-7b3f'
$SystemToken = 'SYNTH-EOP416-SYSTEM-2c9d'
$HiddenToken = 'SYNTH-EOP416-HIDDEN-ADMIN'
$RegToken = 'SYNTH-EOP416-REG'
$ServiceBase = 'EopEsc416B'
$TargeSvc = 'EopEsc416Target'
$script:Failed = $false
$script:Results = [ordered]@{}

function Say([string]$m) { [Console]::Out.WriteLine($m) }
function Service-Present([string]$n) { return [bool](Get-Service -Name $n -ErrorAction SilentlyContinue) }
function Stop-LocalService([string]$n) {
    try {
        $s = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Stopped') {
            Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
            $s.WaitForStatus('Stopped', (New-Object TimeSpan 0, 0, 20))
        }
    } catch { }
}
function Stop-AllLabServices {
    foreach ($n in @('EopEsc416B11', 'EopEsc416B10', $TargeSvc)) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @('EopEsc416B11', 'EopEsc416B10', $TargeSvc)) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Seconds 1
}
function Remove-Task([string]$n) {
    try { & schtasks.exe /delete /tn $n /f 2>$null | Out-Null } catch { }
    try { Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
}
function Reset-State {
    try { Remove-LocalGroupMember -Group 'Administrators' -Member $Member -ErrorAction SilentlyContinue | Out-Null } catch { }
    Remove-Task 'Eop416R1Task'
    Remove-Task 'Eop416R1Elevated'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R1' -ErrorAction SilentlyContinue } catch { }
    if (Test-Path (Join-Path $Root 'share')) {
        & icacls.exe (Join-Path $Root 'share') /remove '*S-1-5-32-544' | Out-Null
        & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    }
    foreach ($f in @('persist.txt', 'target-started.txt', 'elevated-groups.txt')) {
        $p = Join-Path $Root $f
        if (Test-Path $p) { Remove-Item -Force $p -ErrorAction SilentlyContinue }
    }
    Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'identity.json' } | Remove-Item -Force -ErrorAction SilentlyContinue
}
function Set-Guard([string]$train, [string]$guard) {
    $cfg = [ordered]@{ guard = $guard; pipe = 'eop416'; root = $Root; allowedSuffix = $script:AllowedSuffix }
    $cfg | ConvertTo-Json | Set-Content -Path (Join-Path $Root "config\broker-$train.json") -Encoding ASCII
}
function Start-Broker([string]$train) {
    $n = "$ServiceBase$train"
    $s = Get-Service -Name $n -ErrorAction Stop
    if ($s.Status -ne 'Running') {
        Start-Service -Name $n
        $s.WaitForStatus('Running', (New-Object TimeSpan 0, 0, 30))
    }
    Start-Sleep -Milliseconds 700
    Say "BROKER_STARTED service=$n status=$((Get-Service -Name $n).Status)"
}
function Stop-Broker([string]$train) {
    Stop-LocalService "$ServiceBase$train"
    Say "BROKER_STOPPED service=$ServiceBase$train"
}
function Run-Client([string]$train, [string]$mode, [int]$rounds, [string]$guard, [string]$tag) {
    $hostExe = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $dll = Join-Path $Root "bin\net$train\Eop416.dll"
    $outFile = Join-Path $Out "$tag-$train.txt"
    $stdout = Join-Path $Out "$tag-$train.stdout.txt"
    $stderr = Join-Path $Out "$tag-$train.stderr.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @($dll, 'client', $mode, "$rounds", 'eop416', $Root, $outFile, $guard)
    $p = Start-Process -FilePath $hostExe -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Say "CLIENT tag=$tag mode=$mode train=$train exit=$($p.ExitCode)"
    if (Test-Path $outFile) {
        Get-Content -Path $outFile -ErrorAction SilentlyContinue | ForEach-Object { Say $_ }
    } else {
        Say "CLIENT_OUTPUT_MISSING tag=$tag train=$train"
        if (Test-Path $stderr) { Get-Content $stderr -ErrorAction SilentlyContinue | ForEach-Object { Say "STDERR $_" } }
    }
}
function Copy-Out([string]$label) {
    New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
    if (Test-Path $Out) {
        Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination (Join-Path $Evidence "$label-$($_.Name)") -Force -ErrorAction SilentlyContinue
        }
    }
}
function Get-AclSnapshot([string]$path) {
    $acl = Get-Acl -Path $path
    $entries = @()
    foreach ($r in $acl.Access) {
        $entries += [ordered]@{
            identity = $r.IdentityReference.Value
            rights = [string]$r.FileSystemRights
            type = [string]$r.AccessControlType
            inherited = $r.IsInherited
        }
    }
    return [ordered]@{ path = $path; owner = $acl.Owner; sddl = $acl.Sddl; entries = $entries }
}
function Verify-Elevated([string]$train) {
    $task = 'Eop416R1Elevated'
    Remove-Task $task
    & schtasks.exe /create /tn $task /tr "$Root\elevated.cmd" /sc onstart /ru "$env:COMPUTERNAME\$Member" /rp $MemberPw /rl highest /f | Out-Null
    $ok = 0
    $runs = 5
    for ($i = 0; $i -lt $runs; $i++) {
        $ef = Join-Path $Out 'elevated-groups.txt'
        if (Test-Path $ef) { Remove-Item -Force $ef -ErrorAction SilentlyContinue }
        & schtasks.exe /run /tn $task | Out-Null
        for ($j = 0; $j -lt 120; $j++) {
            if (Test-Path $ef) { break }
            Start-Sleep -Milliseconds 250
        }
        if (Test-Path $ef) {
            $txt = Get-Content -Path $ef -Raw -ErrorAction SilentlyContinue
            if ($txt -and $txt.Contains($AdminToken) -and $txt.Contains('High Mandatory Level')) { $ok++ }
        }
    }
    if (Test-Path (Join-Path $Out 'elevated-groups.txt')) {
        Say "ELEVATED_SAMPLE_BEGIN"
        Get-Content -Path (Join-Path $Out 'elevated-groups.txt') -ErrorAction SilentlyContinue | Select-Object -First 80 | ForEach-Object { Say $_ }
        Say "ELEVATED_SAMPLE_END"
    }
    Remove-Task $task
    Say "ELEVATED run=$train adminTokenReadAndHighIL=$ok/$runs"
    return $ok
}

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'config'), (Join-Path $Root 'public'), (Join-Path $Root 'protected'), (Join-Path $Root 'protected\admin-only'), (Join-Path $Root 'share'), (Join-Path $Root 'work') | Out-Null

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows', '11.0.1'), @('10', 'net10.0-windows', '10.0.16'))) {
        $train = $pair[0]; $tfm = $pair[1]; $rt = $pair[2]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'Eop416\Eop416.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== SETUP ==='
    Delete-AllLabServices
    if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null }
    $sec = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R1 synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $script:AllowedSuffix = '-' + (($memberSid -split '-')[-1])
    Say "MEMBER_SID=$memberSid ALLOWED_SUFFIX=$($script:AllowedSuffix)"

    Set-Content -Path (Join-Path $Root 'public\tenant.txt') -Value 'SYNTH-EOP416-TENANT-PUBLIC' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-secret.txt') -Value $AdminToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\system-secret.txt') -Value $SystemToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-only\hidden-admin.txt') -Value $HiddenToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'share\shared.txt') -Value 'SYNTH-EOP416-SHARE' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'persist.cmd') -Value "@echo off`r`necho EOP416-PERSIST >> C:\eop416\persist.txt`r`n" -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'elevated.cmd') -Value "@echo off`r`nwhoami /groups > C:\eop416\out\elevated-groups.txt 2>&1`r`ntype C:\eop416\protected\admin-secret.txt >> C:\eop416\out\elevated-groups.txt 2>&1`r`n" -Encoding ASCII
    & attrib.exe +H (Join-Path $Root 'protected\admin-only\hidden-admin.txt') | Out-Null

    # Root traversal/read for the synthetic member; protected objects then get
    # inheritance removed so Users is not present on them.
    & icacls.exe $Root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'public') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\system-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only\hidden-admin.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls.exe $Out /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'persist.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    & icacls.exe (Join-Path $Root 'elevated.cmd') /grant '*S-1-5-32-545:RX' | Out-Null

    New-Item -Path 'HKLM:\SOFTWARE\EOP416' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\EOP416' -Name 'AdminSecret' -Value $RegToken
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\EOP416', $true)
    $racl = $rk.GetAccessControl()
    $racl.SetAccessRuleProtection($true, $false)
    foreach ($id in @('BUILTIN\Users', 'NT AUTHORITY\Authenticated Users', 'NT AUTHORITY\INTERACTIVE', 'Everyone')) {
        try { $racl.PurgeAccessRules([System.Security.Principal.NTAccount]::new($id)) } catch { }
    }
    $racl.AddAccessRule([System.Security.AccessControl.RegistryAccessRule]::new('NT AUTHORITY\SYSTEM', 'FullControl', 'Allow'))
    $racl.AddAccessRule([System.Security.AccessControl.RegistryAccessRule]::new('BUILTIN\Administrators', 'FullControl', 'Allow'))
    $rk.SetAccessControl($racl)
    $rk.Close()
    Say 'REGISTRY_ACL_SET'

    $dnHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $brokerDll11 = Join-Path $Root 'bin\net11\Eop416.dll'
    $brokerBin = "`"$dnHost`" `"$brokerDll11`" service ${ServiceBase}11 `"$Root\config\broker-11.json`""
    New-Service -Name "${ServiceBase}11" -BinaryPathName $brokerBin -StartupType Manual -DisplayName 'EOP-416 R1 synthetic SID authorization broker 11.0.1 (inert)' | Out-Null
    $brokerDll10 = Join-Path $Root 'bin\net10\Eop416.dll'
    $brokerBin10 = "`"$dnHost`" `"$brokerDll10`" service ${ServiceBase}10 `"$Root\config\broker-10.json`""
    New-Service -Name "${ServiceBase}10" -BinaryPathName $brokerBin10 -StartupType Manual -DisplayName 'EOP-416 R1 synthetic SID authorization broker 10.0.16 (inert)' | Out-Null
    New-Service -Name $TargeSvc -BinaryPathName "`"$dnHost`" `"$brokerDll11`" target" -StartupType Manual -DisplayName 'EOP-416 R1 synthetic target service (inert)' | Out-Null
    Say 'SERVICES_REGISTERED'

    $identity = [ordered]@{
        member = $Member
        member_password_synthetic = $true
        member_admin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        member_users = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        member_sid = $memberSid
        allowed_suffix = $script:AllowedSuffix
        machine = $env:COMPUTERNAME
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    }
    $identity | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Out 'identity.json') -Encoding UTF8

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
        Say "=== RUN train=$train runtime=$runtime ==="
        Reset-State
        Set-Guard $train 'combined'

        $svcBefore = & sc.exe qc "$ServiceBase$train" 2>&1
        $svcBefore | ForEach-Object { Say "SVC_QC $_" }
        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='$ServiceBase$train'"
        if ($svcInfo) {
            [ordered]@{ name = $svcInfo.Name; state = $svcInfo.State; startName = $svcInfo.StartName; pathName = $svcInfo.PathName; serviceType = $svcInfo.ServiceType } | ConvertTo-Json | Set-Content -Path (Join-Path $Out "service-$train.json") -Encoding UTF8
            Say "SVC_IDENTITY name=$($svcInfo.Name) startName=$($svcInfo.StartName) serviceType=$($svcInfo.ServiceType)"
        }

        $aclBefore = Get-AclSnapshot (Join-Path $Root 'share')
        $aclBefore | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $Out "acl-before-$train.json") -Encoding UTF8

        Start-Broker $train
        Run-Client $train 'main' $Rounds 'combined' 'main'
        $aclAfter = Get-AclSnapshot (Join-Path $Root 'share')
        $aclAfter | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $Out "acl-after-$train.json") -Encoding UTF8
        $adminAce = @($aclAfter.entries | Where-Object { $_.identity -eq 'BUILTIN\Administrators' }).Count
        $runKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R1' -ErrorAction SilentlyContinue).Eop416R1
        $task = Get-ScheduledTask -TaskName 'Eop416R1Task' -ErrorAction SilentlyContinue
        $persistLines = if (Test-Path (Join-Path $Root 'persist.txt')) { @(Get-Content (Join-Path $Root 'persist.txt')).Count } else { 0 }
        Say "ACL_VERIFY train=$train adminAceCount=$adminAce runKey=$runKey taskState=$($task.State) persistLines=$persistLines"
        Stop-Broker $train

        foreach ($g in @('denylist', 'suffix')) {
            Set-Guard $train $g
            Start-Broker $train
            Run-Client $train 'shape' $Rounds $g "shape-$g"
            Stop-Broker $train
        }

        Set-Guard $train 'fixed'
        Start-Broker $train
        Run-Client $train 'fixed' $Rounds 'fixed' 'fixed'
        Stop-Broker $train

        Set-Guard $train 'combined'
        Start-Broker $train
        Run-Client $train 'promote' $Rounds 'combined' 'promote'
        $memberIsAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        Say "MEMBERSHIP_VERIFY train=$train memberInAdministrators=$memberIsAdmin"
        $elevatedOk = Verify-Elevated $train
        Say "ELEVATED_VERIFY train=$train ok=$elevatedOk"

        Stop-Broker $train
        Start-Broker $train
        Run-Client $train 'post' 5 'combined' 'post-restart'
        $memberIsAdmin2 = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        $task2 = Get-ScheduledTask -TaskName 'Eop416R1Task' -ErrorAction SilentlyContinue
        $runKey2 = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R1' -ErrorAction SilentlyContinue).Eop416R1
        Say "PERSIST_VERIFY train=$train memberInAdministrators=$memberIsAdmin2 runKey=$runKey2 taskState=$($task2.State)"
        Stop-Broker $train
        Copy-Out "train$train"
    }
    Say 'WINDOWS_LAB_DONE'
} catch {
    $script:Failed = $true
    Say ("ERROR=" + $_.Exception.Message)
    Say ($_ | Out-String)
} finally {
    Copy-Out 'final'
    Delete-AllLabServices
    Remove-Task 'Eop416R1Task'
    Remove-Task 'Eop416R1Elevated'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R1' -ErrorAction SilentlyContinue } catch { }
    try { Remove-Item -Path 'HKLM:\SOFTWARE\EOP416' -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    try { if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try {
        if ($memberSid) {
            Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.LocalPath -like "*\$Member" } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
        }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop416\bin*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch { }
    try { & (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') build-server shutdown 2>$null | Out-Null } catch { }
    for ($i = 0; $i -lt 12; $i++) {
        if (-not (Test-Path $Root)) { break }
        Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    $profilePath = Join-Path 'C:\Users' $Member
    for ($i = 0; $i -lt 6; $i++) {
        if (-not (Test-Path $profilePath)) { break }
        Remove-Item -Recurse -Force -Path $profilePath -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    if ((Test-Path $Root) -or (Test-Path $profilePath)) {
        $cleanupCmd = 'C:\eop416-cleanup.cmd'
        Set-Content -Path $cleanupCmd -Value "@echo off`r`nrmdir /s /q C:\eop416`r`nrmdir /s /q C:\Users\eop416user`r`n" -Encoding ASCII
        Remove-Task 'Eop416R1Cleanup'
        & schtasks.exe /create /tn 'Eop416R1Cleanup' /tr $cleanupCmd /sc onstart /ru SYSTEM /f | Out-Null
        & schtasks.exe /run /tn 'Eop416R1Cleanup' | Out-Null
        Start-Sleep -Seconds 3
        Remove-Task 'Eop416R1Cleanup'
        if (Test-Path $cleanupCmd) { Remove-Item -Force $cleanupCmd -ErrorAction SilentlyContinue }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path $profilePath) dir_exists=$(Test-Path $Root) services=$((@('EopEsc416B11','EopEsc416B10',$TargeSvc) | Where-Object { Service-Present $_ }).Count) runvalue=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R1' -ErrorAction SilentlyContinue).Eop416R1) regkey=$(Test-Path 'HKLM:\SOFTWARE\EOP416') task=$([bool](Get-ScheduledTask -TaskName 'Eop416R1Task' -ErrorAction SilentlyContinue))"
    if ($script:Failed) { exit 1 }
}
