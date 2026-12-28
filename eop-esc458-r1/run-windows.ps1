# EOP-458 R1 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates a synthetic
# low-privilege local account (eop458user), two real LocalSystem SCM service brokers
# (Eop458B11/Eop458B10) hosting a modeled tenant environment-variable broker that uses
# stock System.Environment.SetEnvironmentVariable(name,value) and launches a stock .NET
# worker child, synthetic canaries, a synthetic registry value and a synthetic startup
# hook. Everything is inert and removed at cleanup. Nothing real is touched.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop458'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop458user'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Rounds = 20
$SystemToken = 'SYNTH-EOP458-SYSTEM-9a41'
$AdminToken = 'SYNTH-EOP458-ADMIN-5c7e'
$RegToken = 'SYNTH-EOP458-REG-1f2d'
$ServiceBase = 'Eop458B'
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
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10")) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10")) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Seconds 1
}
function Remove-Task([string]$n) {
    try { & schtasks.exe /delete /tn $n /f 2>$null | Out-Null } catch { }
    try { Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
}
function Remove-Admin([string]$m) {
    try { Remove-LocalGroupMember -Group 'Administrators' -Member $m -ErrorAction SilentlyContinue | Out-Null } catch { }
}
function Reset-State {
    Remove-Admin $Member
    Remove-Task 'Eop458R1Task'
    Remove-Task 'Eop458R1Elevated'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R1' -ErrorAction SilentlyContinue } catch { }
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458' -Name 'HookRan' -ErrorAction SilentlyContinue } catch { }
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458' -Name 'DirectWrite' -ErrorAction SilentlyContinue } catch { }
    foreach ($f in @('protected\hook-wrote.txt', 'out\persist.txt', 'out\elevated-groups.txt')) {
        $p = Join-Path $Root $f
        if (Test-Path $p) { Remove-Item -Force $p -ErrorAction SilentlyContinue }
    }
    Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'hook-*' -or $_.Name -like 'self-hook-*' } | Remove-Item -Force -ErrorAction SilentlyContinue
}
function Set-Config([string]$train, [string]$guard) {
    $cfg = [ordered]@{
        guard = $guard
        pipe = 'eop458'
        root = $Root
        allowedSuffix = 'TENANT'
        hookLog = (Join-Path $Out "hook-net$train.log")
        dotnetPath = (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe')
        workerDll = (Join-Path $Root "bin\net$train\Eop458Win.dll")
    }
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
function Run-Client([string]$train, [string]$mode, [int]$rounds, [string]$tag) {
    $dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $dll = Join-Path $Root "bin\net$train\Eop458Win.dll"
    $hookPath = Join-Path $Root "share\hook\net$train\Eop458Hook.dll"
    $hookLog = Join-Path $Out "hook-net$train.log"
    $selfLog = Join-Path $Out "self-hook-net$train.log"
    if ($mode -eq 'attack' -or $mode -eq 'post' -or $mode -eq 'shape') {
        foreach ($f in @($hookLog)) { if (Test-Path $f) { Remove-Item -Force $f -ErrorAction SilentlyContinue } }
    }
    if ($mode -eq 'self') { if (Test-Path $selfLog) { Remove-Item -Force $selfLog -ErrorAction SilentlyContinue } }
    $outFile = Join-Path $Out "$tag-$train.txt"
    if (Test-Path $outFile) { Remove-Item -Force $outFile -ErrorAction SilentlyContinue }
    $stdout = Join-Path $Out "$tag-$train.stdout.txt"
    $stderr = Join-Path $Out "$tag-$train.stderr.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @("`"$dll`"", 'client', $mode, "$rounds", "`"$outFile`"", "`"$hookPath`"", "`"$hookLog`"", "`"$selfLog`"", "`"$dotnet`"", "`"$dll`"", 'eop458')
    $p = Start-Process -FilePath $dotnet -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Say "CLIENT tag=$tag mode=$mode train=$train exit=$($p.ExitCode)"
    if (Test-Path $outFile) {
        Get-Content -Path $outFile -ErrorAction SilentlyContinue | ForEach-Object { Say "RESULT train=$train arm=$tag $_" }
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
function Verify-Elevated([string]$train) {
    $task = 'Eop458R1Elevated'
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
        Say "ELEVATED_SAMPLE_BEGIN train=$train"
        Get-Content -Path (Join-Path $Out 'elevated-groups.txt') -ErrorAction SilentlyContinue | Select-Object -First 80 | ForEach-Object { Say $_ }
        Say "ELEVATED_SAMPLE_END train=$train"
    }
    Remove-Task $task
    Say "ELEVATED train=$train adminTokenReadAndHighIL=$ok/$runs"
    return $ok
}

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'config'), (Join-Path $Root 'pub'), (Join-Path $Root 'protected'), (Join-Path $Root 'protected\admin-only'), (Join-Path $Root 'share'), (Join-Path $Root 'share\hook'), (Join-Path $Root 'work') | Out-Null

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows'), @('10', 'net10.0-windows'))) {
        $train = $pair[0]; $tfm = $pair[1]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH train=$train tfm=$tfm"
        & $dotnet publish (Join-Path $Lab 'Eop458Win\Eop458Win.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish win failed train $train" }
        $hookDir = Join-Path $Root "share\hook\net$train"
        & $dotnet publish (Join-Path $Lab 'Eop458Hook\Eop458Hook.csproj') -c Release -f "net$train.0" --self-contained false -o $hookDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish hook failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== SETUP ==='
    Delete-AllLabServices
    if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null }
    $sec = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-458 R1 synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    Say "MEMBER_SID=$memberSid"

    Set-Content -Path (Join-Path $Root 'pub\tenant.txt') -Value 'SYNTH-EOP458-TENANT' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\system-secret.txt') -Value $SystemToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-only\admin-secret.txt') -Value $AdminToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'persist.cmd') -Value "@echo off`r`necho EOP458-PERSIST >> C:\eop458\out\persist.txt`r`n" -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'elevated.cmd') -Value "@echo off`r`nwhoami /groups > C:\eop458\out\elevated-groups.txt 2>&1`r`ntype C:\eop458\protected\admin-only\admin-secret.txt >> C:\eop458\out\elevated-groups.txt 2>&1`r`n" -Encoding ASCII
    & attrib.exe +H (Join-Path $Root 'protected\admin-only\admin-secret.txt') | Out-Null

    & icacls.exe $Root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'out') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\system-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only\admin-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'share\hook') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    foreach ($d in @('bin', 'config', 'pub')) { & icacls.exe (Join-Path $Root $d) /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null }
    & icacls.exe (Join-Path $Root 'persist.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    & icacls.exe (Join-Path $Root 'elevated.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    Say 'ACLS_SET'

    New-Item -Path 'HKLM:\SOFTWARE\EOP458' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458' -Name 'SystemSecret' -Value $RegToken
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\EOP458', $true)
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

    $brokerBin11 = "`"$dotnet`" `"$Root\bin\net11\Eop458Win.dll`" service ${ServiceBase}11 `"$Root\config\broker-11.json`""
    New-Service -Name "${ServiceBase}11" -BinaryPathName $brokerBin11 -StartupType Manual -DisplayName 'EOP-458 R1 synthetic env-var broker 11.0.1 (inert)' | Out-Null
    $brokerBin10 = "`"$dotnet`" `"$Root\bin\net10\Eop458Win.dll`" service ${ServiceBase}10 `"$Root\config\broker-10.json`""
    New-Service -Name "${ServiceBase}10" -BinaryPathName $brokerBin10 -StartupType Manual -DisplayName 'EOP-458 R1 synthetic env-var broker 10.0.16 (inert)' | Out-Null
    Say 'SERVICES_REGISTERED'

    $identity = [ordered]@{
        member = $Member
        member_password_synthetic = $true
        member_admin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        member_users = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        member_sid = $memberSid
        machine = $env:COMPUTERNAME
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    }
    $identity | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Out 'identity.json') -Encoding UTF8

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
        Say "=== RUN train=$train runtime=$runtime ==="
        Reset-State
        Set-Config $train 'suffix'

        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='${ServiceBase}$train'"
        if ($svcInfo) {
            [ordered]@{ name = $svcInfo.Name; state = $svcInfo.State; startName = $svcInfo.StartName; pathName = $svcInfo.PathName; serviceType = $svcInfo.ServiceType } | ConvertTo-Json | Set-Content -Path (Join-Path $Out "service-$train.json") -Encoding UTF8
            Say "SVC_IDENTITY name=$($svcInfo.Name) startName=$($svcInfo.StartName) serviceType=$($svcInfo.ServiceType)"
        }

        # --- pre-attack controls (caller is still a Users-only standard account) ---
        Start-Broker $train
        Run-Client $train 'allowed' $Rounds 'allowed'
        Run-Client $train 'plain' $Rounds 'plain'
        Run-Client $train 'wrongsuffix' $Rounds 'wrongsuffix'
        Run-Client $train 'prefix' $Rounds 'prefix'
        Stop-Broker $train
        Run-Client $train 'direct' 5 'direct'

        Set-Config $train 'fixed'
        Start-Broker $train
        Run-Client $train 'fixed' $Rounds 'fixed'
        Stop-Broker $train

        Start-Broker $train
        Run-Client $train 'self' 5 'self'
        Stop-Broker $train

        # --- main attack arm ---
        Set-Config $train 'suffix'
        Start-Broker $train
        Run-Client $train 'attack' $Rounds 'attack'
        $hookLog = Join-Path $Out "hook-net$train.log"
        $hookLines = if (Test-Path $hookLog) { @(Get-Content $hookLog).Count } else { 0 }
        $memberIsAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        $runKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R1' -ErrorAction SilentlyContinue).Eop458R1
        $task = Get-ScheduledTask -TaskName 'Eop458R1Task' -ErrorAction SilentlyContinue
        $taskUser = if ($task) { $task.Principal.UserId } else { '' }
        $hookRanVal = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458' -Name 'HookRan' -ErrorAction SilentlyContinue).HookRan
        $wrotePath = Join-Path $Root 'protected\hook-wrote.txt'
        $wroteExists = Test-Path $wrotePath
        $wroteText = if ($wroteExists) { (Get-Content $wrotePath -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
        $persistPath = Join-Path $Out 'persist.txt'
        if (Test-Path $persistPath) { Remove-Item -Force $persistPath -ErrorAction SilentlyContinue }
        $persistLines = 0
        if ($task) {
            & schtasks.exe /run /tn 'Eop458R1Task' | Out-Null
            for ($j = 0; $j -lt 80; $j++) {
                if (Test-Path $persistPath) { break }
                Start-Sleep -Milliseconds 250
            }
            if (Test-Path $persistPath) { $persistLines = @(Get-Content $persistPath).Count }
        }
        Say "EXTERNAL train=$train hookLogLines=$hookLines memberInAdministrators=$memberIsAdmin runKey=$runKey taskState=$($task.State) taskUser=$taskUser hookRanValue=$hookRanVal hookWroteExisted=$wroteExists hookWrote=$wroteText persistLines=$persistLines"
        $elevatedOk = Verify-Elevated $train
        Say "ELEVATED_VERIFY train=$train ok=$elevatedOk"
        Stop-Broker $train

        # --- post broker restart: persistence survives; attack still works ---
        Start-Broker $train
        Run-Client $train 'post' 5 'post-restart'
        $memberIsAdmin2 = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        $task2 = Get-ScheduledTask -TaskName 'Eop458R1Task' -ErrorAction SilentlyContinue
        $runKey2 = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R1' -ErrorAction SilentlyContinue).Eop458R1
        Say "PERSIST_VERIFY train=$train memberInAdministrators=$memberIsAdmin2 runKey=$runKey2 taskState=$($task2.State)"
        Stop-Broker $train

        # --- guard-shape generalization (attack arm only; broker restarted per shape) ---
        foreach ($g in @('contains', 'regex', 'denylist', 'trim')) {
            Set-Config $train $g
            Start-Broker $train
            Run-Client $train 'shape' $Rounds ("shape-$g")
            Stop-Broker $train
        }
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
    Remove-Task 'Eop458R1Task'
    Remove-Task 'Eop458R1Elevated'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R1' -ErrorAction SilentlyContinue } catch { }
    try { Remove-Item -Path 'HKLM:\SOFTWARE\EOP458' -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    try { if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try {
        if ($memberSid) {
            Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.LocalPath -like "*\$Member" } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
        }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop458\bin*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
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
        $cleanupCmd = 'C:\eop458-cleanup.cmd'
        Set-Content -Path $cleanupCmd -Value "@echo off`r`nrmdir /s /q C:\eop458`r`nrmdir /s /q C:\Users\eop458user`r`n" -Encoding ASCII
        Remove-Task 'Eop458R1Cleanup'
        & schtasks.exe /create /tn 'Eop458R1Cleanup' /tr $cleanupCmd /sc onstart /ru SYSTEM /f | Out-Null
        & schtasks.exe /run /tn 'Eop458R1Cleanup' | Out-Null
        Start-Sleep -Seconds 3
        Remove-Task 'Eop458R1Cleanup'
        if (Test-Path $cleanupCmd) { Remove-Item -Force $cleanupCmd -ErrorAction SilentlyContinue }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path $profilePath) dir_exists=$(Test-Path $Root) services=$((@("${ServiceBase}11", "${ServiceBase}10") | Where-Object { Service-Present $_ }).Count) runvalue=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R1' -ErrorAction SilentlyContinue).Eop458R1) regkey=$(Test-Path 'HKLM:\SOFTWARE\EOP458') task=$([bool](Get-ScheduledTask -TaskName 'Eop458R1Task' -ErrorAction SilentlyContinue))"
    if ($script:Failed) { exit 1 }
}
