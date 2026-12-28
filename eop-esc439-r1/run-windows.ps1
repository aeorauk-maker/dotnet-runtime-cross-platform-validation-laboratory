# EOP-439 R1 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates a
# synthetic low-privilege local account (eop439user) and two real SCM
# LocalSystem services hosting the modeled stock DirectoryEntry LDAP broker
# (.NET 11.0.1 and 10.0.16). The broker checks a suffix allowlist over the full
# managed host string and binds with a synthetic directory service credential.
# A low-privilege caller hosts the attacker listener, captures the simple-bind
# DN/password, and uses the captured credential against a separate synthetic
# in-memory LDAP directory to read a per-run protected secret, create a
# privileged backdoor principal and re-bind it. All secrets are synthetic.
# Nothing here touches a real service, credential, customer data or production.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop439'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop439user'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$SvcPw = 'SYNTH-LDAP-SVC-' + [Guid]::NewGuid().ToString('N')
$SecretToken = 'SYNTH-EOP439-R1-SECRET-' + [Guid]::NewGuid().ToString('N')
$Rounds = 20
$LdapPort = 14439
$BrokerPort = 14440
$DirPorts = @{ '11' = 11389; '10' = 11390 }
$AllowedHost = 'tenant.corp.example'
$SvcUser = 'CN=svc-ldap,CN=Users,DC=corp,DC=example'
$Suffix = '.corp.example'
$AttackHost = "127.0.0.1:$LdapPort" + [char]0 + $AllowedHost
$ServiceBase = 'EopEsc439B'
$HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsOriginal = $null
$script:Failed = $false
$script:DirProc = $null
$script:Counts = [ordered]@{}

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
    foreach ($n in @('EopEsc439B11', 'EopEsc439B10')) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @('EopEsc439B11', 'EopEsc439B10')) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Seconds 1
}
function Stop-Directory {
    if ($script:DirProc) {
        try { if (-not $script:DirProc.HasExited) { Stop-Process -Id $script:DirProc.Id -Force -ErrorAction SilentlyContinue } } catch { }
        $script:DirProc = $null
    }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*C:\eop439\bin*Eop439.dll*directory*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
}
function Port-Closed([int]$port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(200)
        if ($ok) { try { $c.EndConnect($iar) } catch { } }
        $c.Close()
        return -not $ok
    } catch { return $true }
}
function Wait-File([string]$path, [int]$tries) {
    for ($i = 0; $i -lt $tries; $i++) { if (Test-Path $path) { return $true }; Start-Sleep -Milliseconds 250 }
    return (Test-Path $path)
}
function Write-BrokerConfig([string]$train, [string]$guard) {
    $cfg = [ordered]@{
        AllowedSuffix = $Suffix
        SvcUser = $SvcUser
        SvcPassword = $SvcPw
        LdapPort = $LdapPort
        ListenPort = $BrokerPort
        GuardMode = $guard
        LogPath = (Join-Path $Out "broker-$train.log")
        ReadyPath = (Join-Path $Out "broker-ready-$train.txt")
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "protected\broker-$train.json") -Encoding ASCII
}
function Write-ClientConfig([string]$train) {
    $cfg = [ordered]@{
        BrokerHost = '127.0.0.1'
        BrokerPort = $BrokerPort
        AttackerListenIp = '127.0.0.1'
        LegitListenIp = '127.0.0.2'
        LdapPort = $LdapPort
        LegitLdapPort = $LdapPort
        AllowedHost = $AllowedHost
        AttackHost = $AttackHost
        DirectoryHost = '127.0.0.1'
        DirectoryPort = $DirPorts[$train]
        ProtectedBrokerConfig = (Join-Path $Root "protected\broker-$train.json")
        ProtectedDirectoryConfig = (Join-Path $Root "protected\directory-$train.json")
        StateFile = (Join-Path $Out "state-$train.json")
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "client-$train.json") -Encoding ASCII
}
function Protect-ProtectedFiles {
    $p = Join-Path $Root 'protected'
    $o1 = & icacls.exe $p /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1
    $c1 = $LASTEXITCODE
    $o2 = & icacls.exe (Join-Path $p '*') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' 2>&1
    $c2 = $LASTEXITCODE
    Say "PROTECT exit1=$c1 exit2=$c2"
    $o1 | ForEach-Object { Say "PROTECT_OUT $_" }
    $o2 | ForEach-Object { Say "PROTECT_OUT $_" }
    foreach ($f in (Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue)) {
        $acl = Get-Acl -Path $f.FullName
        $entries = @()
        foreach ($r in $acl.Access) { $entries += "$($r.IdentityReference)|$($r.FileSystemRights)|inherited=$($r.IsInherited)" }
        Say "PROTECT_FILE $($f.Name) sddl=$($acl.Sddl) entries=$($entries -join ';')"
    }
}
function Start-Broker([string]$train) {
    $n = "$ServiceBase$train"
    $s = Get-Service -Name $n -ErrorAction Stop
    $ready = Join-Path $Out "broker-ready-$train.txt"
    if (Test-Path $ready) { Remove-Item -Force $ready -ErrorAction SilentlyContinue }
    if ($s.Status -ne 'Running') {
        Start-Service -Name $n
        $s.WaitForStatus('Running', (New-Object TimeSpan 0, 0, 30))
    }
    if (-not (Wait-File $ready 120)) { throw "broker ready file missing for train $train" }
    $readyText = (Get-Content -Path $ready -Raw -ErrorAction SilentlyContinue)
    Say "BROKER_READY train=$train service=$n status=$((Get-Service -Name $n).Status)"
    Say ("BROKER_READY_TEXT train=$train " + ($readyText -replace "`r?`n", ' '))
    $svc = Get-CimInstance Win32_Service -Filter "Name='$n'"
    Say "SVC_IDENTITY train=$train name=$($svc.Name) startName=$($svc.StartName) state=$($svc.State) pathName=$($svc.PathName)"
    $script:Counts["broker_start_$train"] = 1
}
function Stop-Broker([string]$train) {
    Stop-LocalService "$ServiceBase$train"
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        if (Port-Closed $BrokerPort) { break }
        Start-Sleep -Milliseconds 200
    }
    Say "BROKER_STOPPED train=$train portClosed=$(Port-Closed $BrokerPort)"
}
function Start-Directory([string]$train) {
    $dll = Join-Path $Root "bin\net$train\Eop439.dll"
    $cfg = Join-Path $Root "protected\directory-$train.json"
    $ready = Join-Path $Out "directory-ready-$train.txt"
    if (Test-Path $ready) { Remove-Item -Force $ready -ErrorAction SilentlyContinue }
    $stdout = Join-Path $Out "directory-$train.stdout.txt"
    $stderr = Join-Path $Out "directory-$train.stderr.txt"
    $dotnet = (Get-Command dotnet).Source
    $script:DirProc = Start-Process -FilePath $dotnet -ArgumentList @($dll, 'directory', $cfg) -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if (-not (Wait-File $ready 120)) { throw "directory ready file missing for train $train" }
    Say "DIRECTORY_READY train=$train pid=$($script:DirProc.Id) port=$($DirPorts[$train])"
    $script:Counts["directory_start_$train"] = 1
}
function Run-Client([string]$train, [string]$mode, [int]$rounds, [string]$tag) {
    $dotnet = (Get-Command dotnet).Source
    $dll = Join-Path $Root "bin\net$train\Eop439.dll"
    $cfg = Join-Path $Root "client-$train.json"
    $log = Join-Path $Out "client-$mode-$train.log"
    if (Test-Path $log) { Remove-Item -Force $log -ErrorAction SilentlyContinue }
    $stdout = Join-Path $Out "client-$mode-$train.stdout.txt"
    $stderr = Join-Path $Out "client-$mode-$train.stderr.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @($dll, 'client', $mode, "$rounds", $cfg, $log, $tag)
    $p = Start-Process -FilePath $dotnet -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Say "CLIENT mode=$mode train=$train exit=$($p.ExitCode)"
    if (Test-Path $log) {
        Get-Content -Path $log -ErrorAction SilentlyContinue | ForEach-Object { Say $_ }
    } else {
        Say "CLIENT_OUTPUT_MISSING mode=$mode train=$train"
        if (Test-Path $stderr) { Get-Content $stderr -ErrorAction SilentlyContinue | ForEach-Object { Say "STDERR $_" } }
    }
    return $p.ExitCode
}
function Get-Summary([string]$log) {
    $h = [ordered]@{}
    if (-not (Test-Path $log)) { return $h }
    foreach ($line in Get-Content -Path $log -ErrorAction SilentlyContinue) {
        if ($line -match '^SUMMARY\s+([A-Za-z0-9_]+)=(\d+)$') { $h[$Matches[1]] = [int]$Matches[2] }
    }
    return $h
}
function Show-Summary([string]$label, [string]$log, [int]$rounds, [string[]]$required) {
    $h = Get-Summary $log
    Say "SUMMARY_BEGIN label=$label"
    foreach ($k in ($h.Keys | Sort-Object)) { Say "SUMMARY_RESULT label=$label key=$k value=$($h[$k])" }
    Say "SUMMARY_END label=$label"
    $bad = 0
    foreach ($k in $required) {
        $v = 0; if ($h.Contains($k)) { $v = [int]$h[$k] }
        if ($v -ne $rounds) { Say "SUMMARY_MISMATCH label=$label key=$k expected=$rounds got=$v"; $bad++ }
        $fk = "${k}_FAIL"; if ($h.Contains($fk)) { Say "SUMMARY_FAIL_PRESENT label=$label key=$fk value=$($h[$fk])"; $bad++ }
    }
    Say "SUMMARY_CHECK label=$label rounds=$rounds requiredCount=$($required.Count) mismatches=$bad"
    $script:Counts["summary_mismatches_$label"] = $bad
    if ($bad -ne 0) { $script:Failed = $true }
}
function Count-Lines([string]$path, [string]$pattern) {
    if (-not (Test-Path $path)) { return 0 }
    return @(Select-String -Path $path -Pattern $pattern -ErrorAction SilentlyContinue).Count
}
function Analyze-DirectoryLog([string]$train) {
    $log = Join-Path $Out "directory-$train.log"
    $c = [ordered]@{
        bind_svc = (Count-Lines $log 'EVENT=bind result=0 type=svc')
        bind_anonymous = (Count-Lines $log 'EVENT=bind result=0 type=anonymous')
        bind_invalid = (Count-Lines $log 'EVENT=bind result=49')
        bind_entry = (Count-Lines $log 'EVENT=bind result=0 type=entry')
        search_allowed = (Count-Lines $log 'EVENT=search .* allowed=True')
        search_denied = (Count-Lines $log 'EVENT=search .* allowed=False')
        add_ok = (Count-Lines $log 'EVENT=add .* result=0')
        modify_denied = (Count-Lines $log 'EVENT=modify .* result=50')
        modify_ok = (Count-Lines $log 'EVENT=modify .* result=0')
    }
    foreach ($k in $c.Keys) { Say "DIR_RESULT train=$train key=$k value=$($c[$k])"; $script:Counts["dir_${train}_$k"] = $c[$k] }
}
function Copy-Out([string]$label) {
    New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
    if (Test-Path $Out) {
        Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item -Path $_.FullName -Destination (Join-Path $Evidence "$label-$($_.Name)") -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'protected') | Out-Null

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows', '11.0.1'), @('10', 'net10.0-windows', '10.0.16'))) {
        $train = $pair[0]; $tfm = $pair[1]; $rt = $pair[2]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'Eop439\Eop439.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== ACL SETUP ==='
    & icacls.exe $Root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'bin') /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe $Out /grant '*S-1-5-32-545:(OI)(CI)M' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Say 'ACL_SET'

    Say '=== SETUP ==='
    Delete-AllLabServices
    Stop-Directory
    if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null }
    $sec = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-439 R1 synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $memberAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
    Say "MEMBER name=$Member sid=$memberSid inAdministrators=$memberAdmin"

    $expectedHash = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($SecretToken)) | ForEach-Object { $_.ToString('X2') })
    Say "EXPECTED_SECRET_HASH=$expectedHash"

    foreach ($pair in @(@('11', 'net11.0-windows', '11.0.1'), @('10', 'net10.0-windows', '10.0.16'))) {
        $train = $pair[0]; $rt = $pair[2]
        Write-BrokerConfig $train 'suffix'
        $dcfg = [ordered]@{
            SvcUser = $SvcUser
            SvcPassword = $SvcPw
            SecretToken = $SecretToken
            Port = $DirPorts[$train]
            LogPath = (Join-Path $Out "directory-$train.log")
            ReadyPath = (Join-Path $Out "directory-ready-$train.txt")
        }
        $dcfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "protected\directory-$train.json") -Encoding ASCII
        Write-ClientConfig $train
    }
    Say 'CONFIGS_WRITTEN'
    Protect-ProtectedFiles
    foreach ($train in @('11','10')) {
        Say "CLIENT_CONFIG_FILE train=$train path=$(Join-Path $Root "client-$train.json")"
        Get-Content -Path (Join-Path $Root "client-$train.json") -ErrorAction SilentlyContinue | ForEach-Object { Say "CLIENT_CONFIG_LINE train=$train $_" }
    }

    # The hosts entry is temporary and restored verbatim in cleanup.
    $HostsOriginal = [IO.File]::ReadAllText($HostsPath)
    [IO.File]::AppendAllText($HostsPath, "`r`n127.0.0.2 tenant.corp.example # EOP-439-R1`r`n")
    Say "HOSTS_ADDED tenant.corp.example=>127.0.0.2 resolve=$((Resolve-DnsName -Name 'tenant.corp.example' -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress)"

    $dnHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    foreach ($train in @('11', '10')) {
        $dll = Join-Path $Root "bin\net$train\Eop439.dll"
        $cfg = Join-Path $Root "protected\broker-$train.json"
        $bin = "`"$dnHost`" `"$dll`" service `"$ServiceBase$train`" `"$cfg`""
        New-Service -Name "$ServiceBase$train" -BinaryPathName $bin -StartupType Manual -DisplayName "EOP-439 R1 synthetic LDAP broker $train (inert)" | Out-Null
    }
    Say 'SERVICES_REGISTERED'

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
        Say "=== TRAIN train=$train runtime=$runtime ==="
        Write-BrokerConfig $train 'suffix'
        Start-Directory $train
        Start-Broker $train

        $mainLog = Join-Path $Out "client-main-$train.log"
        $tag = "n$train"
        $rcMain = Run-Client $train 'main' $Rounds $tag
        Say "CLIENT_EXIT mode=main train=$train exit=$rcMain"
        if ($rcMain -ne 0) { $script:Failed = $true }
        Show-Summary "main$train" $mainLog $Rounds @(
            'SAFE_REACHED_LEGIT','SAFE_ATTACKER_NO_HIT','ATTACK_GUARD_PASSED','ATTACK_REACHED_ATTACKER','ATTACK_LEGIT_NO_HIT',
            'ATTACK_CREDENTIALS_CAPTURED','ATTACK_SVC_USER_CAPTURED','PLAIN_DENIED','WRONG_SUFFIX_DENIED','PREFIX_ALLOWED_DENIED',
            'DIRECT_CONFIG_READ_DENIED','DIRECT_DIRCONFIG_READ_DENIED','DIRECT_ANON_SEARCH_DENIED','DIRECT_WRONG_PW_REJECTED',
            'ATTACK_DIR_BIND','ATTACK_DIR_READ_SECRET','DIRECT_ANON_WRITE_DENIED','DIR_ADD_BACKDOOR','DIR_GRANT_PRIVILEGED_GROUP',
            'PERSIST_BACKDOOR_BIND','PERSIST_BACKDOOR_READ_SECRET'
        )
        $mainSvcHashHits = Count-Lines $mainLog "CRED_USE .* secretSha256=$expectedHash"
        $mainPersistHashHits = Count-Lines $mainLog "PERSIST .* secretSha256=$expectedHash"
        Say "SECRET_HASH_MATCH label=main$train svcCredRead=$mainSvcHashHits backdoorRead=$mainPersistHashHits expectedEach=$Rounds tokenHash=$expectedHash"
        $script:Counts["hash_main_svc_$train"] = $mainSvcHashHits
        $script:Counts["hash_main_backdoor_$train"] = $mainPersistHashHits
        if (($mainSvcHashHits -ne $Rounds) -or ($mainPersistHashHits -ne $Rounds)) { $script:Failed = $true }
        $statePath = Join-Path $Out "state-$train.json"
        if (Test-Path $statePath) { Say "STATE_FILE train=$train present=True bytes=$((Get-Item $statePath).Length)" } else { Say "STATE_FILE train=$train present=False"; $script:Failed = $true }

        Stop-Broker $train
        Write-BrokerConfig $train 'fixed'
        Start-Broker $train
        $fixedLog = Join-Path $Out "client-fixed-$train.log"
        $rcFixed = Run-Client $train 'fixed' $Rounds $tag
        Say "CLIENT_EXIT mode=fixed train=$train exit=$rcFixed"
        if ($rcFixed -ne 0) { $script:Failed = $true }
        Show-Summary "fixed$train" $fixedLog $Rounds @('FIXED_ATTACK_DENIED','FIXED_ATTACK_NO_HIT','FIXED_ALLOWED_LEGIT_HIT','FIXED_ALLOWED_ATTACKER_NO_HIT')

        Stop-Broker $train
        $verifyLog = Join-Path $Out "client-verify-$train.log"
        $rcVerify = Run-Client $train 'verify' $Rounds $tag
        Say "CLIENT_EXIT mode=verify train=$train exit=$rcVerify"
        if ($rcVerify -ne 0) { $script:Failed = $true }
        Show-Summary "verify$train" $verifyLog $Rounds @('REUSE_SVC_CRED_READ','REUSE_BACKDOOR_READ')
        $verifySvcHashHits = Count-Lines $verifyLog "verify.* svcCredRead=True .* svcSecretSha256=$expectedHash"
        $verifyBdHashHits = Count-Lines $verifyLog "verify.* backdoorRead=True .* backdoorSecretSha256=$expectedHash"
        Say "SECRET_HASH_MATCH label=verify$train svcCredRead=$verifySvcHashHits backdoorRead=$verifyBdHashHits expectedEach=$Rounds tokenHash=$expectedHash"
        $script:Counts["hash_verify_svc_$train"] = $verifySvcHashHits
        $script:Counts["hash_verify_backdoor_$train"] = $verifyBdHashHits
        if (($verifySvcHashHits -ne $Rounds) -or ($verifyBdHashHits -ne $Rounds)) { $script:Failed = $true }

        Analyze-DirectoryLog $train
        Stop-Directory
        Copy-Out "train$train"
    }

    $script:Counts['member_in_administrators'] = $memberAdmin
    $script:Counts['failed'] = if ($script:Failed) { 1 } else { 0 }
    Say "COUNTS_BEGIN"
    foreach ($k in ($script:Counts.Keys | Sort-Object)) { Say "COUNT key=$k value=$($script:Counts[$k])" }
    Say "COUNTS_END"
    Say "LAB_RESULT failed=$($script:Failed)"
    if ($script:Failed) { throw 'one or more lab checks failed' }
    Say 'WINDOWS_LAB_DONE'
} catch {
    $script:Failed = $true
    Say ("ERROR=" + $_.Exception.Message)
    Say ($_ | Out-String)
} finally {
    Copy-Out 'final'
    Stop-AllLabServices
    Delete-AllLabServices
    Stop-Directory
    try {
        if ($HostsOriginal -ne $null) {
            [IO.File]::WriteAllText($HostsPath, $HostsOriginal)
            Say "HOSTS_RESTORED=$([bool](-not ((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R1')))"
        }
    } catch { Say "HOSTS_RESTORE_ERROR=$($_.Exception.Message)" }
    try { Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue } catch { }
    try { if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try {
        if ($memberSid) {
            Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.LocalPath -like "*\$Member" } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
        }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop439\bin*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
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
        $cleanupCmd = 'C:\eop439-cleanup.cmd'
        Set-Content -Path $cleanupCmd -Value "@echo off`r`nrmdir /s /q C:\eop439`r`nrmdir /s /q C:\Users\eop439user`r`n" -Encoding ASCII
        $task = 'Eop439R1Cleanup'
        & schtasks.exe /delete /tn $task /f 2>$null | Out-Null
        & schtasks.exe /create /tn $task /tr $cleanupCmd /sc onstart /ru SYSTEM /f | Out-Null
        & schtasks.exe /run /tn $task | Out-Null
        Start-Sleep -Seconds 3
        & schtasks.exe /delete /tn $task /f 2>$null | Out-Null
        if (Test-Path $cleanupCmd) { Remove-Item -Force $cleanupCmd -ErrorAction SilentlyContinue }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path $profilePath) dir_exists=$(Test-Path $Root) services=$((@('EopEsc439B11','EopEsc439B10') | Where-Object { Service-Present $_ }).Count) hosts_eop439=$([bool]((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R1'))"
    if ($script:Failed) { exit 1 }
}
