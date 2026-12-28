# EOP-439 R3 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates a
# synthetic low-privilege local account (eop439u3) and two real SCM LocalSystem
# services hosting the modeled stock DirectoryEntry LDAP broker (.NET 11.0.1 /
# 10.0.16). R1 floor: host suffix allowlist + embedded NUL -> simple-bind
# credential capture -> synthetic persistent directory. R2 adds: guard-shape
# breadth, the stock default Secure/Negotiate authentication path with an NTLM
# relay to the synthetic directory, a machine-identity (no directory password)
# capture, nested-group ACL modeling with delegated admin-password reset over
# LDAPS, directory restart persistence, and fixed-bits IL/source checks.
# All secrets are synthetic.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop439r3'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop439u3'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$SvcPw = 'SYNTH-LDAP-SVC-' + [Guid]::NewGuid().ToString('N')
$SvcDn = 'CN=svc-ldap,CN=Users,DC=corp,DC=example'
$SvcPlainUser = 'corp\svc-ldap'
$AdminDn = 'CN=eop439admin,CN=Users,DC=corp,DC=example'
$AdminPw = 'SYNTH-EOP439-R3-ADMINPW-' + [Guid]::NewGuid().ToString('N')
$AdminGroupDn = 'CN=DomainAdmins,OU=Groups,DC=corp,DC=example'
$PrivGroupDn = 'CN=PrivilegedAdmins,OU=Groups,DC=corp,DC=example'
$TenantSecret = 'SYNTH-EOP439-R3-TENANT-' + [Guid]::NewGuid().ToString('N')
$AdminSecret = 'SYNTH-EOP439-R3-ADMINSECRET-' + [Guid]::NewGuid().ToString('N')
$Rounds = 20
$SimplePort = 14439
$NtlmPort = 14441
$MachinePort = 14443
$BrokerPort = 14440
$DirPorts = @{ '11' = 11389; '10' = 11390 }
$DirSecurePorts = @{ '11' = 11636; '10' = 11637 }
$AllowedHost = 'tenant.corp.example'
$Suffix = '.corp.example'
$AttackSimple = "127.0.0.1:$SimplePort" + [char]0 + $AllowedHost
$AttackNtlm = "127.0.0.1:$NtlmPort" + [char]0 + $AllowedHost
$AttackMachine = "127.0.0.1:$MachinePort" + [char]0 + $AllowedHost
$DefaultPort = 389
$AttackDefault = "127.0.0.1" + [char]0 + $AllowedHost
$ServiceBase = 'EopEsc439R3B'
$HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsOriginal = $null
$CertPwdPlain = 'SynthCert-' + [Guid]::NewGuid().ToString('N') + '!aA1'
$script:Cert = $null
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
            $s.WaitForStatus('Stopped', (New-Object TimeSpan 0, 0, 25))
        }
    } catch { }
}
function Stop-AllLabServices {
    foreach ($n in @('EopEsc439R3B11', 'EopEsc439R3B10')) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @('EopEsc439R3B11', 'EopEsc439R3B10')) { if (Service-Present $n) { & sc.exe delete $n | Out-Null } }
    Start-Sleep -Seconds 1
}
function Stop-Directory {
    if ($script:DirProc) {
        try { if (-not $script:DirProc.HasExited) { Stop-Process -Id $script:DirProc.Id -Force -ErrorAction SilentlyContinue } } catch { }
        $script:DirProc = $null
    }
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*C:\eop439r3\bin*Eop439R3.dll*directory*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 600
}
function Port-Closed([int]$port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(250)
        if ($ok) { try { $c.EndConnect($iar) } catch { } }
        $c.Close()
        return -not $ok
    } catch { return $true }
}
function Wait-File([string]$path, [int]$tries) {
    for ($i = 0; $i -lt $tries; $i++) { if (Test-Path $path) { return $true }; Start-Sleep -Milliseconds 250 }
    return (Test-Path $path)
}
function Write-BrokerConfig([string]$train, [string]$guard, [string]$auth, [int]$ldapPort, [string]$guardMode = 'suffix', [bool]$usePort = $true) {
    $cfg = [ordered]@{
        AllowedSuffix = $Suffix
        SvcDn = $SvcDn
        SvcPlainUser = $SvcPlainUser
        SvcPassword = $SvcPw
        LdapPort = $ldapPort
        UsePortInPath = $usePort
        ListenPort = $BrokerPort
        Guard = $guard
        GuardMode = $guardMode
        Auth = $auth
        BaseDn = 'CN=Users,DC=corp,DC=example'
        LogPath = (Join-Path $Out "broker-$train.log")
        ReadyPath = (Join-Path $Out "broker-ready-$train.txt")
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "protected\broker-$train.json") -Encoding ASCII
}
function Write-DirectoryConfig([string]$train) {
    $cfg = [ordered]@{
        SvcUser = $SvcDn
        SvcPassword = $SvcPw
        TenantSecret = $TenantSecret
        SecretSearchBase = 'CN=DirectorySecrets,DC=corp,DC=example'
        AdminUserDn = $AdminDn
        AdminUserPassword = $AdminPw
        AdminGroupDn = $AdminGroupDn
        PrivilegedGroupDn = $PrivGroupDn
        AdminSecret = $AdminSecret
        AdminSecretSearchBase = 'CN=AdminSecrets,DC=corp,DC=example'
        Port = $DirPorts[$train]
        SecurePort = $DirSecurePorts[$train]
        CertPath = (Join-Path $Root 'protected\dir.pfx')
        CertPassword = $CertPwdPlain
        StatePath = (Join-Path $Root "protected\directory-state-$train.json")
        LogPath = (Join-Path $Out "directory-$train.log")
        ReadyPath = (Join-Path $Out "directory-ready-$train.txt")
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "protected\directory-$train.json") -Encoding ASCII
}
function Write-ClientConfig([string]$train) {
    $cfg = [ordered]@{
        BrokerHost = '127.0.0.1'
        BrokerPort = $BrokerPort
        AttackerListenIp = '127.0.0.1'
        LegitListenIp = '127.0.0.2'
        SimpleLdapPort = $SimplePort
        NtlmLdapPort = $NtlmPort
        MachineLdapPort = $MachinePort
        AllowedHost = $AllowedHost
        AttackHostSimple = $AttackSimple
        AttackHostNtlm = $AttackNtlm
        AttackHostMachine = $AttackMachine
        DefaultLdapPort = $DefaultPort
        AttackHostDefault = $AttackDefault
        DirectoryHost = '127.0.0.1'
        DirectoryPort = $DirPorts[$train]
        DirectorySecureHost = '127.0.0.1'
        DirectorySecurePort = $DirSecurePorts[$train]
        UseSecureDirectory = $false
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
    foreach ($f in (Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue)) {
        $acl = Get-Acl -Path $f.FullName
        Say "PROTECT_FILE $($f.Name) sddl=$($acl.Sddl)"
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
    if (-not (Wait-File $ready 160)) { throw "broker ready file missing for train $train" }
    $readyText = (Get-Content -Path $ready -Raw -ErrorAction SilentlyContinue)
    Say "BROKER_READY train=$train service=$n status=$((Get-Service -Name $n).Status)"
    Say ("BROKER_READY_TEXT train=$train " + ($readyText -replace "`r?`n", ' '))
    $svc = Get-CimInstance Win32_Service -Filter "Name='$n'"
    Say "SVC_IDENTITY train=$train name=$($svc.Name) startName=$($svc.StartName) state=$($svc.State)"
    $script:Counts["broker_start_$train"] = 1
}
function Stop-Broker([string]$train) {
    Stop-LocalService "$ServiceBase$train"
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) { if (Port-Closed $BrokerPort) { break }; Start-Sleep -Milliseconds 200 }
    Say "BROKER_STOPPED train=$train portClosed=$(Port-Closed $BrokerPort)"
}
function Start-Directory([string]$train, [bool]$fresh) {
    $dll = Join-Path $Root "bin\net$train\Eop439R3.dll"
    $cfg = Join-Path $Root "protected\directory-$train.json"
    $ready = Join-Path $Out "directory-ready-$train.txt"
    if (Test-Path $ready) { Remove-Item -Force $ready -ErrorAction SilentlyContinue }
    if ($fresh) {
        $state = Join-Path $Root "protected\directory-state-$train.json"
        if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }
    }
    $stdout = Join-Path $Out "directory-$train.stdout.txt"
    $stderr = Join-Path $Out "directory-$train.stderr.txt"
    $dotnet = (Get-Command dotnet).Source
    $script:DirProc = Start-Process -FilePath $dotnet -ArgumentList @($dll, 'directory', $cfg) -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    if (-not (Wait-File $ready 160)) { throw "directory ready file missing for train $train"; Get-Content $stderr -ErrorAction SilentlyContinue | Out-Host }
    Say "DIRECTORY_READY train=$train pid=$($script:DirProc.Id) port=$($DirPorts[$train]) securePort=$($DirSecurePorts[$train]) fresh=$fresh"
    $script:Counts["directory_start_$train"] = 1
}
function Run-Client([string]$train, [string]$mode, [int]$rounds, [string]$tag) {
    $dotnet = (Get-Command dotnet).Source
    $dll = Join-Path $Root "bin\net$train\Eop439R3.dll"
    $cfg = Join-Path $Root "client-$train.json"
    $log = Join-Path $Out "client-$mode-$train.log"
    if (Test-Path $log) { Remove-Item -Force $log -ErrorAction SilentlyContinue }
    $stdout = Join-Path $Out "client-$mode-$train.stdout.txt"
    $stderr = Join-Path $Out "client-$mode-$train.stderr.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @($dll, 'client', $mode, "$rounds", $cfg, $log, $tag)
    $p = Start-Process -FilePath $dotnet -ArgumentList $argList -Credential $cred -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $exited = $p.WaitForExit(600000)
    $exitCode = -1
    if (-not $exited) {
        try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
        Say "CLIENT_TIMEOUT mode=$mode train=$train afterSeconds=600"
        $script:Failed = $true
    } else {
        for ($k = 0; $k -lt 10; $k++) {
            try { $p.Refresh() } catch { }
            if ($null -ne $p.ExitCode) { $exitCode = [int]$p.ExitCode; break }
            Start-Sleep -Milliseconds 200
        }
        Say "CLIENT mode=$mode train=$train exit=$exitCode"
    }
    if (Test-Path $log) {
        Get-Content -Path $log -ErrorAction SilentlyContinue | ForEach-Object { Say $_ }
    } else {
        Say "CLIENT_OUTPUT_MISSING mode=$mode train=$train"
        if (Test-Path $stderr) { Get-Content $stderr -ErrorAction SilentlyContinue | ForEach-Object { Say "STDERR $_" } }
    }
    return $exitCode
}
function Get-Summary([string]$log) {
    $h = [ordered]@{}
    if (-not (Test-Path $log)) { return $h }
    foreach ($line in Get-Content -Path $log -ErrorAction SilentlyContinue) {
        if ($line -match '^SUMMARY\s+([A-Za-z0-9_]+)=(\d+)$') { $h[$Matches[1]] = [int]$Matches[2] }
    }
    return $h
}
function Show-Summary([string]$label, [string]$log, [int]$rounds, [string[]]$required, [string[]]$mustBeZero = @()) {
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
    foreach ($k in $mustBeZero) {
        if ($h.Contains($k) -and [int]$h[$k] -ne 0) { Say "SUMMARY_UNEXPECTED_NONZERO label=$label key=$k value=$($h[$k])"; $bad++ }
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
        bind_ntlm_svc = (Count-Lines $log 'EVENT=bind result=0 type=ntlm_svc')
        bind_entry = (Count-Lines $log 'EVENT=bind result=0 type=entry')
        bind_ntlm_entry = (Count-Lines $log 'EVENT=bind result=0 type=ntlm_entry')
        bind_anonymous = (Count-Lines $log 'EVENT=bind result=0 type=anonymous')
        bind_invalid = (Count-Lines $log 'EVENT=bind result=49')
        search_tenant_allowed = (Count-Lines $log 'EVENT=search base=tenant .* allowed=True')
        search_tenant_denied = (Count-Lines $log 'EVENT=search base=tenant .* allowed=False')
        search_admin_allowed = (Count-Lines $log 'EVENT=search base=admin .* allowed=True')
        search_admin_denied = (Count-Lines $log 'EVENT=search base=admin .* allowed=False')
        add_ok = (Count-Lines $log 'EVENT=add .* result=0')
        modify_ok = (Count-Lines $log 'EVENT=modify .* result=0')
        modify_denied = (Count-Lines $log 'EVENT=modify .* result=50')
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
        & $dotnet publish (Join-Path $Lab 'Eop439R3\Eop439R3.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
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
    New-LocalUser -Name $Member -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-439 R3 synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $memberAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
    Say "MEMBER name=$Member sid=$memberSid inAdministrators=$memberAdmin"

    # Synthetic lab PKI for the directory LDAPS listener; the cert is removed in cleanup.
    try {
        $certPwd = ConvertTo-SecureString $CertPwdPlain -AsPlainText -Force
        $script:Cert = New-SelfSignedCertificate -Subject 'CN=127.0.0.1' -TextExtension @('2.5.29.17={text}DNS=localhost&IPAddress=127.0.0.1') -CertStoreLocation 'Cert:\LocalMachine\My' -FriendlyName 'EOP-439 R3 synthetic directory' -NotAfter (Get-Date).AddDays(2) -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 2048
        $pfx = Join-Path $Root 'protected\dir.pfx'
        Export-PfxCertificate -Cert $script:Cert -FilePath $pfx -Password $certPwd | Out-Null
        $cer = Join-Path $Root 'protected\dir.cer'
        Export-Certificate -Cert $script:Cert -FilePath $cer | Out-Null
        Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        Say "LAB_CERT thumbprint=$($script:Cert.Thumbprint) subject=$($script:Cert.Subject) dns=localhost rootTrusted=True"
    } catch { Say "LAB_CERT_ERROR $($_.Exception.Message)"; $script:Failed = $true }

    $expectedTenantHash = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($TenantSecret)) | ForEach-Object { $_.ToString('X2') })
    $expectedAdminHash = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($AdminSecret)) | ForEach-Object { $_.ToString('X2') })
    Say "EXPECTED_TENANT_HASH=$expectedTenantHash"
    Say "EXPECTED_ADMIN_HASH=$expectedAdminHash"

    foreach ($train in @('11','10')) {
        Write-BrokerConfig $train 'suffix' 'simple' $SimplePort
        Write-DirectoryConfig $train
        Write-ClientConfig $train
    }
    Say 'CONFIGS_WRITTEN'
    Protect-ProtectedFiles

    $HostsOriginal = [IO.File]::ReadAllText($HostsPath)
    [IO.File]::AppendAllText($HostsPath, "`r`n127.0.0.2 tenant.corp.example # EOP-439-R3`r`n")
    Say "HOSTS_ADDED tenant.corp.example=>127.0.0.2 resolve=$((Resolve-DnsName -Name 'tenant.corp.example' -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress)"

    $dnHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    foreach ($train in @('11', '10')) {
        $dll = Join-Path $Root "bin\net$train\Eop439R3.dll"
        $cfg = Join-Path $Root "protected\broker-$train.json"
        $bin = "`"$dnHost`" `"$dll`" service `"$ServiceBase$train`" `"$cfg`""
        New-Service -Name "$ServiceBase$train" -BinaryPathName $bin -StartupType Manual -DisplayName "EOP-439 R3 synthetic LDAP broker $train (inert)" | Out-Null
    }
    Say 'SERVICES_REGISTERED'

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
        Say "=== TRAIN train=$train runtime=$runtime ==="
        Start-Directory $train $true

        Write-BrokerConfig $train 'suffix' 'simple' $SimplePort
        Start-Broker $train
        $bitsLog = Join-Path $Out "client-bits-$train.log"
        $rcBits = Run-Client $train 'bits' 1 "n$train"
        Say "CLIENT_EXIT mode=bits train=$train exit=$rcBits"
        if (Test-Path $bitsLog) {
            foreach ($line in (Get-Content $bitsLog -ErrorAction SilentlyContinue | Where-Object { $_ -like 'BITS*' })) { Say "BITS_LINE train=$train $line" }
            $script:Counts["bits_path_nulchecks_$train"] = (Count-Lines $bitsLog 'BITS method=Path\.set .* nulChecks=0')
            $script:Counts["bits_bind_nulchecks_$train"] = (Count-Lines $bitsLog 'BITS method=Bind.* nulChecks=0')
            $script:Counts["bits_ads_utf16_$train"] = (Count-Lines $bitsLog 'BITS adsOpenObject=.*StringMarshalling=Utf16')
        }

        $mainLog = Join-Path $Out "client-main-$train.log"
        $tag = "n$train"
        $rcMain = Run-Client $train 'main' $Rounds $tag
        Say "CLIENT_EXIT mode=main train=$train exit=$rcMain"
        Show-Summary "main$train" $mainLog $Rounds @(
            'SAFE_REACHED_LEGIT','SAFE_ATTACKER_NO_HIT','ATTACK_GUARD_PASSED','ATTACK_REACHED_ATTACKER','ATTACK_LEGIT_NO_HIT',
            'ATTACK_CREDENTIALS_CAPTURED','ATTACK_SVC_USER_CAPTURED','PLAIN_DENIED','WRONG_SUFFIX_DENIED','PREFIX_ALLOWED_DENIED',
            'DIRECT_CONFIG_READ_DENIED','DIRECT_DIRCONFIG_READ_DENIED','DIRECT_ANON_SEARCH_DENIED','DIRECT_ANON_ADMIN_SEARCH_DENIED','DIRECT_WRONG_PW_REJECTED',
            'ATTACK_DIR_BIND','ATTACK_DIR_READ_SECRET','SVC_ADMIN_SECRET_DENIED','ADMIN_BIND','ADMIN_READ_ADMIN_SECRET',
            'DIRECT_ANON_WRITE_DENIED','DIR_ADD_BACKDOOR','DIR_GRANT_DOMAIN_ADMINS','BACKDOOR_BIND','BACKDOOR_READ_ADMIN_SECRET','BACKDOOR_READ_TENANT_SECRET_NESTED'
        ) @('SVC_ADMIN_SECRET_READ')
        $mainH = Get-Summary $mainLog
        $adminResetCount = 0; if ($mainH.Contains('ADMIN_PW_RESET')) { $adminResetCount = [int]$mainH['ADMIN_PW_RESET'] }
        $adminResetFail = 0; if ($mainH.Contains('ADMIN_PW_RESET_FAIL')) { $adminResetFail = [int]$mainH['ADMIN_PW_RESET_FAIL'] }
        Say "ADMIN_RESET_CHECK label=main$train count=$adminResetCount expected=1 failures=$adminResetFail"
        if (($adminResetCount -ne 1) -or ($adminResetFail -ne 0)) { $script:Failed = $true }
        $mainTenantHits = Count-Lines $mainLog "CRED_USE .* secretSha256=$expectedTenantHash"
        $mainAdminHits = Count-Lines $mainLog "ADMIN .* adminSecretSha256=$expectedAdminHash"
        $mainBdAdminHits = Count-Lines $mainLog "ESCALATE .* adminSecretSha256=$expectedAdminHash"
        $mainBdBdTenantHits = Count-Lines $mainLog "ESCALATE .* tenantSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=main$train svcCredRead=$mainTenantHits adminRead=$mainAdminHits backdoorAdminRead=$mainBdAdminHits backdoorTenantRead=$mainBdBdTenantHits expectedEach=$Rounds"
        $script:Counts["hash_main_svc_$train"] = $mainTenantHits
        $script:Counts["hash_main_admin_$train"] = $mainAdminHits
        $script:Counts["hash_main_backdoor_admin_$train"] = $mainBdAdminHits
        $script:Counts["hash_main_backdoor_tenant_$train"] = $mainBdBdTenantHits
        if (($mainTenantHits -ne $Rounds) -or ($mainAdminHits -ne $Rounds) -or ($mainBdAdminHits -ne $Rounds) -or ($mainBdBdTenantHits -ne $Rounds)) { $script:Failed = $true }
        $statePath = Join-Path $Out "state-$train.json"
        if (Test-Path $statePath) { Say "STATE_FILE train=$train present=True bytes=$((Get-Item $statePath).Length)" } else { Say "STATE_FILE train=$train present=False"; $script:Failed = $true }

        Stop-Broker $train
        Write-BrokerConfig $train 'suffix' 'simple' $SimplePort 'fixed'
        Start-Broker $train
        $fixedLog = Join-Path $Out "client-fixed-$train.log"
        $rcFixed = Run-Client $train 'fixed' $Rounds $tag
        Say "CLIENT_EXIT mode=fixed train=$train exit=$rcFixed"
        Show-Summary "fixed$train" $fixedLog $Rounds @('FIXED_ATTACK_DENIED','FIXED_ATTACK_NO_HIT','FIXED_ALLOWED_LEGIT_HIT','FIXED_ALLOWED_ATTACKER_NO_HIT')
        Stop-Broker $train

        foreach ($guard in @('suffixic', 'contains', 'regex', 'labels')) {
            Write-BrokerConfig $train $guard 'simple' $SimplePort
            Start-Broker $train
            $gLog = Join-Path $Out "client-capture-$train.log"
            $rcG = Run-Client $train 'capture' $Rounds $guard
            Say "CLIENT_EXIT mode=capture guard=$guard train=$train exit=$rcG"
            Show-Summary "guard-$guard-$train" $gLog $Rounds @('GUARD_ALLOWED_LEGIT_HIT','GUARD_ALLOWED_ATTACKER_NO_HIT','GUARD_ATTACK_GUARD_PASSED','GUARD_ATTACK_REACHED_ATTACKER','GUARD_ATTACK_LEGIT_NO_HIT','GUARD_ATTACK_CREDENTIALS_CAPTURED','GUARD_PLAIN_DENIED','GUARD_WRONG_SUFFIX_DENIED')
            Stop-Broker $train
        }

        foreach ($guard in @('uri', 'charset')) {
            Write-BrokerConfig $train $guard 'simple' $SimplePort
            Start-Broker $train
            $sgLog = Join-Path $Out "client-safeguard-$train.log"
            $rcSG = Run-Client $train 'safeguard' $Rounds $guard
            Say "CLIENT_EXIT mode=safeguard guard=$guard train=$train exit=$rcSG"
            Show-Summary "safeguard-$guard-$train" $sgLog $Rounds @('SAFEGUARD_ATTACK_DENIED','SAFEGUARD_ATTACK_NO_HIT','SAFEGUARD_ALLOWED_LEGIT_HIT','SAFEGUARD_ALLOWED_ATTACKER_NO_HIT')
            Stop-Broker $train
        }

        Write-BrokerConfig $train 'suffix' 'secure' $NtlmPort
        Start-Broker $train
        $secureLog = Join-Path $Out "client-secure-$train.log"
        $rcSecure = Run-Client $train 'secure' $Rounds $tag
        Say "CLIENT_EXIT mode=secure train=$train exit=$rcSecure"
        Show-Summary "secure$train" $secureLog $Rounds @('SAFE_NTLM_REACHED_LEGIT','SAFE_NTLM_TYPE3_TO_LEGIT','SAFE_NTLM_ATTACKER_NO_HIT','ATTACK_NTLM_GUARD_PASSED','ATTACK_NTLM_REACHED_ATTACKER','ATTACK_NTLM_LEGIT_NO_HIT','ATTACK_NTLM_TYPE3_CAPTURED','ATTACK_NTLM_SVC_USER_CAPTURED','RELAY_TARGET_AUTH','RELAY_READ_SECRET','PLAIN_NTLM_DENIED','WRONG_SUFFIX_NTLM_DENIED','PREFIX_ALLOWED_NTLM_DENIED')
        $secureHashHits = Count-Lines $secureLog "NTLM .* secretSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=secure$train relayedRead=$secureHashHits expected=$Rounds"
        $script:Counts["hash_secure_relay_$train"] = $secureHashHits
        if ($secureHashHits -ne $Rounds) { $script:Failed = $true }
        Stop-Broker $train

        Write-BrokerConfig $train 'suffix' 'machine' $MachinePort
        Start-Broker $train
        $machineLog = Join-Path $Out "client-machine-$train.log"
        $rcMachine = Run-Client $train 'machine' $Rounds $tag
        Say "CLIENT_EXIT mode=machine train=$train exit=$rcMachine"
        Show-Summary "machine$train" $machineLog $Rounds @('MACHINE_SAFE_REACHED_LEGIT','MACHINE_SAFE_ATTACKER_NO_HIT','MACHINE_ATTACK_GUARD_PASSED','MACHINE_NTLM_REACHED_ATTACKER','MACHINE_NTLM_LEGIT_NO_HIT','MACHINE_NTLM_TYPE3_CAPTURED','MACHINE_EMPTY_IDENTITY')
        Stop-Broker $train

        # R3 precondition removal: the broker takes only a hostname (no port). ADSI uses
        # its default LDAP port 389. The same NUL host must pass the same suffix check and
        # send the service simple bind to the low-priv caller's listener on 127.0.0.1:389.
        Say "PORT389_FREE=$(Port-Closed $DefaultPort)"
        if (-not (Port-Closed $DefaultPort)) { Say 'PORT389_NOT_FREE'; $script:Failed = $true }
        Write-BrokerConfig $train 'suffix' 'simple' $DefaultPort 'suffix' $false
        Start-Broker $train
        $mainPortLog = Join-Path $Out "client-mainport-$train.log"
        $rcMainPort = Run-Client $train 'mainport' $Rounds "d$train"
        Say "CLIENT_EXIT mode=mainport train=$train exit=$rcMainPort"
        Show-Summary "mainport$train" $mainPortLog $Rounds @(
            'SAFE_REACHED_LEGIT','SAFE_ATTACKER_NO_HIT','ATTACK_GUARD_PASSED','ATTACK_REACHED_ATTACKER','ATTACK_LEGIT_NO_HIT',
            'ATTACK_CREDENTIALS_CAPTURED','ATTACK_SVC_USER_CAPTURED','PLAIN_DENIED','WRONG_SUFFIX_DENIED','PREFIX_ALLOWED_DENIED',
            'DIRECT_CONFIG_READ_DENIED','DIRECT_DIRCONFIG_READ_DENIED','DIRECT_ANON_SEARCH_DENIED','DIRECT_ANON_ADMIN_SEARCH_DENIED','DIRECT_WRONG_PW_REJECTED',
            'ATTACK_DIR_BIND','ATTACK_DIR_READ_SECRET','SVC_ADMIN_SECRET_DENIED','ADMIN_BIND','ADMIN_READ_ADMIN_SECRET',
            'DIRECT_ANON_WRITE_DENIED','DIR_ADD_BACKDOOR','DIR_GRANT_DOMAIN_ADMINS','BACKDOOR_BIND','BACKDOOR_READ_ADMIN_SECRET','BACKDOOR_READ_TENANT_SECRET_NESTED'
        ) @('SVC_ADMIN_SECRET_READ')
        $mpH = Get-Summary $mainPortLog
        $mpReset = 0; if ($mpH.Contains('ADMIN_PW_RESET')) { $mpReset = [int]$mpH['ADMIN_PW_RESET'] }
        $mpResetFail = 0; if ($mpH.Contains('ADMIN_PW_RESET_FAIL')) { $mpResetFail = [int]$mpH['ADMIN_PW_RESET_FAIL'] }
        Say "ADMIN_RESET_CHECK label=mainport$train count=$mpReset expected=1 failures=$mpResetFail"
        if (($mpReset -ne 1) -or ($mpResetFail -ne 0)) { $script:Failed = $true }
        $mpTenantHits = Count-Lines $mainPortLog "CRED_USE .* secretSha256=$expectedTenantHash"
        $mpAdminHits = Count-Lines $mainPortLog "ADMIN .* adminSecretSha256=$expectedAdminHash"
        $mpBdAdminHits = Count-Lines $mainPortLog "ESCALATE .* adminSecretSha256=$expectedAdminHash"
        $mpBdBdTenantHits = Count-Lines $mainPortLog "ESCALATE .* tenantSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=mainport$train svcCredRead=$mpTenantHits adminRead=$mpAdminHits backdoorAdminRead=$mpBdAdminHits backdoorTenantRead=$mpBdBdTenantHits expectedEach=$Rounds"
        $script:Counts["hash_mainport_svc_$train"] = $mpTenantHits
        $script:Counts["hash_mainport_admin_$train"] = $mpAdminHits
        $script:Counts["hash_mainport_backdoor_admin_$train"] = $mpBdAdminHits
        $script:Counts["hash_mainport_backdoor_tenant_$train"] = $mpBdBdTenantHits
        if (($mpTenantHits -ne $Rounds) -or ($mpAdminHits -ne $Rounds) -or ($mpBdAdminHits -ne $Rounds) -or ($mpBdBdTenantHits -ne $Rounds)) { $script:Failed = $true }
        $brokerLog = Join-Path $Out "broker-$train.log"
        $pfPathCount = Count-Lines $brokerLog 'REQ host=127\.0\.0\.1\\u0000tenant\.corp\.example guard=suffix guardPassed=True auth=simple path=LDAP://127\.0\.0\.1/CN=Users'
        Say "PORTFREE_PATH_EVIDENCE train=$train noPortAttackPathRequests=$pfPathCount expected=$Rounds"
        $script:Counts["portfree_path_requests_$train"] = $pfPathCount
        if ($pfPathCount -ne $Rounds) { $script:Failed = $true }
        Stop-Broker $train

        # Directory persistence: stop and restart the directory process from its on-disk state.
        $stateBefore = Join-Path $Root "protected\directory-state-$train.json"
        Say "DIRECTORY_STATE_BEFORE_RESTART train=$train exists=$(Test-Path $stateBefore) bytes=$((Get-Item $stateBefore -ErrorAction SilentlyContinue).Length)"
        Stop-Directory
        Start-Directory $train $false
        $verifyLog = Join-Path $Out "client-verify-$train.log"
        $rcVerify = Run-Client $train 'verify' $Rounds $tag
        Say "CLIENT_EXIT mode=verify train=$train exit=$rcVerify"
        Show-Summary "verify$train" $verifyLog $Rounds @('REUSE_SVC_CRED_READ','REUSE_ADMIN_READ_ADMIN_SECRET','REUSE_BACKDOOR_READ_ADMIN_SECRET','REUSE_BACKDOOR_READ_TENANT_SECRET')
        $verifySvcHits = Count-Lines $verifyLog "verify.* svcCredRead=True .* svcSecretSha256=$expectedTenantHash"
        $verifyAdminHits = Count-Lines $verifyLog "verify.* adminRead=True .* adminSecretSha256=$expectedAdminHash"
        $verifyBdAdminHits = Count-Lines $verifyLog "verify.* backdoorAdminRead=True .* bdAdminSha256=$expectedAdminHash"
        $verifyBdTenantHits = Count-Lines $verifyLog "verify.* backdoorTenantRead=True .* bdTenantSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=verify$train svcCredRead=$verifySvcHits adminRead=$verifyAdminHits backdoorAdminRead=$verifyBdAdminHits backdoorTenantRead=$verifyBdTenantHits expectedEach=$Rounds"
        $script:Counts["hash_verify_svc_$train"] = $verifySvcHits
        $script:Counts["hash_verify_admin_$train"] = $verifyAdminHits
        $script:Counts["hash_verify_backdoor_admin_$train"] = $verifyBdAdminHits
        $script:Counts["hash_verify_backdoor_tenant_$train"] = $verifyBdTenantHits
        if (($verifySvcHits -ne $Rounds) -or ($verifyAdminHits -ne $Rounds) -or ($verifyBdAdminHits -ne $Rounds) -or ($verifyBdTenantHits -ne $Rounds)) { $script:Failed = $true }

        # Remediation resistance: stop the directory, rotate and revoke the captured service
        # account in its on-disk state (as a directory admin would), and restart. The stolen
        # service credential must fail while the attacker-set administrator password and the
        # attacker-created backdoors remain valid and continue to read both secrets.
        $dstatePath = Join-Path $Root "protected\directory-state-$train.json"
        Stop-Directory
        $rotatedSvcPw = 'SYNTH-ROTATED-SVC-' + [Guid]::NewGuid().ToString('N') + '!aA1'
        $st = Get-Content -Path $dstatePath -Raw | ConvertFrom-Json
        foreach ($e in $st) {
            if ($e.Dn -eq $SvcDn) { $e.Attributes.userPassword = @($rotatedSvcPw) }
            if ($e.Dn -eq $PrivGroupDn) { $e.Attributes.member = @($e.Attributes.member | Where-Object { $_ -ne $SvcDn }) }
        }
        ($st | ConvertTo-Json -Depth 10 -Compress) | Set-Content -Path $dstatePath -Encoding UTF8
        Say "REMEDIATION_STATE_ROTATED train=$train svcRemovedFromPrivileged=True"
        Start-Directory $train $false
        $remLog = Join-Path $Out "client-remediation-$train.log"
        $rcRem = Run-Client $train 'verifyremediation' $Rounds $tag
        Say "CLIENT_EXIT mode=verifyremediation train=$train exit=$rcRem"
        Show-Summary "remediation$train" $remLog $Rounds @('REMEDIATED_SVC_CRED_REJECTED','REMEDIATED_ADMIN_READ_ADMIN_SECRET','REMEDIATED_BACKDOOR_READ_ADMIN_SECRET','REMEDIATED_BACKDOOR_READ_TENANT_SECRET')
        $remSvcRejected = Count-Lines $remLog "remediation.* svcCredRejected=True"
        $remAdminHits = Count-Lines $remLog "remediation.* adminRead=True .* adminSecretSha256=$expectedAdminHash"
        $remBdAdminHits = Count-Lines $remLog "remediation.* backdoorAdminRead=True .* bdAdminSha256=$expectedAdminHash"
        $remBdTenantHits = Count-Lines $remLog "remediation.* backdoorTenantRead=True .* bdTenantSha256=$expectedTenantHash"
        Say "REMEDIATION_CHECK label=remediation$train svcRejected=$remSvcRejected adminRead=$remAdminHits backdoorAdminRead=$remBdAdminHits backdoorTenantRead=$remBdTenantHits expectedEach=$Rounds"
        $script:Counts["hash_remediation_admin_$train"] = $remAdminHits
        $script:Counts["hash_remediation_backdoor_admin_$train"] = $remBdAdminHits
        $script:Counts["hash_remediation_backdoor_tenant_$train"] = $remBdTenantHits
        if (($remSvcRejected -ne $Rounds) -or ($remAdminHits -ne $Rounds) -or ($remBdAdminHits -ne $Rounds) -or ($remBdTenantHits -ne $Rounds)) { $script:Failed = $true }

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
            Say "HOSTS_RESTORED=$([bool](-not ((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R3')))"
        }
    } catch { Say "HOSTS_RESTORE_ERROR=$($_.Exception.Message)" }
    if ($script:Cert) {
        try { Remove-Item -Path ("Cert:\LocalMachine\My\" + $script:Cert.Thumbprint) -Force -ErrorAction SilentlyContinue } catch { }
        try { Remove-Item -Path ("Cert:\LocalMachine\Root\" + $script:Cert.Thumbprint) -Force -ErrorAction SilentlyContinue } catch { }
        Say "CERT_CLEANED thumbprint=$($script:Cert.Thumbprint)"
    }
    try { Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue } catch { }
    try { if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try {
        if ($memberSid) {
            Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.LocalPath -like "*\$Member" } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
        }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop439r3\bin*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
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
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path $profilePath) dir_exists=$(Test-Path $Root) services=$((@('EopEsc439R3B11','EopEsc439R3B10') | Where-Object { Service-Present $_ }).Count) hosts_eop439=$([bool]((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R3')) cert_in_my=$([bool](Get-ChildItem 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like 'EOP-439 R3*' })) cert_in_root=$([bool](Get-ChildItem 'Cert:\LocalMachine\Root' -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like 'EOP-439 R3*' }))"
    if ($script:Failed) { exit 1 }
}
