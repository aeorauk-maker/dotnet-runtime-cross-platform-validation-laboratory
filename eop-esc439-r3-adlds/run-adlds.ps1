# EOP-439 R3 AD LDS real-directory stage (synthetic/inert, ephemeral runner).
# Installs AD LDS, creates a real local AD LDS instance with real Windows ACLs,
# groups and real LDAPS, runs the same real SCM LocalSystem DirectoryEntry NUL
# broker and a real local standard-user caller, captures the AD LDS service
# account simple bind, and demonstrates real-directory reads, delegated admin
# password reset, backdoor group membership, service-restart persistence and
# remediation resistance. All credentials and data are synthetic.
$ErrorActionPreference = 'Stop'
$Lab = $PSScriptRoot
$Root = 'C:\eop439adlds'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop439u3'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$SvcPw = 'SYNTH-ADLDS-SVC-' + [Guid]::NewGuid().ToString('N') + '!aA1'
$AdminPw = 'SYNTH-ADLDS-ADMIN-' + [Guid]::NewGuid().ToString('N') + '!aA1'
$RotatedSvcPw = 'SYNTH-ADLDS-ROTATED-' + [Guid]::NewGuid().ToString('N') + '!aA1'
$TenantSecret = 'SYNTH-ADLDS-TENANT-' + [Guid]::NewGuid().ToString('N')
$AdminSecret = 'SYNTH-ADLDS-ADMINSECRET-' + [Guid]::NewGuid().ToString('N')
$Rounds = 20
$SimplePort = 14439
$BrokerPort = 14440
$LdapPort = 11389
$SecurePort = 11636
$AllowedHost = 'tenant.corp.example'
$Suffix = '.corp.example'
$AttackSimple = "127.0.0.1:$SimplePort" + [char]0 + $AllowedHost
$AdldsSvcUser = 'eop439adlds'
$AdldsSvcPw = 'SYNTH-ADLDS-SVCACCT-' + [Guid]::NewGuid().ToString('N') + '!aA1'
$InstanceName = 'EOP439LDS'
$AdldsService = 'ADAM_EOP439LDS'
$ServiceBase = 'EopEsc439AdldsB'
$BaseDn = 'DC=corp,DC=example'
$UsersOu = 'OU=Users,DC=corp,DC=example'
$GroupsOu = 'OU=Groups,DC=corp,DC=example'
$SvcDn = 'CN=svc-ldap,OU=Users,DC=corp,DC=example'
$AdminDn = 'CN=eop439admin,OU=Users,DC=corp,DC=example'
$AdminGroupDn = 'CN=DomainAdmins,OU=Groups,DC=corp,DC=example'
$PrivGroupDn = 'CN=PrivilegedAdmins,OU=Groups,DC=corp,DC=example'
$TenantSecretDn = 'CN=DirectorySecrets,DC=corp,DC=example'
$AdminSecretDn = 'CN=AdminSecrets,DC=corp,DC=example'
$HostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsOriginal = $null
$script:Cert = $null
$script:Failed = $false
$script:Counts = [ordered]@{}
$script:AdldsInstalledByThisRun = $false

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
function Stop-AllLabServices { foreach ($n in @("$ServiceBase 11", "$ServiceBase 10")) { Stop-LocalService ($n -replace ' ','') } }
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @("$ServiceBase 11", "$ServiceBase 10")) { $nm = $n -replace ' ',''; if (Service-Present $nm) { & sc.exe delete $nm | Out-Null } }
}
function Port-Open([int]$port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $iar = $c.BeginConnect('127.0.0.1', $port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(300)
        if ($ok) { try { $c.EndConnect($iar) } catch { $ok = $false } }
        $c.Close()
        return $ok
    } catch { return $false }
}
function Wait-File([string]$path, [int]$tries) {
    for ($i = 0; $i -lt $tries; $i++) { if (Test-Path $path) { return $true }; Start-Sleep -Milliseconds 250 }
    return (Test-Path $path)
}
function Wait-Port([int]$port, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) { if (Port-Open $port) { return $true }; Start-Sleep -Milliseconds 300 }
    return $false
}
function Restart-Adlds {
    $s = Get-Service -Name $AdldsService -ErrorAction Stop
    if ($s.Status -ne 'Stopped') { try { Restart-Service -Name $AdldsService -Force -ErrorAction Stop } catch { Say "ADLDS_RESTART_ERROR=$($_.Exception.Message)"; return $false } }
    else { Start-Service -Name $AdldsService -ErrorAction Stop }
    $s.WaitForStatus('Running', (New-Object TimeSpan 0, 0, 40))
    $ldapOk = Wait-Port $LdapPort 40
    $sslOk = Wait-Port $SecurePort 40
    Say "ADLDS_RESTARTED service=$AdldsService ldapOpen=$ldapOk sslOpen=$sslOk status=$((Get-Service -Name $AdldsService).Status)"
    return ($ldapOk -and $sslOk)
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
    if (-not $exited) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }; Say "CLIENT_TIMEOUT mode=$mode train=$train"; $script:Failed = $true } else {
        for ($k = 0; $k -lt 10; $k++) { try { $p.Refresh() } catch { }; if ($null -ne $p.ExitCode) { $exitCode = [int]$p.ExitCode; break }; Start-Sleep -Milliseconds 200 }
        Say "CLIENT mode=$mode train=$train exit=$exitCode"
    }
    if (Test-Path $log) { Get-Content -Path $log -ErrorAction SilentlyContinue | ForEach-Object { Say $_ } }
    else { Say "CLIENT_OUTPUT_MISSING mode=$mode train=$train"; if (Test-Path $stderr) { Get-Content $stderr -ErrorAction SilentlyContinue | ForEach-Object { Say "STDERR $_" } } }
    return $exitCode
}
function Get-Summary([string]$log) {
    $h = [ordered]@{}
    if (-not (Test-Path $log)) { return $h }
    foreach ($line in Get-Content -Path $log -ErrorAction SilentlyContinue) { if ($line -match '^SUMMARY\s+([A-Za-z0-9_]+)=(\d+)$') { $h[$Matches[1]] = [int]$Matches[2] } }
    return $h
}
function Show-Summary([string]$label, [string]$log, [int]$rounds, [string[]]$required, [string[]]$mustBeZero = @()) {
    $h = Get-Summary $log
    Say "SUMMARY_BEGIN label=$label"
    foreach ($k in ($h.Keys | Sort-Object)) { Say "SUMMARY_RESULT label=$label key=$k value=$($h[$k])" }
    Say "SUMMARY_END label=$label"
    $bad = 0
    foreach ($k in $required) { $v = 0; if ($h.Contains($k)) { $v = [int]$h[$k] }; if ($v -ne $rounds) { Say "SUMMARY_MISMATCH label=$label key=$k expected=$rounds got=$v"; $bad++ } }
    foreach ($k in $mustBeZero) { if ($h.Contains($k) -and [int]$h[$k] -ne 0) { Say "SUMMARY_UNEXPECTED_NONZERO label=$label key=$k value=$($h[$k])"; $bad++ } }
    Say "SUMMARY_CHECK label=$label rounds=$rounds requiredCount=$($required.Count) mismatches=$bad"
    $script:Counts["summary_mismatches_$label"] = $bad
    if ($bad -ne 0) { $script:Failed = $true }
}
function Count-Lines([string]$path, [string]$pattern) {
    if (-not (Test-Path $path)) { return 0 }
    return @(Select-String -Path $path -Pattern $pattern -ErrorAction SilentlyContinue).Count
}
function Write-BrokerConfig([string]$train) {
    $cfg = [ordered]@{
        AllowedSuffix = $Suffix
        SvcDn = $SvcDn
        SvcPlainUser = 'corp\svc-ldap'
        SvcPassword = $SvcPw
        LdapPort = $SimplePort
        UsePortInPath = $true
        ListenPort = $BrokerPort
        Guard = 'suffix'
        GuardMode = 'suffix'
        Auth = 'simple'
        BaseDn = $BaseDn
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
        SimpleLdapPort = $SimplePort
        AllowedHost = $AllowedHost
        AttackHostSimple = $AttackSimple
        StateFile = (Join-Path $Out "state-$train.json")
        AdldsHost = '127.0.0.1'
        AdldsPort = $LdapPort
        AdldsSecurePort = $SecurePort
        AdldsBaseDn = $BaseDn
        AdldsSvcDn = $SvcDn
        AdldsUsersOu = $UsersOu
        AdldsAdminDn = $AdminDn
        AdldsAdminGroupDn = $AdminGroupDn
        AdldsPrivGroupDn = $PrivGroupDn
        AdldsTenantSecretDn = $TenantSecretDn
        AdldsAdminSecretDn = $AdminSecretDn
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Root "client-$train.json") -Encoding ASCII
}
function Write-SeedConfig([string]$path, [string]$rotated) {
    $cfg = [ordered]@{
        Host = '127.0.0.1'; Port = $LdapPort; SecurePort = $SecurePort; BaseDn = $BaseDn
        UsersOu = $UsersOu; GroupsOu = $GroupsOu
        SvcDn = $SvcDn; SvcPassword = $SvcPw
        AdminDn = $AdminDn; AdminPassword = $AdminPw
        AdminGroupDn = $AdminGroupDn; PrivGroupDn = $PrivGroupDn
        TenantSecretDn = $TenantSecretDn; TenantSecret = $TenantSecret
        AdminSecretDn = $AdminSecretDn; AdminSecret = $AdminSecret
        RotatedSvcPassword = $rotated
        LogPath = (Join-Path $Out 'seed.log')
    }
    $cfg | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding ASCII
}
function Copy-Out([string]$label) {
    New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
    if (Test-Path $Out) { Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -Path $_.FullName -Destination (Join-Path $Evidence "$label-$($_.Name)") -Force -ErrorAction SilentlyContinue } }
}

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'protected'), (Join-Path $Root 'data'), (Join-Path $Root 'logs') | Out-Null
    Say "ADLDS_LAB_START identity=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) host=$env:COMPUTERNAME os=$([Environment]::OSVersion.VersionString)"

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    foreach ($pair in @(@('11', 'net11.0-windows'), @('10', 'net10.0-windows'))) {
        $train = $pair[0]; $tfm = $pair[1]; $outDir = Join-Path $Root "bin\net$train"
        & $dotnet publish (Join-Path $Lab '..\eop-esc439-r3\Eop439R3\Eop439R3.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== AD LDS FEATURE/CERT/INSTANCE ==='
    $feature = Get-WindowsFeature -Name ADLDS -ErrorAction SilentlyContinue
    Say "FEATURE_BEFORE=$($feature.InstallState)"
    if ($feature.InstallState -ne 'Installed') {
        Say 'FEATURE_INSTALL_BEGIN'
        $install = Install-WindowsFeature -Name ADLDS -IncludeAllSubFeature -IncludeManagementTools -ErrorAction Stop
        Say "FEATURE_INSTALL_RESULT success=$($install.Success) restartNeeded=$($install.RestartNeeded)"
        $script:AdldsInstalledByThisRun = $true
    }
    $feature = Get-WindowsFeature -Name ADLDS -ErrorAction SilentlyContinue
    Say "FEATURE_AFTER=$($feature.InstallState)"
    if (-not (Test-Path 'C:\Windows\ADAM\ADAMInstall.exe')) { throw 'ADAMInstall.exe missing after feature install' }

    # Create the lab server-auth certificate (issued to the machine name plus
    # localhost/127.0.0.1 SANs), trust it locally for verification, and create
    # the synthetic local service account that will run the AD LDS instance.
    $san = "2.5.29.17={text}DNS=localhost&DNS=$env:COMPUTERNAME&IPAddress=127.0.0.1"
    $script:Cert = New-SelfSignedCertificate -Subject "CN=$env:COMPUTERNAME" -TextExtension @($san,'2.5.29.37={text}1.3.6.1.5.5.7.3.1') -CertStoreLocation 'Cert:\LocalMachine\My' -FriendlyName 'EOP-439 R3 AD LDS synthetic directory' -NotAfter (Get-Date).AddDays(2) -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 2048
    $cerPath = Join-Path $Root 'protected\adlds.cer'
    Export-Certificate -Cert $script:Cert -FilePath $cerPath | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    if (Get-LocalUser -Name $AdldsSvcUser -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $AdldsSvcUser -ErrorAction SilentlyContinue | Out-Null }
    New-LocalUser -Name $AdldsSvcUser -Password (ConvertTo-SecureString $AdldsSvcPw -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-439 R3 synthetic AD LDS service account' | Out-Null
    $adldsSvcSid = (Get-LocalUser -Name $AdldsSvcUser).SID.Value
    try { & icacls.exe $Root /grant "*$adldsSvcSid`:(OI)(CI)F" /T /C 2>&1 | Out-Null } catch { Say "ICACLS_ROOT_ERROR=$($_.Exception.Message)" }

    # Grant the AD LDS service account read on this certificate's private-key file.
    $keyName = $null
    try { $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($script:Cert); if ($rsa) { try { $keyName = $rsa.Key.UniqueName } catch { } } } catch { }
    if (-not $keyName) { try { $keyName = $script:Cert.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName } catch { } }
    $pkType = 'none'
    try { if ($script:Cert.PrivateKey) { $pkType = $script:Cert.PrivateKey.GetType().Name } } catch { }
    Say "LAB_CERT thumbprint=$($script:Cert.Thumbprint) subject=$($script:Cert.Subject) rootTrusted=True adldsServiceSid=$adldsSvcSid hasPrivateKey=$($script:Cert.HasPrivateKey) privateKeyType=$pkType keyName=$keyName"
    foreach ($kb in @('C:\ProgramData\Microsoft\Crypto\Keys', 'C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys')) {
        if ($keyName) {
            $kf = Join-Path $kb $keyName
            if (Test-Path $kf) {
                try {
                    $ic = & icacls.exe $kf '/grant' "*$adldsSvcSid`:(R)" 2>&1
                    $icText = (($ic | Out-String) -replace "`r?`n",' ')
                    Say ("ICACLS_KEYFILE file=$kf exit=$LASTEXITCODE result=$icText")
                } catch { Say "ICACLS_KEYFILE_ERROR file=$kf error=$($_.Exception.Message)" }
            }
        }
    }
    # Also grant the service account read at the key-directory level (best effort).
    foreach ($kd in @('C:\ProgramData\Microsoft\Crypto\Keys', 'C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys')) {
        if (Test-Path $kd) { try { & icacls.exe $kd '/grant' "*$adldsSvcSid`:(OI)(CI)R" /T /C 2>&1 | Out-Null } catch { } }
    }

    $comp = $env:COMPUTERNAME
    $answer = @"
[ADAMInstall]
ShowOrHideProgressGUI=Hide
InstallType=Unique
InstanceName=$InstanceName
LocalLDAPPortToListenOn=$LdapPort
LocalSSLPortToListenOn=$SecurePort
NewApplicationPartitionToCreate=$BaseDn
DataFilesPath=$Root\data
LogFilesPath=$Root\logs
ServiceAccount=$comp\$AdldsSvcUser
ServicePassword=$AdldsSvcPw
AddPermissionsToServiceAccount=Yes
Administrator=$comp\$env:USERNAME
"@
    $answerPath = Join-Path $Root 'answer.txt'
    Set-Content -Path $answerPath -Value $answer -Encoding ASCII
    $p = Start-Process -FilePath 'C:\Windows\ADAM\ADAMInstall.exe' -ArgumentList @("/answer:$answerPath") -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(300000)) { Say 'ADAMINSTALL_TIMEOUT'; try { $p.Kill() } catch { }; throw 'ADAMInstall timed out' }
    Say "ADAMINSTALL_EXIT=$($p.ExitCode)"
    $reg = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\ADAM_Installer_Results'
    if (Test-Path $reg) { Get-ItemProperty $reg -ErrorAction SilentlyContinue | ForEach-Object { $_.PSObject.Properties | Where-Object { $_.Name -like 'ADAM*' } | ForEach-Object { Say "ADAMINSTALL_REG $($_.Name)=$($_.Value)" } } }
    if (-not (Service-Present $AdldsService)) { throw "AD LDS instance service $AdldsService missing" }
    $svc = Get-Service -Name $AdldsService
    $adldsCim = Get-CimInstance Win32_Service -Filter "Name='$AdldsService'"
    Say "ADLDS_INSTANCE_SERVICE=$AdldsService status=$($svc.Status) shell=$env:USERNAME startName=$($adldsCim.StartName) path=$($adldsCim.PathName)"
    if (-not (Restart-Adlds)) { Say 'ADLDS_LDAP_OR_SSL_NOT_OPEN' }
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $SecurePort)
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, [System.Net.Security.RemoteCertificateValidationCallback]{ param($sender,$cert,$chain,$errors) return $true })
        $ssl.AuthenticateAsClient('127.0.0.1')
        Say "ADLDS_TLS_TEST ok protocol=$($ssl.SslProtocol) remoteSubject=$($ssl.RemoteCertificate.Subject)"
        $ssl.Dispose(); $tcp.Close()
    } catch { Say "ADLDS_TLS_TEST error=$($_.Exception.GetType().Name): $($_.Exception.Message)" }

    Say 'ADLDS_LDIF_IMPORT_BEGIN'
    $ldifde = 'C:\Windows\ADAM\ldifde.exe'
    if (-not (Test-Path $ldifde)) { $cmd = Get-Command ldifde.exe -ErrorAction SilentlyContinue; if ($cmd) { $ldifde = $cmd.Source } }
    $ldif = 'C:\Windows\ADAM\MS-User.LDF'
    Say "LDIFDE=$ldifde exists=$(Test-Path $ldifde) ldif=$ldif exists=$(Test-Path $ldif)"
    & $ldifde -i -f $ldif -s "127.0.0.1:$LdapPort" -k -j $Root -c 'CN=Schema,CN=Configuration,DC=X' '#schemaNamingContext' 2>&1 | ForEach-Object { Say "LDIFDE $_" }
    Say "LDIFDE_EXIT=$LASTEXITCODE"
    Start-Sleep -Seconds 2
    if (-not (Restart-Adlds)) { Say 'ADLDS_RESTART_AFTER_LDIF_FAILED' }

    Say '=== SETUP CALLER/BROKER ==='
    Delete-AllLabServices
    if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null }
    New-LocalUser -Name $Member -Password (ConvertTo-SecureString $MemberPw -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-439 R3 AD LDS synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $memberAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
    Say "MEMBER name=$Member sid=$memberSid inAdministrators=$memberAdmin"
    $HostsOriginal = [IO.File]::ReadAllText($HostsPath)
    [IO.File]::AppendAllText($HostsPath, "`r`n127.0.0.2 tenant.corp.example # EOP-439-R3-ADLDS`r`n")
    Say "HOSTS_ADDED tenant.corp.example=>127.0.0.2 resolve=$((Resolve-DnsName -Name 'tenant.corp.example' -Type A -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress)"

    foreach ($train in @('11','10')) { Write-BrokerConfig $train; Write-ClientConfig $train }
    Write-SeedConfig (Join-Path $Root 'protected\seed.json') $RotatedSvcPw
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'bin') /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe $Out /grant '*S-1-5-32-545:(OI)(CI)M' /T /C | Out-Null

    $seedDll = Join-Path $Root 'bin\net11\Eop439R3.dll'
    Say 'SEED_BEGIN'
    & $dotnet $seedDll adlds-seed (Join-Path $Root 'protected\seed.json') 2>&1 | ForEach-Object { Say $_ }
    Say "SEED_EXIT=$LASTEXITCODE"
    if (Test-Path (Join-Path $Out 'seed.log')) { Get-Content (Join-Path $Out 'seed.log') -ErrorAction SilentlyContinue | ForEach-Object { Say "SEEDLOG $_" } }
    $seedLog = Join-Path $Out 'seed.log'
    $seedControl = Count-Lines $seedLog 'SEED_CONTROL .*svcTenantRead=True svcAdminRead=False adminAdminRead=True'
    Say "SEED_CONTROL_MATCH=$seedControl"
    if ($seedControl -lt 1) { $script:Failed = $true }

    $dnHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    foreach ($train in @('11','10')) {
        $dll = Join-Path $Root "bin\net$train\Eop439R3.dll"
        $cfg = Join-Path $Root "protected\broker-$train.json"
        $bin = "`"$dnHost`" `"$dll`" service `"$ServiceBase$train`" `"$cfg`""
        New-Service -Name "$ServiceBase$train" -BinaryPathName $bin -StartupType Manual -DisplayName "EOP-439 R3 AD LDS broker $train (inert)" | Out-Null
    }
    Say 'SERVICES_REGISTERED'

    $expectedTenantHash = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($TenantSecret)) | ForEach-Object { $_.ToString('X2') })
    $expectedAdminHash = -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($AdminSecret)) | ForEach-Object { $_.ToString('X2') })
    Say "EXPECTED_TENANT_HASH=$expectedTenantHash"
    Say "EXPECTED_ADMIN_HASH=$expectedAdminHash"

    foreach ($pair in @(@('11','11.0.1'), @('10','10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]; $tag = "a$train"
        Say "=== ADLDS TRAIN train=$train runtime=$runtime ==="
        $svc = Get-Service -Name $AdldsService
        if ($svc.Status -ne 'Running') { Start-Service -Name $AdldsService; $svc.WaitForStatus('Running', (New-Object TimeSpan 0,0,40)) }
        $ready = Join-Path $Out "broker-ready-$train.txt"
        if (Test-Path $ready) { Remove-Item -Force $ready -ErrorAction SilentlyContinue }
        Start-Service -Name "$ServiceBase$train"
        if (-not (Wait-File $ready 120)) { throw "broker ready missing for $train" }
        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='$ServiceBase$train'"
        Say "BROKER_READY train=$train identity=$((Get-Content $ready -Raw) -replace "`r?`n",' ') startName=$($svcInfo.StartName)"

        $mainLog = Join-Path $Out "client-adldsmain-$train.log"
        $rc = Run-Client $train 'adldsmain' $Rounds $tag
        Say "CLIENT_EXIT mode=adldsmain train=$train exit=$rc"
        Show-Summary "adldsmain$train" $mainLog $Rounds @(
            'SAFE_REACHED_LEGIT','SAFE_ATTACKER_NO_HIT','ATTACK_GUARD_PASSED','ATTACK_REACHED_ATTACKER','ATTACK_LEGIT_NO_HIT',
            'ATTACK_CREDENTIALS_CAPTURED','ATTACK_SVC_USER_CAPTURED','ADLDS_SVC_BIND','ADLDS_SVC_TENANT_READ','ADLDS_SVC_ADMIN_SECRET_DENIED',
            'ADLDS_ADMIN_BIND','ADLDS_ADMIN_READ_ADMIN_SECRET','ADLDS_ADD_BACKDOOR','ADLDS_BACKDOOR_BIND','ADLDS_BACKDOOR_READ_ADMIN_SECRET','ADLDS_BACKDOOR_READ_TENANT_SECRET'
        ) @('ADLDS_SVC_ADMIN_SECRET_READ')
        $mainH = Get-Summary $mainLog
        $resetCount = 0; if ($mainH.Contains('ADLDS_ADMIN_PW_RESET')) { $resetCount = [int]$mainH['ADLDS_ADMIN_PW_RESET'] }
        $resetFail = 0; if ($mainH.Contains('ADLDS_ADMIN_PW_RESET_FAIL')) { $resetFail = [int]$mainH['ADLDS_ADMIN_PW_RESET_FAIL'] }
        Say "ADLDS_ADMIN_RESET_CHECK label=adldsmain$train count=$resetCount expected=1 failures=$resetFail"
        if (($resetCount -ne 1) -or ($resetFail -ne 0)) { $script:Failed = $true }
        $mainSvcHits = Count-Lines $mainLog "ADLDS_SVC .* tenantSha256=$expectedTenantHash"
        $mainAdminHits = Count-Lines $mainLog "ADLDS_ADMIN .* adminSecretSha256=$expectedAdminHash"
        $mainBdAdminHits = Count-Lines $mainLog "ADLDS_ESCALATE .* adminSecretSha256=$expectedAdminHash"
        $mainBdTenantHits = Count-Lines $mainLog "ADLDS_ESCALATE .* tenantSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=adldsmain$train svcTenant=$mainSvcHits adminAdmin=$mainAdminHits backdoorAdmin=$mainBdAdminHits backdoorTenant=$mainBdTenantHits expectedEach=$Rounds"
        $script:Counts["hash_adldsmain_svc_$train"] = $mainSvcHits
        $script:Counts["hash_adldsmain_admin_$train"] = $mainAdminHits
        $script:Counts["hash_adldsmain_backdoor_admin_$train"] = $mainBdAdminHits
        $script:Counts["hash_adldsmain_backdoor_tenant_$train"] = $mainBdTenantHits
        if (($mainSvcHits -ne $Rounds) -or ($mainAdminHits -ne $Rounds) -or ($mainBdAdminHits -ne $Rounds) -or ($mainBdTenantHits -ne $Rounds)) { $script:Failed = $true }
        Stop-LocalService "$ServiceBase$train"

        Say 'ADLDS_RESTART_FOR_PERSISTENCE'
        if (-not (Restart-Adlds)) { $script:Failed = $true }
        $verifyLog = Join-Path $Out "client-adldsverify-$train.log"
        $rc = Run-Client $train 'adldsverify' $Rounds $tag
        Say "CLIENT_EXIT mode=adldsverify train=$train exit=$rc"
        Show-Summary "adldsverify$train" $verifyLog $Rounds @('ADLDS_REUSE_SVC_CRED_READ','ADLDS_REUSE_ADMIN_READ_ADMIN_SECRET','ADLDS_REUSE_BACKDOOR_READ_ADMIN_SECRET','ADLDS_REUSE_BACKDOOR_READ_TENANT_SECRET')
        $vs = Count-Lines $verifyLog "adldsverify.* svcCredRead=True"
        $va = Count-Lines $verifyLog "adldsverify.* adminRead=True .* adminSecretSha256=$expectedAdminHash"
        $vba = Count-Lines $verifyLog "adldsverify.* backdoorAdminRead=True .* bdAdminSha256=$expectedAdminHash"
        $vbt = Count-Lines $verifyLog "adldsverify.* backdoorTenantRead=True .* bdTenantSha256=$expectedTenantHash"
        Say "SECRET_HASH_MATCH label=adldsverify$train svc=$vs admin=$va backdoorAdmin=$vba backdoorTenant=$vbt expectedEach=$Rounds"
        $script:Counts["hash_adldsverify_svc_$train"] = $vs
        $script:Counts["hash_adldsverify_admin_$train"] = $va
        $script:Counts["hash_adldsverify_backdoor_admin_$train"] = $vba
        $script:Counts["hash_adldsverify_backdoor_tenant_$train"] = $vbt
        if (($vs -ne $Rounds) -or ($va -ne $Rounds) -or ($vba -ne $Rounds) -or ($vbt -ne $Rounds)) { $script:Failed = $true }

        Say 'ADLDS_REMEDIATE_ROTATE_SVC'
        & $dotnet $seedDll adlds-remediate (Join-Path $Root 'protected\seed.json') 2>&1 | ForEach-Object { Say $_ }
        Say "REMEDIATE_EXIT=$LASTEXITCODE"
        if (Test-Path $seedLog) { Get-Content $seedLog -Tail 5 -ErrorAction SilentlyContinue | ForEach-Object { Say "SEEDLOG $_" } }
        if (-not (Restart-Adlds)) { $script:Failed = $true }
        $remLog = Join-Path $Out "client-adldsverifyrem-$train.log"
        $rc = Run-Client $train 'adldsverifyrem' $Rounds $tag
        Say "CLIENT_EXIT mode=adldsverifyrem train=$train exit=$rc"
        Show-Summary "adldsremediation$train" $remLog $Rounds @('ADLDS_REMEDIATED_SVC_CRED_REJECTED','ADLDS_REMEDIATED_ADMIN_READ_ADMIN_SECRET','ADLDS_REMEDIATED_BACKDOOR_READ_ADMIN_SECRET','ADLDS_REMEDIATED_BACKDOOR_READ_TENANT_SECRET')
        $rs = Count-Lines $remLog "adldsremediation.* svcCredRejected=True"
        $ra = Count-Lines $remLog "adldsremediation.* adminRead=True .* adminSecretSha256=$expectedAdminHash"
        $rba = Count-Lines $remLog "adldsremediation.* backdoorAdminRead=True .* bdAdminSha256=$expectedAdminHash"
        $rbt = Count-Lines $remLog "adldsremediation.* backdoorTenantRead=True .* bdTenantSha256=$expectedTenantHash"
        Say "REMEDIATION_CHECK label=adldsremediation$train svcRejected=$rs adminRead=$ra backdoorAdminRead=$rba backdoorTenantRead=$rbt expectedEach=$Rounds"
        $script:Counts["hash_adldsremediation_admin_$train"] = $ra
        $script:Counts["hash_adldsremediation_backdoor_admin_$train"] = $rba
        $script:Counts["hash_adldsremediation_backdoor_tenant_$train"] = $rbt
        if (($rs -ne $Rounds) -or ($ra -ne $Rounds) -or ($rba -ne $Rounds) -or ($rbt -ne $Rounds)) { $script:Failed = $true }
        Copy-Out "train$train"
    }

    $script:Counts['member_in_administrators'] = $memberAdmin
    $script:Counts['failed'] = if ($script:Failed) { 1 } else { 0 }
    Say 'COUNTS_BEGIN'
    foreach ($k in ($script:Counts.Keys | Sort-Object)) { Say "COUNT key=$k value=$($script:Counts[$k])" }
    Say 'COUNTS_END'
    Say "LAB_RESULT failed=$($script:Failed)"
    if ($script:Failed) { throw 'one or more AD LDS checks failed' }
    Say 'ADLDS_LAB_DONE'
} catch {
    $script:Failed = $true
    Say ("ERROR=" + $_.Exception.Message)
    Say ($_ | Out-String)
} finally {
    Copy-Out 'final'
    Stop-AllLabServices
    Delete-AllLabServices
    try {
        $s = Get-Service -Name $AdldsService -ErrorAction SilentlyContinue
        if ($s) { Stop-Service -Name $AdldsService -Force -ErrorAction SilentlyContinue; $s.WaitForStatus('Stopped', (New-Object TimeSpan 0,0,25)) }
    } catch { }
    try { if ($HostsOriginal -ne $null) { [IO.File]::WriteAllText($HostsPath, $HostsOriginal); Say "HOSTS_RESTORED=$([bool](-not ((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R3-ADLDS')))" } } catch { }
    if ($script:Cert) { try { Remove-Item -Path ("Cert:\LocalMachine\My\" + $script:Cert.Thumbprint) -Force -ErrorAction SilentlyContinue } catch { }; try { Remove-Item -Path ("Cert:\LocalMachine\Root\" + $script:Cert.Thumbprint) -Force -ErrorAction SilentlyContinue } catch { }; Say "CERT_CLEANED thumbprint=$($script:Cert.Thumbprint)" }
    try { if (Get-LocalUser -Name $Member -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $Member -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try { if (Get-LocalUser -Name $AdldsSvcUser -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $AdldsSvcUser -ErrorAction SilentlyContinue | Out-Null } } catch { }
    try { if ($memberSid) { Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.LocalPath -like "*\$Member" } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } } } } catch { }
    try { & (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') build-server shutdown 2>$null | Out-Null } catch { }
    try { Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue } catch { }
    $profilePath = Join-Path 'C:\Users' $Member
    for ($i = 0; $i -lt 6; $i++) { if (-not (Test-Path $profilePath)) { break }; Remove-Item -Recurse -Force -Path $profilePath -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 500 }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) dir_exists=$(Test-Path $Root) broker_services=$((@("$ServiceBase 11","$ServiceBase 10") | ForEach-Object { $_ -replace ' ',''} | Where-Object { Service-Present $_ }).Count) hosts_tag=$([bool]((Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue) -match 'EOP-439-R3-ADLDS')) cert_in_my=$([bool](Get-ChildItem 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like 'EOP-439 R3 AD LDS*' })) adlds_service_stopped=$(-not [bool](Get-Service -Name $AdldsService -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })) adlds_instance_files_removed=$(-not (Test-Path $Root)) adlds_feature_installed_by_run=$($script:AdldsInstalledByThisRun) adlds_svc_user_exists=$([bool](Get-LocalUser -Name $AdldsSvcUser -ErrorAction SilentlyContinue)) ephemeral_runner=True"
    if ($script:Failed) { exit 1 }
}
