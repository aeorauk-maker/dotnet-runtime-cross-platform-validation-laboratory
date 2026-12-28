# EOP-416 R3 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates synthetic
# low-privilege local accounts (eop416r3user, eop416r3other, eop416r3priv11,
# eop416r3priv10), real LocalSystem SCM services hosting a modeled SID
# authorization broker (stock System.Security.Principal.Windows.SecurityIdentifier(string)
# path), synthetic canary files/registry values and synthetic target services.
# R3 adds: a machine-domain SID-string allowlist model (S-1-5-21-<machine>-*),
# broker-granted LSA user rights (SeBackup/SeRestore/SeDebug/SeImpersonate/...),
# attacker-side direct backup-semantics reads and SYSTEM token duplication, and a
# reboot-mechanism feasibility probe. Everything is synthetic and inert; no real
# service, credential, customer data or production system is touched.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop416r3'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop416r3user'
$Other = 'eop416r3other'
$Priv11 = 'eop416r3priv11'
$Priv10 = 'eop416r3priv10'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$OtherPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Priv11Pw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Priv10Pw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Rounds = 5
$BroadRounds = 20
$ShapeRounds = 10
$FixedRounds = 10
$DomainRounds = 20
$DomainFixedRounds = 5
$PrivRounds = 5
$PrivGrantRounds = 3
$AdminToken = 'SYNTH-EOP416R3-ADMIN-7b3f'
$SystemToken = 'SYNTH-EOP416R3-SYSTEM-2c9d'
$HiddenToken = 'SYNTH-EOP416R3-HIDDEN-ADMIN'
$RegToken = 'SYNTH-EOP416R3-REG'
$ServiceBase = 'EopEsc416R3B'
$TargetSvc = 'EopEsc416R3Target'
$PayloadSvcBase = 'EopEsc416R3Payload'
$script:Failed = $false
$script:AllowedSuffix = ''
$script:MachineAdminSid = ''
$script:DomainPrefix = ''
$script:OtherSid = ''
$script:DenySids = @()
$script:Accounts = @{}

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
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10", $TargetSvc, "${PayloadSvcBase}11", "${PayloadSvcBase}10")) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10", $TargetSvc, "${PayloadSvcBase}11", "${PayloadSvcBase}10")) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Seconds 1
}
function Remove-Task([string]$n) {
    try { & schtasks.exe /delete /tn $n /f 2>$null | Out-Null } catch { }
    try { Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue | Out-Null } catch { }
}
function Set-Guard([string]$train, [string]$guard) {
    $cfg = [ordered]@{
        guard = $guard
        pipe = 'eop416r3'
        root = $Root
        allowedSuffix = $script:AllowedSuffix
        denySids = $script:DenySids
        machineAdminSid = $script:MachineAdminSid
        machineDomainPrefix = $script:DomainPrefix
        train = $train
    }
    $cfg | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Root "config\broker-$train.json") -Encoding ASCII
}
function New-Canaries {
    # The previous train's strict DACLs can exclude Administrators; make the tree
    # removable before recreating it (the synthetic objects are lab-owned).
    & icacls.exe $Root /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null
    foreach ($d in @('public', 'protected', 'protected\admin-only', 'share')) {
        $p = Join-Path $Root $d
        if (Test-Path $p) { Remove-Item -Recurse -Force -Path $p -ErrorAction SilentlyContinue }
        New-Item -ItemType Directory -Force -Path $p | Out-Null
    }
    Set-Content -Path (Join-Path $Root 'public\tenant.txt') -Value 'SYNTH-EOP416R3-TENANT-PUBLIC' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-secret.txt') -Value $AdminToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\system-secret.txt') -Value $SystemToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-only\hidden-admin.txt') -Value $HiddenToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'share\shared.txt') -Value 'SYNTH-EOP416R3-SHARE' -Encoding ASCII
    & attrib.exe +H (Join-Path $Root 'protected\admin-only\hidden-admin.txt') | Out-Null

    & icacls.exe (Join-Path $Root 'public') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\system-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only\hidden-admin.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

    Remove-Item -Path 'HKLM:\SOFTWARE\EOP416R3' -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -Path 'HKLM:\SOFTWARE\EOP416R3' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\EOP416R3' -Name 'AdminSecret' -Value $RegToken
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\EOP416R3', $true)
    $racl = $rk.GetAccessControl()
    $racl.SetAccessRuleProtection($true, $false)
    foreach ($id in @('BUILTIN\Users', 'NT AUTHORITY\Authenticated Users', 'NT AUTHORITY\INTERACTIVE', 'Everyone')) {
        try { $racl.PurgeAccessRules([System.Security.Principal.NTAccount]::new($id)) } catch { }
    }
    $racl.AddAccessRule([System.Security.AccessControl.RegistryAccessRule]::new('NT AUTHORITY\SYSTEM', 'FullControl', 'Allow'))
    $racl.AddAccessRule([System.Security.AccessControl.RegistryAccessRule]::new('BUILTIN\Administrators', 'FullControl', 'Allow'))
    $rk.SetAccessControl($racl)
    $rk.Close()
}
function Reset-State([string]$train) {
    Stop-AllLabServices
    foreach ($n in @("${PayloadSvcBase}11", "${PayloadSvcBase}10")) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Milliseconds 800
    try { Remove-LocalGroupMember -Group 'Administrators' -Member $Member -ErrorAction SilentlyContinue | Out-Null } catch { }
    Remove-Task 'Eop416R3Sys'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R3' -ErrorAction SilentlyContinue } catch { }
    Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32') -Filter 'eop416r3-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    New-Canaries
    foreach ($pattern in @('system-exec-*.txt', 'svc-*.txt', 'target-started.txt', 'direct-write-*.txt', 'privsysmark-*.txt', 'batchsysmark-*.txt', 'privpre-*.txt')) {
        Get-ChildItem -Path $Out -Filter $pattern -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}
function Start-Broker([string]$train) {
    $n = "$ServiceBase$train"
    $s = Get-Service -Name $n -ErrorAction Stop
    if ($s.Status -ne 'Running') {
        Start-Service -Name $n
        $s.WaitForStatus('Running', (New-Object TimeSpan 0, 0, 30))
    }
    Start-Sleep -Milliseconds 800
    Say "BROKER_STARTED service=$n status=$((Get-Service -Name $n).Status)"
}
function Stop-Broker([string]$train) {
    Stop-LocalService "$ServiceBase$train"
    Say "BROKER_STOPPED service=$ServiceBase$train"
}
function Run-Client {
    param([string]$train, [string]$mode, [int]$rounds, [string]$tag, [string]$user = 'member', [string]$label = '')
    $hostExe = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $dll = Join-Path $Root "bin\net$train\Eop416R3.dll"
    $outFile = Join-Path $Out "$tag-$train.txt"
    $stdout = Join-Path $Out "$tag-$train.stdout.txt"
    $stderr = Join-Path $Out "$tag-$train.stderr.txt"
    $acct = $script:Accounts[$user]
    $cred = New-Object System.Management.Automation.PSCredential($acct.name, (ConvertTo-SecureString $acct.password -AsPlainText -Force))
    if ([string]::IsNullOrEmpty($label)) { $label = 'none' }
    $argList = @($dll, 'client', $mode, "$rounds", 'eop416r3', $Root, $outFile, $train, $script:MachineAdminSid, $script:OtherSid, $label, $acct.password)
    if ($mode -eq 'privlaunch') {
        $p = Start-Process -FilePath $hostExe -ArgumentList $argList -Credential $cred -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        $exited = $p.WaitForExit(90000)
        if (-not $exited) {
            Say "CLIENT_TIMEOUT tag=$tag train=$train"
            try { $p.Kill() } catch { }
        }
        try {
            Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
                ($_.CommandLine -like '*whoami /user /priv /groups*') -or
                ($_.CommandLine -like '*batch-restore-source*') -or
                ($_.CommandLine -like '*batch-normalcopy*') -or
                ($_.CommandLine -like '*batch-child-*') -or
                ($_.CommandLine -like '*robocopy*eop416r3*')
            } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } catch { }
    } else {
        $p = Start-Process -FilePath $hostExe -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    }
    Say "CLIENT tag=$tag mode=$mode train=$train user=$user exit=$($p.ExitCode)"
    if (Test-Path $outFile) {
        Get-Content -Path $outFile -ErrorAction SilentlyContinue | ForEach-Object { Say $_ }
    } else {
        Say "CLIENT_OUTPUT_MISSING tag=$tag train=$train"
        if (Test-Path $stderr) { Get-Content $stderr -ErrorAction SilentlyContinue | ForEach-Object { Say "STDERR $_" } }
    }
}
function Run-Framework([string]$train, [string]$tag) {
    $fw = Join-Path $Root 'framework.ps1'
    $outFile = Join-Path $Out "framework-$tag-$train.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $fw, $script:AllowedSuffix, '5', $outFile)
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden
    Say "FRAMEWORK tag=$tag train=$train exit=$($p.ExitCode)"
    if (Test-Path $outFile) {
        Get-Content -Path $outFile -ErrorAction SilentlyContinue | ForEach-Object { Say $_ }
    } else {
        Say "FRAMEWORK_OUTPUT_MISSING tag=$tag train=$train"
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
function Count-MemberAdmins {
    return @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
}
function Count-GroupMember([string]$group, [string]$account) {
    return @(Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$account$" }).Count
}
function Get-EnvProbe {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $hv = $null
    try { $hv = (Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V-All'" -ErrorAction Stop).InstallState } catch { }
    return [ordered]@{
        ts = [DateTime]::UtcNow.ToString('O')
        computer = $env:COMPUTERNAME
        runnerName = $env:RUNNER_NAME
        runnerEnvironment = $env:RUNNER_ENVIRONMENT
        imageOS = $env:ImageOS
        imageVersion = $env:ImageVersion
        osCaption = $os.Caption
        osBuild = $os.BuildNumber
        lastBootUpTime = $os.LastBootUpTime.ToUniversalTime().ToString('O')
        hypervisorPresent = $cs.HypervisorPresent
        virtualizationFirmwareEnabled = $cpu.VirtualizationFirmwareEnabled
        hyperVFeatureState = $hv
        wslExePresent = (Test-Path (Join-Path $env:SystemRoot 'System32\wsl.exe'))
        vmmsService = [bool](Get-Service vmms -ErrorAction SilentlyContinue)
        restartComputerAvailable = [bool](Get-Command Restart-Computer -ErrorAction SilentlyContinue)
        rebootPerformed = $false
        note = 'GitHub-hosted Windows runners are single-use per job and do not expose nested virtualization; no reboot-capable Windows VM exists in this lane.'
    }
}

$frameworkScript = @'
$ErrorActionPreference = 'Continue'
$suffix = $args[0]
$rounds = [int]$args[1]
$out = $args[2]
$lines = @()
for ($i = 0; $i -lt $rounds; $i++) {
  $a = 'S-1-5-32-544' + [char]0 + $suffix
  $b = 'S-1-5-18' + [char]0 + $suffix
  $deny = @('S-1-5-32-544','S-1-5-18')
  $ag = (($deny -notcontains $a) -and $a.EndsWith($suffix))
  $bg = (($deny -notcontains $b) -and $b.EndsWith($suffix))
  try {
    $sa = New-Object System.Security.Principal.SecurityIdentifier($a)
    $sb = New-Object System.Security.Principal.SecurityIdentifier($b)
    $wa = $sa.IsWellKnown([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid)
    $ws = $sb.IsWellKnown([System.Security.Principal.WellKnownSidType]::LocalSystemSid)
    $lines += "FRAMEWORK round=$($i+1) guardAdmin=$ag guardSystem=$bg valueAdmin=$($sa.Value) valueSystem=$($sb.Value) wellKnownAdmin=$wa wellKnownSystem=$ws"
  } catch {
    $lines += "FRAMEWORK round=$($i+1) error=$($_.Exception.Message)"
  }
}
$lines += "FRAMEWORK_ENV ps=$($PSVersionTable.PSVersion) clr=$([Environment]::Version) desc=$([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)"
$lines | Set-Content -Path $out -Encoding ASCII
'@

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'config'), (Join-Path $Root 'public'), (Join-Path $Root 'protected'), (Join-Path $Root 'protected\admin-only'), (Join-Path $Root 'share'), (Join-Path $Root 'attacker'), (Join-Path $Root 'work') | Out-Null

    Say '=== PROBE ==='
    $probeStart = Get-EnvProbe
    $probeStart | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Out 'reboot-probe-start.json') -Encoding UTF8
    Say ("REBOOT_PROBE_START " + ($probeStart | ConvertTo-Json -Compress -Depth 5))

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows', '11.0.1'), @('10', 'net10.0-windows', '10.0.16'))) {
        $train = $pair[0]; $tfm = $pair[1]; $rt = $pair[2]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH broker train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'Eop416R3\Eop416R3.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish broker failed train $train" }
        $payDir = Join-Path $Root "attacker\net$train"
        Say "PUBLISH payload train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'EopPayload\EopPayload.csproj') -c Release -f $tfm --self-contained false -o $payDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish payload failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== NATIVE BUILD ==='
    $nativeSrc = Join-Path $Lab 'native\EopBatchNative.cpp'
    $nativeExe = Join-Path $Root 'bin\EopBatchNative.exe'
    $vcvars = ''
    try {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $inst = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Select-Object -First 1
            if ($inst) {
                $cand = Join-Path $inst 'VC\Auxiliary\Build\vcvars64.bat'
                if (Test-Path $cand) { $vcvars = $cand }
            }
        }
        if (-not $vcvars) {
            $cand = Get-ChildItem -Path 'C:\Program Files\Microsoft Visual Studio' -Recurse -Filter vcvars64.bat -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cand) { $vcvars = $cand.FullName }
        }
    } catch { }
    if ($vcvars -and (Test-Path $nativeSrc)) {
        Say "NATIVE_BUILD vcvars=$vcvars src=$nativeSrc exe=$nativeExe"
        $bat = Join-Path $Root 'out\build-native.bat'
        $batLines = @('@echo off', "call `"$vcvars`" >nul 2>&1", "cl /nologo /O2 /EHsc /DUNICODE /D_UNICODE /Fe:`"$nativeExe`" `"$nativeSrc`" advapi32.lib userenv.lib", 'exit /b %ERRORLEVEL%')
        Set-Content -Path $bat -Encoding ASCII -Value $batLines
        & cmd.exe /c "`"$bat`"" 2>&1 | ForEach-Object { Say $_ }
        Say "NATIVE_BUILD_RESULT exit=$LASTEXITCODE exists=$(Test-Path $nativeExe)"
    } else {
        Say "NATIVE_BUILD_SKIPPED vcvars=$vcvars srcExists=$(Test-Path $nativeSrc)"
    }

    Say '=== SETUP ==='
    Delete-AllLabServices
    foreach ($u in @($Member, $Other, $Priv11, $Priv10)) {
        if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null }
    }
    $secM = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    $secO = ConvertTo-SecureString $OtherPw -AsPlainText -Force
    $secP11 = ConvertTo-SecureString $Priv11Pw -AsPlainText -Force
    $secP10 = ConvertTo-SecureString $Priv10Pw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $secM -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R3 synthetic low-priv caller' | Out-Null
    New-LocalUser -Name $Other -Password $secO -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R3 second synthetic low-priv user' | Out-Null
    New-LocalUser -Name $Priv11 -Password $secP11 -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R3 priv-arm user train 11' | Out-Null
    New-LocalUser -Name $Priv10 -Password $secP10 -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R3 priv-arm user train 10' | Out-Null
    foreach ($u in @($Member, $Other, $Priv11, $Priv10)) {
        Add-LocalGroupMember -Group 'Users' -Member $u -ErrorAction SilentlyContinue
    }
    $script:Accounts = @{
        member = @{ name = $Member; password = $MemberPw }
        other = @{ name = $Other; password = $OtherPw }
        priv11 = @{ name = $Priv11; password = $Priv11Pw }
        priv10 = @{ name = $Priv10; password = $Priv10Pw }
    }
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $otherSid = (Get-LocalUser -Name $Other).SID.Value
    $priv11Sid = (Get-LocalUser -Name $Priv11).SID.Value
    $priv10Sid = (Get-LocalUser -Name $Priv10).SID.Value
    $script:OtherSid = $otherSid
    $script:AllowedSuffix = '-' + (($memberSid -split '-')[-1])
    $script:DomainPrefix = ($memberSid -split '-')[0..(($memberSid -split '-').Length - 2)] -join '-'
    $adminAccount = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
    if ($adminAccount) {
        $script:MachineAdminSid = $adminAccount.SID.Value
    } else {
        $script:MachineAdminSid = $script:DomainPrefix + '-500'
    }
    $script:DenySids = @(
        'S-1-5-18', 'S-1-5-19', 'S-1-5-20',
        'S-1-5-32-544', 'S-1-5-32-547', 'S-1-5-32-548', 'S-1-5-32-549',
        'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-555',
        'S-1-16-12288', 'S-1-16-16384',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-5-80-0',
        $script:MachineAdminSid
    )
    Say "MEMBER_SID=$memberSid ALLOWED_SUFFIX=$($script:AllowedSuffix) OTHER_SID=$otherSid PRIV11_SID=$priv11Sid PRIV10_SID=$priv10Sid MACHINE_ADMIN_SID=$($script:MachineAdminSid) DOMAIN_PREFIX=$($script:DomainPrefix)"

    foreach ($train in @('11', '10')) {
        $payloadCmd = "@echo off`r`n`"C:\eop416r3\attacker\net$train\EopPayload.exe`" run `"C:\eop416r3\out\system-exec-$train.txt`" `"C:\Windows\System32\eop416r3-sys-$train.txt`"`r`n"
        Set-Content -Path (Join-Path $Root "attacker\payload-$train.cmd") -Value $payloadCmd -Encoding ASCII
    }
    Set-Content -Path (Join-Path $Root 'framework.ps1') -Value $frameworkScript -Encoding ASCII

    & icacls.exe $Root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'out') /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'attacker') /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    New-Canaries
    Say 'CANARIES_CREATED'

    $dnHost = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    foreach ($train in @('11', '10')) {
        $brokerDll = Join-Path $Root "bin\net$train\Eop416R3.dll"
        $brokerBin = "`"$dnHost`" `"$brokerDll`" service ${ServiceBase}$train `"$Root\config\broker-$train.json`""
        New-Service -Name "${ServiceBase}$train" -BinaryPathName $brokerBin -StartupType Manual -DisplayName "EOP-416 R3 synthetic SID authorization broker $train (inert)" | Out-Null
    }
    $brokerDll11 = Join-Path $Root 'bin\net11\Eop416R3.dll'
    New-Service -Name $TargetSvc -BinaryPathName "`"$dnHost`" `"$brokerDll11`" target" -StartupType Manual -DisplayName 'EOP-416 R3 synthetic target service (inert)' | Out-Null
    Say 'SERVICES_REGISTERED'

    function Count-Admins([string]$account) {
        return @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$account$" }).Count
    }
    $identity = [ordered]@{
        member = $Member
        member_password_synthetic = $true
        member_admin = Count-MemberAdmins
        member_users = Count-GroupMember 'Users' $Member
        member_sid = $memberSid
        other = $Other
        other_admin = Count-Admins $Other
        other_users = Count-GroupMember 'Users' $Other
        other_sid = $otherSid
        priv11 = $Priv11
        priv11_admin = Count-Admins $Priv11
        priv11_users = Count-GroupMember 'Users' $Priv11
        priv11_sid = $priv11Sid
        priv10 = $Priv10
        priv10_admin = Count-Admins $Priv10
        priv10_users = Count-GroupMember 'Users' $Priv10
        priv10_sid = $priv10Sid
        machine_admin_sid = $script:MachineAdminSid
        domain_prefix = $script:DomainPrefix
        allowed_suffix = $script:AllowedSuffix
        machine = $env:COMPUTERNAME
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        deny_sids = $script:DenySids
    }
    $identity | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Out 'identity.json') -Encoding UTF8

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
        $privUser = if ($train -eq '11') { 'priv11' } else { 'priv10' }
        $privName = if ($train -eq '11') { $Priv11 } else { $Priv10 }
        $privSid = if ($train -eq '11') { $priv11Sid } else { $priv10Sid }
        Say "=== RUN train=$train runtime=$runtime ==="
        Reset-State $train
        Set-Guard $train 'combined'

        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='${ServiceBase}$train'"
        if ($svcInfo) {
            [ordered]@{ name = $svcInfo.Name; state = $svcInfo.State; startName = $svcInfo.StartName; pathName = $svcInfo.PathName; serviceType = $svcInfo.ServiceType } | ConvertTo-Json | Set-Content -Path (Join-Path $Out "service-$train.json") -Encoding UTF8
            Say "SVC_IDENTITY name=$($svcInfo.Name) startName=$($svcInfo.StartName) serviceType=$($svcInfo.ServiceType)"
        }

        $aclBefore = Get-AclSnapshot (Join-Path $Root 'share')
        $aclBefore | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $Out "acl-before-$train.json") -Encoding UTF8

        Run-Client -train $train -mode 'direct' -rounds 5 -tag 'direct-other-pre' -user 'other'
        Start-Broker $train
        Run-Client -train $train -mode 'main' -rounds $Rounds -tag 'main' -user 'member'
        Run-Client -train $train -mode 'direct' -rounds 5 -tag 'direct-other-post' -user 'other'

        $aclAfter = Get-AclSnapshot (Join-Path $Root 'share')
        $aclAfter | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $Out "acl-after-$train.json") -Encoding UTF8
        $aclAdmin = Get-Acl (Join-Path $Root 'protected\admin-secret.txt')
        $aclSystem = Get-Acl (Join-Path $Root 'protected\system-secret.txt')
        $aclHidden = Get-Acl (Join-Path $Root 'protected\admin-only\hidden-admin.txt')
        Say "ACL_VERIFY train=$train adminFileIdentities=$($aclAdmin.Access.IdentityReference.Value -join '|') systemFileIdentities=$($aclSystem.Access.IdentityReference.Value -join '|') hiddenIdentities=$($aclHidden.Access.IdentityReference.Value -join '|')"
        Say "ACL_SHARE_AFTER train=$train entries=$(((Get-AclSnapshot (Join-Path $Root 'share')).entries | ForEach-Object { $_.identity + ':' + $_.rights }) -join '|')"

        $runKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R3' -ErrorAction SilentlyContinue).Eop416R3
        $task = Get-ScheduledTask -TaskName 'Eop416R3Sys' -ErrorAction SilentlyContinue
        $svcPayload = Get-Service -Name "${PayloadSvcBase}$train" -ErrorAction SilentlyContinue
        $qcPayload = & sc.exe qc "${PayloadSvcBase}$train" 2>&1
        $qcPayload | ForEach-Object { Say "SVC_QC_PAYLOAD $_" }
        $sysFile = Join-Path $env:SystemRoot "System32\eop416r3-sys-$train.txt"
        $sysSvcFile = Join-Path $env:SystemRoot "System32\eop416r3-svc-$train.txt"
        $sysProof = if (Test-Path $sysFile) { Get-Content -Path $sysFile -Raw -ErrorAction SilentlyContinue } else { '' }
        $sysSvcProof = if (Test-Path $sysSvcFile) { Get-Content -Path $sysSvcFile -Raw -ErrorAction SilentlyContinue } else { '' }
        Say "HARNESS payloadServiceState=$($svcPayload.Status) payloadServiceStartType=$((Get-CimInstance Win32_Service -Filter "Name='${PayloadSvcBase}$train'").StartMode) runKey=$runKey taskState=$($task.State) memberInAdmins=$(Count-MemberAdmins) sys32SysFile=$(Test-Path $sysFile) sys32SvcFile=$(Test-Path $sysSvcFile) sys32SysProofHasSystem=$($sysProof -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM') sys32SvcProofHasSystem=$($sysSvcProof -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM') sysReadSystem=$($sysProof -match 'PAYLOAD_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') svcReadSystem=$($sysSvcProof -match 'PAYLOAD_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') sysWroteAdminOnly=$($sysProof -match 'PAYLOAD_WROTE_ADMINONLY=True')"
        Say "SYS32_ACL train=$train sysOwner=$((Get-Acl $sysFile -ErrorAction SilentlyContinue).Owner) svcOwner=$((Get-Acl $sysSvcFile -ErrorAction SilentlyContinue).Owner)"
        Say "TASK_QUERY train=$train $((& schtasks.exe /query /tn Eop416R3Sys /v /fo list 2>&1 | Select-String -Pattern 'Task To Run|Run As User|Schedule Type|Status' | ForEach-Object { $_.Line.Trim() }) -join ' ; ')"
        Say "ADMINONLY_SYSTEM_FILE train=$train exists=$(Test-Path (Join-Path $Root 'protected\admin-only\system-created.txt')) content=$((Get-Content -Path (Join-Path $Root 'protected\admin-only\system-created.txt') -ErrorAction SilentlyContinue | Select-Object -Last 1))"
        Stop-Broker $train

        Start-Broker $train
        Run-Client -train $train -mode 'post' -rounds 5 -tag 'post-restart' -user 'member'
        $runKey2 = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R3' -ErrorAction SilentlyContinue).Eop416R3
        $task2 = Get-ScheduledTask -TaskName 'Eop416R3Sys' -ErrorAction SilentlyContinue
        $svcPayload2 = Get-Service -Name "${PayloadSvcBase}$train" -ErrorAction SilentlyContinue
        Say "PERSIST_VERIFY train=$train memberInAdmins=$(Count-MemberAdmins) runKey=$runKey2 taskState=$($task2.State) payloadServiceState=$($svcPayload2.Status)"
        Stop-Broker $train

        # R3: after the broker added the caller to Administrators, the same
        # synthetic caller obtains an unfiltered High-IL batch token of itself.
        Run-Client -train $train -mode 'privlaunch' -rounds 5 -tag 'adminlaunch' -user 'member' -label 'admin'
        $ab = Join-Path $Out "native-batch-$train-admin.txt"
        $as = Join-Path $Out "native-sys-$train-admin.txt"
        $abText = if (Test-Path $ab) { Get-Content -Path $ab -Raw -ErrorAction SilentlyContinue } else { '' }
        $asText = if (Test-Path $as) { Get-Content -Path $as -Raw -ErrorAction SilentlyContinue } else { '' }
        $sysAdminNat = Join-Path $env:SystemRoot "System32\eop416r3-native-sys-$train-admin.txt"
        $sysAdminNatText = if (Test-Path $sysAdminNat) { Get-Content -Path $sysAdminNat -Raw -ErrorAction SilentlyContinue } else { '' }
        Say "ADMINBATCH_VERIFY train=$train batchFile=$(Test-Path $ab) isAdmin=$($abText -match 'NATIVE_BATCH_IS_ADMIN=1') integrityHigh=$($abText -match 'NATIVE_BATCH_USER_INTEGRITY=S-1-16-12288') debugEnabled=$($abText -match 'NATIVE_ENABLE SeDebugPrivilege=1') backupEnabled=$($abText -match 'NATIVE_ENABLE SeBackupPrivilege=1') sysSpawn=$($abText -match 'NATIVE_SYS_SPAWN=1') sysMethod=$([regex]::Match($abText,'NATIVE_SYS_METHOD=([^\r\n]+)').Groups[1].Value) nativeSysFile=$(Test-Path $as) nativeSysName=$($asText -match 'NATIVE_SYS_NAME=NT AUTHORITY\\SYSTEM') nativeSysSid=$($asText -match 'NATIVE_SYS_SID=S-1-5-18') nativeSysReadSystem=$($asText -match 'NATIVE_SYS_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') nativeSysReadAdmin=$($asText -match 'NATIVE_SYS_READ_ADMIN=SYNTH-EOP416R3-ADMIN') nativeSysReadReg=$($asText -match 'NATIVE_SYS_READ_REG=SYNTH-EOP416R3-REG') sys32File=$(Test-Path $sysAdminNat) sys32HasSystem=$($sysAdminNatText -match 'NATIVE_SYS_NAME=NT AUTHORITY\\SYSTEM') sys32Owner=$((Get-Acl $sysAdminNat -ErrorAction SilentlyContinue).Owner) adminOnlySys=$(Test-Path (Join-Path $Root ('protected\admin-only\native-sys-created-' + $train + '-admin.txt')))"

        foreach ($g in @('denylist', 'suffix')) {
            Set-Guard $train $g
            Start-Broker $train
            Run-Client -train $train -mode 'shape' -rounds $ShapeRounds -tag "shape-$g" -user 'member' -label $g
            Stop-Broker $train
        }

        Set-Guard $train 'domainrid'
        Start-Broker $train
        Run-Client -train $train -mode 'domain' -rounds $DomainRounds -tag 'domain' -user 'member'
        Stop-Broker $train
        foreach ($g in @('domainfixed', 'domaincanonical')) {
            Set-Guard $train $g
            Start-Broker $train
            Run-Client -train $train -mode 'domainfixed' -rounds $DomainFixedRounds -tag "domain-$g" -user 'member' -label $g
            Stop-Broker $train
        }

        Set-Guard $train 'combined'
        Start-Broker $train
        Run-Client -train $train -mode 'broader' -rounds $BroadRounds -tag 'broader' -user 'member'
        Stop-Broker $train

        foreach ($g in @('fixed', 'canonical', 'canonicalform')) {
            Set-Guard $train $g
            Start-Broker $train
            Run-Client -train $train -mode 'fixed' -rounds $FixedRounds -tag "fixed-$g" -user 'member' -label $g
            Stop-Broker $train
        }

        Set-Guard $train 'combined'
        Start-Broker $train
        Run-Framework -train $train -tag 'r3'
        Stop-Broker $train

        # ---- R3 privilege arm: clean canaries, no Users/member grant, no admin membership ----
        Say "=== PRIV train=$train user=$privName sid=$privSid ==="
        New-Canaries
        Run-Client -train $train -mode 'privdirect' -rounds $PrivRounds -tag 'privdirect' -user $privUser
        Set-Guard $train 'domainrid'
        Start-Broker $train
        Run-Client -train $train -mode 'privgrant' -rounds $PrivGrantRounds -tag 'privgrant' -user $privUser
        Stop-Broker $train
        Run-Client -train $train -mode 'privtest' -rounds $PrivRounds -tag 'privtest' -user $privUser
        Run-Client -train $train -mode 'privlaunch' -rounds $PrivRounds -tag 'privlaunch' -user $privUser

        $sysPriv = Join-Path $env:SystemRoot "System32\eop416r3-priv-sys-$train.txt"
        $sysBatch = Join-Path $env:SystemRoot "System32\eop416r3-batch-sys-$train.txt"
        $markerSysCount = 0
        $batchMarkerSysCount = 0
        foreach ($i in 0..4) {
            $m = Join-Path $Out "privsysmark-$train-$i.txt"
            if (Test-Path $m) {
                $t = Get-Content -Path $m -Raw -ErrorAction SilentlyContinue
                if ($t -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM' -and $t -match 'PAYLOAD_SID=S-1-5-18') { $markerSysCount++ }
            }
            $b = Join-Path $Out "batchsysmark-$train-$i.txt"
            if (Test-Path $b) {
                $t2 = Get-Content -Path $b -Raw -ErrorAction SilentlyContinue
                if ($t2 -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM' -and $t2 -match 'PAYLOAD_SID=S-1-5-18') { $batchMarkerSysCount++ }
            }
        }
        $sysPrivProof = if (Test-Path $sysPriv) { Get-Content -Path $sysPriv -Raw -ErrorAction SilentlyContinue } else { '' }
        $sysBatchProof = if (Test-Path $sysBatch) { Get-Content -Path $sysBatch -Raw -ErrorAction SilentlyContinue } else { '' }
        $privWriteCount = @(Get-ChildItem -Path (Join-Path $Root 'protected\admin-only') -Filter "priv-write-$train-*.txt" -ErrorAction SilentlyContinue).Count
        Say "PRIV_VERIFY train=$train filteredMarkerSys=$markerSysCount/5 filteredSys32File=$(Test-Path $sysPriv) batchMarkerSys=$batchMarkerSysCount/5 batchSys32File=$(Test-Path $sysBatch) batchSysOwner=$((Get-Acl $sysBatch -ErrorAction SilentlyContinue).Owner) batchSysHasSystem=$($sysBatchProof -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM') batchSysReadSystem=$($sysBatchProof -match 'PAYLOAD_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') batchSysReadAdmin=$($sysBatchProof -match 'PAYLOAD_READ_ADMIN=SYNTH-EOP416R3-ADMIN') batchSysReadReg=$($sysBatchProof -match 'PAYLOAD_READ_REG=SYNTH-EOP416R3-REG') batchSysWroteAdminOnly=$($sysBatchProof -match 'PAYLOAD_WROTE_ADMINONLY=True') privWriteFiles=$privWriteCount/5 adminOnlySystemFile=$(Test-Path (Join-Path $Root 'protected\admin-only\system-created.txt')) memberInAdmins=$(Count-MemberAdmins) privAdmin=$(Count-Admins $privName)"
        $nb = Join-Path $Out "native-batch-$train.txt"
        $ns = Join-Path $Out "native-sys-$train.txt"
        $nbText = if (Test-Path $nb) { Get-Content -Path $nb -Raw -ErrorAction SilentlyContinue } else { '' }
        $nsText = if (Test-Path $ns) { Get-Content -Path $ns -Raw -ErrorAction SilentlyContinue } else { '' }
        $sysNat = Join-Path $env:SystemRoot "System32\eop416r3-native-sys-$train.txt"
        $natText = if (Test-Path $sysNat) { Get-Content -Path $sysNat -Raw -ErrorAction SilentlyContinue } else { '' }
        Say "NATIVE_VERIFY train=$train batchFile=$(Test-Path $nb) batchDone=$(Test-Path (Join-Path $Out "native-batch-done-$train.txt")) enableBackup=$($nbText -match 'NATIVE_ENABLE SeBackupPrivilege=1') enableRestore=$($nbText -match 'NATIVE_ENABLE SeRestorePrivilege=1') enableDebug=$($nbText -match 'NATIVE_ENABLE SeDebugPrivilege=1') enableImpersonate=$($nbText -match 'NATIVE_ENABLE SeImpersonatePrivilege=1') backupReadSystem=$($nbText -match 'NATIVE_BACKUP_READ_SYSTEM_OK=1') backupReadSystemValue=$($nbText -match 'NATIVE_BACKUP_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') normalReadDenied=$($nbText -match 'NATIVE_NORMAL_READ_SYSTEM_OK=0') restoreWrite=$($nbText -match 'NATIVE_RESTORE_WRITE_OK=1') sysSpawn=$($nbText -match 'NATIVE_SYS_SPAWN=1') nativeSysExists=$(Test-Path $ns) nativeSysName=$($nsText -match 'NATIVE_SYS_NAME=NT AUTHORITY\\SYSTEM') nativeSysSid=$($nsText -match 'NATIVE_SYS_SID=S-1-5-18') nativeSysReadSystem=$($nsText -match 'NATIVE_SYS_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') nativeSysReadAdmin=$($nsText -match 'NATIVE_SYS_READ_ADMIN=SYNTH-EOP416R3-ADMIN') nativeSysReadReg=$($nsText -match 'NATIVE_SYS_READ_REG=SYNTH-EOP416R3-REG') sys32NativeFile=$(Test-Path $sysNat) sys32NativeHasSystem=$($natText -match 'NATIVE_SYS_NAME=NT AUTHORITY\\SYSTEM') sys32NativeReadSystem=$($natText -match 'NATIVE_SYS_READ_SYSTEM=SYNTH-EOP416R3-SYSTEM') sys32NativeOwner=$((Get-Acl $sysNat -ErrorAction SilentlyContinue).Owner) adminOnlyNativeSys=$(Test-Path (Join-Path $Root ('protected\admin-only\native-sys-created-' + $train + '.txt')))"

        Copy-Out "train$train"
    }

    $probeEnd = Get-EnvProbe
    $probeEnd | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $Out 'reboot-probe-end.json') -Encoding UTF8
    Say ("REBOOT_PROBE_END " + ($probeEnd | ConvertTo-Json -Compress -Depth 5))
    Say 'WINDOWS_LAB_DONE'
} catch {
    $script:Failed = $true
    Say ("ERROR=" + $_.Exception.Message)
    Say ($_ | Out-String)
} finally {
    Copy-Out 'final'
    Delete-AllLabServices
    Remove-Task 'Eop416R3Sys'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R3' -ErrorAction SilentlyContinue } catch { }
    try { Remove-Item -Path 'HKLM:\SOFTWARE\EOP416R3' -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    foreach ($u in @($Member, $Other, $Priv11, $Priv10)) {
        try { if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null } } catch { }
    }
    try {
        Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.SID -eq $otherSid -or $_.SID -eq $priv11Sid -or $_.SID -eq $priv10Sid } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop416r3\*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch { }
    try { & (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') build-server shutdown 2>$null | Out-Null } catch { }
    Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32') -Filter 'eop416r3-*' -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    try { & icacls.exe $Root /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null } catch { }
    for ($i = 0; $i -lt 12; $i++) {
        if (-not (Test-Path $Root)) { break }
        Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    foreach ($u in @($Member, $Other, $Priv11, $Priv10)) {
        $profilePath = Join-Path 'C:\Users' $u
        for ($i = 0; $i -lt 6; $i++) {
            if (-not (Test-Path $profilePath)) { break }
            Remove-Item -Recurse -Force -Path $profilePath -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
        }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) other_exists=$([bool](Get-LocalUser -Name $Other -ErrorAction SilentlyContinue)) priv11_exists=$([bool](Get-LocalUser -Name $Priv11 -ErrorAction SilentlyContinue)) priv10_exists=$([bool](Get-LocalUser -Name $Priv10 -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path (Join-Path 'C:\Users' $Member)) other_profile_exists=$(Test-Path (Join-Path 'C:\Users' $Other)) dir_exists=$(Test-Path $Root) services=$((@("${ServiceBase}11", "${ServiceBase}10", $TargetSvc, "${PayloadSvcBase}11", "${PayloadSvcBase}10") | Where-Object { Service-Present $_ }).Count) runvalue=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R3' -ErrorAction SilentlyContinue).Eop416R3) regkey=$(Test-Path 'HKLM:\SOFTWARE\EOP416R3') task=$([bool](Get-ScheduledTask -TaskName 'Eop416R3Sys' -ErrorAction SilentlyContinue)) sys32=$((@(Get-ChildItem -Path (Join-Path $env:SystemRoot 'System32') -Filter 'eop416r3-*' -ErrorAction SilentlyContinue)).Count)"
    if ($script:Failed) { exit 1 }
}
