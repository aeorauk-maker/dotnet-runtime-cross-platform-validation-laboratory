# EOP-416 R2 synthetic/inert Windows lab.
# Runs as the ephemeral aeora windows-2025 runner administrator. Creates synthetic
# low-privilege local accounts (eop416r2user, eop416r2other), real LocalSystem SCM
# services hosting a modeled SID-authorization broker (stock
# System.Security.Principal.Windows.SecurityIdentifier(string) path), synthetic
# canary files/registry values and a synthetic target service. Everything is
# synthetic and inert; nothing touches a real service, credential, customer
# data or production system.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop416r2'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop416r2user'
$Other = 'eop416r2other'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$OtherPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Rounds = 5
$BroadRounds = 20
$ShapeRounds = 10
$FixedRounds = 10
$AdminToken = 'SYNTH-EOP416R2-ADMIN-7b3f'
$SystemToken = 'SYNTH-EOP416R2-SYSTEM-2c9d'
$HiddenToken = 'SYNTH-EOP416R2-HIDDEN-ADMIN'
$RegToken = 'SYNTH-EOP416R2-REG'
$ServiceBase = 'EopEsc416R2B'
$TargetSvc = 'EopEsc416R2Target'
$PayloadSvcBase = 'EopEsc416R2Payload'
$script:Failed = $false
$script:AllowedSuffix = ''
$script:MachineAdminSid = ''
$script:OtherSid = ''
$script:DenySids = @()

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
        pipe = 'eop416r2'
        root = $Root
        allowedSuffix = $script:AllowedSuffix
        denySids = $script:DenySids
        machineAdminSid = $script:MachineAdminSid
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
    Set-Content -Path (Join-Path $Root 'public\tenant.txt') -Value 'SYNTH-EOP416R2-TENANT-PUBLIC' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-secret.txt') -Value $AdminToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\system-secret.txt') -Value $SystemToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-only\hidden-admin.txt') -Value $HiddenToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'share\shared.txt') -Value 'SYNTH-EOP416R2-SHARE' -Encoding ASCII
    & attrib.exe +H (Join-Path $Root 'protected\admin-only\hidden-admin.txt') | Out-Null

    & icacls.exe (Join-Path $Root 'public') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\system-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only\hidden-admin.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

    Remove-Item -Path 'HKLM:\SOFTWARE\EOP416R2' -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -Path 'HKLM:\SOFTWARE\EOP416R2' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\EOP416R2' -Name 'AdminSecret' -Value $RegToken
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\EOP416R2', $true)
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
    foreach ($n in @("${PayloadSvcBase}$train")) {
        if (Service-Present $n) { & sc.exe delete $n | Out-Null }
    }
    Start-Sleep -Milliseconds 800
    try { Remove-LocalGroupMember -Group 'Administrators' -Member $Member -ErrorAction SilentlyContinue | Out-Null } catch { }
    Remove-Task 'Eop416R2Sys'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R2' -ErrorAction SilentlyContinue } catch { }
    Remove-Item -Path (Join-Path $env:SystemRoot "System32\eop416r2-sys-$train.txt") -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $env:SystemRoot "System32\eop416r2-svc-$train.txt") -Force -ErrorAction SilentlyContinue
    New-Canaries
    foreach ($pattern in @('system-exec-*.txt', 'svc-*.txt', 'target-started.txt', 'direct-write-*.txt')) {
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
    $dll = Join-Path $Root "bin\net$train\Eop416R2.dll"
    $outFile = Join-Path $Out "$tag-$train.txt"
    $stdout = Join-Path $Out "$tag-$train.stdout.txt"
    $stderr = Join-Path $Out "$tag-$train.stderr.txt"
    if ($user -eq 'other') {
        $cred = New-Object System.Management.Automation.PSCredential($Other, (ConvertTo-SecureString $OtherPw -AsPlainText -Force))
    } else {
        $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    }
    if ([string]::IsNullOrEmpty($label)) { $label = 'none' }
    $argList = @($dll, 'client', $mode, "$rounds", 'eop416r2', $Root, $outFile, $train, $script:MachineAdminSid, $script:OtherSid, $label)
    $p = Start-Process -FilePath $hostExe -ArgumentList $argList -Credential $cred -PassThru -Wait -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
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

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows', '11.0.1'), @('10', 'net10.0-windows', '10.0.16'))) {
        $train = $pair[0]; $tfm = $pair[1]; $rt = $pair[2]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH broker train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'Eop416R2\Eop416R2.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish broker failed train $train" }
        $payDir = Join-Path $Root "attacker\net$train"
        Say "PUBLISH payload train=$train tfm=$tfm runtime=$rt"
        & $dotnet publish (Join-Path $Lab 'EopPayload\EopPayload.csproj') -c Release -f $tfm --self-contained false -o $payDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish payload failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== SETUP ==='
    Delete-AllLabServices
    foreach ($u in @($Member, $Other)) {
        if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null }
    }
    $secM = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    $secO = ConvertTo-SecureString $OtherPw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $secM -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R2 synthetic low-priv caller' | Out-Null
    New-LocalUser -Name $Other -Password $secO -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-416 R2 second synthetic low-priv user' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group 'Users' -Member $Other -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    $otherSid = (Get-LocalUser -Name $Other).SID.Value
    $script:OtherSid = $otherSid
    $script:AllowedSuffix = '-' + (($memberSid -split '-')[-1])
    $adminAccount = Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue
    if ($adminAccount) {
        $script:MachineAdminSid = $adminAccount.SID.Value
    } else {
        $parts = $memberSid -split '-'
        $script:MachineAdminSid = ($parts[0..($parts.Length - 2)] -join '-') + '-500'
    }
    $script:DenySids = @(
        'S-1-5-18', 'S-1-5-19', 'S-1-5-20',
        'S-1-5-32-544', 'S-1-5-32-547', 'S-1-5-32-548', 'S-1-5-32-549',
        'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-555',
        'S-1-16-12288', 'S-1-16-16384',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-5-80-0',
        $script:MachineAdminSid
    )
    Say "MEMBER_SID=$memberSid ALLOWED_SUFFIX=$($script:AllowedSuffix) OTHER_SID=$otherSid MACHINE_ADMIN_SID=$($script:MachineAdminSid) BUILTIN_ADMIN_ACCOUNT_SID=$($adminAccount.SID.Value)"

    foreach ($train in @('11', '10')) {
        $payloadCmd = "@echo off`r`n`"C:\eop416r2\attacker\net$train\EopPayload.exe`" run `"C:\eop416r2\out\system-exec-$train.txt`" `"C:\Windows\System32\eop416r2-sys-$train.txt`"`r`n"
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
        $brokerDll = Join-Path $Root "bin\net$train\Eop416R2.dll"
        $brokerBin = "`"$dnHost`" `"$brokerDll`" service ${ServiceBase}$train `"$Root\config\broker-$train.json`""
        New-Service -Name "${ServiceBase}$train" -BinaryPathName $brokerBin -StartupType Manual -DisplayName "EOP-416 R2 synthetic SID authorization broker $train (inert)" | Out-Null
    }
    $brokerDll11 = Join-Path $Root 'bin\net11\Eop416R2.dll'
    New-Service -Name $TargetSvc -BinaryPathName "`"$dnHost`" `"$brokerDll11`" target" -StartupType Manual -DisplayName 'EOP-416 R2 synthetic target service (inert)' | Out-Null
    Say 'SERVICES_REGISTERED'

    $identity = [ordered]@{
        member = $Member
        member_password_synthetic = $true
        member_admin = Count-MemberAdmins
        member_users = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
        member_sid = $memberSid
        other = $Other
        other_admin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Other$" }).Count
        other_users = @(Get-LocalGroupMember -Group 'Users' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Other$" }).Count
        other_sid = $otherSid
        machine_admin_sid = $script:MachineAdminSid
        allowed_suffix = $script:AllowedSuffix
        machine = $env:COMPUTERNAME
        os = (Get-CimInstance Win32_OperatingSystem).Caption
        build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        deny_sids = $script:DenySids
    }
    $identity | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $Out 'identity.json') -Encoding UTF8

    foreach ($pair in @(@('11', '11.0.1'), @('10', '10.0.16'))) {
        $train = $pair[0]; $runtime = $pair[1]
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

        $runKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R2' -ErrorAction SilentlyContinue).Eop416R2
        $task = Get-ScheduledTask -TaskName 'Eop416R2Sys' -ErrorAction SilentlyContinue
        $svcPayload = Get-Service -Name "${PayloadSvcBase}$train" -ErrorAction SilentlyContinue
        $qcPayload = & sc.exe qc "${PayloadSvcBase}$train" 2>&1
        $qcPayload | ForEach-Object { Say "SVC_QC_PAYLOAD $_" }
        $sysFile = Join-Path $env:SystemRoot "System32\eop416r2-sys-$train.txt"
        $sysSvcFile = Join-Path $env:SystemRoot "System32\eop416r2-svc-$train.txt"
        $sysProof = if (Test-Path $sysFile) { Get-Content -Path $sysFile -Raw -ErrorAction SilentlyContinue } else { '' }
        $sysSvcProof = if (Test-Path $sysSvcFile) { Get-Content -Path $sysSvcFile -Raw -ErrorAction SilentlyContinue } else { '' }
        Say "HARNESS payloadServiceState=$($svcPayload.Status) payloadServiceStartType=$((Get-CimInstance Win32_Service -Filter "Name='${PayloadSvcBase}$train'").StartMode) runKey=$runKey taskState=$($task.State) memberInAdmins=$(Count-MemberAdmins) sys32SysFile=$(Test-Path $sysFile) sys32SvcFile=$(Test-Path $sysSvcFile) sys32SysProofHasSystem=$($sysProof -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM') sys32SvcProofHasSystem=$($sysSvcProof -match 'PAYLOAD_NAME=NT AUTHORITY\\SYSTEM')"
        Say "SYS32_ACL train=$train sysOwner=$((Get-Acl $sysFile -ErrorAction SilentlyContinue).Owner) svcOwner=$((Get-Acl $sysSvcFile -ErrorAction SilentlyContinue).Owner)"
        Say "TASK_QUERY train=$train $((& schtasks.exe /query /tn Eop416R2Sys /v /fo list 2>&1 | Select-String -Pattern 'Task To Run|Run As User|Schedule Type|Status' | ForEach-Object { $_.Line.Trim() }) -join ' ; ')"
        Stop-Broker $train

        Start-Broker $train
        Run-Client -train $train -mode 'post' -rounds 5 -tag 'post-restart' -user 'member'
        $runKey2 = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R2' -ErrorAction SilentlyContinue).Eop416R2
        $task2 = Get-ScheduledTask -TaskName 'Eop416R2Sys' -ErrorAction SilentlyContinue
        $svcPayload2 = Get-Service -Name "${PayloadSvcBase}$train" -ErrorAction SilentlyContinue
        Say "PERSIST_VERIFY train=$train memberInAdmins=$(Count-MemberAdmins) runKey=$runKey2 taskState=$($task2.State) payloadServiceState=$($svcPayload2.Status)"
        Stop-Broker $train

        foreach ($g in @('denylist', 'suffix')) {
            Set-Guard $train $g
            Start-Broker $train
            Run-Client -train $train -mode 'shape' -rounds $ShapeRounds -tag "shape-$g" -user 'member' -label $g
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
        Run-Framework -train $train -tag 'r2'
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
    Remove-Task 'Eop416R2Sys'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R2' -ErrorAction SilentlyContinue } catch { }
    try { Remove-Item -Path 'HKLM:\SOFTWARE\EOP416R2' -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    foreach ($u in @($Member, $Other)) {
        try { if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null } } catch { }
    }
    try {
        Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $memberSid -or $_.SID -eq $otherSid } | ForEach-Object { try { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } catch { } }
    } catch { }
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*C:\eop416r2\*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch { }
    try { & (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe') build-server shutdown 2>$null | Out-Null } catch { }
    Remove-Item -Path (Join-Path $env:SystemRoot 'System32\eop416r2-sys-*.txt') -Force -ErrorAction SilentlyContinue
    Remove-Item -Path (Join-Path $env:SystemRoot 'System32\eop416r2-svc-*.txt') -Force -ErrorAction SilentlyContinue
    try { & icacls.exe $Root /grant '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null } catch { }
    for ($i = 0; $i -lt 12; $i++) {
        if (-not (Test-Path $Root)) { break }
        Remove-Item -Recurse -Force -Path $Root -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    foreach ($u in @($Member, $Other)) {
        $profilePath = Join-Path 'C:\Users' $u
        for ($i = 0; $i -lt 6; $i++) {
            if (-not (Test-Path $profilePath)) { break }
            Remove-Item -Recurse -Force -Path $profilePath -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 500
        }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) other_exists=$([bool](Get-LocalUser -Name $Other -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path (Join-Path 'C:\Users' $Member)) other_profile_exists=$(Test-Path (Join-Path 'C:\Users' $Other)) dir_exists=$(Test-Path $Root) services=$((@("${ServiceBase}11", "${ServiceBase}10", $TargetSvc, "${PayloadSvcBase}11", "${PayloadSvcBase}10") | Where-Object { Service-Present $_ }).Count) runvalue=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop416R2' -ErrorAction SilentlyContinue).Eop416R2) regkey=$(Test-Path 'HKLM:\SOFTWARE\EOP416R2') task=$([bool](Get-ScheduledTask -TaskName 'Eop416R2Sys' -ErrorAction SilentlyContinue)) sys32=$((@((Join-Path $env:SystemRoot 'System32\eop416r2-sys-11.txt'), (Join-Path $env:SystemRoot 'System32\eop416r2-sys-10.txt'), (Join-Path $env:SystemRoot 'System32\eop416r2-svc-11.txt'), (Join-Path $env:SystemRoot 'System32\eop416r2-svc-10.txt')) | Where-Object { Test-Path $_ }).Count)"
    if ($script:Failed) { exit 1 }
}
