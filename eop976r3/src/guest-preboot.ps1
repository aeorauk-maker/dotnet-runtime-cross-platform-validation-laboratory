param(
    [string]$Root = 'C:\eop976r3',
    [string]$Evidence = 'C:\ProgramData\Eop976R3\evidence'
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\EOPR3LAB'
$pub = 'C:\eop976r3-pub'
$tools = 'C:\EOPR3TOOLS'
$proof = 'C:\ProgramData\Eop976R3'
$member = 'Eop976Member'
$memberPw = 'Eop976-Synth-User!2026Aa'
$admin = 'Eop976Admin'
$adminPw = 'Eop976-R3-Adm!2026Aa'
$svc = 'Eop976Svc'
New-Item -ItemType Directory -Force -Path $Evidence, $proof | Out-Null
$logFile = Join-Path $Evidence 'guest-preboot.log'
function Log([string]$m) {
    $line = (Get-Date -Format o) + ' ' + $m
    Write-Host $line
    Add-Content -LiteralPath $logFile -Value $line -ErrorAction SilentlyContinue
}
function Read-JsonSafe([string]$path) {
    if (Test-Path -LiteralPath $path) { try { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) } catch { return $null } }
    return $null
}
function Read-Text([string]$path) {
    try { if (Test-Path -LiteralPath $path) { return [string](Get-Content -LiteralPath $path -Raw) } } catch { }
    return ''
}
function Test-Port([int]$p) {
    try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $p); $c.Close(); return $true } catch { return $false }
}
function Wait-Path([string]$path, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) { if (Test-Path -LiteralPath $path) { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}
function Wait-Broker([int]$p, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) {
        try { $r = Invoke-RestMethod -Uri ('http://127.0.0.1:' + $p + '/health') -TimeoutSec 3; if ($r.ok) { return $r } } catch { }
        Start-Sleep -Milliseconds 500
    }
    return $null
}
function Get-ServicePid([string]$name) {
    try { $q = (& sc.exe queryex $name 2>&1) -join "`n"; if ($q -match 'PID\s*:\s*(\d+)') { return [int]$Matches[1] } } catch { }
    return 0
}
function Get-ServiceState([string]$n) {
    $q = & sc.exe query $n 2>&1
    $code = $LASTEXITCODE
    $t = ($q -join "`n")
    if ($code -ne 0) { return 'ABSENT' }
    if ($t -match 'RUNNING') { return 'RUNNING' }
    if ($t -match 'STOPPED') { return 'STOPPED' }
    if ($t -match 'START_PENDING') { return 'START_PENDING' }
    return 'UNKNOWN'
}
function Wait-Stopped([string]$name, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) { if ((Get-ServiceState $name) -eq 'STOPPED') { return $true }; Start-Sleep -Milliseconds 500 }
    return $false
}
function Get-MemberIsAdmin {
    try { $g = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like ('*\' + $member) }); return ($g.Count -gt 0) } catch { return $false }
}
function Copy-IfExists([string]$src, [string]$dst) {
    if (Test-Path -LiteralPath $src) {
        $full = $dst
        if (-not [System.IO.Path]::IsPathRooted($dst)) { $full = Join-Path $Evidence $dst }
        Copy-Item -LiteralPath $src -Destination $full -Force -ErrorAction SilentlyContinue
    }
}

Log '=== EOP-976 R3 guest preboot start ==='
$lastBootText = ''
for ($bt = 0; $bt -lt 30; $bt++) {
    try { $lastBootText = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToString('o'); break } catch { Start-Sleep -Seconds 3 }
}
$summary = [ordered]@{
    label = 'EOP-976 R3 nested guest preboot'
    startedAt = (Get-Date -Format o)
    os = [System.Environment]::OSVersion.VersionString
    arch = $env:PROCESSOR_ARCHITECTURE
    computer = $env:COMPUTERNAME
    lastBootUpTimeBefore = $lastBootText
    evidenceRoot = $Evidence
}
$summary['prebootIdentity'] = [ordered]@{
    name = (& whoami.exe).Trim()
    isAdmin = [bool](((& whoami.exe /groups) -join "`n") -match 'BUILTIN\\Administrators[^\r\n]*Enabled group')
}

# Best-effort cleanup of residue from a retry in the same guest.
try {
    Get-ScheduledTask -TaskName 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue }
    Get-Service -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { & sc.exe stop $_.Name *> $null; & sc.exe delete $_.Name *> $null }
    Get-LocalUser -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-LocalUser -Name $_.Name -ErrorAction SilentlyContinue }
    Get-Process -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
} catch { }
try { [Environment]::SetEnvironmentVariable('EOP976_ENV', $null, 'Machine') } catch { }
try { [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $null, 'Machine') } catch { }
try { [Environment]::SetEnvironmentVariable('EOP976_R3_HOOK_CONFIG', $null, 'Machine') } catch { }
foreach ($p in @($lab, $pub, $tools)) { try { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue } catch { } }
foreach ($f in @('hook-proof.txt', 'persist-proof.txt', 'task-proof.txt', 'pre-token.json', 'post-token.json', 'post-removal-token.json', 'preboot.json')) { try { Remove-Item -LiteralPath (Join-Path $proof $f) -Force -ErrorAction SilentlyContinue } catch { } }
try { Set-Service -Name seclogon -StartupType Manual -ErrorAction SilentlyContinue; Start-Service -Name seclogon -ErrorAction SilentlyContinue } catch { }

# Stage tools (SYSTEM/Administrators only) and the public hook directory.
New-Item -ItemType Directory -Force -Path $lab, (Join-Path $lab 'system-only'), (Join-Path $lab 'admin-only'), $pub, (Join-Path $pub 'hook'), (Join-Path $pub 'out'), (Join-Path $proof 'out'), $tools | Out-Null
Copy-Item -Path (Join-Path $Root 'tools\*') -Destination $tools -Recurse -Force
Copy-IfExists (Join-Path $Root 'guest-verify.ps1') (Join-Path $Evidence 'guest-verify.ps1')
Copy-IfExists (Join-Path $Root 'guest-caller.ps1') (Join-Path $pub 'guest-caller.ps1')
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
& icacls.exe $tools /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $meSid + ':(OI)(CI)F') *> $null
& icacls.exe $lab /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $meSid + ':(OI)(CI)F') *> $null
& icacls.exe (Join-Path $lab 'system-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' ('*' + $meSid + ':(OI)(CI)F') *> $null
& icacls.exe (Join-Path $lab 'admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ('*' + $meSid + ':(OI)(CI)F') *> $null
& icacls.exe $pub /grant '*S-1-5-32-545:(OI)(CI)RX' *> $null
& icacls.exe (Join-Path $pub 'out') /grant '*S-1-5-32-545:(OI)(CI)M' *> $null
Log 'staged tools/public dirs'

# Synthetic per-guest tokens and canaries.
$hex = { param($n) -join ((1..$n) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
$tokSvc = 'SYNTH-EOP976R3-SYSTEM-' + (& $hex 16)
$tokEnv = 'SYNTH-EOP976R3-ENV-' + (& $hex 16)
$tokPersist = 'SYNTH-EOP976R3-PERSIST-' + (& $hex 16)
$canarySystem = 'SYNTH-EOP976R3-SYSCANARY-' + (& $hex 16)
$canaryAdmin = 'SYNTH-EOP976R3-ADMCANARY-' + (& $hex 16)
Set-Content -LiteralPath (Join-Path $lab 'system-only\canary.txt') -Value $canarySystem -NoNewline -Encoding ASCII
Set-Content -LiteralPath (Join-Path $lab 'admin-only\canary.txt') -Value $canaryAdmin -NoNewline -Encoding ASCII
$summary['tokens'] = [ordered]@{ system = $tokSvc; env = $tokEnv; persist = $tokPersist }
$summary['canaries'] = [ordered]@{
    systemSha256 = (Get-FileHash -LiteralPath (Join-Path $lab 'system-only\canary.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
    adminSha256 = (Get-FileHash -LiteralPath (Join-Path $lab 'admin-only\canary.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Inert startup-hook assemblies: control hook and generated attack-hook names.
$controlHook = Join-Path $pub ('hook\Eop976R2.HookControl.' + (& $hex 10) + '.dll')
Copy-Item -LiteralPath (Join-Path $Root 'hooks\hookcontrol\Eop976R2.HookControl.dll') -Destination $controlHook -Force
$attackHook = Join-Path $pub ('hook\Eop976R3.HookAttack.' + (& $hex 10) + '.dll')
Copy-Item -LiteralPath (Join-Path $Root 'hooks\hookattack\Eop976R3.HookAttack.dll') -Destination $attackHook -Force
$summary['controlHook'] = $controlHook
$summary['attackHook'] = $attackHook
$proofsvcExe = Join-Path $tools 'proofsvc\Eop976R2.ProofSvc.exe'
$configPath = Join-Path $pub 'hook\hook-config.txt'
$configLines = @(
    'token=' + $tokPersist,
    'proofdir=' + $proof,
    'proofsvc=' + $proofsvcExe,
    'member=' + $member,
    'admin2=Eop976Persist',
    'admin2pw=Eop976R3-Persist!2026Aa',
    'systemcanary=' + (Join-Path $lab 'system-only\canary.txt')
)
Set-Content -LiteralPath $configPath -Value $configLines -Encoding ASCII
& icacls.exe (Join-Path $pub 'hook') /grant '*S-1-5-32-545:(OI)(CI)RX' *> $null
$summary['hookConfig'] = $configPath

# Machine environment: benign control hook, plus the R1-style env value.
try {
    [Environment]::SetEnvironmentVariable('EOP976_ENV', $tokEnv, 'Machine')
    [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $controlHook, 'Machine')
    [Environment]::SetEnvironmentVariable('EOP976_R3_HOOK_CONFIG', $configPath, 'Machine')
    $summary['envBefore'] = [ordered]@{
        env = [Environment]::GetEnvironmentVariable('EOP976_ENV', 'Machine')
        hook = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
        hookConfig = [Environment]::GetEnvironmentVariable('EOP976_R3_HOOK_CONFIG', 'Machine')
    }
} catch { $summary['envSeedError'] = $_.Exception.Message }
Log ('machine env seeded hook=' + ($summary['envBefore']['hook'] -eq $controlHook))

# Real local accounts: a Users-only caller and a separate Administrators account.
$memberCreateOk = $false
try {
    $secM = ConvertTo-SecureString $memberPw -AsPlainText -Force
    New-LocalUser -Name $member -Password $secM -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-976 R3 synthetic low-priv member' -ErrorAction Stop | Out-Null
    $memberCreateOk = $true
} catch { $summary['memberCreateError'] = $_.Exception.Message; & net.exe user $member $memberPw /add /passwordchg:no /expires:never *> $null }
if (Get-LocalUser -Name $member -ErrorAction SilentlyContinue) { $memberCreateOk = $true }
Add-LocalGroupMember -Group 'Users' -Member $member -ErrorAction SilentlyContinue
$summary['memberAccountCreated'] = [bool]$memberCreateOk
$adminsBefore = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like ('*\' + $member) }).Count
$summary['memberPreInAdministrators'] = [bool]($adminsBefore -gt 0)
try {
    $secA = ConvertTo-SecureString $adminPw -AsPlainText -Force
    New-LocalUser -Name $admin -Password $secA -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-976 R3 synthetic admin marker' -ErrorAction Stop | Out-Null
} catch { & net.exe user $admin $adminPw /add /passwordchg:no /expires:never *> $null }
Add-LocalGroupMember -Group 'Administrators' -Member $admin -ErrorAction SilentlyContinue
$summary['adminAccountCreated'] = [bool](Get-LocalUser -Name $admin -ErrorAction SilentlyContinue)
$summary['adminAccountInAdministrators'] = [bool](@(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like ('*\' + $admin) }).Count -gt 0)
Log ('accounts: member=' + $summary['memberAccountCreated'] + ' preInAdmins=' + $summary['memberPreInAdministrators'] + ' admin=' + $summary['adminAccountInAdministrators'])

# Real SCM LocalSystem proof service whose command line carries the SYSTEM token.
$svcBin = '"' + $proofsvcExe + '" --name Eop976Svc --proof "' + (Join-Path $proof 'svc-proof.txt') + '" --token ' + $tokSvc
$svcCreate = & sc.exe create $svc binPath= $svcBin start= demand obj= LocalSystem 2>&1
$svcStart = & sc.exe start $svc 2>&1
Start-Sleep -Seconds 3
$svcPid = Get-ServicePid $svc
$summary['victimServicePid'] = $svcPid
$summary['victimServiceCreate'] = ($svcCreate -join ' ')
$summary['victimServiceStart'] = ($svcStart -join ' ')
Log ('victim LocalSystem proof service pid=' + $svcPid)

# WMI permanent event subscription with a benign CommandLineEventConsumer.
$subSetupExe = Join-Path $tools 'subsetup\Eop976R2.SubSetup.exe'
$benignConsumerCmd = 'cmd.exe /c echo EOP976_BENIGN_CONSUMER > "' + (Join-Path $pub 'out\consumer-benign.txt') + '"'
$subCreateOut = & $subSetupExe create --benign $benignConsumerCmd 2>&1
$summary['subCreateOutput'] = ($subCreateOut -join "`n")
$benignProof = ''
for ($i = 0; $i -lt 40; $i++) {
    $benignProof = Read-Text (Join-Path $pub 'out\consumer-benign.txt')
    if ($benignProof -match 'EOP976_BENIGN_CONSUMER') { break }
    Start-Sleep -Milliseconds 500
}
$summary['consumerBenignProof'] = $benignProof
$summary['consumerBenignExecuted'] = [bool]($benignProof -match 'EOP976_BENIGN_CONSUMER')
Log ('WMI consumer benign executed=' + $summary['consumerBenignExecuted'])

# Three fixed-guard/fixed-target SCM LocalSystem brokers.
$brokerExe = Join-Path $tools 'broker\Eop976R2.Broker.exe'
$defs = @(
    [pscustomobject]@{ tag = 'suffix'; name = 'Eop976R3Suffix'; port = 9801; guard = 'suffix'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'denyenv'; name = 'Eop976R3DenyEnv'; port = 9802; guard = 'denylist'; target = 'envhook' },
    [pscustomobject]@{ tag = 'denyconsumer'; name = 'Eop976R3DenyConsumer'; port = 9803; guard = 'denylist'; target = 'consumer' }
)
$summary['brokers'] = [ordered]@{}
foreach ($d in $defs) {
    $logPath = Join-Path $lab ('fixed-' + $d.tag + '.log')
    $bin = '"' + $brokerExe + '" --name ' + $d.name + ' --port ' + $d.port + ' --log ' + $logPath + ' --guard ' + $d.guard + ' --fixed-target ' + $d.target + ' --svcpid ' + $svcPid
    $create = & sc.exe create $d.name binPath= $bin start= demand obj= LocalSystem 2>&1
    $start = & sc.exe start $d.name 2>&1
    $health = Wait-Broker $d.port 60
    $summary['brokers'][$d.tag] = [ordered]@{
        name = $d.name; port = $d.port; guard = $d.guard; target = $d.target; up = ($health -ne $null);
        create = ($create -join ' '); start = ($start -join ' ')
    }
    if ($health -ne $null) { $summary['brokers'][$d.tag]['health'] = [ordered]@{ identity = $health.identity; isSystem = $health.isSystem; runtimeVersion = $health.runtimeVersion; managementVersion = $health.managementVersion; fixedGuard = $health.fixedGuard; fixedTarget = $health.fixedTarget } }
    Log ('broker ' + $d.name + ' up=' + ($health -ne $null))
}

# Pre-attack token control: the Users-only member must not have an elevated token
# and must not be able to read the Administrators-only canary.
$tokenCheckExe = Join-Path $tools 'tokencheck\Eop976R2.TokenCheck.exe'
$adminCanaryPath = Join-Path $lab 'admin-only\canary.txt'
$preTokenOut = Join-Path $proof 'pre-token.json'
& $tokenCheckExe --user $member --password $memberPw --canary $adminCanaryPath --out $preTokenOut *> $null
$summary['preTokenCheck'] = Read-JsonSafe $preTokenOut
Log ('pre token check=' + (($summary['preTokenCheck'] | ConvertTo-Json -Compress)))

$outDir = Join-Path $pub 'out'
$memberResultsPath = Join-Path $outDir 'member-results.json'
$readyFile = Join-Path $outDir 'restart-broker.ready'
$doneFile = Join-Path $outDir 'restart-broker.done'
$callerStdout = Join-Path $outDir 'caller-stdout.txt'
$callerStderr = Join-Path $outDir 'caller-stderr.txt'

# Launch the real Users-only caller through a real scheduled task as the
# synthetic member.  A scheduled task is used instead of Start-Process
# -Credential because the lab runs in a nested Windows Server 2025 Core guest
# over PowerShell Direct; secondary-logon launch hung the previous attempt.
$callerCmdPath = Join-Path $pub 'caller.cmd'
$callerCmdLine = '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $pub 'guest-caller.ps1') + '" -SvcPid ' + $svcPid + ' -SuffixPort 9801 -EnvPort 9802 -ConsumerPort 9803 -HookAttack "' + $attackHook + '" -OutDir "' + $outDir + '" -ReadyFile "' + $readyFile + '" -DoneFile "' + $doneFile + '" -Results "' + $memberResultsPath + '" -Member ' + $member + ' -SystemCanary "' + (Join-Path $lab 'system-only\canary.txt') + '" -AdminCanary "' + $adminCanaryPath + '" >> "' + $callerStdout + '" 2>> "' + $callerStderr + '"'
$callerCmdText = "@echo off`r`n" + $callerCmdLine + "`r`nexit /b %ERRORLEVEL%`r`n"
Set-Content -LiteralPath $callerCmdPath -Value $callerCmdText -Encoding ASCII
# Grant the synthetic member the batch-logon right so the real scheduled task
# can start as that low-privilege account without the schtasks warning.
try {
    $memberSid = (Get-LocalUser -Name $member -ErrorAction Stop).SID.Value
    $secCfg = Join-Path $proof 'secpol-export.inf'
    & secedit.exe /export /cfg $secCfg /areas USER_RIGHTS *> $null
    $secTxt = Get-Content -LiteralPath $secCfg -Raw -ErrorAction SilentlyContinue
    if ($secTxt -and $secTxt -match '(?m)^\s*SeBatchLogonRight\s*=\s*(.*)$') {
        $existing = $Matches[1]
        if ($existing -notmatch [regex]::Escape($memberSid)) {
            $secTxt = $secTxt -replace '(?m)^\s*SeBatchLogonRight\s*=\s*.*$', ('SeBatchLogonRight = ' + $existing + ',' + $memberSid)
        }
    } elseif ($secTxt) {
        $secTxt = $secTxt.TrimEnd() + "`r`nSeBatchLogonRight = " + $memberSid + "`r`n"
    }
    if ($secTxt) {
        Set-Content -LiteralPath $secCfg -Value $secTxt -Encoding Unicode
        & secedit.exe /configure /db (Join-Path $proof 'secedit.sdb') /cfg $secCfg /areas USER_RIGHTS *> $null
    }
    $summary['memberSid'] = $memberSid
    $summary['batchLogonGranted'] = $true
} catch { $summary['batchLogonGrantError'] = $_.Exception.Message }
$oldEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$callerTaskCreate = & schtasks.exe /create /tn 'Eop976R3Caller' /tr $callerCmdPath /sc ONCE /st 23:59 /ru $member /rp $memberPw /rl LIMITED /f 2>&1
$callerTaskRun = & schtasks.exe /run /tn 'Eop976R3Caller' 2>&1
$ErrorActionPreference = $oldEap
$summary['callerTaskCreate'] = ($callerTaskCreate -join ' ')
$summary['callerTaskRun'] = ($callerTaskRun -join ' ')
Log ('caller task create=' + $summary['callerTaskCreate'] + ' run=' + $summary['callerTaskRun'])

# Handshake: wait for the caller's env write, restart the vulnerable fixed broker
# so the machine DOTNET_STARTUP_HOOKS value is loaded by a real SCM LocalSystem
# .NET service, then let the caller finish.
$hookRestarted = $false
if (Wait-Path $readyFile 900) {
    try {
        & sc.exe stop 'Eop976R3DenyEnv' *> $null
        [void](Wait-Stopped 'Eop976R3DenyEnv' 40)
        $startOut = & sc.exe start 'Eop976R3DenyEnv' 2>&1
        $health = Wait-Broker 9802 60
        $hp = Read-Text (Join-Path $proof 'hook-proof.txt')
        for ($w = 0; $w -lt 120; $w++) {
            if ($hp -match 'EOP976R3_HOOK_ADMIN[^\r\n]*identity=NT AUTHORITY\\SYSTEM[^\r\n]*svcCreateRc=0') { $hookRestarted = $true; break }
            Start-Sleep -Milliseconds 500
            $hp = Read-Text (Join-Path $proof 'hook-proof.txt')
        }
        $summary['brokerRestart'] = [ordered]@{ start = ($startOut -join ' '); health = ($health -ne $null); hookRestarted = $hookRestarted }
    } catch { $summary['brokerRestartError'] = $_.Exception.Message }
    Set-Content -LiteralPath $doneFile -Value ('hookRestarted=' + $hookRestarted) -Encoding UTF8
}
$resultsFound = Wait-Path $memberResultsPath 900
$oldEap2 = $ErrorActionPreference; $ErrorActionPreference = 'Continue'; & schtasks.exe /delete /tn 'Eop976R3Caller' /f *> $null; $ErrorActionPreference = $oldEap2
$summary['memberResultsFound'] = $resultsFound
$summary['callerStdout'] = Read-Text $callerStdout
$summary['callerStderr'] = Read-Text $callerStderr
$summary['memberResults'] = Read-JsonSafe $memberResultsPath
Log ('caller results found=' + $resultsFound + ' stderr=' + $summary['callerStderr'])

# Immediate post-attack state, before any reboot.
$hpNow = Read-Text (Join-Path $proof 'hook-proof.txt')
$summary['postAttackPreReboot'] = [ordered]@{
    hookSystemLines = ([regex]::Matches($hpNow, 'EOP976R3_HOOK[^\r\n]*identity=NT AUTHORITY\\SYSTEM')).Count
    hookAdminSystemLines = ([regex]::Matches($hpNow, 'EOP976R3_HOOK_ADMIN[^\r\n]*identity=NT AUTHORITY\\SYSTEM')).Count
    hookAdminSuccessLines = ([regex]::Matches($hpNow, 'EOP976R3_HOOK_ADMIN[^\r\n]*memberAddRc=0')).Count
    memberInAdministrators = Get-MemberIsAdmin
    admin2Exists = [bool](Get-LocalUser -Name 'Eop976Persist' -ErrorAction SilentlyContinue)
    admin2InAdministrators = [bool](@(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*\Eop976Persist' }).Count -gt 0)
    persistServiceState = Get-ServiceState 'Eop976R3Persist'
    persistServiceConfig = ((& sc.exe qc Eop976R3Persist 2>&1) -join "`n")
    persistServicePid = Get-ServicePid 'Eop976R3Persist'
    bootTaskQuery = ((& schtasks.exe /query /tn 'Eop976R3BootTask' /fo LIST /v 2>&1) -join "`n")
    bootTaskXml = ((& schtasks.exe /query /tn 'Eop976R3BootTask' /xml 2>&1) -join "`n")
    hookVar = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
    consumerAttackExecuted = (Test-Path -LiteralPath (Join-Path $outDir 'consumer-attack.txt'))
    consumerAttackProof = Read-Text (Join-Path $outDir 'consumer-attack.txt')
}
# Let the existing timer binding have a fair chance to run the rewritten template.
if (-not $summary['postAttackPreReboot']['consumerAttackExecuted']) {
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-Path -LiteralPath (Join-Path $outDir 'consumer-attack.txt')) { break }
        Start-Sleep -Milliseconds 500
    }
    $summary['postAttackPreReboot']['consumerAttackExecuted'] = (Test-Path -LiteralPath (Join-Path $outDir 'consumer-attack.txt'))
    $summary['postAttackPreReboot']['consumerAttackProof'] = Read-Text (Join-Path $outDir 'consumer-attack.txt')
}
Log ('post attack: memberInAdmins=' + $summary['postAttackPreReboot']['memberInAdministrators'] + ' persist=' + $summary['postAttackPreReboot']['persistServiceState'] + ' admin2=' + $summary['postAttackPreReboot']['admin2Exists'] + ' consumerExec=' + $summary['postAttackPreReboot']['consumerAttackExecuted'])

# Post-attack elevated logon token for the same member.
$postTokenOut = Join-Path $proof 'post-token.json'
& $tokenCheckExe --user $member --password $memberPw --canary $adminCanaryPath --out $postTokenOut *> $null
$summary['postTokenCheck'] = Read-JsonSafe $postTokenOut
Log ('post token check=' + (($summary['postTokenCheck'] | ConvertTo-Json -Compress)))

# Remove the vulnerable brokers entirely and prove the admin grant does not depend
# on them.  The persistence service/task and the environment value remain for the
# first real reboot.
$summary['brokerRemoval'] = [ordered]@{}
foreach ($d in $defs) {
    & sc.exe stop $d.name *> $null
    [void](Wait-Stopped $d.name 30)
    $del = & sc.exe delete $d.name 2>&1
    $summary['brokerRemoval'][$d.tag] = [ordered]@{ state = (Get-ServiceState $d.name); output = ($del -join ' ') }
}
Start-Sleep -Seconds 2
$memberStillAdmin = Get-MemberIsAdmin
$removalTokenOut = Join-Path $proof 'post-removal-token.json'
& $tokenCheckExe --user $member --password $memberPw --canary $adminCanaryPath --out $removalTokenOut *> $null
$summary['postBrokerRemoval'] = [ordered]@{
    memberInAdministrators = $memberStillAdmin
    tokenCheck = Read-JsonSafe $removalTokenOut
    persistServiceState = Get-ServiceState 'Eop976R3Persist'
    bootTaskExists = [bool](((& schtasks.exe /query /tn 'Eop976R3BootTask' 2>&1) -join "`n") -match 'Eop976R3BootTask')
}
Log ('post broker removal: memberInAdmins=' + $memberStillAdmin + ' token=' + (($summary['postBrokerRemoval']['tokenCheck'] | ConvertTo-Json -Compress)))

# Capture preboot evidence.
Copy-IfExists (Join-Path $proof 'hook-proof.txt') 'hook-proof-preboot.txt'
Copy-IfExists (Join-Path $proof 'persist-proof.txt') 'persist-proof-preboot.txt'
Copy-IfExists (Join-Path $proof 'task-proof.txt') 'task-proof-preboot.txt'
Copy-IfExists (Join-Path $proof 'svc-proof.txt') 'svc-proof-preboot.txt'
Copy-IfExists $memberResultsPath 'member-results-preboot.json'
Copy-IfExists $preTokenOut 'pre-token.json'
Copy-IfExists $postTokenOut 'post-token.json'
Copy-IfExists $removalTokenOut 'post-removal-token.json'
Copy-IfExists (Join-Path $outDir 'consumer-benign.txt') 'consumer-benign.txt'
Copy-IfExists (Join-Path $outDir 'consumer-attack.txt') 'consumer-attack-preboot.txt'
foreach ($d in $defs) { Copy-IfExists (Join-Path $lab ('fixed-' + $d.tag + '.log')) ('fixed-' + $d.tag + '-preboot.log') }
try { (& sc.exe qc Eop976R3Persist 2>&1) -join "`n" | Set-Content -LiteralPath (Join-Path $Evidence 'persist-svc-qc-preboot.txt') -Encoding UTF8 } catch { }
try { (& schtasks.exe /query /tn 'Eop976R3BootTask' /xml 2>&1) -join "`n" | Set-Content -LiteralPath (Join-Path $Evidence 'boot-task-xml-preboot.txt') -Encoding UTF8 } catch { }
$summary['finishedAt'] = (Get-Date -Format o)
$summary | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath (Join-Path $Evidence 'preboot.json') -Encoding UTF8
Log 'preboot complete; evidence written'
exit 0
