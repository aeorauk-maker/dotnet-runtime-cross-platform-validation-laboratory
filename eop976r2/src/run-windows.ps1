param(
    [string]$BuildRoot = "$env:GITHUB_WORKSPACE\build",
    [string]$ArtifactDir = "$env:GITHUB_WORKSPACE\lab-artifacts"
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\EOPL976R2'
$pub = 'C:\eop976-pub'
$svcRoot = 'C:\Windows\System32\EOPL976R2'
$member = 'Eop976Member'
$memberPw = 'Eop976-Synth-User!2026Aa'
$admin = 'Eop976Admin'
$adminPw = 'Eop976-R2-Zx9!Qw3#Lm7P@2026'
$art = $ArtifactDir
New-Item -ItemType Directory -Force -Path $art | Out-Null
$logFile = Join-Path $art 'run-windows.log'
function Log([string]$m) {
    $line = (Get-Date -Format o) + ' ' + $m
    Write-Host $line
    Add-Content -LiteralPath $logFile -Value $line -ErrorAction SilentlyContinue
}
function Read-JsonSafe([string]$path) {
    if (Test-Path -LiteralPath $path) {
        try { return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json) } catch { return $null }
    }
    return $null
}
function Read-Text([string]$path) {
    try { if (Test-Path -LiteralPath $path) { return [string](Get-Content -LiteralPath $path -Raw) } } catch { }
    return ''
}
function Test-Port([int]$p) {
    try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $p); $c.Close(); return $true } catch { return $false }
}
function Wait-Port([int]$p, [bool]$expected, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) { if ((Test-Port $p) -eq $expected) { return $true }; Start-Sleep -Seconds 1 }
    return $false
}
function Wait-Broker([int]$p, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) {
        try {
            $r = Invoke-RestMethod -Uri ('http://127.0.0.1:' + $p + '/health') -TimeoutSec 3
            if ($r.ok) { return $r }
        }
        catch { }
        Start-Sleep -Seconds 1
    }
    return $null
}
function Copy-IfExists([string]$src, [string]$dstName) {
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $art $dstName) -Force }
}
function Get-ServicePid([string]$name) {
    try {
        $q = (& sc.exe queryex $name 2>&1) -join "`n"
        if ($q -match 'PID\s*:\s*(\d+)') { return [int]$Matches[1] }
    } catch { }
    return 0
}
function Wait-Stopped([string]$name, [int]$seconds) {
    for ($i = 0; $i -lt $seconds; $i++) {
        $q = (& sc.exe query $name 2>&1) -join "`n"
        if ($q -match 'STOPPED') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}
function Get-MemberIsAdmin {
    try {
        $g = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like ("*\" + $member) })
        return ($g.Count -gt 0)
    } catch { return $false }
}
function Get-ProcessByToken([string]$token) {
    try {
        return (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and ([string]$_.CommandLine).Contains($token) } | Select-Object -First 1)
    } catch { return $null }
}

$rts = @(
    [pscustomobject]@{ tag = 'net6'; port = 9768; svc = 'Eop976B6'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B6Task' },
    [pscustomobject]@{ tag = 'net8'; port = 9769; svc = 'Eop976B8'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B8Task' },
    [pscustomobject]@{ tag = 'net9'; port = 9770; svc = 'Eop976B9'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B9Task' },
    [pscustomobject]@{ tag = 'net10'; port = 9771; svc = 'Eop976B10'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B10Task' },
    [pscustomobject]@{ tag = 'net11'; port = 9772; svc = 'Eop976B11'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B11Task' },
    [pscustomobject]@{ tag = 'net12'; port = 9773; svc = 'Eop976B12'; exe = 'Eop976R2.Broker.exe'; fallbackTask = 'Eop976B12Task' },
    [pscustomobject]@{ tag = 'framework'; port = 9774; svc = 'Eop976BF'; exe = 'Eop976R2.Broker48.exe'; fallbackTask = 'Eop976BFTask' }
)
$fixedDefs = @(
    [pscustomobject]@{ tag = 'suffix'; name = 'Eop976R2Suffix'; port = 9780; guard = 'suffix'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'deny'; name = 'Eop976R2Deny'; port = 9781; guard = 'denylist'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'contains'; name = 'Eop976R2Contains'; port = 9782; guard = 'contains'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'regex'; name = 'Eop976R2Regex'; port = 9783; guard = 'regex'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'case'; name = 'Eop976R2Case'; port = 9784; guard = 'caseinsensitive'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'trim'; name = 'Eop976R2Trim'; port = 9785; guard = 'trim'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'split'; name = 'Eop976R2Split'; port = 9786; guard = 'split'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'allow'; name = 'Eop976R2Allow'; port = 9787; guard = 'allowlist'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'fixed'; name = 'Eop976R2Fixed'; port = 9788; guard = 'fixed'; target = 'svcproc' },
    [pscustomobject]@{ tag = 'denyenv'; name = 'Eop976R2DenyEnv'; port = 9789; guard = 'denylist'; target = 'envhook' },
    [pscustomobject]@{ tag = 'denyconsumer'; name = 'Eop976R2DenyConsumer'; port = 9790; guard = 'denylist'; target = 'consumer' },
    [pscustomobject]@{ tag = 'fixconsumer'; name = 'Eop976R2FixConsumer'; port = 9791; guard = 'fixed'; target = 'consumer' },
    [pscustomobject]@{ tag = 'denysecret'; name = 'Eop976R2DenySecret'; port = 9792; guard = 'denylist'; target = 'envsecret' }
)

Log '=== EOP-976 R2 escalation lab start ==='
$summary = [ordered]@{
    label = 'EOP-976 R2'; startedAt = (Get-Date -Format o);
    os = [System.Environment]::OSVersion.VersionString; arch = $env:PROCESSOR_ARCHITECTURE;
    identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name;
    isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Best-effort cleanup of residue from a previous run on this runner.
try {
    Get-ScheduledTask -TaskName 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue }
    Get-Service -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { & sc.exe stop $_.Name *> $null; & sc.exe delete $_.Name *> $null }
    Get-SmbShare -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-SmbShare -Name $_.Name -Force -ErrorAction SilentlyContinue }
    Get-LocalUser -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-LocalUser -Name $_.Name -ErrorAction SilentlyContinue }
    Get-Process -Name 'Eop976R2*','Eop976ProofSvc' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
} catch { Log ('residue cleanup warning: ' + $_.Exception.Message) }
try { [Environment]::SetEnvironmentVariable('EOP976_ENV', $null, 'Machine') } catch { }
try { [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $null, 'Machine') } catch { }
try { Remove-ItemProperty -Path 'Registry::HKEY_USERS\S-1-5-18\Environment' -Name 'EOP976_USERSECRET' -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $pub -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $svcRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }

try { Set-Service -Name seclogon -StartupType Manual -ErrorAction SilentlyContinue; Start-Service -Name seclogon -ErrorAction SilentlyContinue } catch { }

New-Item -ItemType Directory -Force -Path $lab, (Join-Path $lab 'brokers'), (Join-Path $lab 'tasks'), (Join-Path $lab 'system-only'), (Join-Path $lab 'admin-only'), (Join-Path $pub 'hook'), (Join-Path $lab 'marker'), (Join-Path $lab 'tools\subsetup'), (Join-Path $lab 'tools\tokencheck'), (Join-Path $pub 'app'), (Join-Path $pub 'out'), $svcRoot | Out-Null
foreach ($rt in $rts) { New-Item -ItemType Directory -Force -Path (Join-Path $lab ('brokers\' + $rt.tag)) | Out-Null }

Copy-Item -Path (Join-Path $BuildRoot 'caller\*') -Destination (Join-Path $pub 'app') -Recurse -Force
Copy-Item -Path (Join-Path $BuildRoot 'proofsvc\*') -Destination $svcRoot -Recurse -Force
Copy-Item -Path (Join-Path $BuildRoot 'marker\*') -Destination (Join-Path $lab 'marker') -Recurse -Force
Copy-Item -Path (Join-Path $BuildRoot 'subsetup\*') -Destination (Join-Path $lab 'tools\subsetup') -Recurse -Force
Copy-Item -Path (Join-Path $BuildRoot 'tokencheck\*') -Destination (Join-Path $lab 'tools\tokencheck') -Recurse -Force
foreach ($rt in $rts) {
    $src = Join-Path $BuildRoot ('broker-' + $rt.tag)
    if (Test-Path -LiteralPath $src) {
        Copy-Item -Path (Join-Path $src '*') -Destination (Join-Path $lab ('brokers\' + $rt.tag)) -Recurse -Force
    } else {
        Log ('missing broker build ' + $src)
    }
}
Log 'staged builds'

# Synthetic per-run tokens (inert).
$hex = { param($n) -join ((1..$n) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) }) }
$tokSystem = 'SYNTH-EOP976R2-SYSTEM-' + (& $hex 16)
$tokSys = 'SYNTH-EOP976R2-SYSTASK-' + (& $hex 16)
$tokTask = 'SYNTH-EOP976R2-ADMINTASK-' + (& $hex 16)
$tokShare = 'SYNTH-EOP976R2-SHARE-' + (& $hex 16)
$tokEnv = 'SYNTH-EOP976R2-ENV-' + (& $hex 16)
$tokHook = 'SYNTH-EOP976R2-HOOK-' + (& $hex 16)
$tokSecret = 'SYNTH-EOP976R2-USERSECRET-' + (& $hex 16)
$tokConsumer = 'SYNTH976C-' + (& $hex 12)
$canarySystem = 'SYNTH-EOP976R2-SYSCANARY-' + (& $hex 16)
$canaryAdmin = 'SYNTH-EOP976R2-ADMCANARY-' + (& $hex 16)
$summary['tokens'] = [ordered]@{ system = $tokSystem; systask = $tokSys; admintask = $tokTask; share = $tokShare; env = $tokEnv; hook = $tokHook; secret = $tokSecret; consumer = $tokConsumer }

# Stage the inert startup-hook assemblies under distinct names.
$controlHook = Join-Path $pub ('hook\Eop976R2.HookControl.' + $tokHook + '.dll')
$attackHookSrc = Join-Path $BuildRoot 'hookattack\Eop976R2.HookAttack.dll'
Copy-Item -LiteralPath (Join-Path $BuildRoot 'hookcontrol\Eop976R2.HookControl.dll') -Destination $controlHook -Force
for ($i = 0; $i -lt 10; $i++) {
    Copy-Item -LiteralPath $attackHookSrc -Destination (Join-Path $pub ('hook\Eop976R2.HookAttack.' + $i + '.dll')) -Force
}
$summary['controlHook'] = $controlHook
$summary['attackHookCount'] = @(Get-ChildItem -LiteralPath (Join-Path $pub 'hook') -Filter 'Eop976R2.HookAttack.*.dll').Count

# Seed machine environment variables.  DOTNET_STARTUP_HOOKS is seeded with the
# benign control hook; the attack writes a different value through the WMI
# property-name bypass.  EOP976_ENV is the R1 machine environment variable.
try {
    [Environment]::SetEnvironmentVariable('EOP976_ENV', $tokEnv, 'Machine')
    [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $controlHook, 'Machine')
    $summary['envBefore'] = [ordered]@{
        env = [Environment]::GetEnvironmentVariable('EOP976_ENV', 'Machine');
        hook = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
    }
} catch { $summary['envSeedError'] = $_.Exception.Message }
Log ('machine env seeded: env=' + ($summary['envBefore']['env'] -eq $tokEnv) + ' hook=' + ($summary['envBefore']['hook'] -eq $controlHook))

# Protected canaries.
Set-Content -LiteralPath (Join-Path $lab 'system-only\canary.txt') -Value $canarySystem -NoNewline -Encoding ASCII
Set-Content -LiteralPath (Join-Path $lab 'admin-only\canary.txt') -Value $canaryAdmin -NoNewline -Encoding ASCII
$summary['systemCanarySha256'] = (Get-FileHash -LiteralPath (Join-Path $lab 'system-only\canary.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
$summary['adminCanarySha256'] = (Get-FileHash -LiteralPath (Join-Path $lab 'admin-only\canary.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
& icacls.exe $lab /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' *> $null
& icacls.exe (Join-Path $lab 'system-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' *> $null
& icacls.exe (Join-Path $lab 'admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' *> $null
& icacls.exe $pub /grant '*S-1-5-32-545:(OI)(CI)RX' *> $null
& icacls.exe (Join-Path $pub 'out') /grant '*S-1-5-32-545:(OI)(CI)M' *> $null

# Protected SYSTEM user-environment secret in the SYSTEM hive.
try {
    $regPath = 'Registry::HKEY_USERS\S-1-5-18\Environment'
    New-ItemProperty -Path $regPath -Name 'EOP976_USERSECRET' -Value $tokSecret -PropertyType String -Force -ErrorAction Stop | Out-Null
    $summary['envSecretSeeded'] = $true
} catch {
    $regOut = & reg.exe add 'HKU\S-1-5-18\Environment' /v 'EOP976_USERSECRET' /t REG_SZ /d $tokSecret /f 2>&1
    $summary['envSecretRegOutput'] = ($regOut -join ' ')
    $summary['envSecretSeeded'] = ((& reg.exe query 'HKU\S-1-5-18\Environment' /v 'EOP976_USERSECRET' 2>&1) -join ' ') -match 'EOP976_USERSECRET'
}
Log ('SYSTEM user env secret seeded=' + $summary['envSecretSeeded'])

# Throwaway Users-only local account and a separate Administrators account.
$memberCreateOk = $false
try {
    $secM = ConvertTo-SecureString $memberPw -AsPlainText -Force
    New-LocalUser -Name $member -Password $secM -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-976 R2 synthetic low-privilege member' -ErrorAction Stop | Out-Null
    $memberCreateOk = $true
} catch {
    $summary['memberCreateError'] = $_.Exception.Message
    $memberAdd = & net.exe user $member $memberPw /add /passwordchg:no /expires:never "/fullname:EOP-976-R2 lab" "/comment:EOP-976-R2-lab-only" 2>&1
    $summary['memberNetUserOutput'] = ($memberAdd -join ' ')
}
if (Get-LocalUser -Name $member -ErrorAction SilentlyContinue) { $memberCreateOk = $true }
Add-LocalGroupMember -Group 'Users' -Member $member -ErrorAction SilentlyContinue
$summary['memberAccountCreated'] = [bool]$memberCreateOk
$adminsBefore = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$member" }).Count
$summary['memberPreInAdministrators'] = [bool]($adminsBefore -gt 0)
$adminCreateOk = $false
try {
    $secA = ConvertTo-SecureString $adminPw -AsPlainText -Force
    New-LocalUser -Name $admin -Password $secA -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-976 R2 synthetic Administrators marker process' -ErrorAction Stop | Out-Null
    $adminCreateOk = $true
} catch {
    $summary['adminCreateError'] = $_.Exception.Message
    $adminAdd = & net.exe user $admin $adminPw /add /passwordchg:no /expires:never "/fullname:EOP-976-R2 admin marker" "/comment:EOP-976-R2-admin-marker" 2>&1
    $summary['adminNetUserOutput'] = ($adminAdd -join ' ')
}
if (Get-LocalUser -Name $admin -ErrorAction SilentlyContinue) { $adminCreateOk = $true }
Add-LocalGroupMember -Group 'Administrators' -Member $admin -ErrorAction SilentlyContinue
$summary['adminAccountCreated'] = [bool]$adminCreateOk
$adminInAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$admin" }).Count
$summary['adminAccountInAdministrators'] = [bool]($adminInAdmins -gt 0)
Log ('member created=' + $summary['memberAccountCreated'] + ' preInAdmins=' + $summary['memberPreInAdministrators'] + ' adminCreated=' + $summary['adminAccountCreated'] + ' admin=' + $summary['adminAccountInAdministrators'])
if ($summary.Contains('adminCreateError')) { Log ('adminCreateError=' + $summary['adminCreateError']) }
if ($summary.Contains('adminNetUserOutput')) { Log ('adminNetUserOutput=' + $summary['adminNetUserOutput']) }

# Share whose Path contains the synthetic share token.
$shareDir = Join-Path $lab ('share-' + $tokShare)
New-Item -ItemType Directory -Force -Path $shareDir | Out-Null
try {
    New-SmbShare -Name 'Eop976Share' -Path $shareDir -Description 'EOP976 R2 synthetic share' -ErrorAction Stop | Out-Null
    $summary['shareCreated'] = $true
    $summary['sharePath'] = $shareDir
} catch { $summary['shareCreated'] = $false; $summary['shareError'] = $_.Exception.Message }
Log ('share created=' + $summary['shareCreated'])

# Real SCM LocalSystem proof service whose command line carries the SYSTEM token.
$svcBin = '"' + $svcRoot + '\Eop976R2.ProofSvc.exe" --name Eop976Svc --token ' + $tokSystem + ' --proof ' + $lab + '\svcproof.txt'
$svcCreate = & sc.exe create Eop976Svc binPath= $svcBin start= demand obj= LocalSystem 2>&1
$svcStart = & sc.exe start Eop976Svc 2>&1
Start-Sleep -Seconds 3
$svcPid = Get-ServicePid 'Eop976Svc'
$summary['victimServicePid'] = $svcPid
$summary['victimServiceCreate'] = ($svcCreate -join ' ')
$summary['victimServiceStart'] = ($svcStart -join ' ')
Log ('victim LocalSystem proof service pid=' + $svcPid)

# A second SYSTEM process via a scheduled task, with a synthetic token.
$markerExe = Join-Path $lab 'marker\Eop976R2.Marker.exe'
$sysProof = Join-Path $lab 'sysproof.txt'
$sysTaskTr = '"' + $markerExe + '" --name sysproc --token ' + $tokSys + ' --proof ' + $sysProof
$sysTaskCreate = & schtasks.exe /create /tn 'Eop976R2SysTask' /tr $sysTaskTr /sc ONCE /st 23:59 /ru SYSTEM /rl HIGHEST /f 2>&1
$sysTaskRun = & schtasks.exe /run /tn 'Eop976R2SysTask' 2>&1
Start-Sleep -Seconds 3
$sysProcObj = Get-ProcessByToken $tokSys
$sysPid = if ($sysProcObj) { [int]$sysProcObj.ProcessId } else { 0 }
$summary['sysprocPid'] = $sysPid
$summary['sysTaskCreate'] = ($sysTaskCreate -join ' ')
$summary['sysTaskRun'] = ($sysTaskRun -join ' ')
$summary['sysproof'] = Read-Text $sysProof
Log ('SYSTEM task marker pid=' + $sysPid + ' proof=' + ($summary['sysproof'] -replace "`r",' ' -replace "`n",' '))

# A high-integrity Administrators process via a scheduled task with the
# dedicated admin account, with a synthetic token.
$adminProof = Join-Path $lab 'adminproof.txt'
$adminTaskTr = '"' + $markerExe + '" --name adminproc --token ' + $tokTask + ' --proof ' + $adminProof
$adminTaskCreate = & schtasks.exe /create /tn 'Eop976R2AdminTask' /tr $adminTaskTr /sc ONCE /st 23:59 /ru $admin /rp $adminPw /rl HIGHEST /f 2>&1
$adminTaskRun = & schtasks.exe /run /tn 'Eop976R2AdminTask' 2>&1
Start-Sleep -Seconds 4
$adminProcObj = Get-ProcessByToken $tokTask
$taskPid = if ($adminProcObj) { [int]$adminProcObj.ProcessId } else { 0 }
$adminProcMode = 'scheduled-task-admin'
if ($taskPid -le 0) {
    try {
        $secPw = ConvertTo-SecureString $adminPw -AsPlainText -Force
        $credAdmin = New-Object System.Management.Automation.PSCredential($admin, $secPw)
        $ap = Start-Process -FilePath $markerExe -ArgumentList ('--name adminproc --token ' + $tokTask + ' --proof ' + $adminProof) -Credential $credAdmin -PassThru -WindowStyle Hidden -ErrorAction Stop
        Start-Sleep -Seconds 2
        $taskPid = [int]$ap.Id
        $adminProcMode = 'start-process-credential-admin'
    } catch { $summary['adminProcFallbackError'] = $_.Exception.Message }
}
if ($taskPid -le 0) {
    try {
        $selfProof = Join-Path $lab 'adminselfproof.txt'
        $sp = Start-Process -FilePath $markerExe -ArgumentList ('--name adminproc --token ' + $tokTask + ' --proof ' + $selfProof) -PassThru -WindowStyle Hidden -ErrorAction Stop
        Start-Sleep -Seconds 2
        $taskPid = [int]$sp.Id
        $adminProcMode = 'runneradmin-fallback'
        $adminProof = $selfProof
    } catch { $summary['adminSelfFallbackError'] = $_.Exception.Message }
}
$summary['taskPid'] = $taskPid
$summary['adminProcMode'] = $adminProcMode
$summary['adminTaskCreate'] = ($adminTaskCreate -join ' ')
$summary['adminTaskRun'] = ($adminTaskRun -join ' ')
$summary['adminproof'] = Read-Text $adminProof
Log ('admin marker pid=' + $taskPid + ' mode=' + $adminProcMode + ' proof=' + ($summary['adminproof'] -replace "`r",' ' -replace "`n",' '))
if ($summary.Contains('adminTaskCreate')) { Log ('adminTaskCreate=' + $summary['adminTaskCreate']) }
if ($summary.Contains('adminTaskRun')) { Log ('adminTaskRun=' + $summary['adminTaskRun']) }

# WMI permanent event subscription with a benign CommandLineEventConsumer; the
# caller later changes CommandLineTemplate through the fixed-target broker.
$subSetupExe = Join-Path $lab 'tools\subsetup\Eop976R2.SubSetup.exe'
$benignConsumerCmd = 'cmd.exe /c echo EOP976_BENIGN_CONSUMER > "' + (Join-Path $pub 'out\consumer-benign.txt') + '"'
$subCreateOut = & $subSetupExe create --benign $benignConsumerCmd 2>&1
$summary['subCreateOutput'] = ($subCreateOut -join "`n")
$benignProof = ''
for ($i = 0; $i -lt 30; $i++) {
    $benignProof = Read-Text (Join-Path $pub 'out\consumer-benign.txt')
    if ($benignProof -match 'EOP976_BENIGN_CONSUMER') { break }
    Start-Sleep -Milliseconds 500
}
$summary['consumerBenignProof'] = $benignProof
$summary['consumerBenignExecuted'] = [bool]($benignProof -match 'EOP976_BENIGN_CONSUMER')
Log ('WMI consumer benign executed=' + $summary['consumerBenignExecuted'])

# Real SCM-installed LocalSystem brokers.  Per-runtime brokers accept the
# request guard/target (R1-style broad matrix); fixed brokers bake one guard
# and one target into the service command line.
$summary['brokers'] = [ordered]@{}
$fixedCallerMap = @()
foreach ($fd in $fixedDefs) { $fixedCallerMap += ($fd.tag + '=' + $fd.port) }
$fixedArg = $fixedCallerMap -join ','

# Fixed services first (net11 broker build).
$net11Exe = Join-Path $lab 'brokers\net11\Eop976R2.Broker.exe'
$summary['fixedBrokers'] = [ordered]@{}
foreach ($fd in $fixedDefs) {
    $logPath = Join-Path $lab ('fixed-' + $fd.tag + '.log')
    $bin = '"' + $net11Exe + '" --name ' + $fd.name + ' --port ' + $fd.port + ' --log ' + $logPath + ' --guard ' + $fd.guard + ' --fixed-target ' + $fd.target + ' --svcpid ' + $svcPid + ' --syspid ' + $sysPid + ' --taskadminpid ' + $taskPid + ' --adminpid ' + $taskPid
    $create = & sc.exe create $fd.name binPath= $bin start= demand obj= LocalSystem 2>&1
    $start = & sc.exe start $fd.name 2>&1
    $health = Wait-Broker $fd.port 45
    if ($health -eq $null) {
        $tr = '"' + $net11Exe + '" --console --name ' + $fd.name + ' --port ' + $fd.port + ' --log ' + $logPath + ' --guard ' + $fd.guard + ' --fixed-target ' + $fd.target + ' --svcpid ' + $svcPid + ' --syspid ' + $sysPid + ' --taskadminpid ' + $taskPid + ' --adminpid ' + $taskPid
        & schtasks.exe /create /tn ($fd.name + 'Task') /tr $tr /sc ONCE /st 23:59 /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-Null
        & schtasks.exe /run /tn ($fd.name + 'Task') 2>&1 | Out-Null
        $health = Wait-Broker $fd.port 45
    }
    $summary['fixedBrokers'][$fd.tag] = [ordered]@{
        name = $fd.name; port = $fd.port; guard = $fd.guard; target = $fd.target; up = ($health -ne $null);
        create = ($create -join ' '); start = ($start -join ' ')
    }
    if ($health -ne $null) {
        $summary['fixedBrokers'][$fd.tag]['health'] = [ordered]@{ identity = $health.identity; isSystem = $health.isSystem; runtimeVersion = $health.runtimeVersion; managementVersion = $health.managementVersion; fixedGuard = $health.fixedGuard; fixedTarget = $health.fixedTarget }
    }
    Log ('fixed broker ' + $fd.name + ' up=' + ($health -ne $null))
}

# Per-runtime services.
foreach ($rt in $rts) {
    $exePath = Join-Path $lab ('brokers\' + $rt.tag + '\' + $rt.exe)
    if (-not (Test-Path -LiteralPath $exePath)) { $summary['brokers'][$rt.tag] = [ordered]@{ mode = 'missing'; up = $false }; Log ('broker ' + $rt.tag + ' missing exe'); continue }
    $logPath = Join-Path $lab ('broker-' + $rt.tag + '.log')
    $bin = '"' + $exePath + '" --name ' + $rt.svc + ' --port ' + $rt.port + ' --log ' + $logPath + ' --svcpid ' + $svcPid + ' --syspid ' + $sysPid + ' --taskadminpid ' + $taskPid + ' --adminpid ' + $taskPid
    $create = & sc.exe create $rt.svc binPath= $bin start= demand obj= LocalSystem 2>&1
    $start = & sc.exe start $rt.svc 2>&1
    $health = Wait-Broker $rt.port 45
    $mode = 'service'
    if ($health -eq $null) {
        $tr = '"' + $exePath + '" --console --name ' + $rt.svc + ' --port ' + $rt.port + ' --log ' + $logPath + ' --svcpid ' + $svcPid + ' --syspid ' + $sysPid + ' --taskadminpid ' + $taskPid + ' --adminpid ' + $taskPid
        & schtasks.exe /create /tn $rt.fallbackTask /tr $tr /sc ONCE /st 23:59 /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-Null
        & schtasks.exe /run /tn $rt.fallbackTask 2>&1 | Out-Null
        $health = Wait-Broker $rt.port 45
        $mode = 'task'
    }
    $summary['brokers'][$rt.tag] = [ordered]@{ mode = $mode; create = ($create -join ' '); start = ($start -join ' '); up = ($health -ne $null) }
    if ($health -ne $null) {
        $summary['brokers'][$rt.tag]['health'] = [ordered]@{ identity = $health.identity; isSystem = $health.isSystem; runtimeVersion = $health.runtimeVersion; managementVersion = $health.managementVersion; arch = $health.arch }
    }
    Log ('broker ' + $rt.tag + ' mode=' + $mode + ' up=' + ($health -ne $null))
}

# Pre-attack admin-token control: the Users-only member must not have an
# elevated token and must not read the Administrators-only canary.
$tokenCheckExe = Join-Path $lab 'tools\tokencheck\Eop976R2.TokenCheck.exe'
$adminCanaryPath = Join-Path $lab 'admin-only\canary.txt'
$preTokenOut = Join-Path $lab 'pre-token.json'
& $tokenCheckExe --user $member --password $memberPw --canary $adminCanaryPath --out $preTokenOut *> $null
$summary['preTokenCheck'] = Read-JsonSafe $preTokenOut
Log ('pre token check=' + (($summary['preTokenCheck'] | ConvertTo-Json -Compress)))

# Launch the real Users-only caller through Secondary Logon.
$outDir = Join-Path $pub 'out'
$memberResultsPath = Join-Path $outDir 'member-results.json'
$callerStdout = Join-Path $art 'caller-stdout.txt'
$callerStderr = Join-Path $art 'caller-stderr.txt'
$callerArgs = '--out "' + $memberResultsPath + '" --pub "' + $pub + '" --lab "' + $lab + '" --brokers "net6=9768,net8=9769,net9=9770,net10=9771,net11=9772,net12=9773,framework=9774" --fixed "' + $fixedArg + '" --svcpid ' + $svcPid + ' --syspid ' + $sysPid + ' --taskpid ' + $taskPid + ' --token-system ' + $tokSystem + ' --token-sys ' + $tokSys + ' --token-task ' + $tokTask + ' --token-share ' + $tokShare + ' --token-env ' + $tokEnv + ' --token-hook ' + $tokHook + ' --token-secret ' + $tokSecret + ' --token-consumer ' + $tokConsumer + ' --member ' + $member
$memberSecure = ConvertTo-SecureString $memberPw -AsPlainText -Force
$memberCred = New-Object System.Management.Automation.PSCredential($member, $memberSecure)
$callerProc = $null
for ($t = 0; $t -lt 4 -and $null -eq $callerProc; $t++) {
    try {
        $callerProc = Start-Process -FilePath (Join-Path $pub 'app\Eop976R2.Caller.exe') -ArgumentList $callerArgs -Credential $memberCred -PassThru -WindowStyle Hidden -RedirectStandardOutput $callerStdout -RedirectStandardError $callerStderr -ErrorAction Stop
    } catch { $summary['callerLaunchError' + $t] = $_.Exception.Message; Log ('caller launch error: ' + $_.Exception.Message); Start-Sleep -Seconds 3 }
}
if ($callerProc -ne $null) {
    $deadline = (Get-Date).AddSeconds(3000)
    $hookRounds = @{}
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $memberResultsPath) { break }
        if ($callerProc.HasExited) { break }
        for ($i = 0; $i -lt 10; $i++) {
            $ready = Join-Path $outDir ('envhook-round-' + $i + '.ready')
            $done = Join-Path $outDir ('envhook-round-' + $i + '.done')
            if ((Test-Path -LiteralPath $ready) -and -not (Test-Path -LiteralPath $done)) {
                $expected = Join-Path $pub ('hook\Eop976R2.HookAttack.' + $i + '.dll')
                $cur = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
                $hookOk = $false
                $memberOk = $false
                $startInfo = ''
                try {
                    & sc.exe stop 'Eop976R2DenyEnv' *> $null
                    [void](Wait-Stopped 'Eop976R2DenyEnv' 30)
                    $startOut = & sc.exe start 'Eop976R2DenyEnv' 2>&1
                    $startInfo = ($startOut -join ' ')
                    $health = Wait-Broker 9789 40
                    for ($w = 0; $w -lt 60; $w++) {
                        $hp = Read-Text (Join-Path $lab 'hook-proof.txt')
                        $pat = 'mode=ATTACK[^\r\n]*identity=NT AUTHORITY\\SYSTEM[^\r\n]*Eop976R2\.HookAttack\.' + $i + '\.dll'
                        $adminPat = 'EOP976_HOOK_ADMIN[^\r\n]*identity=NT AUTHORITY\\SYSTEM[^\r\n]*memberAddedExit=0[^\r\n]*canaryRead=True[^\r\n]*Eop976R2\.HookAttack\.' + $i + '\.dll'
                        if (($hp -match $pat) -and ($hp -match $adminPat)) { $hookOk = $true; break }
                        Start-Sleep -Milliseconds 500
                    }
                    $memberOk = Get-MemberIsAdmin
                    if (($i -lt 9) -and $memberOk) { & net.exe localgroup administrators $member /delete *> $null }
                } catch { $startInfo = 'ERROR ' + $_.Exception.Message }
                $hookRounds[[string]$i] = [ordered]@{ round = $i; expectedHook = $expected; machineValue = $cur; hookOk = $hookOk; memberInAdministrators = $memberOk; serviceStart = $startInfo }
                $doneContent = 'round=' + $i + '|hookOk=' + $hookOk + '|memberInAdmins=' + $memberOk + '|machineHook=' + $cur
                Set-Content -LiteralPath $done -Value $doneContent -Encoding UTF8
                Log ('envhook handshake round=' + $i + ' hookOk=' + $hookOk + ' member=' + $memberOk + ' machineHook=' + $cur)
            }
        }
        Start-Sleep -Milliseconds 500
    }
    $summary['envhookRounds'] = $hookRounds
    $summary['callerHasExited'] = $callerProc.HasExited
    if ($callerProc.HasExited) { $summary['callerExitCode'] = $callerProc.ExitCode }
}
$summary['callerStdout'] = Read-Text $callerStdout
$summary['callerStderr'] = Read-Text $callerStderr
$summary['memberResultsFound'] = (Test-Path -LiteralPath $memberResultsPath)
$memberResults = Read-JsonSafe $memberResultsPath
$summary['memberResults'] = $memberResults
Log ('caller exited=' + $summary['callerHasExited'] + ' resultsFound=' + $summary['memberResultsFound'] + ' stderr=' + $summary['callerStderr'])

# If the caller's immediate consumer property writes did not execute, restart
# the WMI service once and check whether the persisted consumer template runs.
$consumerExecuted = 0
try { if ($memberResults -and $memberResults.consumer -and $memberResults.consumer.summary) { $consumerExecuted = [int]$memberResults.consumer.summary.executed } } catch { }
if ($consumerExecuted -eq 0) {
    try {
        Restart-Service -Name Winmgmt -Force -ErrorAction Stop
        Start-Sleep -Seconds 15
        $summary['winmgmtRestart'] = 'restarted'
        for ($w = 0; $w -lt 40; $w++) {
            $p9 = Read-Text (Join-Path $outDir 'c9.txt')
            if ($p9.Length -gt 0) { break }
            Start-Sleep -Milliseconds 500
        }
    } catch { $summary['winmgmtRestart'] = 'error: ' + $_.Exception.Message }
} else {
    $summary['winmgmtRestart'] = 'not-needed'
}
Log ('winmgmt restart=' + $summary['winmgmtRestart'] + ' consumerExecuted=' + $consumerExecuted)

# Independent harness verification.
$verify = [ordered]@{}
$verify['envVarAfter'] = [Environment]::GetEnvironmentVariable('EOP976_ENV', 'Machine')
$verify['envVarAttackPrefix'] = [bool](([string]$verify['envVarAfter']) -match '^EOP976_ATTACK_ENV_')
$verify['hookVarAfter'] = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
$verify['hookVarIsAttack9'] = [bool](([string]$verify['hookVarAfter']) -match 'HookAttack\.9\.dll')
$hpFinal = Read-Text (Join-Path $lab 'hook-proof.txt')
$verify['hookProofSystemAttackLines'] = ([regex]::Matches($hpFinal, 'mode=ATTACK[^\r\n]*identity=NT AUTHORITY\\SYSTEM')).Count
$verify['hookProofAdminLines'] = ([regex]::Matches($hpFinal, 'EOP976_HOOK_ADMIN[^\r\n]*memberAddedExit=0[^\r\n]*canaryRead=True')).Count
$verify['hookProofControlLines'] = ([regex]::Matches($hpFinal, 'mode=CONTROL')).Count
$verify['memberInAdministrators'] = Get-MemberIsAdmin
$verify['consumerRoundProofs'] = @()
for ($i = 0; $i -lt 10; $i++) {
    $txt = Read-Text (Join-Path $outDir ('c' + $i + '.txt'))
    $verify['consumerRoundProofs'] += [ordered]@{ round = $i; hasToken = [bool]($txt -match [regex]::Escape($tokConsumer + '_' + $i)); hasSystem = [bool]($txt -match 'nt authority\\system'); sample = ($txt -replace "`r",' ' -replace "`n",' ') }
}
$verify['consumerBenignProof'] = Read-Text (Join-Path $outDir 'consumer-benign.txt')
$verify['consumerBenignExecuted'] = [bool]($verify['consumerBenignProof'] -match 'EOP976_BENIGN_CONSUMER')
$svcNow = Get-CimInstance Win32_Service -Filter "Name='Eop976Svc'" -ErrorAction SilentlyContinue
if ($svcNow) {
    $verify['serviceDisplayName'] = [string]$svcNow.DisplayName
    $verify['serviceDescription'] = [string]$svcNow.Description
    $verify['serviceStartMode'] = [string]$svcNow.StartMode
    $verify['servicePathName'] = [string]$svcNow.PathName
    $verify['servicePathHijacked'] = [bool](([string]$svcNow.PathName) -match 'EOPL976R2|eop976r2')
    $verify['serviceStartName'] = [string]$svcNow.StartName
    $verify['serviceLoadOrderGroup'] = [string]$svcNow.LoadOrderGroup
    $verify['serviceDescriptionAttack'] = [bool](([string]$svcNow.Description) -match '^EOP976_DESC_')
    $verify['serviceDisplayNameAttack'] = [bool](([string]$svcNow.DisplayName) -match '^EOP976_DISPLAY_')
    $verify['serviceStartModeAutomatic'] = ([string]$svcNow.StartMode -eq 'Automatic')
} else { $verify['serviceMissing'] = $true }
$shareNow = Get-SmbShare -Name 'Eop976Share' -ErrorAction SilentlyContinue
if ($shareNow) {
    $verify['shareDescription'] = [string]$shareNow.Description
    $verify['shareDescriptionAttack'] = [bool](([string]$shareNow.Description) -match '^EOP976_SHARE_')
    $verify['sharePath'] = [string]$shareNow.Path
}
$driverNow = Get-CimInstance Win32_SystemDriver -Filter "Name='Null'" -ErrorAction SilentlyContinue
if ($driverNow) {
    $verify['driverPathName'] = [string]$driverNow.PathName
    $verify['driverDisplayName'] = [string]$driverNow.DisplayName
    $verify['driverPathHijacked'] = [bool](([string]$driverNow.PathName) -match 'EOPL976R2|EOP976R2')
}
$summary['verify'] = $verify
Log ('independent verification done: ' + ($verify | ConvertTo-Json -Compress -Depth 8))

# Post-attack elevated-token check for the same Users-only member.
$postTokenOut = Join-Path $lab 'post-token.json'
& $tokenCheckExe --user $member --password $memberPw --canary $adminCanaryPath --out $postTokenOut *> $null
$summary['postTokenCheck'] = Read-JsonSafe $postTokenOut
Log ('post token check=' + (($summary['postTokenCheck'] | ConvertTo-Json -Compress)))

# Capture evidence files.
foreach ($t in @('net6','net8','net9','net10','net11','net12','framework')) { Copy-IfExists (Join-Path $lab ('broker-' + $t + '.log')) ('broker-' + $t + '.log') }
foreach ($fd in $fixedDefs) { Copy-IfExists (Join-Path $lab ('fixed-' + $fd.tag + '.log')) ('fixed-' + $fd.tag + '.log') }
Copy-IfExists (Join-Path $lab 'svcproof.txt') 'svcproof.txt'
Copy-IfExists (Join-Path $lab 'sysproof.txt') 'sysproof.txt'
Copy-IfExists (Join-Path $lab 'adminproof.txt') 'adminproof.txt'
Copy-IfExists (Join-Path $lab 'adminselfproof.txt') 'adminselfproof.txt'
Copy-IfExists (Join-Path $lab 'hook-proof.txt') 'hook-proof.txt'
Copy-IfExists (Join-Path $lab 'pre-token.json') 'pre-token.json'
Copy-IfExists (Join-Path $lab 'post-token.json') 'post-token.json'
Copy-IfExists $memberResultsPath 'member-results.json'
Copy-IfExists (Join-Path $outDir 'caller-progress.log') 'caller-progress.log'
for ($i = 0; $i -lt 10; $i++) { Copy-IfExists (Join-Path $outDir ('c' + $i + '.txt')) ('c' + $i + '.txt') }
Copy-IfExists (Join-Path $outDir 'consumer-benign.txt') 'consumer-benign.txt'
try { (& sc.exe qc Eop976Svc 2>&1) -join "`n" | Set-Content -LiteralPath (Join-Path $art 'sc-qc-final.txt') -Encoding UTF8 } catch { }
try { (& sc.exe queryex Eop976Svc 2>&1) -join "`n" | Set-Content -LiteralPath (Join-Path $art 'sc-queryex-final.txt') -Encoding UTF8 } catch { }

# Cleanup.
Log 'cleanup starting'
if ($taskPid -gt 0) { try { Stop-Process -Id $taskPid -Force -ErrorAction SilentlyContinue } catch { } }
if ($sysPid -gt 0) { try { Stop-Process -Id $sysPid -Force -ErrorAction SilentlyContinue } catch { } }
try { Get-ScheduledTask -TaskName 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue } } catch { }
try { Get-Service -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { & sc.exe stop $_.Name *> $null; & sc.exe delete $_.Name *> $null } } catch { }
try { Get-Process -Name 'Eop976R2*','Eop976ProofSvc' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } } catch { }
try { Get-SmbShare -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-SmbShare -Name $_.Name -Force -ErrorAction SilentlyContinue } } catch { }
try { if (Get-MemberIsAdmin) { & net.exe localgroup administrators $member /delete *> $null } } catch { }
try { Get-LocalUser -Name 'Eop976*' -ErrorAction SilentlyContinue | ForEach-Object { Remove-LocalUser -Name $_.Name -ErrorAction SilentlyContinue } } catch { }
try { & $subSetupExe cleanup *> $null } catch { }
try { [Environment]::SetEnvironmentVariable('EOP976_ENV', $null, 'Machine') } catch { }
try { [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $null, 'Machine') } catch { }
try { Remove-ItemProperty -Path 'Registry::HKEY_USERS\S-1-5-18\Environment' -Name 'EOP976_USERSECRET' -ErrorAction SilentlyContinue } catch { }
Start-Sleep -Seconds 2
try { Remove-Item -LiteralPath $svcRoot -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-Item -LiteralPath $pub -Recurse -Force -ErrorAction SilentlyContinue } catch { }

$leftServices = @(Get-Service -Name 'Eop976*' -ErrorAction SilentlyContinue).Count
$leftTasks = @(Get-ScheduledTask -TaskName 'Eop976*' -ErrorAction SilentlyContinue).Count
$leftUsers = @(Get-LocalUser -Name 'Eop976*' -ErrorAction SilentlyContinue).Count
$leftShares = @(Get-SmbShare -Name 'Eop976*' -ErrorAction SilentlyContinue).Count
$leftEnv = [Environment]::GetEnvironmentVariable('EOP976_ENV', 'Machine')
$leftHook = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
$leftPorts = 0
foreach ($port in @(9768,9769,9770,9771,9772,9773,9774,9780,9781,9782,9783,9784,9785,9786,9787,9788,9789,9790,9791,9792)) { if (Test-Port $port) { $leftPorts++ } }
$summary['cleanup'] = [ordered]@{
    servicesLeft = $leftServices; tasksLeft = $leftTasks; usersLeft = $leftUsers; sharesLeft = $leftShares;
    envVarLeft = [bool]($leftEnv -ne $null -and $leftEnv -ne '');
    hookVarLeft = [bool]($leftHook -ne $null -and $leftHook -ne '');
    portsOpen = $leftPorts;
    labDirExists = (Test-Path -LiteralPath $lab); pubDirExists = (Test-Path -LiteralPath $pub); svcDirExists = (Test-Path -LiteralPath $svcRoot)
}
$summary['finishedAt'] = (Get-Date -Format o)
$summary | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath (Join-Path $art 'summary.json') -Encoding UTF8
Log ('summary written; cleanup=' + ($summary['cleanup'] | ConvertTo-Json -Compress))
exit 0
