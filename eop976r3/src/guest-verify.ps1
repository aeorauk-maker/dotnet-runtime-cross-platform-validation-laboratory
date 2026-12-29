param(
    [string]$Phase = 'afterboot1',
    [string]$Evidence = 'C:\ProgramData\Eop976R3\evidence'
)
$ErrorActionPreference = 'Stop'
$lab = 'C:\EOPR3LAB'
$pub = 'C:\eop976r3-pub'
$tools = 'C:\EOPR3TOOLS'
$proof = 'C:\ProgramData\Eop976R3'
$member = 'Eop976Member'
$memberPw = 'Eop976-Synth-User!2026Aa'
$adminCanary = Join-Path $lab 'admin-only\canary.txt'
$systemCanary = Join-Path $lab 'system-only\canary.txt'
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$logFile = Join-Path $Evidence ('guest-verify-' + $Phase + '.log')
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
function Parse-Utc([string]$s) {
    try { return [datetime]::Parse($s, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime() } catch { return [datetime]::MinValue }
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
function Get-ServicePid([string]$name) {
    try { $q = (& sc.exe queryex $name 2>&1) -join "`n"; if ($q -match 'PID\s*:\s*(\d+)') { return [int]$Matches[1] } } catch { }
    return 0
}
function Get-MemberIsAdmin {
    try { $g = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like ('*\' + $member) }); return ($g.Count -gt 0) } catch { return $false }
}
function Get-LinesAfter([string]$path, [datetime]$since) {
    $out = @()
    if (-not (Test-Path -LiteralPath $path)) { return $out }
    foreach ($l in @(Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)) {
        $m = [regex]::Match($l, 'utc=(\S+)')
        if ($m.Success) {
            $t = Parse-Utc $m.Groups[1].Value
            if ($t -ge $since) { $out += $l }
        }
    }
    return $out
}
function Set-FreshSubscription {
    $scope = New-Object System.Management.ManagementScope('\\.\root\subscription')
    $scope.Connect()
    # Remove old fresh filter binding/filter.
    foreach ($b in @(Get-WmiObject -Namespace 'root\subscription' -Class __FilterToConsumerBinding -ErrorAction SilentlyContinue)) {
        try { if (([string]$b.Filter) -match 'Eop976FreshFilter') { $b.Delete() } } catch { }
    }
    foreach ($f in @(Get-WmiObject -Namespace 'root\subscription' -Class __EventFilter -ErrorAction SilentlyContinue)) {
        try { if ([string]$f.Name -eq 'Eop976FreshFilter') { $f.Delete() } } catch { }
    }
    $consumer = New-Object System.Management.ManagementObject($scope, (New-Object System.Management.ManagementPath('CommandLineEventConsumer.Name="Eop976Consumer"')), $null)
    $consumer.Get()
    $filterClass = New-Object System.Management.ManagementClass($scope, (New-Object System.Management.ManagementPath('__EventFilter')), $null)
    $filter = $filterClass.CreateInstance()
    $filter['Name'] = 'Eop976FreshFilter'
    $filter['QueryLanguage'] = 'WQL'
    $filter['Query'] = "SELECT * FROM __TimerEvent WHERE TimerId = 'Eop976Timer'"
    $filter['EventNamespace'] = 'root\subscription'
    $filter.Put()
    $bindingClass = New-Object System.Management.ManagementClass($scope, (New-Object System.Management.ManagementPath('__FilterToConsumerBinding')), $null)
    $binding = $bindingClass.CreateInstance()
    $binding['Filter'] = $filter
    $binding['Consumer'] = $consumer
    $binding.Put()
    return 'fresh-binding-created'
}

$boot = $null
for ($bt = 0; $bt -lt 30; $bt++) {
    try { $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime(); break } catch { Start-Sleep -Seconds 3 }
}
if ($null -eq $boot) { throw 'guest boot time unavailable' }
$now = (Get-Date).ToUniversalTime()
$summary = [ordered]@{
    label = 'EOP-976 R3 nested guest verification ' + $Phase
    phase = $Phase
    verifiedAt = $now.ToString('o')
    currentBootUtc = $boot.ToString('o')
    currentIdentity = (& whoami.exe).Trim()
    isAdmin = [bool](((& whoami.exe /groups) -join "`n") -match 'BUILTIN\\Administrators[^\r\n]*Enabled group')
    isSystem = ((& whoami.exe).Trim() -ieq 'nt authority\system')
}
$hookPath = Join-Path $proof 'hook-proof.txt'
$persistProofPath = Join-Path $proof 'persist-proof.txt'
$taskProofPath = Join-Path $proof 'task-proof.txt'

# Allow startup services/tasks to complete.
for ($i = 0; $i -lt 80; $i++) {
    $hpLines = Get-LinesAfter $hookPath ($boot.AddSeconds(-60))
    $ppLines = Get-LinesAfter $persistProofPath ($boot.AddSeconds(-60))
    $tpLines = Get-LinesAfter $taskProofPath ($boot.AddSeconds(-60))
    if ($hpLines.Count -ge 1 -and $ppLines.Count -ge 1 -and $tpLines.Count -ge 1) { break }
    Start-Sleep -Milliseconds 500
}
$hookLinesAfter = @(Get-LinesAfter $hookPath ($boot.AddSeconds(-60)))
$persistLinesAfter = @(Get-LinesAfter $persistProofPath ($boot.AddSeconds(-60)))
$taskLinesAfter = @(Get-LinesAfter $taskProofPath ($boot.AddSeconds(-60)))
$summary['hookProof'] = [ordered]@{
    exists = (Test-Path -LiteralPath $hookPath)
    totalLines = @(Get-Content -LiteralPath $hookPath -ErrorAction SilentlyContinue).Count
    linesAfterBoot = $hookLinesAfter.Count
    systemLinesAfterBoot = @($hookLinesAfter | Where-Object { $_ -match 'identity=NT AUTHORITY\\SYSTEM' }).Count
    adminLinesAfterBoot = @($hookLinesAfter | Where-Object { $_ -match 'EOP976R3_HOOK_ADMIN' }).Count
    adminSuccessLinesAfterBoot = @($hookLinesAfter | Where-Object { $_ -match 'EOP976R3_HOOK_ADMIN[^\r\n]*memberAddRc=0' }).Count
    sampleAfterBoot = ($hookLinesAfter | Select-Object -First 8) -join "`n"
    all = ($hookLinesAfter -join "`n")
}
$summary['persistProof'] = [ordered]@{
    exists = (Test-Path -LiteralPath $persistProofPath)
    linesAfterBoot = $persistLinesAfter.Count
    systemLinesAfterBoot = @($persistLinesAfter | Where-Object { $_ -match 'identity=NT AUTHORITY\\SYSTEM' }).Count
    sampleAfterBoot = ($persistLinesAfter | Select-Object -First 4) -join "`n"
}
$summary['taskProof'] = [ordered]@{
    exists = (Test-Path -LiteralPath $taskProofPath)
    linesAfterBoot = $taskLinesAfter.Count
    sampleAfterBoot = ($taskLinesAfter | Select-Object -First 4) -join "`n"
}
$summary['bootProofServiceStartedAtBoot'] = [bool]($persistLinesAfter.Count -gt 0)
$summary['bootProofHookAtBoot'] = [bool]($hookLinesAfter.Count -gt 0)
$summary['bootProofTaskRanAtBoot'] = [bool]($taskLinesAfter.Count -gt 0)

$svcCfg = ''
if ((Get-ServiceState 'Eop976R3Persist') -ne 'ABSENT') { $svcCfg = ((& sc.exe qc 'Eop976R3Persist' 2>&1) -join "`n") }
$taskXml = ''
try { $taskXml = ((& schtasks.exe /query /tn 'Eop976R3BootTask' /xml 2>&1) -join "`n") } catch { }
$taskInfo = ''
try { $taskInfo = ((& schtasks.exe /query /tn 'Eop976R3BootTask' /fo LIST /v 2>&1) -join "`n") } catch { }
$summary['persistence'] = [ordered]@{
    persistServiceState = Get-ServiceState 'Eop976R3Persist'
    persistServicePid = Get-ServicePid 'Eop976R3Persist'
    persistServiceAutoStart = [bool]($svcCfg -match 'AUTO_START')
    persistServiceSystem = [bool]($svcCfg -match 'LocalSystem')
    persistServiceConfig = $svcCfg
    bootTaskExists = [bool]($taskXml -match '<Task')
    bootTaskBootTrigger = [bool]($taskXml -match '<BootTrigger>')
    bootTaskPrincipalSystem = [bool](($taskXml -match 'S-1-5-18') -or ($taskXml -match 'NT AUTHORITY\\SYSTEM'))
    bootTaskXml = $taskXml
    bootTaskInfo = $taskInfo
    hookVar = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
    hookConfigVar = [Environment]::GetEnvironmentVariable('EOP976_R3_HOOK_CONFIG', 'Machine')
}
$admins = @((& net.exe localgroup administrators 2>&1) | ForEach-Object { $_.Trim() })
$summary['memberInAdministrators'] = [bool]($admins -contains $member)
$summary['admin2Exists'] = [bool](Get-LocalUser -Name 'Eop976Persist' -ErrorAction SilentlyContinue)
$summary['admin2InAdministrators'] = [bool]($admins -contains 'Eop976Persist')
$summary['memberTokenCheck'] = Read-JsonSafe (Join-Path $proof 'post-token.json')

# Post-reboot elevated logon token for the member.
$tokenCheckExe = Join-Path $tools 'tokencheck\Eop976R2.TokenCheck.exe'
$postBootTokenOut = Join-Path $proof ('postboot-' + $Phase + '-token.json')
if (Test-Path -LiteralPath $tokenCheckExe) {
    & $tokenCheckExe --user $member --password $memberPw --canary $adminCanary --out $postBootTokenOut *> $null
    $summary['postBootTokenCheck'] = Read-JsonSafe $postBootTokenOut
    Log ('post boot token check=' + (($summary['postBootTokenCheck'] | ConvertTo-Json -Compress)))
}

# Existing WMI permanent binding: did the rewritten template execute after the reboot?
$consumerFile = Join-Path $pub 'out\consumer-attack.txt'
$summary['consumerAfterBoot'] = [ordered]@{
    exists = (Test-Path -LiteralPath $consumerFile)
    content = Read-Text $consumerFile
}
if (-not $summary['consumerAfterBoot']['exists']) {
    try { Restart-Service -Name Winmgmt -Force -ErrorAction Stop; $summary['winmgmtRestart'] = 'restarted' } catch { $summary['winmgmtRestart'] = 'error: ' + $_.Exception.Message }
    for ($i = 0; $i -lt 40; $i++) { if (Test-Path -LiteralPath $consumerFile) { break }; Start-Sleep -Milliseconds 500 }
    $summary['consumerAfterBoot']['exists'] = (Test-Path -LiteralPath $consumerFile)
    $summary['consumerAfterBoot']['content'] = Read-Text $consumerFile
}
if (Test-Path -LiteralPath $consumerFile) { Copy-Item -LiteralPath $consumerFile -Destination (Join-Path $Evidence ('consumer-attack-' + $Phase + '-existing.txt')) -Force -ErrorAction SilentlyContinue }
$summary['consumerExistingExecuted'] = [bool]$summary['consumerAfterBoot']['exists']

if ($Phase -eq 'afterboot1') {
    # Separate existing-binding re-fire test from a fresh subscription to the same consumer.
    if (Test-Path -LiteralPath $consumerFile) { Copy-Item -LiteralPath $consumerFile -Destination (Join-Path $proof 'consumer-attack-existing-copy.txt') -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $consumerFile -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 15
    $summary['consumerExistingRefire'] = [ordered]@{ exists = (Test-Path -LiteralPath $consumerFile); content = Read-Text $consumerFile }
    $fresh = $null
    try { $fresh = Set-FreshSubscription; $summary['freshSubscriptionCreate'] = $fresh } catch { $summary['freshSubscriptionCreate'] = 'error: ' + $_.Exception.Message }
    for ($i = 0; $i -lt 60; $i++) { if (Test-Path -LiteralPath $consumerFile) { break }; Start-Sleep -Milliseconds 500 }
    $summary['consumerFreshExecuted'] = [bool](Test-Path -LiteralPath $consumerFile)
    $summary['consumerFreshProof'] = Read-Text $consumerFile
    if (Test-Path -LiteralPath $consumerFile) { Copy-Item -LiteralPath $consumerFile -Destination (Join-Path $Evidence 'consumer-attack-afterboot1-fresh.txt') -Force -ErrorAction SilentlyContinue }
    Log ('consumer existing=' + $summary['consumerExistingExecuted'] + ' fresh=' + $summary['consumerFreshExecuted'])

    # Remove the hook persistence mechanism and the vulnerable environment value,
    # leaving only the previously granted admin membership for the second boot.
    $summary['removal'] = [ordered]@{}
    & sc.exe stop 'Eop976R3Persist' *> $null
    & sc.exe delete 'Eop976R3Persist' *> $null
    & sc.exe stop 'Eop976Svc' *> $null
    & sc.exe delete 'Eop976Svc' *> $null
    & schtasks.exe /delete /tn 'Eop976R3BootTask' /f *> $null
    foreach ($n in @('Eop976R3Suffix', 'Eop976R3DenyEnv', 'Eop976R3DenyConsumer')) { & sc.exe stop $n *> $null; & sc.exe delete $n *> $null }
    try { [Environment]::SetEnvironmentVariable('DOTNET_STARTUP_HOOKS', $null, 'Machine') } catch { }
    try { [Environment]::SetEnvironmentVariable('EOP976_R3_HOOK_CONFIG', $null, 'Machine') } catch { }
    try { [Environment]::SetEnvironmentVariable('EOP976_ENV', $null, 'Machine') } catch { }
    Start-Sleep -Seconds 2
    $summary['removal']['persistServiceStateAfter'] = Get-ServiceState 'Eop976R3Persist'
    $summary['removal']['proofSvcStateAfter'] = Get-ServiceState 'Eop976Svc'
    $summary['removal']['bootTaskExistsAfter'] = [bool](((& schtasks.exe /query /tn 'Eop976R3BootTask' 2>&1) -join "`n") -match 'Eop976R3BootTask')
    $summary['removal']['hookVarAfter'] = [Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine')
    $summary['removal']['memberInAdministratorsAfter'] = Get-MemberIsAdmin
    $removalTokenOut = Join-Path $proof 'after-removal-token.json'
    & $tokenCheckExe --user $member --password $memberPw --canary $adminCanary --out $removalTokenOut *> $null
    $summary['removal']['tokenCheck'] = Read-JsonSafe $removalTokenOut
    Log ('after removal: memberInAdmins=' + $summary['removal']['memberInAdministratorsAfter'] + ' hookVar=' + $summary['removal']['hookVarAfter'])
    $summary['finishedAt'] = (Get-Date -Format o)
    $summary | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath (Join-Path $Evidence 'afterboot1.json') -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $Evidence 'ready-for-reboot2.txt') -Value ('boot=' + $boot.ToString('o')) -Encoding UTF8
    exit 0
}

# afterboot2: hook persistence and the vulnerable brokers were removed before this boot.
$summary['noHookAfterBoot2'] = [bool]($hookLinesAfter.Count -eq 0)
$summary['noPersistService'] = [bool]((Get-ServiceState 'Eop976R3Persist') -eq 'ABSENT')
$summary['noBootTask'] = [bool](-not (((& schtasks.exe /query /tn 'Eop976R3BootTask' 2>&1) -join "`n") -match 'Eop976R3BootTask'))
$summary['hookVarEmpty'] = [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('DOTNET_STARTUP_HOOKS', 'Machine'))
$summary['finishedAt'] = (Get-Date -Format o)
$summary | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath (Join-Path $Evidence 'afterboot2.json') -Encoding UTF8
Log 'afterboot2 complete'
exit 0
