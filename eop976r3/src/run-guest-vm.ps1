param(
    [string]$ArtifactDir = "$env:GITHUB_WORKSPACE\lab-artifacts-guest",
    [string]$GuestZip = '',
    [string]$WorkRoot = 'D:\eop976r3-vm',
    [int]$MemoryGB = 4,
    [int]$CpuCount = 4,
    [string]$IsoUrl = 'https://go.microsoft.com/fwlink/?linkid=2293312&clcid=0x409&culture=en-us&country=us',
    [string]$GuestAdminUser = 'Administrator',
    [string]$GuestAdminPw = 'Eop976!R3GuestPw'
)
$ErrorActionPreference = 'Stop'
$vmName = 'EOP976R3GUEST'
$osVhd = Join-Path $WorkRoot 'os.vhdx'
$isoPath = Join-Path $WorkRoot 'win2025-eval.iso'
New-Item -ItemType Directory -Force -Path $ArtifactDir, $WorkRoot | Out-Null
$logFile = Join-Path $ArtifactDir 'run-guest-vm.log'
function Log([string]$m) {
    $line = (Get-Date -Format o) + ' ' + $m
    Write-Host $line
    Add-Content -LiteralPath $logFile -Value $line -ErrorAction SilentlyContinue
}
function Start-GuestJob([string]$scriptPath, [string]$logPath, [string]$extraArgs = '') {
    Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
        param($sp, $lp, $ea)
        $ErrorActionPreference = 'Stop'
        $lpDir = Split-Path -Parent $lp
        if ($lpDir) { New-Item -ItemType Directory -Force -Path $lpDir | Out-Null }
        if (Test-Path -LiteralPath $lp) { Remove-Item -LiteralPath $lp -Force -ErrorAction SilentlyContinue }
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $sp)
        if ($ea) { $argList += $ea }
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -WindowStyle Hidden -RedirectStandardOutput ($lp + '.out') -RedirectStandardError ($lp + '.err') | Out-Null
    } -ArgumentList $scriptPath, $logPath, $extraArgs -ErrorAction Stop
}
function Wait-GuestFile([string]$path, [int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $ok = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { param($p) Test-Path -LiteralPath $p } -ArgumentList $path -ErrorAction Stop
            if ($ok) { return $true }
        } catch { }
        Start-Sleep -Seconds 10
    }
    return $false
}
function Wait-GuestReady([int]$timeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $v = Get-VM -Name $vmName -ErrorAction Stop
            if ($v.State -eq 'Running') {
                $candidates = @(
                    @($GuestAdminUser, $GuestAdminPw),
                    @('EopR3Host', 'Eop976!R3HostPw'),
                    @('Administrator', 'Eop976!R3GuestPw')
                )
                foreach ($cand in $candidates) {
                    try {
                        $job = Start-Job -ScriptBlock {
                            param($vm, $u, $p)
                            Import-Module Hyper-V -ErrorAction SilentlyContinue
                            $sec = ConvertTo-SecureString $p -AsPlainText -Force
                            $c = New-Object System.Management.Automation.PSCredential($u, $sec)
                            Invoke-Command -VMName $vm -Credential $c -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop
                        } -ArgumentList $vmName, $cand[0], $cand[1]
                        $done = Wait-Job $job -Timeout 60
                        if ($done) {
                            $res = Receive-Job $job -ErrorAction SilentlyContinue
                            Remove-Job $job -Force -ErrorAction SilentlyContinue
                            if ($res -eq 'EOP976R3GUEST') {
                                $script:GuestAdminUser = $cand[0]
                                $script:GuestAdminPw = $cand[1]
                                $script:cred = New-Object System.Management.Automation.PSCredential($cand[0], (ConvertTo-SecureString $cand[1] -AsPlainText -Force))
                                return $true
                            }
                        } else {
                            Stop-Job $job -ErrorAction SilentlyContinue
                            Remove-Job $job -Force -ErrorAction SilentlyContinue
                        }
                    } catch { }
                }
            }
        } catch { }
        Start-Sleep -Seconds 15
    }
    return $false
}
function Copy-GuestEvidence([string]$destName) {
    $dest = Join-Path $ArtifactDir ('guest-evidence\' + $destName)
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    $s = New-PSSession -VMName $vmName -Credential $cred -ErrorAction Stop
    try {
        $zip = 'C:\eop976r3-evidence-' + $destName + '.zip'
        Invoke-Command -Session $s -ScriptBlock {
            param($z)
            $paths = @()
            if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3') { $paths += 'C:\ProgramData\Eop976R3\*' }
            if (Test-Path -LiteralPath 'C:\eop976r3-pub\out') { $paths += 'C:\eop976r3-pub\out\*' }
            if (Test-Path -LiteralPath 'C:\EOPR3LAB') { $paths += 'C:\EOPR3LAB\*.log' }
            Remove-Item -LiteralPath $z -Force -ErrorAction SilentlyContinue
            Compress-Archive -Path $paths -DestinationPath $z -Force
        } -ArgumentList $zip -ErrorAction Stop
        Copy-Item -FromSession $s -Path $zip -Destination (Join-Path $ArtifactDir ($destName + '.zip')) -Force -ErrorAction Stop
    }
    catch { Log ('Copy-GuestEvidence error: ' + $_.Exception.Message) }
    finally { Remove-PSSession $s -ErrorAction SilentlyContinue }
    $zlocal = Join-Path $ArtifactDir ($destName + '.zip')
    if (Test-Path -LiteralPath $zlocal) { try { Expand-Archive -Path $zlocal -DestinationPath $dest -Force -ErrorAction SilentlyContinue } catch { } }
}

Log '=== EOP-976 R3 nested Windows guest job start ==='
$summary = [ordered]@{
    label = 'EOP-976 R3 nested Windows guest reboot persistence'
    startedAt = (Get-Date -Format o)
    hostOs = [System.Environment]::OSVersion.VersionString
    hostArch = $env:PROCESSOR_ARCHITECTURE
    vmName = $vmName
    hyperV = [ordered]@{}
    iso = [ordered]@{}
    image = [ordered]@{}
    apply = [ordered]@{}
    boot = [ordered]@{}
    preboot = [ordered]@{}
    reboot1 = [ordered]@{}
    afterBoot1 = [ordered]@{}
    reboot2 = [ordered]@{}
    afterBoot2 = [ordered]@{}
    cleanup = [ordered]@{}
}
if (-not $GuestZip) { $GuestZip = Join-Path $env:GITHUB_WORKSPACE 'build-guest\guest.zip' }
$summary['guestZip'] = $GuestZip
$summary['guestZipExists'] = (Test-Path -LiteralPath $GuestZip)

# ---- Hyper-V / clean residue
$summary['hyperV']['vmms'] = [string](Get-Service vmms -ErrorAction SilentlyContinue | Select-Object -First 1).Status
Get-VM -Name $vmName -ErrorAction SilentlyContinue | Stop-VM -TurnOff -Force -ErrorAction SilentlyContinue
Get-VM -Name $vmName -ErrorAction SilentlyContinue | Remove-VM -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $osVhd -Force -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $isoPath) {
    try { Get-DiskImage -ImagePath $isoPath -ErrorAction SilentlyContinue | Dismount-DiskImage -ErrorAction SilentlyContinue } catch { }
}

# ---- ISO (Windows Server 2025 evaluation, same media as the sibling nested-guest lab)
if (-not (Test-Path -LiteralPath $isoPath)) {
    Log ('downloading ISO ' + $IsoUrl)
    & curl.exe -L --retry 3 --retry-delay 5 --max-time 1500 -o $isoPath $IsoUrl 2>&1 | Out-Null
    Log ('iso download exit=' + $LASTEXITCODE)
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $isoPath)) { throw 'ISO download failed' }
}
$summary['iso']['path'] = $isoPath
$summary['iso']['bytes'] = (Get-Item -LiteralPath $isoPath).Length
$isoImg = Mount-DiskImage -ImagePath $isoPath -PassThru
Start-Sleep -Seconds 3
$isoVol = $isoImg | Get-Volume
$isoDrive = [string]$isoVol.DriveLetter
$summary['iso']['drive'] = $isoDrive
$wim = "${isoDrive}:\sources\install.wim"
if (-not (Test-Path -LiteralPath $wim)) { $wim = "${isoDrive}:\sources\install.esd" }
if (-not (Test-Path -LiteralPath $wim)) { throw 'install.wim/esd not found in ISO' }
$images = @(Get-WindowsImage -ImagePath $wim)
$summary['image']['available'] = @($images | ForEach-Object { [ordered]@{ index = $_.ImageIndex; name = $_.ImageName } })
$chosen = $images | Where-Object { $_.ImageName -match 'Standard Evaluation' -and $_.ImageName -notmatch 'Desktop Experience' } | Select-Object -First 1
if (-not $chosen) { $chosen = $images | Where-Object { $_.ImageName -match 'Standard Evaluation' } | Select-Object -First 1 }
if (-not $chosen) { $chosen = $images | Select-Object -First 1 }
$summary['image']['chosenIndex'] = $chosen.ImageIndex
$summary['image']['chosenName'] = $chosen.ImageName
Log ('ISO mounted at ' + $isoDrive + ', chosen image ' + $chosen.ImageIndex + ' ' + $chosen.ImageName)

# ---- OS VHDX, apply image, bcdboot, inject unattend
New-VHD -Path $osVhd -SizeBytes 50GB -Dynamic | Out-Null
$mounted = Mount-VHD -Path $osVhd -Passthru
$disk = Get-Disk -Number $mounted.Number
Initialize-Disk -Number $disk.Number -PartitionStyle GPT -Confirm:$false
$used = @((Get-PSDrive -PSProvider FileSystem).Name)
$free = @('S','T','U','V','W','X','Y') | Where-Object { $used -notcontains $_ }
if ($free.Count -lt 2) { throw 'No free drive letters for VHD partitions' }
$efiLetter = $free[0]
$osLetter = $free[1]
$efiPart = New-Partition -DiskNumber $disk.Number -Size 100MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -DriveLetter $efiLetter
New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
$osPart = New-Partition -DiskNumber $disk.Number -UseMaximumSize -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' -DriveLetter $osLetter
Format-Volume -Partition $efiPart -FileSystem FAT32 -NewFileSystemLabel 'System' -Confirm:$false | Out-Null
Format-Volume -Partition $osPart -FileSystem NTFS -NewFileSystemLabel 'Windows' -Confirm:$false | Out-Null
$summary['apply']['efiLetter'] = $efiLetter
$summary['apply']['osLetter'] = $osLetter
Log ('VHDX partitioned; EFI=' + $efiLetter + ' OS=' + $osLetter)
$applyArgs = @('/English', '/Apply-Image', "/ImageFile:$wim", "/Index:$($chosen.ImageIndex)", "/ApplyDir:${osLetter}:\")
$applyOut = & dism.exe @applyArgs 2>&1
$summary['apply']['exit'] = $LASTEXITCODE
$summary['apply']['tail'] = (($applyOut | Select-Object -Last 8) -join "`n")
Log ('DISM apply exit=' + $LASTEXITCODE)
if ($LASTEXITCODE -ne 0) { throw 'DISM apply failed' }
$bcd = & bcdboot.exe "${osLetter}:\Windows" /s "${efiLetter}:" /f UEFI 2>&1
$summary['apply']['bcdbootExit'] = $LASTEXITCODE
$summary['apply']['bcdbootOut'] = ($bcd -join ' ')
Log ('bcdboot exit=' + $LASTEXITCODE)
if ($LASTEXITCODE -ne 0) { throw 'bcdboot failed' }
New-Item -ItemType Directory -Force -Path "${osLetter}:\Windows\Panther" | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'guest-unattend.xml') -Destination "${osLetter}:\Windows\Panther\unattend.xml" -Force
New-Item -ItemType Directory -Force -Path "${osLetter}:\Windows\System32\Sysprep" | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'guest-unattend.xml') -Destination "${osLetter}:\Windows\System32\Sysprep\unattend.xml" -Force
Dismount-VHD -Path $osVhd
Dismount-DiskImage -ImagePath $isoPath | Out-Null
Log 'VHDX ready, ISO unmounted'

# ---- VM
$vm = New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ([int64]$MemoryGB * 1GB) -VHDPath $osVhd -ErrorAction Stop
Set-VMProcessor -VMName $vmName -Count $CpuCount
Set-VMFirmware -VMName $vmName -EnableSecureBoot Off
$hd = @(Get-VMHardDiskDrive -VMName $vmName)
Set-VMFirmware -VMName $vmName -BootOrder $hd
$summary['boot']['vmGeneration'] = $vm.Generation
$summary['boot']['memoryStartupMB'] = [int]($vm.MemoryStartup / 1MB)
$summary['boot']['cpuCount'] = (Get-VMProcessor -VMName $vmName).Count
Start-VM -Name $vmName
Log 'VM started; waiting for PowerShell Direct'

$cred = New-Object System.Management.Automation.PSCredential($GuestAdminUser, (ConvertTo-SecureString $GuestAdminPw -AsPlainText -Force))
$ready = Wait-GuestReady 2400
$summary['boot']['powerShellDirectReady'] = $ready
if (-not $ready) {
    try { $summary['boot']['vmState'] = (Get-VM -Name $vmName).State } catch { }
    throw 'guest did not become reachable via PowerShell Direct'
}
$guestInfo = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
    $os = Get-CimInstance Win32_OperatingSystem
    [ordered]@{
        computerName = $env:COMPUTERNAME
        osCaption = $os.Caption
        osVersion = $os.Version
        buildNumber = $os.BuildNumber
        lastBootUpTime = $os.LastBootUpTime
        psVersion = $PSVersionTable.PSVersion.ToString()
        oobeMarker = if (Test-Path -LiteralPath 'C:\eop976r3-oobe.txt') { Get-Content -LiteralPath 'C:\eop976r3-oobe.txt' -Raw } else { '' }
    }
}
$summary['boot']['guest'] = $guestInfo
Log ('guest ready: ' + $guestInfo.osCaption + ' build ' + $guestInfo.buildNumber + ' boot ' + $guestInfo.lastBootUpTime)

# ---- Copy the self-contained lab package into the guest.
$summary['preboot']['guestZipBytes'] = (Get-Item -LiteralPath $GuestZip).Length
$s = New-PSSession -VMName $vmName -Credential $cred -ErrorAction Stop
try {
    Invoke-Command -Session $s -ScriptBlock { New-Item -ItemType Directory -Force -Path 'C:\eop976r3' | Out-Null }
    Copy-Item -Path $GuestZip -Destination 'C:\eop976r3\guest.zip' -ToSession $s -Force
    $files = Invoke-Command -Session $s -ScriptBlock {
        Expand-Archive -Path 'C:\eop976r3\guest.zip' -DestinationPath 'C:\eop976r3' -Force
        Remove-Item -LiteralPath 'C:\eop976r3\guest.zip' -Force -ErrorAction SilentlyContinue
        Get-ChildItem -LiteralPath 'C:\eop976r3' | Select-Object -ExpandProperty Name
    }
    $summary['preboot']['stagedFiles'] = @($files)
} finally { Remove-PSSession $s -ErrorAction SilentlyContinue }
Log ('guest package copied: ' + ($summary['preboot']['stagedFiles'] -join ','))

# ---- Preboot lab runs as a background guest job.
Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Force -Path 'C:\ProgramData\Eop976R3', 'C:\ProgramData\Eop976R3\evidence' | Out-Null
    Copy-Item -LiteralPath 'C:\eop976r3\guest-preboot.ps1' -Destination 'C:\ProgramData\Eop976R3\guest-preboot-run.ps1' -Force
    Copy-Item -LiteralPath 'C:\eop976r3\guest-verify.ps1' -Destination 'C:\ProgramData\Eop976R3\guest-verify.ps1' -Force
} -ErrorAction Stop
Start-GuestJob 'C:\ProgramData\Eop976R3\guest-preboot-run.ps1' 'C:\ProgramData\Eop976R3\guest-preboot-launch.log'
$preDone = $false
$preDeadline = (Get-Date).AddSeconds(1800)
$preTick = 0
while ((Get-Date) -lt $preDeadline) {
    try {
        $ok = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { param($p) Test-Path -LiteralPath $p } -ArgumentList 'C:\ProgramData\Eop976R3\evidence\preboot.json' -ErrorAction Stop
        if ($ok) { $preDone = $true; break }
    } catch { }
    $preTick++
    if (($preTick % 6) -eq 0) {
        $running = 1
        try {
            $running = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
                @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*guest-preboot-run.ps1*' }).Count
            } -ErrorAction Stop
        } catch { }
        if ([int]$running -eq 0) {
            Start-Sleep -Seconds 5
            try {
                $ok2 = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { param($p) Test-Path -LiteralPath $p } -ArgumentList 'C:\ProgramData\Eop976R3\evidence\preboot.json' -ErrorAction Stop
                if ($ok2) { $preDone = $true }
            } catch { }
            break
        }
    }
    Start-Sleep -Seconds 10
}
$summary['preboot']['evidenceFound'] = $preDone
if (-not $preDone) {
    try {
        $diag = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
            [ordered]@{
                log = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-preboot.log') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-preboot.log' -Raw } else { '' }
                stdout = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\guest-preboot-launch.log.out') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\guest-preboot-launch.log.out' -Raw } else { '' }
                stderr = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\guest-preboot-launch.log.err') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\guest-preboot-launch.log.err' -Raw } else { '' }
                processes = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'powershell|Eop976' } | Select-Object -First 20 | ForEach-Object { [string]$_.Name + ' ' + [string]$_.ProcessId })
            }
        }
        $summary['preboot']['diagnostics'] = $diag
        try { Set-Content -LiteralPath (Join-Path $ArtifactDir 'preboot-diagnostic-log.txt') -Value ([string]$diag.log) -Encoding UTF8 } catch { }
        try { Set-Content -LiteralPath (Join-Path $ArtifactDir 'preboot-diagnostic-stdout.txt') -Value ([string]$diag.stdout) -Encoding UTF8 } catch { }
        try { Set-Content -LiteralPath (Join-Path $ArtifactDir 'preboot-diagnostic-stderr.txt') -Value ([string]$diag.stderr) -Encoding UTF8 } catch { }
        try { $summary | ConvertTo-Json -Depth 60 | Set-Content -LiteralPath (Join-Path $ArtifactDir 'summary.json') -Encoding UTF8 } catch { }
    } catch { }
    throw 'guest preboot did not produce preboot.json'
}
Copy-GuestEvidence 'preboot'
$preObj = $null
try { $preObj = Get-Content -LiteralPath (Join-Path $ArtifactDir 'guest-evidence\preboot\evidence\preboot.json') -Raw | ConvertFrom-Json } catch { }
if ($preObj) {
    $summary['preboot']['memberInAdministratorsAfter'] = $preObj.postAttackPreReboot.memberInAdministrators
    $summary['preboot']['persistServiceState'] = $preObj.postAttackPreReboot.persistServiceState
    $summary['preboot']['admin2Exists'] = $preObj.postAttackPreReboot.admin2Exists
    $summary['preboot']['consumerAttackExecuted'] = $preObj.postAttackPreReboot.consumerAttackExecuted
}
Log ('preboot evidence found=' + $preDone + ' memberAdmin=' + $summary['preboot']['memberInAdministratorsAfter'] + ' persist=' + $summary['preboot']['persistServiceState'])

# ---- First real guest reboot.
$bootBefore1 = (Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }).ToUniversalTime()
$summary['reboot1']['bootBeforeUtc'] = $bootBefore1.ToString('o')
try { Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { shutdown.exe /r /t 0 /f } -ErrorAction SilentlyContinue | Out-Null } catch { }
Start-Sleep -Seconds 20
$ready1 = Wait-GuestReady 1500
$summary['reboot1']['powerShellDirectReadyAfterReboot'] = $ready1
if (-not $ready1) { throw 'guest did not become reachable after reboot1' }
$bootAfter1 = (Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }).ToUniversalTime()
$summary['reboot1']['bootAfterUtc'] = $bootAfter1.ToString('o')
$summary['reboot1']['bootTimeAdvanced'] = ($bootAfter1 -gt $bootBefore1)
Log ('guest reboot1; before=' + $bootBefore1.ToString('o') + ' after=' + $bootAfter1.ToString('o'))

# ---- After-boot verification 1 (and removal prep).
Start-GuestJob 'C:\ProgramData\Eop976R3\guest-verify.ps1' 'C:\ProgramData\Eop976R3\guest-verify1-launch.log' '-Phase afterboot1'
$verify1 = Wait-GuestFile 'C:\ProgramData\Eop976R3\evidence\afterboot1.json' 1200
$summary['afterBoot1']['evidenceFound'] = $verify1
if (-not $verify1) {
    try {
        $diag = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
            [ordered]@{
                log = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-verify-afterboot1.log') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-verify-afterboot1.log' -Raw } else { '' }
                stderr = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\guest-verify1-launch.log.err') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\guest-verify1-launch.log.err' -Raw } else { '' }
            }
        }
        $summary['afterBoot1']['diagnostics'] = $diag
    } catch { }
    throw 'guest verify1 did not produce afterboot1.json'
}
Copy-GuestEvidence 'afterboot1'
$ab1 = $null
try { $ab1 = Get-Content -LiteralPath (Join-Path $ArtifactDir 'guest-evidence\afterboot1\evidence\afterboot1.json') -Raw | ConvertFrom-Json } catch { }
if ($ab1) {
    $summary['afterBoot1']['hookLinesAfterBoot'] = $ab1.hookProof.linesAfterBoot
    $summary['afterBoot1']['bootProofServiceStartedAtBoot'] = $ab1.bootProofServiceStartedAtBoot
    $summary['afterBoot1']['bootProofTaskRanAtBoot'] = $ab1.bootProofTaskRanAtBoot
    $summary['afterBoot1']['persistServiceState'] = $ab1.persistence.persistServiceState
    $summary['afterBoot1']['memberInAdministrators'] = $ab1.memberInAdministrators
    $summary['afterBoot1']['admin2InAdministrators'] = $ab1.admin2InAdministrators
    $summary['afterBoot1']['consumerExistingExecuted'] = $ab1.consumerExistingExecuted
    $summary['afterBoot1']['consumerFreshExecuted'] = $ab1.consumerFreshExecuted
    $summary['afterBoot1']['removalMemberStillAdmin'] = $ab1.removal.memberInAdministratorsAfter
}
Log ('afterboot1 svcAtBoot=' + $summary['afterBoot1']['bootProofServiceStartedAtBoot'] + ' taskAtBoot=' + $summary['afterBoot1']['bootProofTaskRanAtBoot'] + ' memberAdmin=' + $summary['afterBoot1']['memberInAdministrators'] + ' consumerExisting=' + $summary['afterBoot1']['consumerExistingExecuted'] + ' consumerFresh=' + $summary['afterBoot1']['consumerFreshExecuted'])

# ---- Second real guest reboot after removing hook persistence and all vulnerable brokers.
$bootBefore2 = (Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }).ToUniversalTime()
$summary['reboot2']['bootBeforeUtc'] = $bootBefore2.ToString('o')
try { Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { shutdown.exe /r /t 0 /f } -ErrorAction SilentlyContinue | Out-Null } catch { }
Start-Sleep -Seconds 20
$ready2 = Wait-GuestReady 1500
$summary['reboot2']['powerShellDirectReadyAfterReboot'] = $ready2
if (-not $ready2) { throw 'guest did not become reachable after reboot2' }
$bootAfter2 = (Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }).ToUniversalTime()
$summary['reboot2']['bootAfterUtc'] = $bootAfter2.ToString('o')
$summary['reboot2']['bootTimeAdvanced'] = ($bootAfter2 -gt $bootBefore2)
Log ('guest reboot2; before=' + $bootBefore2.ToString('o') + ' after=' + $bootAfter2.ToString('o'))

# ---- After-boot verification 2.
Start-GuestJob 'C:\ProgramData\Eop976R3\guest-verify.ps1' 'C:\ProgramData\Eop976R3\guest-verify2-launch.log' '-Phase afterboot2'
$verify2 = Wait-GuestFile 'C:\ProgramData\Eop976R3\evidence\afterboot2.json' 1200
$summary['afterBoot2']['evidenceFound'] = $verify2
if (-not $verify2) {
    try {
        $diag = Invoke-Command -VMName $vmName -Credential $cred -ScriptBlock {
            [ordered]@{
                log = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-verify-afterboot2.log') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\evidence\guest-verify-afterboot2.log' -Raw } else { '' }
                stderr = if (Test-Path -LiteralPath 'C:\ProgramData\Eop976R3\guest-verify2-launch.log.err') { Get-Content -LiteralPath 'C:\ProgramData\Eop976R3\guest-verify2-launch.log.err' -Raw } else { '' }
            }
        }
        $summary['afterBoot2']['diagnostics'] = $diag
    } catch { }
    throw 'guest verify2 did not produce afterboot2.json'
}
Copy-GuestEvidence 'afterboot2'
$ab2 = $null
try { $ab2 = Get-Content -LiteralPath (Join-Path $ArtifactDir 'guest-evidence\afterboot2\evidence\afterboot2.json') -Raw | ConvertFrom-Json } catch { }
if ($ab2) {
    $summary['afterBoot2']['noHookAfterBoot2'] = $ab2.noHookAfterBoot2
    $summary['afterBoot2']['noPersistService'] = $ab2.noPersistService
    $summary['afterBoot2']['noBootTask'] = $ab2.noBootTask
    $summary['afterBoot2']['hookVarEmpty'] = $ab2.hookVarEmpty
    $summary['afterBoot2']['memberInAdministrators'] = $ab2.memberInAdministrators
    $summary['afterBoot2']['admin2InAdministrators'] = $ab2.admin2InAdministrators
    $summary['afterBoot2']['postBootTokenCheck'] = $ab2.postBootTokenCheck
}
Log ('afterboot2 noHook=' + $summary['afterBoot2']['noHookAfterBoot2'] + ' memberAdmin=' + $summary['afterBoot2']['memberInAdministrators'] + ' admin2=' + $summary['afterBoot2']['admin2InAdministrators'])

# ---- Cleanup VM.
try { Stop-VM -Name $vmName -TurnOff -Force -ErrorAction SilentlyContinue } catch { }
try { Remove-VM -Name $vmName -Force -ErrorAction SilentlyContinue } catch { }
Remove-Item -LiteralPath $osVhd -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $isoPath -Force -ErrorAction SilentlyContinue
$summary['cleanup']['vmRemoved'] = -not [bool](Get-VM -Name $vmName -ErrorAction SilentlyContinue)
$summary['cleanup']['vhdRemoved'] = -not (Test-Path -LiteralPath $osVhd)
$summary['cleanup']['isoRemoved'] = -not (Test-Path -LiteralPath $isoPath)
$summary['finishedAt'] = (Get-Date -Format o)
$summary | ConvertTo-Json -Depth 60 | Set-Content -LiteralPath (Join-Path $ArtifactDir 'summary.json') -Encoding UTF8
Log ('guest job done; cleanup=' + ($summary['cleanup'] | ConvertTo-Json -Compress))
exit 0
