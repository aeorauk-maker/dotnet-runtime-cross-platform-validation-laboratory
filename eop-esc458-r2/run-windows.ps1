# EOP-458 R2 synthetic/inert Windows lab.
# Stock ASP.NET Core/Kestrel broker installed as real SCM LocalSystem Windows services, the
# most permissive realistic guard (exact denylist of privileged names only) plus the R1
# suffix guard, a real Users-only local caller, stock Environment.SetEnvironmentVariable and
# a stock .NET worker. R2 adds independent SYSTEM effects: a new attacker-known local
# administrator, an attacker LocalSystem service, and an arbitrary SYSTEM child process.
# Everything is inert and removed at cleanup. Nothing real is touched.
$ErrorActionPreference = 'Stop'

$Lab = $PSScriptRoot
$Root = 'C:\eop458'
$Out = Join-Path $Root 'out'
$Evidence = Join-Path $Lab 'out'
$Member = 'eop458user'
$MemberPw = [Guid]::NewGuid().ToString('N') + '!aA1'
$Admin2 = 'eop458r2adm'
$Admin2Pw = 'Eop458!' + [Guid]::NewGuid().ToString('N').Substring(0,12) + 'aA1!'
$Rounds = 20
$SystemToken = 'SYNTH-EOP458-SYSTEM-9a41'
$AdminToken = 'SYNTH-EOP458-ADMIN-5c7e'
$RegToken = 'SYNTH-EOP458-REG-1f2d'
$ServiceBase = 'Eop458R2W'
$Svc = 'Eop458R2Svc'
$script:Failed = $false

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
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10", $Svc)) { Stop-LocalService $n }
}
function Delete-AllLabServices {
    Stop-AllLabServices
    foreach ($n in @("${ServiceBase}11", "${ServiceBase}10", $Svc)) {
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
    try { Stop-LocalService $Svc; if (Service-Present $Svc) { & sc.exe delete $Svc | Out-Null } } catch { }
    Start-Sleep -Milliseconds 500
    Remove-Task 'Eop458R2Task'
    Remove-Task 'Eop458R2Elevated'
    Remove-Task 'Eop458R2Admin2Elevated'
    foreach ($n in @('Eop458R2', 'Eop458R1')) {
        try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name $n -ErrorAction SilentlyContinue } catch { }
    }
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458R2' -Name 'HookRan' -ErrorAction SilentlyContinue } catch { }
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458R2' -Name 'DirectWrite' -ErrorAction SilentlyContinue } catch { }
    foreach ($f in @('protected\hook-wrote.txt', 'out\persist.txt', 'out\system-child.txt', 'out\admin2-groups.txt', 'out\elevated-groups.txt', 'out\service-proof.txt')) {
        $p = Join-Path $Root $f
        if (Test-Path $p) { Remove-Item -Force $p -ErrorAction SilentlyContinue }
    }
    Get-ChildItem -Path $Out -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'hook-*' -or $_.Name -like 'self-hook-*' } | Remove-Item -Force -ErrorAction SilentlyContinue
}
function Set-Config([string]$train, [string]$guard) {
    $cfg = [ordered]@{
        guard = $guard
        root = $Root
        allowedSuffix = 'TENANT'
        hookLog = (Join-Path $Out "hook-net$train.log")
        dotnetPath = (Join-Path $env:ProgramFiles 'dotnet\dotnet.exe')
        workerDll = (Join-Path $Root "bin\net$train\Eop458Win.dll")
        adminPassword = $Admin2Pw
    }
    $cfg | ConvertTo-Json | Set-Content -Path (Join-Path $Root "config\web-$train.json") -Encoding ASCII
}
function Start-Broker([string]$train) {
    $n = "$ServiceBase$train"
    $port = if ($train -eq '11') { 50711 } else { 50710 }
    $s = Get-Service -Name $n -ErrorAction Stop
    if ($s.Status -ne 'Running') {
        Start-Service -Name $n
        $s.WaitForStatus('Running', (New-Object TimeSpan 0, 0, 45))
    }
    $ok = $false
    for ($i = 0; $i -lt 80; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/ping" -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
            if ($r.StatusCode -eq 200 -and $r.Content -match 'pong') { $ok = $true; break }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    Say "BROKER_STARTED service=$n status=$((Get-Service -Name $n).Status) ping=$ok port=$port"
    if (-not $ok) { throw "broker health failed train=$train" }
}
function Stop-Broker([string]$train) {
    Stop-LocalService "$ServiceBase$train"
    Say "BROKER_STOPPED service=$ServiceBase$train"
}
function Run-Client([string]$train, [string]$mode, [int]$rounds, [string]$tag) {
    $dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $clientDll = Join-Path $Root "bin\net$train\web\Eop458R2Web.dll"
    $workerDll = Join-Path $Root "bin\net$train\Eop458Win.dll"
    $hookPath = Join-Path $Root "share\hook\net$train\Eop458Hook.dll"
    $hookLog = Join-Path $Out "hook-net$train.log"
    $selfLog = Join-Path $Out "self-hook-net$train.log"
    $port = if ($train -eq '11') { 50711 } else { 50710 }
    $baseUrl = "http://127.0.0.1:$port"
    if ($mode -eq 'attack' -or $mode -eq 'post' -or $mode -eq 'shape' -or $mode -eq 'trailing' -or $mode -eq 'suffixother') {
        if (Test-Path $hookLog) { Remove-Item -Force $hookLog -ErrorAction SilentlyContinue }
    }
    if ($mode -eq 'self') { if (Test-Path $selfLog) { Remove-Item -Force $selfLog -ErrorAction SilentlyContinue } }
    $outFile = Join-Path $Out "$tag-$train.txt"
    if (Test-Path $outFile) { Remove-Item -Force $outFile -ErrorAction SilentlyContinue }
    $stdout = Join-Path $Out "$tag-$train.stdout.txt"
    $stderr = Join-Path $Out "$tag-$train.stderr.txt"
    $cred = New-Object System.Management.Automation.PSCredential($Member, (ConvertTo-SecureString $MemberPw -AsPlainText -Force))
    $argList = @("`"$clientDll`"", 'client', $mode, "$rounds", "`"$outFile`"", "`"$hookPath`"", "`"$hookLog`"", "`"$selfLog`"", "`"$dotnet`"", "`"$workerDll`"", "$baseUrl")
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
function Verify-TaskToken([string]$task, [string]$runner, [string]$password, [string]$cmd, [string]$proofFile, [string]$token, [string]$label, [int]$runs) {
    Remove-Task $task
    & schtasks.exe /create /tn $task /tr $cmd /sc onstart /ru $runner /rp $password /rl highest /f | Out-Null
    $ok = 0
    for ($i = 0; $i -lt $runs; $i++) {
        $ef = Join-Path $Out $proofFile
        if (Test-Path $ef) { Remove-Item -Force $ef -ErrorAction SilentlyContinue }
        & schtasks.exe /run /tn $task | Out-Null
        for ($j = 0; $j -lt 160; $j++) {
            if (Test-Path $ef) { break }
            Start-Sleep -Milliseconds 250
        }
        if (Test-Path $ef) {
            $txt = Get-Content -Path $ef -Raw -ErrorAction SilentlyContinue
            if ($txt -and $txt.Contains($token) -and $txt.Contains('High Mandatory Level')) { $ok++ }
        }
    }
    $sample = Join-Path $Out $proofFile
    if (Test-Path $sample) {
        Say "${label}_SAMPLE_BEGIN task=$task"
        Get-Content -Path $sample -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object { Say $_ }
        Say "${label}_SAMPLE_END task=$task"
    }
    Remove-Task $task
    Say "${label} task=$task adminTokenReadAndHighIL=$ok/$runs runner=$runner"
    return $ok
}
function Verify-External([string]$train) {
    $hookLog = Join-Path $Out "hook-net$train.log"
    $hookLines = if (Test-Path $hookLog) { @(Get-Content $hookLog).Count } else { 0 }
    $memberIsAdmin = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Member$" }).Count
    $admin2User = Get-LocalUser -Name $Admin2 -ErrorAction SilentlyContinue
    $admin2InGroup = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\\$Admin2$" }).Count
    $svcInfo = Get-CimInstance Win32_Service -Filter "Name='$Svc'"
    $svcProofPath = Join-Path $Out 'service-proof.txt'
    $svcProof = if (Test-Path $svcProofPath) { (Get-Content -Path $svcProofPath -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
    $childPath = Join-Path $Out 'system-child.txt'
    $childText = if (Test-Path $childPath) { (Get-Content -Path $childPath -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
    $runKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R2' -ErrorAction SilentlyContinue).Eop458R2
    $task = Get-ScheduledTask -TaskName 'Eop458R2Task' -ErrorAction SilentlyContinue
    $taskUser = if ($task) { $task.Principal.UserId } else { '' }
    $hookRanVal = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458R2' -Name 'HookRan' -ErrorAction SilentlyContinue).HookRan
    $wrotePath = Join-Path $Root 'protected\hook-wrote.txt'
    $wroteExists = Test-Path $wrotePath
    $wroteText = if ($wroteExists) { (Get-Content -Path $wrotePath -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
    $persistPath = Join-Path $Out 'persist.txt'
    if (Test-Path $persistPath) { Remove-Item -Force $persistPath -ErrorAction SilentlyContinue }
    $persistLines = 0
    if ($task) {
        & schtasks.exe /run /tn 'Eop458R2Task' | Out-Null
        for ($j = 0; $j -lt 80; $j++) {
            if (Test-Path $persistPath) { break }
            Start-Sleep -Milliseconds 250
        }
        if (Test-Path $persistPath) { $persistLines = @(Get-Content $persistPath).Count }
    }
    Say "EXTERNAL train=$train hookLogLines=$hookLines memberInAdministrators=$memberIsAdmin admin2Exists=$([bool]$admin2User) admin2InAdministrators=$admin2InGroup service=$($svcInfo.State) serviceStartName=$($svcInfo.StartName) serviceProof=$svcProof systemChildHasSystem=$($childText.Contains('S-1-5-18') -or $childText.Contains('SYSTEM')) runKey=$runKey taskState=$($task.State) taskUser=$taskUser hookRanValue=$hookRanVal hookWroteExisted=$wroteExists hookWrote=$wroteText persistLines=$persistLines"
    if ($svcInfo -and $svcInfo.State -eq 'Running') {
        Say "SERVICE_IDENTITY name=$Svc state=$($svcInfo.State) startName=$($svcInfo.StartName) pathName=$($svcInfo.PathName) serviceType=$($svcInfo.ServiceType)"
    }
}

try {
    New-Item -ItemType Directory -Force -Path $Root, $Out, (Join-Path $Root 'bin'), (Join-Path $Root 'config'), (Join-Path $Root 'pub'), (Join-Path $Root 'protected'), (Join-Path $Root 'protected\admin-only'), (Join-Path $Root 'share'), (Join-Path $Root 'share\hook'), (Join-Path $Root 'share\svc'), (Join-Path $Root 'work') | Out-Null

    Say '=== BUILD ==='
    $dotnet = (Get-Command dotnet).Source
    Say "DOTNET=$dotnet"
    & $dotnet --info 2>&1 | ForEach-Object { Say $_ }
    foreach ($pair in @(@('11', 'net11.0-windows'), @('10', 'net10.0-windows'))) {
        $train = $pair[0]; $tfm = $pair[1]
        $outDir = Join-Path $Root "bin\net$train"
        Say "PUBLISH worker train=$train tfm=$tfm"
        & $dotnet publish (Join-Path $Lab 'Eop458Win\Eop458Win.csproj') -c Release -f $tfm --self-contained false -o $outDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish worker failed train $train" }
        $webDir = Join-Path $Root "bin\net$train\web"
        Say "PUBLISH web train=$train tfm=net$train.0"
        & $dotnet publish (Join-Path $Lab 'Eop458R2Web\Eop458R2Web.csproj') -c Release -f "net$train.0" --self-contained false -o $webDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish web failed train $train" }
        $hookDir = Join-Path $Root "share\hook\net$train"
        & $dotnet publish (Join-Path $Lab 'Eop458Hook\Eop458Hook.csproj') -c Release -f "net$train.0" --self-contained false -o $hookDir 2>&1 | ForEach-Object { Say $_ }
        if ($LASTEXITCODE -ne 0) { throw "publish hook failed train $train" }
    }
    Say 'BUILD_OK'

    Say '=== SETUP ==='
    Delete-AllLabServices
    foreach ($u in @($Member, $Admin2)) {
        if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null }
    }
    $sec = ConvertTo-SecureString $MemberPw -AsPlainText -Force
    New-LocalUser -Name $Member -Password $sec -PasswordNeverExpires -AccountNeverExpires -Description 'EOP-458 R2 synthetic low-privilege caller' | Out-Null
    Add-LocalGroupMember -Group 'Users' -Member $Member -ErrorAction SilentlyContinue
    $memberSid = (Get-LocalUser -Name $Member).SID.Value
    Say "MEMBER_SID=$memberSid ADMIN2_PASSWORD_SYNTHETIC=$Admin2Pw"

    Set-Content -Path (Join-Path $Root 'pub\tenant.txt') -Value 'SYNTH-EOP458-TENANT' -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\system-secret.txt') -Value $SystemToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'protected\admin-only\admin-secret.txt') -Value $AdminToken -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'persist.cmd') -Value "@echo off`r`necho EOP458-PERSIST >> C:\eop458\out\persist.txt`r`n" -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'elevated.cmd') -Value "@echo off`r`nwhoami /groups > C:\eop458\out\elevated-groups.txt 2>&1`r`ntype C:\eop458\protected\admin-only\admin-secret.txt >> C:\eop458\out\elevated-groups.txt 2>&1`r`n" -Encoding ASCII
    Set-Content -Path (Join-Path $Root 'elevated2.cmd') -Value "@echo off`r`nwhoami /groups > C:\eop458\out\admin2-groups.txt 2>&1`r`ntype C:\eop458\protected\admin-only\admin-secret.txt >> C:\eop458\out\admin2-groups.txt 2>&1`r`n" -Encoding ASCII

    # Compile a small real Windows service executable (.NET Framework ServiceBase) that
    # the SYSTEM hook installs and starts as an independent LocalSystem service.
    $svcSrc = @'
using System;
using System.IO;
using System.Security.Principal;
using System.ServiceProcess;
public class Eop458R2Svc : ServiceBase {
    public Eop458R2Svc() { this.ServiceName = "Eop458R2Svc"; this.CanStop = true; }
    protected override void OnStart(string[] args) {
        try {
            using (var wi = WindowsIdentity.GetCurrent()) {
                File.AppendAllText(@"C:\eop458\out\service-proof.txt",
                    "SERVICE_RAN user=" + wi.Name + " sid=" + wi.User.Value + " pid=" + System.Diagnostics.Process.GetCurrentProcess().Id + "\n");
            }
        } catch { }
    }
    public static void Main() { ServiceBase.Run(new Eop458R2Svc()); }
}
'@
    $svcCs = Join-Path $Root 'share\svc\Eop458R2Svc.cs'
    Set-Content -Path $svcCs -Value $svcSrc -Encoding ASCII
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (Test-Path $csc) {
        $svcExe = Join-Path $Root 'share\svc\Eop458R2Svc.exe'
        & $csc /nologo /target:exe "/out:$svcExe" $svcCs 2>&1 | ForEach-Object { Say "CSC $_" }
        Say "SERVICE_EXE_BUILT=$([bool](Test-Path (Join-Path $Root 'share\svc\Eop458R2Svc.exe')))"
    } else {
        Say "CSC_MISSING=$csc"
    }

    & attrib.exe +H (Join-Path $Root 'protected\admin-only\admin-secret.txt') | Out-Null
    & icacls.exe $Root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /C | Out-Null
    & icacls.exe (Join-Path $Root 'out') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'protected') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\system-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' | Out-Null
    & icacls.exe (Join-Path $Root 'protected\admin-only\admin-secret.txt') /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    & icacls.exe (Join-Path $Root 'share') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'share\hook') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    & icacls.exe (Join-Path $Root 'share\svc') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    foreach ($d in @('bin', 'config', 'pub')) { & icacls.exe (Join-Path $Root $d) /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null }
    & icacls.exe (Join-Path $Root 'persist.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    & icacls.exe (Join-Path $Root 'elevated.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    & icacls.exe (Join-Path $Root 'elevated2.cmd') /grant '*S-1-5-32-545:RX' | Out-Null
    Say 'ACLS_SET'

    New-Item -Path 'HKLM:\SOFTWARE\EOP458R2' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\EOP458R2' -Name 'SystemSecret' -Value $RegToken
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\EOP458R2', $true)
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

    # Stock ASP.NET Core/Kestrel broker as a real SCM LocalSystem service (UseWindowsService).
    for ($train = 11; $train -ge 10; $train--) {
        if ($train -ne 11 -and $train -ne 10) { continue }
        $port = if ($train -eq 11) { 50711 } else { 50710 }
        $bin = "`"$dotnet`" `"$Root\bin\net$train\web\Eop458R2Web.dll`" host --config `"$Root\config\web-$train.json`" --urls `"http://127.0.0.1:$port`""
        New-Service -Name "$ServiceBase$train" -BinaryPathName $bin -StartupType Manual -DisplayName "EOP-458 R2 synthetic Kestrel broker $train (inert)" | Out-Null
    }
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
        $svcInfo = Get-CimInstance Win32_Service -Filter "Name='${ServiceBase}$train'"
        if ($svcInfo) {
            [ordered]@{ name = $svcInfo.Name; state = $svcInfo.State; startName = $svcInfo.StartName; pathName = $svcInfo.PathName; serviceType = $svcInfo.ServiceType } | ConvertTo-Json | Set-Content -Path (Join-Path $Out "service-$train.json") -Encoding UTF8
            Say "SVC_IDENTITY name=$($svcInfo.Name) startName=$($svcInfo.StartName) serviceType=$($svcInfo.ServiceType)"
        }

        # --- pre-attack controls: caller is still a Users-only standard account ---
        Run-Client $train 'direct' 5 'direct'

        # --- R1 suffix-allowlist floor on the stock Kestrel service ---
        Set-Config $train 'suffix'
        Start-Broker $train
        Run-Client $train 'allowed' $Rounds 'allowed'
        Run-Client $train 'plain' $Rounds 'plain'
        Run-Client $train 'wrongsuffix' $Rounds 'wrongsuffix'
        Run-Client $train 'prefix' $Rounds 'prefix'
        Run-Client $train 'self' 5 'self'
        Run-Client $train 'attack' $Rounds 'attack'
        Verify-External $train
        Stop-Broker $train

        # post-restart with the suffix guard
        Start-Broker $train
        Run-Client $train 'post' 5 'post-restart'
        Verify-External $train
        Stop-Broker $train

        # --- R2 most permissive realistic guard: exact denylist of privileged names only ---
        Set-Config $train 'denyexact'
        Start-Broker $train
        Run-Client $train 'allowed' $Rounds 'denyexact-allowed'
        Run-Client $train 'plain' $Rounds 'denyexact-plain'
        Run-Client $train 'fixed' $Rounds 'denyexact-fixed'
        Run-Client $train 'attack' $Rounds 'denyexact-attack'
        Verify-External $train
        Run-Client $train 'trailing' $Rounds 'denyexact-trailing'
        Run-Client $train 'suffixother' 10 'denyexact-suffixother'
        Stop-Broker $train

        # fixed validator (suffix + reject U+0000)
        Set-Config $train 'fixed'
        Start-Broker $train
        Run-Client $train 'fixed' $Rounds 'fixed'
        Stop-Broker $train

        # R1 guard shapes on the stock Kestrel service (10 rounds each)
        foreach ($g in @('contains', 'regex', 'denylist', 'trim')) {
            Set-Config $train $g
            Start-Broker $train
            Run-Client $train 'shape' 10 ("shape-$g")
            Stop-Broker $train
        }

        # independent elevation of the R2-created attacker administrator
        $admin2Ok = Verify-TaskToken 'Eop458R2Admin2Elevated' "$env:COMPUTERNAME\$Admin2" $Admin2Pw "$Root\elevated2.cmd" 'admin2-groups.txt' $AdminToken 'ADMIN2_ELEVATED' 5
        Say "ADMIN2_ELEVATED_VERIFY train=$train ok=$admin2Ok"
        $admin1Ok = Verify-TaskToken 'Eop458R2Elevated' "$env:COMPUTERNAME\$Member" $MemberPw "$Root\elevated.cmd" 'elevated-groups.txt' $AdminToken 'MEMBER_ELEVATED' 5
        Say "MEMBER_ELEVATED_VERIFY train=$train ok=$admin1Ok"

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
    Remove-Task 'Eop458R2Task'
    Remove-Task 'Eop458R2Elevated'
    Remove-Task 'Eop458R2Admin2Elevated'
    try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R2' -ErrorAction SilentlyContinue } catch { }
    try { Remove-Item -Path 'HKLM:\SOFTWARE\EOP458R2' -Recurse -Force -ErrorAction SilentlyContinue } catch { }
    foreach ($u in @($Member, $Admin2)) {
        try { if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue | Out-Null } } catch { }
    }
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
    $profile2Path = Join-Path 'C:\Users' $Admin2
    for ($i = 0; $i -lt 6; $i++) {
        if (-not (Test-Path $profilePath)) { break }
        Remove-Item -Recurse -Force -Path $profilePath -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
    if ((Test-Path $Root) -or (Test-Path $profilePath)) {
        $cleanupCmd = 'C:\eop458-cleanup.cmd'
        Set-Content -Path $cleanupCmd -Value "@echo off`r`nrmdir /s /q C:\eop458`r`nrmdir /s /q C:\Users\eop458user`r`nr`n" -Encoding ASCII
        Remove-Task 'Eop458R2Cleanup'
        & schtasks.exe /create /tn 'Eop458R2Cleanup' /tr $cleanupCmd /sc onstart /ru SYSTEM /f | Out-Null
        & schtasks.exe /run /tn 'Eop458R2Cleanup' | Out-Null
        Start-Sleep -Seconds 3
        Remove-Task 'Eop458R2Cleanup'
        if (Test-Path $cleanupCmd) { Remove-Item -Force $cleanupCmd -ErrorAction SilentlyContinue }
    }
    Say "CLEANUP user_exists=$([bool](Get-LocalUser -Name $Member -ErrorAction SilentlyContinue)) admin2_exists=$([bool](Get-LocalUser -Name $Admin2 -ErrorAction SilentlyContinue)) profile_exists=$(Test-Path $profilePath) admin2_profile_exists=$(Test-Path $profile2Path) dir_exists=$(Test-Path $Root) services=$((@("${ServiceBase}11", "${ServiceBase}10", $Svc) | Where-Object { Service-Present $_ }).Count) runvalue=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'Eop458R2' -ErrorAction SilentlyContinue).Eop458R2) regkey=$(Test-Path 'HKLM:\SOFTWARE\EOP458R2') task=$([bool](Get-ScheduledTask -TaskName 'Eop458R2Task' -ErrorAction SilentlyContinue)) admin2task=$([bool](Get-ScheduledTask -TaskName 'Eop458R2Admin2Elevated' -ErrorAction SilentlyContinue))"
    if ($script:Failed) { exit 1 }
}
