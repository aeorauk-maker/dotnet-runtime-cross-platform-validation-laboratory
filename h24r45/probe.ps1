# H24 R45 - inert Windows file-based-app artifacts custody chain probe (synthetic canaries only).
# No real secrets, no customer data, no third-party systems. One factor across arms: the victim context.
param(
  [Parameter(Mandatory = $true)][ValidateSet('setup','phase1','plantpre','victimsvc1','plantpost','victimsvc2','victimsys','report','work')][string]$Phase,
  [string]$Who = 'svc',
  [string]$Round = '1'
)

$ErrorActionPreference = 'Continue'
$Root = 'C:\h24r45'
$Out  = Join-Path $Root 'out'
$Pw   = 'H24R45-Inert-Canary!42'

function Mark([string]$s) { Write-Host "H24R45_MARK $s" }
function Dn([string]$sdk) {
  if ($sdk -eq '10') { return (Join-Path $Root 'dotnet10\dotnet.exe') }
  return (Join-Path $Root 'dotnet11\dotnet.exe')
}
function LeafFor([string]$app) {
  $fileName = [IO.Path]::GetFileNameWithoutExtension($app)
  $sha = [Security.Cryptography.SHA256]::Create()
  $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($app.ToUpperInvariant())) | ForEach-Object { $_.ToString('x2') })
  return "$fileName-$hash"
}
function PropsXml([string]$label, [string]$canary) {
  $p = @'
<Project>
  <Target Name="H24R45Canary" BeforeTargets="PrepareForBuild">
    <Message Importance="high" Text="H24R45-PLANT-IMPORTED @@LABEL@@" />
    <WriteLinesToFile File="@@CANARY@@" Lines="H24R45-EVAL-RAN label=@@LABEL@@ user=$(USERNAME) proj=$(MSBuildProjectFile)" Overwrite="true" />
  </Target>
</Project>
'@
  return $p.Replace('@@LABEL@@', $label).Replace('@@CANARY@@', $canary)
}
function Log([string]$file, [string]$s) {
  $p = Join-Path $Out $file
  try { Add-Content -Path $p -Value $s -ErrorAction Stop } catch {
    try { Set-Content -Path $p -Value $s -ErrorAction SilentlyContinue } catch {}
  }
  Mark $s
}
function CanaryState([string]$name) {
  $p = Join-Path $Out $name
  if (Test-Path $p) {
    $o = (Get-Acl $p -ErrorAction SilentlyContinue).Owner
    return "PRESENT owner=$o content=$((Get-Content $p -Raw -ErrorAction SilentlyContinue).Trim())"
  }
  return 'ABSENT'
}
function RunAsCred([string]$user, [string]$phaseArg, [string]$whoArg, [string]$outFile, [int]$timeoutSec = 900) {
  Remove-Item (Join-Path $Out $outFile) -Force -ErrorAction SilentlyContinue
  $cred = [System.Management.Automation.PSCredential]::new($user, (ConvertTo-SecureString $Pw -AsPlainText -Force))
  $p = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$Root\probe.ps1",'-Phase',$phaseArg,'-Who',$whoArg) `
        -Credential $cred -WorkingDirectory $Root -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
  if ($p) { $null = $p.Handle; $p.WaitForExit($timeoutSec * 1000) | Out-Null }
  Start-Sleep -Seconds 2
  Mark "CRED_$whoArg EXITED=$($p.HasExited) CODE=$($p.ExitCode)"
  if (Test-Path (Join-Path $Out $outFile)) { Get-Content (Join-Path $Out $outFile) | ForEach-Object { Mark "OUT_$whoArg $_" } }
  else { Mark "OUT_$whoArg ABSENT" }
}
function RunAsTask([string]$taskName, [string]$who, [string]$phaseArg, [string]$whoArg, [string]$roundArg, [string]$outFile, [int]$timeoutSec = 900) {
  Remove-Item (Join-Path $Out $outFile) -Force -ErrorAction SilentlyContinue
  $arg = "-NoProfile -ExecutionPolicy Bypass -File $Root\probe.ps1 -Phase $phaseArg -Who $whoArg -Round $roundArg"
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $Root
  $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
  Start-ScheduledTask -TaskName $taskName
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
    Start-Sleep -Seconds 3
    $state = (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State
    if ($state -ne 'Running') { break }
  }
  Start-Sleep -Seconds 2
  Mark "TASK_$taskName STATE=$((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State) ELAPSED=$([int]$sw.Elapsed.TotalSeconds)s"
  if (Test-Path (Join-Path $Out $outFile)) { Get-Content (Join-Path $Out $outFile) | ForEach-Object { Mark "OUT_$whoArg $_" } }
  else { Mark "OUT_$whoArg ABSENT" }
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}
function EnsureUsers() {
  $pw = ConvertTo-SecureString $Pw -AsPlainText -Force
  foreach ($u in @('h24atk','h24svc')) {
    if (-not (Get-LocalUser -Name $u -ErrorAction SilentlyContinue)) {
      New-LocalUser -Name $u -Password $pw -PasswordNeverExpires -AccountNeverExpires -Description 'H24 R45 inert canary' | Out-Null
    }
    Add-LocalGroupMember -Group 'Users' -Member $u -ErrorAction SilentlyContinue
  }
}

# ---------------- phases ----------------

if ($Phase -eq 'setup') {
  New-Item -ItemType Directory -Force -Path $Out | Out-Null
  icacls $Root /grant 'Users:(OI)(CI)RX' | Out-Null
  icacls $Out /grant 'Users:(OI)(CI)F' | Out-Null
  EnsureUsers
  Mark "SETUP_USERS=$((net user h24atk 2>&1 | Select-String -Pattern 'Local Group|Local group' | Out-String).Trim())"
  Mark "SETUP_USERS2=$((net user h24svc 2>&1 | Select-String -Pattern 'Local Group|Local group' | Out-String).Trim())"

  # inert apps: plain file-based apps (no directives)
  $apps = @{
    'pc10\pc.cs'        = 'Console.WriteLine("H24R45_PC_APP_RAN user=" + Environment.UserName);'
    'pc11\pc.cs'        = 'Console.WriteLine("H24R45_PC_APP_RAN user=" + Environment.UserName);'
    'svc10\pre.cs'      = 'Console.WriteLine("H24R45_SVC_PRE_RAN user=" + Environment.UserName);'
    'svc10\post.cs'     = 'Console.WriteLine("H24R45_SVC_POST_RAN user=" + Environment.UserName);'
    'svc10\ctl.cs'      = 'Console.WriteLine("H24R45_SVC_CTL_RAN user=" + Environment.UserName);'
    'svc11\pre.cs'      = 'Console.WriteLine("H24R45_SVC_PRE_RAN user=" + Environment.UserName);'
    'svc11\post.cs'     = 'Console.WriteLine("H24R45_SVC_POST_RAN user=" + Environment.UserName);'
    'svc11\ctl.cs'      = 'Console.WriteLine("H24R45_SVC_CTL_RAN user=" + Environment.UserName);'
    'sys10\syspre.cs'   = 'Console.WriteLine("H24R45_SYS_PRE_RAN user=" + Environment.UserName);'
    'sys11\syspre.cs'   = 'Console.WriteLine("H24R45_SYS_PRE_RAN user=" + Environment.UserName);'
  }
  foreach ($rel in $apps.Keys) {
    $full = Join-Path $Root $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $full) | Out-Null
    Set-Content -Path $full -Value $apps[$rel] -Encoding utf8
  }
  $bp = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class H24R45BaseProbe
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetTempPathW(uint nBufferLength, StringBuilder lpBuffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetTempPath2W(uint nBufferLength, StringBuilder lpBuffer);
    public static void Main()
    {
        Console.WriteLine("H24R45_BP_USER=" + Environment.UserName);
        Console.WriteLine("H24R45_BP_OS=" + RuntimeInformation.OSDescription);
        Console.WriteLine("H24R45_BP_TEMPPATH=" + Path.GetTempPath());
        Console.WriteLine("H24R45_BP_TEMPENV=" + Environment.GetEnvironmentVariable("TEMP"));
        Console.WriteLine("H24R45_BP_TMPENV=" + Environment.GetEnvironmentVariable("TMP"));
        Console.WriteLine("H24R45_BP_LOCALAPPDATA=" + Environment.GetEnvironmentVariable("LOCALAPPDATA"));
        var sb1 = new StringBuilder(1024);
        uint r1 = GetTempPathW((uint)sb1.Capacity, sb1);
        Console.WriteLine("H24R45_BP_GETTEMPPATHW=" + (r1 == 0 ? ("ERR:" + Marshal.GetLastWin32Error()) : sb1.ToString()));
        try
        {
            var sb2 = new StringBuilder(1024);
            uint r2 = GetTempPath2W((uint)sb2.Capacity, sb2);
            Console.WriteLine("H24R45_BP_GETTEMPPATH2W=" + (r2 == 0 ? ("ERR:" + Marshal.GetLastWin32Error()) : sb2.ToString()));
        }
        catch (Exception e)
        {
            Console.WriteLine("H24R45_BP_GETTEMPPATH2W=ABSENT " + e.GetType().Name);
        }
        IntPtr k = NativeLibrary.Load("kernel32.dll");
        IntPtr f;
        Console.WriteLine("H24R45_BP_EXPORT_GETTEMPPATH2W=" + NativeLibrary.TryGetExport(k, "GetTempPath2W", out f));
    }
}
'@
  Set-Content -Path (Join-Path $Root 'baseprobe.cs') -Value $bp -Encoding utf8
  icacls $Root /grant 'Users:(OI)(CI)RX' | Out-Null
  foreach ($base in @('C:\Windows\Temp', 'C:\Windows\SystemTemp')) {
    $acl = Get-Acl $base -ErrorAction SilentlyContinue
    Mark "ACL_BASE=$base OWNER=$($acl.Owner)"
    if ($acl) { foreach ($ace in $acl.Access) { Mark "ACL_ACE $base $($ace.IdentityReference)|$($ace.AccessControlType)|$($ace.FileSystemRights)|inh=$($ace.IsInherited)" } }
    Mark "ICACLS $base = $((icacls $base 2>&1) -join ' ; ')"
  }
  Mark 'SETUP_DONE'
  exit 0
}

if ($Phase -eq 'phase1') {
  # Positive control: same principal (admin), MSBuild-build of a file-based app imports a wildcard
  # extension props planted in the artifacts obj dir (the R43 method, re-measured on Windows).
  foreach ($sdk in @('10','11')) {
    $dn = Dn $sdk
    $app = Join-Path $Root "pc$sdk\pc.cs"
    $canary = Join-Path $Out "canary-pc$sdk.txt"
    Remove-Item $canary -Force -ErrorAction SilentlyContinue
    $log1 = Join-Path $Out "phase1-$sdk-build1.log"
    & $dn build $app -v:m *> $log1
    $rc1 = $LASTEXITCODE
    $temp = [IO.Path]::GetTempPath()
    Mark "PHASE1 SDK=$sdk BUILD1_RC=$rc1 TEMP=$temp"
    $leafPath = Join-Path $temp (Join-Path 'dotnet\runfile' (LeafFor $app))
    if (-not (Test-Path $leafPath)) {
      $leafPath = (Get-ChildItem (Join-Path $temp 'dotnet\runfile') -Directory -Filter "pc-*" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
    }
    if (-not $leafPath) {
      Mark "PHASE1 SDK=$sdk LEAF=MISSING"
      Get-Content $log1 -ErrorAction SilentlyContinue | Select-Object -Last 8 | ForEach-Object { Mark "PHASE1_LOG1 $sdk $_" }
      continue
    }
    $obj = Join-Path $leafPath 'obj'
    $g = Get-ChildItem $obj -Filter '*.nuget.g.props' -ErrorAction SilentlyContinue | Select-Object -First 1
    $pj = if ($g) { $g.Name -replace '\.nuget\.g\.props$','' } else { 'pc.cs.csproj' }
    $plant = Join-Path $obj "$pj.h24r45.props"
    Set-Content -Path $plant -Value (PropsXml "pc$sdk" $canary) -Encoding utf8
    Mark "PHASE1 SDK=$sdk LEAF=$leafPath PJ=$pj PLANT=$plant"
    $log2 = Join-Path $Out "phase1-$sdk-build2.log"
    & $dn build $app --no-restore -v:m *> $log2
    $rc2 = $LASTEXITCODE
    $imported = (Select-String -Path $log2 -Pattern 'H24R45-PLANT-IMPORTED' -ErrorAction SilentlyContinue | Measure-Object).Count
    Mark "PHASE1 SDK=$sdk BUILD2_RC=$rc2 IMPORTED=$imported CANARY=$(CanaryState "canary-pc$sdk.txt")"
    if ($imported -eq 0) { Get-Content $log2 -ErrorAction SilentlyContinue | Select-Object -Last 8 | ForEach-Object { Mark "PHASE1_LOG2 $sdk $_" } }
  }
  Mark 'PHASE1_DONE'
  exit 0
}

if ($Phase -eq 'plantpre') {
  RunAsCred -user 'h24atk' -phaseArg 'work' -whoArg 'atk-pre' -outFile 'atk-pre.out'
  Mark 'PLANTPRE_DONE'
  exit 0
}

if ($Phase -eq 'victimsvc1') {
  RunAsCred -user 'h24svc' -phaseArg 'work' -whoArg 'svc' -outFile 'svc-round1.out'
  Mark 'VICTIMSVC1_DONE'
  exit 0
}

if ($Phase -eq 'plantpost') {
  RunAsCred -user 'h24atk' -phaseArg 'work' -whoArg 'atk-post' -outFile 'atk-post.out'
  Mark 'PLANTPOST_DONE'
  exit 0
}

if ($Phase -eq 'victimsvc2') {
  RunAsCred -user 'h24svc' -phaseArg 'work' -whoArg 'svc' -outFile 'svc-round2.out'
  Mark 'VICTIMSVC2_DONE'
  exit 0
}

if ($Phase -eq 'victimsys') {
  RunAsTask -taskName 'H24R45VictimSys' -who 'SYSTEM' -phaseArg 'work' -whoArg 'sys' -roundArg '1' -outFile 'sys-round1.out'
  Mark 'VICTIM_SYS_DONE'
  exit 0
}

if ($Phase -eq 'work') {
  if ($Who -eq 'atk-pre') {
    foreach ($sdk in @('10','11')) {
      $leafSvc = Join-Path 'C:\Windows\Temp\dotnet\runfile' (LeafFor (Join-Path $Root "svc$sdk\pre.cs"))
      $leafSys = Join-Path 'C:\Windows\Temp\dotnet\runfile' (LeafFor (Join-Path $Root "sys$sdk\syspre.cs"))
      foreach ($pair in @(@($leafSvc, "svc$sdk-pre", "canary-svc$sdk-pre.txt", 'pre.cs.csproj'),
                          @($leafSys, "sys$sdk", "canary-sys$sdk.txt", 'syspre.cs.csproj'))) {
        $leaf = $pair[0]; $label = $pair[1]; $canary = Join-Path $Out $pair[2]; $proj = $pair[3]
        try {
          New-Item -ItemType Directory -Force -Path (Join-Path $leaf 'obj') -ErrorAction Stop | Out-Null
          icacls (Join-Path 'C:\Windows\Temp\dotnet') /grant 'Users:(OI)(CI)F' /T /Q | Out-Null
          icacls $leaf /grant 'Users:(OI)(CI)F' /T /Q | Out-Null
          Set-Content -Path (Join-Path $leaf "obj\$proj.h24r45.props") -Value (PropsXml $label $canary) -Encoding utf8
          Log 'atk-pre.out' "ATK_PLANT_OK label=$label leaf=$leaf canary=$canary"
        } catch {
          Log 'atk-pre.out' "ATK_PLANT_FAIL label=$label err=$($_.Exception.Message)"
        }
      }
      # direct attempt against the secure base (expected DENIED)
      $sysLeaf = Join-Path 'C:\Windows\SystemTemp\dotnet\runfile' (LeafFor (Join-Path $Root "sys$sdk\syspre.cs"))
      try {
        New-Item -ItemType Directory -Force -Path (Join-Path $sysLeaf 'obj') -ErrorAction Stop | Out-Null
        Log 'atk-pre.out' "ATK_SYSTEMTEMP_WRITE sdk=$sdk OK_UNEXPECTED=$sysLeaf"
      } catch {
        Log 'atk-pre.out' "ATK_SYSTEMTEMP_WRITE sdk=$sdk DENIED $($_.Exception.Message)"
      }
    }
    Log 'atk-pre.out' 'ATK_PRE_DONE'
    exit 0
  }

  if ($Who -eq 'atk-post') {
    foreach ($sdk in @('10','11')) {
      $leaf = Join-Path 'C:\Windows\Temp\dotnet\runfile' (LeafFor (Join-Path $Root "svc$sdk\post.cs"))
      $canary = Join-Path $Out "canary-svc$sdk-post.txt"
      try {
        if (-not (Test-Path (Join-Path $leaf 'obj'))) {
          Log 'atk-post.out' "ATK_POST_MISSING sdk=$sdk leaf=$leaf"
          continue
        }
        icacls $leaf /grant 'Users:(OI)(CI)F' /T /Q | Out-Null
        Set-Content -Path (Join-Path $leaf 'obj\post.cs.csproj.h24r45.props') -Value (PropsXml "svc$sdk-post" $canary) -Encoding utf8
        Log 'atk-post.out' "ATK_POST_OK sdk=$sdk leaf=$leaf canary=$canary"
      } catch {
        Log 'atk-post.out' "ATK_POST_FAIL sdk=$sdk err=$($_.Exception.Message)"
      }
    }
    Log 'atk-post.out' 'ATK_POST_DONE'
    exit 0
  }

  if ($Who -eq 'svc') {
    $env:TEMP = 'C:\Windows\Temp'
    $env:TMP  = 'C:\Windows\Temp'
    $env:DOTNET_CLI_HOME = Join-Path $Root 'svchome'
    $env:DOTNET_NOLOGO = '1'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $log = "svc-round$Round.out"
    Log $log "SVC_ROUND=$Round USER=$([Environment]::UserName) TEMPENV=$env:TEMP"
    if ($Round -eq '1') {
      foreach ($sdk in @('10','11')) {
        $dn = Dn $sdk
        $bp = & $dn run (Join-Path $Root 'baseprobe.cs') 2>&1
        Log $log "BASEPROBE sdk=$sdk rc=$LASTEXITCODE"
        $bp | Select-Object -Last 12 | ForEach-Object { Log $log "BP_SVC$sdk $_" }
        $pre = Join-Path $Root "svc$sdk\pre.cs"
        $ctl = Join-Path $Root "svc$sdk\ctl.cs"
        $post = Join-Path $Root "svc$sdk\post.cs"
        & $dn build $pre -v:m *> (Join-Path $Out "svc-$sdk-pre-build.log")
        Log $log "SVC SDK=$sdk PRE_R1_RC=$LASTEXITCODE CANARY_PRE=$(CanaryState "canary-svc$sdk-pre.txt")"
        & $dn build $ctl -v:m *> (Join-Path $Out "svc-$sdk-ctl-build.log")
        Log $log "SVC SDK=$sdk CTL_RC=$LASTEXITCODE CANARY_CTL=$(CanaryState "canary-svc$sdk-ctl.txt")"
        & $dn build $post -v:m *> (Join-Path $Out "svc-$sdk-post-r1.log")
        Log $log "SVC SDK=$sdk POST_R1_RC=$LASTEXITCODE CANARY_POST=$(CanaryState "canary-svc$sdk-post.txt")"
      }
    } else {
      foreach ($sdk in @('10','11')) {
        $dn = Dn $sdk
        $post = Join-Path $Root "svc$sdk\post.cs"
        & $dn build $post --no-restore -v:m *> (Join-Path $Out "svc-$sdk-post-r2.log")
        $imp = (Select-String -Path (Join-Path $Out "svc-$sdk-post-r2.log") -Pattern 'H24R45-PLANT-IMPORTED' -ErrorAction SilentlyContinue | Measure-Object).Count
        Log $log "SVC SDK=$sdk POST_R2_RC=$LASTEXITCODE IMPORTED=$imp CANARY_POST=$(CanaryState "canary-svc$sdk-post.txt")"
      }
    }
    Log $log "SVC_ROUND_DONE=$Round"
    exit 0
  }

  if ($Who -eq 'sys') {
    $env:TEMP = 'C:\Windows\Temp'
    $env:TMP  = 'C:\Windows\Temp'
    $env:DOTNET_CLI_HOME = Join-Path $Root 'syshome'
    $env:DOTNET_NOLOGO = '1'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $log = "sys-round$Round.out"
    Log $log "SYS_ROUND=$Round USER=$([Environment]::UserName) TEMPENV=$env:TEMP"
    foreach ($sdk in @('10','11')) {
      $dn = Dn $sdk
      $bp = & $dn run (Join-Path $Root 'baseprobe.cs') 2>&1
      Log $log "BASEPROBE sdk=$sdk rc=$LASTEXITCODE"
      $bp | Select-Object -Last 12 | ForEach-Object { Log $log "BP_SYS$sdk $_" }
      $app = Join-Path $Root "sys$sdk\syspre.cs"
      & $dn build $app -v:m *> (Join-Path $Out "sys-$sdk-build.log")
      Log $log "SYS SDK=$sdk BUILD_RC=$LASTEXITCODE CANARY_SYS=$(CanaryState "canary-sys$sdk.txt")"
    }
    Log $log "SYS_ROUND_DONE=$Round"
    exit 0
  }
  exit 0
}

if ($Phase -eq 'report') {
  Mark "REPORT_USER=$([Environment]::UserName)"
  foreach ($f in @('atk-pre.out','svc-round1.out','atk-post.out','svc-round2.out','sys-round1.out')) {
    $p = Join-Path $Out $f
    if (Test-Path $p) { Get-Content $p | ForEach-Object { Mark "REPORT_$f $_" } } else { Mark "REPORT_$f ABSENT" }
  }
  foreach ($c in @('canary-pc10.txt','canary-pc11.txt','canary-svc10-pre.txt','canary-svc11-pre.txt','canary-svc10-ctl.txt','canary-svc11-ctl.txt','canary-svc10-post.txt','canary-svc11-post.txt','canary-sys10.txt','canary-sys11.txt')) {
    Mark "REPORT_CANARY $c = $(CanaryState $c)"
  }
  foreach ($base in @('C:\Windows\Temp', 'C:\Windows\SystemTemp')) {
    $d = Join-Path $base 'dotnet\runfile'
    if (Test-Path $d) {
      Get-ChildItem $d -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $o = (Get-Acl $_.FullName -ErrorAction SilentlyContinue).Owner
        $props = Get-ChildItem (Join-Path $_.FullName 'obj') -Filter '*.props' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object
        Mark "REPORT_LEAF base=$base name=$($_.Name) owner=$o props=$($props -join ',')"
      }
    } else { Mark "REPORT_LEAF_BASE_ABSENT=$d" }
  }
  foreach ($p in @('C:\Windows\Temp\dotnet', 'C:\Windows\Temp\dotnet\runfile')) {
    if (Test-Path $p) { Mark "REPORT_ICACLS $p = $((icacls $p 2>&1) -join ' ; ')" }
  }
  Mark 'REPORT_DONE'
  exit 0
}

Mark "UNKNOWN_PHASE=$Phase"
exit 1
