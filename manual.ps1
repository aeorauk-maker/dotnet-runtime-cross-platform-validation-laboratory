$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = 'C:\eop425r4'
$src = $PSScriptRoot
$out = Join-Path $root 'out'
$bin = Join-Path $root 'bin\net11.0'
$user = 'eopl425r4u'
$tag = 'M1'
$port = 16601
New-Item -ItemType Directory -Force -Path $out, $bin, "$root\svc", "$root\trusted", "$root\logs" | Out-Null

function Log([string]$m) {
  $line = "$(Get-Date -Format o) $m"
  Write-Host $line
  Add-Content -Path (Join-Path $out 'manual-driver.log') -Value $line
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
Log "MANUAL_START identity=$me OS=$([Environment]::OSVersion.VersionString)"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'manual.ps1 must run from an elevated PowerShell session' }

if (-not (Test-Path (Join-Path $bin 'eop425r4.exe'))) {
  Log 'BUILD_BEGIN net11.0'
  & dotnet publish (Join-Path $src 'lab\Eop425R4\Eop425R4.csproj') -c Release -f net11.0 -r win-x64 --self-contained false -o $bin --nologo *> (Join-Path $out 'manual-build.log')
  if ($LASTEXITCODE -ne 0) { Get-Content (Join-Path $out 'manual-build.log') -Tail 80; throw 'publish net11.0 failed' }
  Log 'BUILD_OK net11.0'
}
Copy-Item (Join-Path $src 'lab\Eop425R4\launch.ps1') (Join-Path $root 'launch.ps1') -Force
& icacls.exe $root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q *> $null
& icacls.exe $out /grant '*S-1-5-32-545:(OI)(CI)M' /T /Q *> $null
Start-Service seclogon -ErrorAction SilentlyContinue

$password = 'R4m' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '!aA1'
& net.exe user $user /delete 2>$null | Out-Null
& net.exe user $user $password /add /y *> $null
if ($LASTEXITCODE -ne 0) { throw 'net user add failed' }
& net.exe localgroup Users $user /add *> $null
$sid = (New-Object System.Security.Principal.NTAccount($user)).Translate([System.Security.Principal.SecurityIdentifier]).Value
$groups = (& net.exe user $user | Select-String 'Local Group Memberships' | Out-String).Trim()
Log "USER_CREATED user=$user sid=$sid groups=$groups"

$guid = [Guid]::NewGuid().ToString('N')
Log "MANUAL_TAG tag=$tag guid=$guid port=$port"
& (Join-Path $bin 'eop425r4.exe') cleanup $tag $guid $root *> (Join-Path $out 'manual-cleanup-pre.log')

& (Join-Path $bin 'eop425r4.exe') manual-setup $tag $guid $root $port 2>&1 | Tee-Object -FilePath (Join-Path $out 'manual-setup.log')
if ($LASTEXITCODE -ne 0) { throw 'manual-setup failed' }
$health = Invoke-RestMethod -Uri "http://127.0.0.1:$port/healthz" -TimeoutSec 15
Log ("HEALTH " + ($health | ConvertTo-Json -Compress))

$sddl = "O:SYG:SYD:P(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)(A;;GA;;;$sid)"
$rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
$bytes = New-Object byte[] $rsd.BinaryLength
$rsd.GetBinaryForm($bytes, 0)
$value64 = [Convert]::ToBase64String($bytes)
function B64([string]$s) { return [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($s)) }

$arms = @(
  @{ Name = 'attack'; Idx = 0; Property = "Security Descr`0AllowedMeta"; Options = 4 },
  @{ Name = 'plain';  Idx = 1; Property = 'Security Descr'; Options = 4 },
  @{ Name = 'wrong';  Idx = 2; Property = "Security Descr`0Unapproved"; Options = 4 },
  @{ Name = 'safe';   Idx = 3; Property = 'TenantAllowedMeta'; Options = 0x40000000 }
)
foreach ($a in $arms) {
  $body = [ordered]@{ type = 'P'; index = $a.Idx; name64 = (B64 $a.Property); value64 = $value64; options = $a.Options }
  Set-Content -Path (Join-Path $out ("body-" + $a.Name + ".json")) -Value ($body | ConvertTo-Json -Compress) -Encoding ASCII -NoNewline
}

$cred = New-Object System.Management.Automation.PSCredential($user, (ConvertTo-SecureString $password -AsPlainText -Force))
function Invoke-CurlAsUser([string]$arm) {
  $resp = Join-Path $out "response-$arm.json"
  $status = Join-Path $out "status-$arm.txt"
  Remove-Item $resp, $status, (Join-Path $out "err-$arm.txt") -ErrorAction SilentlyContinue
  $cmd = @"
@echo off
curl.exe -sS -o "$resp" -w "%%{http_code}" -X POST "http://127.0.0.1:$port/metadata/set" -H "Content-Type: application/json" --data-binary "@$out\body-$arm.json" > "$status" 2> "$out\err-$arm.txt"
"@
  $cmdPath = Join-Path $out "curl-$arm.cmd"
  Set-Content -Path $cmdPath -Value $cmd -Encoding ASCII
  $p = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $cmdPath) -Credential $cred -WorkingDirectory $out -WindowStyle Hidden -PassThru
  $p.WaitForExit()
  Start-Sleep -Milliseconds 300
  $st = Get-Content $status -Raw -ErrorAction SilentlyContinue
  if ($null -eq $st) { $st = '' }
  $raw = Get-Content $resp -Raw -ErrorAction SilentlyContinue
  if ($null -eq $raw) { $raw = '{}' }
  Log "HTTP arm=$arm status=$($st.Trim()) body=$raw"
  return @{ status = $st.Trim(); json = ($raw | ConvertFrom-Json); raw = $raw }
}
$ps = (Get-Command pwsh -ErrorAction SilentlyContinue).Source
if (-not $ps) { $ps = (Get-Command powershell.exe).Source }
function Invoke-CheckAsUser([string]$label, [int]$idx) {
  $json = Join-Path $out "manual-check-$label.json"
  Remove-Item $json -ErrorAction SilentlyContinue
  & $ps -NoProfile -File (Join-Path $root 'launch.ps1') -Exe (Join-Path $bin 'eop425r4.exe') -Arguments "manual-check $tag $guid $root P $idx $label" -User $user -Password $password -WorkingDirectory $root *> (Join-Path $out "manual-check-$label.log")
  if (-not (Test-Path $json)) { throw "manual-check $label produced no output" }
  $j = Get-Content $json -Raw | ConvertFrom-Json
  $item = $j.Items[0]
  Log ("CHECK label=$label user=$($j.User) isAdmin=$($j.IsAdmin) isSystem=$($j.IsSystem) open=$($item.Fields.open) sidInDacl=$($item.Fields.sidInDacl) sign=$($item.Fields.sign)")
  return $j
}

$before = Invoke-CheckAsUser 'before' 0
$attack = Invoke-CurlAsUser 'attack'
$after = Invoke-CheckAsUser 'after' 0
$plain = Invoke-CurlAsUser 'plain'
$plainCheck = Invoke-CheckAsUser 'plain' 1
$wrong = Invoke-CurlAsUser 'wrong'
$wrongCheck = Invoke-CheckAsUser 'wrong' 2
$safe = Invoke-CurlAsUser 'safe'
$safeCheck = Invoke-CheckAsUser 'safe' 3

$beforeItem = $before.Items[0]
$afterItem = $after.Items[0]
$plainItem = $plainCheck.Items[0]
$wrongItem = $wrongCheck.Items[0]
$safeItem = $safeCheck.Items[0]
$ok = $true
$fails = @()
if ($beforeItem.Fields.open -notlike 'DENIED*' -or $beforeItem.Fields.sign -notlike 'DENIED*') { $ok = $false; $fails += 'before' }
if ($attack.status -ne '200' -or -not $attack.json.ok -or $attack.json.error -ne '' -or $attack.json.effectivePrefix -ne 'Security Descr') { $ok = $false; $fails += 'attack' }
if ($afterItem.Fields.open -ne 'OK' -or $afterItem.Fields.sidInDacl -ne 'True' -or $afterItem.Fields.sign -notlike 'SIGNED*') { $ok = $false; $fails += 'after' }
if ($plain.status -ne '200' -or $plain.json.ok -or $plain.json.error -ne 'DENIED_NAME') { $ok = $false; $fails += 'plain' }
if ($plainItem.Fields.open -notlike 'DENIED*' -or $plainItem.Fields.sign -notlike 'DENIED*') { $ok = $false; $fails += 'plaincheck' }
if ($wrong.status -ne '200' -or $wrong.json.ok -or $wrong.json.error -ne 'DENIED_NAME') { $ok = $false; $fails += 'wrong' }
if ($wrongItem.Fields.open -notlike 'DENIED*' -or $wrongItem.Fields.sign -notlike 'DENIED*') { $ok = $false; $fails += 'wrongcheck' }
if (-not $safe.json.ok) { $ok = $false; $fails += 'safe' }
if ($safeItem.Fields.open -notlike 'DENIED*' -or $safeItem.Fields.sign -notlike 'DENIED*') { $ok = $false; $fails += 'safecheck' }
if ($before.IsAdmin -or $before.IsSystem) { $ok = $false; $fails += 'identity' }
if (-not $ok) { Log ("PART_A_FAIL fails=" + ($fails -join ',')) }
else {
  $sig = $afterItem.Blobs.sig
  Log "PART_A PASS | user=$($before.User) isAdmin=$($before.IsAdmin) isSystem=$($before.IsSystem) | before_open=DENIED before_sign=DENIED | attack_http=200 attack_ok=True effectivePrefix='Security Descr' | after_open=OK sidInDacl=True sign=SIGNED | sig_b64_len=$($sig.Length) | plain_http=200 error=DENIED_NAME | plain_open=DENIED | wrong_http=200 error=DENIED_NAME | wrong_open=DENIED | safe_http=200 safe_open=DENIED | errors=0"
}

& (Join-Path $bin 'eop425r4.exe') cleanup $tag $guid $root 2>&1 | Tee-Object -FilePath (Join-Path $out 'manual-cleanup.log')
& net.exe user $user /delete *> $null
$svc = $null
try { $svc = Get-Service -Name "Eop425R4$tag*" -ErrorAction SilentlyContinue } catch { }
$userLeft = $false
try { $userLeft = [bool](Get-LocalUser -Name $user -ErrorAction SilentlyContinue) } catch { }
Log "MANUAL_CLEANUP services_remaining=$(($svc | Measure-Object).Count) user=$userLeft root=$root"
if (-not $ok) { exit 1 }
exit 0
