param(
  [Parameter(Mandatory=$true)][string]$Sdk
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
Set-ExecutionPolicy -Scope Process Bypass -Force

$Base = 'C:\V4E314'
$User = 'e314attacker'
$Share = Join-Path $Base 'share'
$Atk = Join-Path $Base 'atk'
$AtkLogs = Join-Path $Atk 'logs'
$Bin = Join-Path $Base 'bin'
$Private = Join-Path $Base 'private'
$DotnetRoot = Join-Path $Base 'dotnet'
$DotnetExe = Join-Path $DotnetRoot 'dotnet.exe'
$AtkScript = Join-Path $Bin 'windows-atk.ps1'
$BaselinePem = Join-Path $Private 'baseline.pem'
$BaselineKey = Join-Path $Private 'baseline.key'

$script:Fatal = $null
$script:UserCreated = $false
$script:Credential = $null
$script:DevModeChanged = $false
$script:DevModeOriginal = $null
$script:AttackerCreated = $false

function Log($m) { Write-Host "E314-WIN $m" }
function Sha256($path) {
  try { if (Test-Path -LiteralPath $path) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower() } } catch { }
  return ''
}
function FileSize($path) { try { if (Test-Path -LiteralPath $path) { return (Get-Item -LiteralPath $path).Length } } catch { }; return 0 }
function FileHash($p) { return (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

function Invoke-Atk {
  param([string]$Action, [string]$A1 = '', [string]$A2 = '', [string]$A3 = '', [string]$LogName = '')
  $log = Join-Path $AtkLogs $LogName
  try { if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force } } catch { }
  $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$AtkScript,'-Action',$Action)
  if ($A1) { $argList += @('-Arg1',$A1) }
  if ($A2) { $argList += @('-Arg2',$A2) }
  if ($A3) { $argList += @('-Arg3',$A3) }
  if ($LogName) { $argList += @('-LogFile',$log) }
  $proc = $null
  try {
    $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Credential $script:Credential -Wait -PassThru -WindowStyle Hidden
  } catch {
    Log "ATK_START_ERROR|action=$Action|error=$($_.Exception.Message)"
  }
  $text = ''
  if (Test-Path -LiteralPath $log) { $text = Get-Content -LiteralPath $log -Raw }
  $code = if ($proc) { $proc.ExitCode } else { -1 }
  Log "ATK_ACTION|action=$Action|exit=$code|log=$LogName"
  if ($text) { $text -split "`r?`n" | Where-Object { $_ -ne '' } | ForEach-Object { Log "ATK $_" } }
  return [string]$text
}

function Invoke-DevCerts {
  param([string[]]$Arguments)
  $out = & $DotnetExe dev-certs https @Arguments 2>&1 | Out-String
  return [pscustomobject]@{ Output = [string]$out; ExitCode = $LASTEXITCODE }
}

function Get-AtkHash {
  param([string]$Text, [string]$Pattern = 'READ_OK')
  foreach ($line in ($Text -split "`r?`n")) {
    if ($line -match $Pattern -and $line -match 'sha256=([0-9a-fA-F]{64})') { return $Matches[1].ToLower() }
  }
  return ''
}

try {
  Log "START|utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))|sdk=$Sdk|cell=V4-E314"
  Log "ENV|whoami=$((whoami.exe) -join ' ')|computer=$env:COMPUTERNAME|os=$([Environment]::OSVersion.VersionString)"
  $baseOut = & whoami.exe /groups | Out-String
  Log "ENV|runner_admin_group=$($baseOut -match 'BUILTIN\\Administrators')"

  # Create the non-admin attacker account before ACLs reference it.
  if (Get-LocalUser -Name $User -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $User -ErrorAction SilentlyContinue }
  $pwText = [Guid]::NewGuid().ToString('N') + '!aA1'
  $sec = ConvertTo-SecureString $pwText -AsPlainText -Force
  New-LocalUser -Name $User -Password $sec -PasswordNeverExpires -AccountNeverExpires | Out-Null
  $script:UserCreated = $true
  $script:Credential = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$User", $sec)
  $adminMembers = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$User" })
  Log "USER|name=$User|admin_membership=$($adminMembers.Count)"

  if (Test-Path -LiteralPath $Base) { Remove-Item -Recurse -Force -LiteralPath $Base -ErrorAction SilentlyContinue }
  New-Item -ItemType Directory -Force -Path $Base | Out-Null
  & icacls $Base /grant 'BUILTIN\Users:(RX)' | Out-Null
  New-Item -ItemType Directory -Force -Path $Share, $Atk, $Bin | Out-Null
  & icacls $Share /grant 'BUILTIN\Users:(OI)(CI)M' | Out-Null
  & icacls $Atk /grant 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
  & icacls $Atk /grant "${User}:(OI)(CI)F" | Out-Null
  & icacls $Bin /grant 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
  New-Item -ItemType Directory -Force -Path $AtkLogs, (Join-Path $Share 'hard'), (Join-Path $Share 'sym'), (Join-Path $Share 'default') | Out-Null
  New-Item -ItemType Directory -Force -Path $Private | Out-Null
  & icacls $Private /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "$($env:USERNAME):(OI)(CI)F" | Out-Null
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows-atk.ps1') -Destination $AtkScript -Force
  & icacls $AtkScript /grant 'BUILTIN\Users:(RX)' | Out-Null
  Log "ACL|base=$(((& icacls $Base) -join '|'))"
  Log "ACL|share=$(((& icacls $Share) -join '|'))"
  Log "ACL|atk=$(((& icacls $Atk) -join '|'))"
  Log "ACL|private=$(((& icacls $Private) -join '|'))"

  $atkWho = Invoke-Atk 'hash' (Join-Path $Atk 'nonexistent') '' '' 'whoami.log'

  # Install the exact SDK train.
  $installer = Join-Path $Base 'dotnet-install.ps1'
  try {
    Invoke-WebRequest -Uri 'https://dot.net/v1/dotnet-install.ps1' -OutFile $installer -UseBasicParsing
    & $installer -Version $Sdk -InstallDir $DotnetRoot -NoPath | Out-Null
  } catch {
    Log "SDK_INSTALL_ERROR|$($_.Exception.Message)"
  }
  if (-not (Test-Path -LiteralPath $DotnetExe)) { throw "dotnet.exe missing after install for $Sdk" }
  $env:DOTNET_ROOT = $DotnetRoot
  $env:PATH = "$DotnetRoot;$env:PATH"
  $env:DOTNET_MULTILEVEL_LOOKUP = '0'
  $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
  $env:DOTNET_NOLOGO = '1'
  $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
  Log "SDK|version=$((& $DotnetExe --version) -join ' ')"
  Log "SDK|runtimes=$(((& $DotnetExe --list-runtimes) -join ';'))"

  $sdkDir = Join-Path $DotnetRoot "sdk\$Sdk"
  $dll = Get-ChildItem -LiteralPath $sdkDir -Recurse -Filter 'Microsoft.AspNetCore.DeveloperCertificates.XPlat.dll' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($dll) { Log "SERVED|dll=$($dll.FullName)|sha256=$((FileHash $dll.FullName))" }
  $tools = Get-ChildItem -LiteralPath $sdkDir -Recurse -Filter 'dotnet-dev-certs*' -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and ($_.Extension -in @('.exe','.dll')) } | Select-Object -First 6
  if ($tools) {
    foreach ($tool in $tools) { Log "SERVED_TOOL|path=$($tool.FullName)|sha256=$((FileHash $tool.FullName))" }
  } else {
    Log 'SERVED_TOOL|notfound'
  }


  # Baseline: victim-only private-key export.
  $r = Invoke-DevCerts @('--export-path', $BaselinePem, '--no-password', '--format', 'PEM')
  Log "BASELINE|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  if ($r.ExitCode -ne 0) { throw "baseline dev-certs export failed" }
  $BaselineKeySha = Sha256 $BaselineKey
  $BaselineCertSha = Sha256 $BaselinePem
  Log "BASELINE|pem_size=$(FileSize $BaselinePem)|key_size=$(FileSize $BaselineKey)|cert_sha256=$BaselineCertSha|key_sha256=$BaselineKeySha"
  Log "BASELINE|key_acl=$(((& icacls $BaselineKey) -join '|'))"

  $atkLog = Invoke-Atk 'read-probe' $BaselineKey '' '' 'baseline-read.log'
  if ($atkLog -match 'READ_DENIED') { Log 'BASELINE|attacker_read_denied=yes' } else { Log 'BASELINE|attacker_read_denied=no' }

  # Hardlink and junction do not need Developer Mode. Set it off for those arms.
  $dev = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue
  if ($null -eq $dev.AllowDevelopmentWithoutDevLicense) { $script:DevModeOriginal = 0 } else { $script:DevModeOriginal = $dev.AllowDevelopmentWithoutDevLicense }
  if ($script:DevModeOriginal -ne 0) {
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -Value 0 -Type DWord
    $script:DevModeChanged = $true
  }
  Log "DEVMODE|original=$($script:DevModeOriginal)|hardlink_junction_value=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense)"

  # W1: default --export-path (no private-key flags) does not write a key.
  Log "ARM|W1_default_export_public_only"
  $atkLog = Invoke-Atk 'make-hardlinks' (Join-Path $Share 'default') (Join-Path $Atk 'default') 'default' 'w1-make.log'
  $r = Invoke-DevCerts @('--export-path', (Join-Path $Share 'default\default.pem'))
  Log "DEFAULT|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  $atkKeyLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'default\target-default.key') '' '' 'w1-key.log'
  $defKeyContent = ''
  try { $defKeyContent = (Get-Content -LiteralPath (Join-Path $Atk 'default\target-default.key') -Raw) } catch {}
  Log "DEFAULT|key_target_size=$(FileSize (Join-Path $Atk 'default\target-default.key'))|key_target_has_marker=$($defKeyContent -match 'E314-MARKER-HARDLINK-KEY')"

  # W2: pre-planted hardlinks (no symlink privilege, no race).
  Log "ARM|W2_hardlink_destination"
  $atkLog = Invoke-Atk 'make-hardlinks' (Join-Path $Share 'hard') (Join-Path $Atk 'hard') 'cert' 'w2-make.log'
  $r = Invoke-DevCerts @('--export-path', (Join-Path $Share 'hard\cert.pem'), '--no-password', '--format', 'PEM')
  Log "HARDLINK|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  $atkKeyLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'hard\target-cert.key') '' '' 'w2-key.log'
  $capHash = Get-AtkHash $atkKeyLog
  $hardLinkKey = Join-Path $Share 'hard\cert.key'
  $linkKind = 'absent'
  if (Test-Path -LiteralPath $hardLinkKey) { $linkKind = 'exists' }
  Log "HARDLINK|captured_key_sha256=$capHash|baseline_key_sha256=$BaselineKeySha|key_match=$($capHash -eq $BaselineKeySha)|link=$hardLinkKey|link_state=$linkKind"
  $capCertLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'hard\target-cert.pem') '' '' 'w2-cert.log'
  $capCertHash = Get-AtkHash $capCertLog
  Log "HARDLINK|captured_cert_sha256=$capCertHash|baseline_cert_sha256=$BaselineCertSha|cert_match=$($capCertHash -eq $BaselineCertSha)"

  # W3: unprivileged directory junction (no symlink privilege, no race).
  Log "ARM|W3_junction_destination"
  $atkLog = Invoke-Atk 'make-junction' $Share (Join-Path $Atk 'juncout') '' 'w3-make.log'
  $r = Invoke-DevCerts @('--export-path', (Join-Path $Share 'junc\cert.pem'), '--no-password', '--format', 'PEM')
  Log "JUNCTION|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  $atkKeyLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'juncout\cert.key') '' '' 'w3-key.log'
  $capHash = Get-AtkHash $atkKeyLog
  Log "JUNCTION|captured_key_sha256=$capHash|baseline_key_sha256=$BaselineKeySha|key_match=$($capHash -eq $BaselineKeySha)"
  $capCertLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'juncout\cert.pem') '' '' 'w3-cert.log'
  $capCertHash = Get-AtkHash $capCertLog
  Log "JUNCTION|captured_cert_sha256=$capCertHash|baseline_cert_sha256=$BaselineCertSha|cert_match=$($capCertHash -eq $BaselineCertSha)"

  # W4: file symlink after enabling Developer Mode (standard user symlink creation).
  Log "ARM|W4_symlink_destination"
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord
  $script:DevModeChanged = $true
  Log "DEVMODE|symlink_value=$((Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense)"
  $atkLog = Invoke-Atk 'make-symlinks' (Join-Path $Share 'sym') (Join-Path $Atk 'sym') 'cert' 'w4-make.log'
  $r = Invoke-DevCerts @('--export-path', (Join-Path $Share 'sym\cert.pem'), '--no-password', '--format', 'PEM')
  Log "SYMLINK|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  $atkKeyLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'sym\target-cert.key') '' '' 'w4-key.log'
  $capHash = Get-AtkHash $atkKeyLog
  Log "SYMLINK|captured_key_sha256=$capHash|baseline_key_sha256=$BaselineKeySha|key_match=$($capHash -eq $BaselineKeySha)"
  $capCertLog = Invoke-Atk 'read-probe' (Join-Path $Atk 'sym\target-cert.pem') '' '' 'w4-cert.log'
  $capCertHash = Get-AtkHash $capCertLog
  Log "SYMLINK|captured_cert_sha256=$capCertHash|baseline_cert_sha256=$BaselineCertSha|cert_match=$($capCertHash -eq $BaselineCertSha)"

  # W5: pre-existing symlinks in a victim-owned directory (repository/archive content).
  Log "ARM|W5_repo_symlinks_victim_owned"
  $RepoCerts = Join-Path $Base 'repo\certs'
  New-Item -ItemType Directory -Force -Path $RepoCerts | Out-Null
  & icacls $RepoCerts /inheritance:r /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "$($env:USERNAME):(OI)(CI)F" 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
  $atkLog = Invoke-Atk 'make-targets' (Join-Path $Atk 'repo') 'cert' '' 'w5-targets.log'
  $repoPem = Join-Path $RepoCerts 'cert.pem'
  $repoKey = Join-Path $RepoCerts 'cert.key'
  $targetPem = Join-Path $Atk 'repo\target-cert.pem'
  $targetKey = Join-Path $Atk 'repo\target-cert.key'
  Remove-Item -LiteralPath $repoPem, $repoKey -Force -ErrorAction SilentlyContinue
  $batch = Join-Path $Base 'mk-repo-symlinks.cmd'
  $lines = "@echo off`r`nmklink `"$repoKey`" `"$targetKey`"`r`nmklink `"$repoPem`" `"$targetPem`"`r`n"
  [IO.File]::WriteAllText($batch, $lines, [Text.Encoding]::ASCII)
  $out = (& cmd.exe /c $batch 2>&1 | Out-String).Trim()
  Log "REPO|links_created_by=content_harness|output=$(($out -replace "`r`n", '|') -replace "`n", '|')"
  $writeLog = Invoke-Atk 'write-probe' (Join-Path $RepoCerts 'e314-atk-write-test') '' '' 'w5-write.log'
  if ($writeLog -match 'WRITE_DENIED') { Log 'REPO|attacker_can_write_victim_repo=no' } else { Log 'REPO|attacker_can_write_victim_repo=yes' }
  $r = Invoke-DevCerts @('--export-path', $repoPem, '--no-password', '--format', 'PEM')
  Log "REPO|victim_rc=$($r.ExitCode)|out=$(($r.Output -replace "`r?`n", '|'))"
  $atkKeyLog = Invoke-Atk 'read-probe' $targetKey '' '' 'w5-key.log'
  $capHash = Get-AtkHash $atkKeyLog
  Log "REPO|captured_key_sha256=$capHash|baseline_key_sha256=$BaselineKeySha|key_match=$($capHash -eq $BaselineKeySha)"
  $capCertLog = Invoke-Atk 'read-probe' $targetPem '' '' 'w5-cert.log'
  $capCertHash = Get-AtkHash $capCertLog
  Log "REPO|captured_cert_sha256=$capCertHash|baseline_cert_sha256=$BaselineCertSha|cert_match=$($capCertHash -eq $BaselineCertSha)"

  # Optional openssl pair verification.
  $openssl = (Get-Command openssl.exe -ErrorAction SilentlyContinue).Source
  if (-not $openssl) {
    foreach ($cand in @('C:\Program Files\Git\usr\bin\openssl.exe', 'C:\Program Files\OpenSSL-Win64\bin\openssl.exe')) {
      if (Test-Path -LiteralPath $cand) { $openssl = $cand; break }
    }
  }
  if ($openssl) {
    $opensslPairs = @(
      @{ Cert = (Join-Path $Atk 'hard\target-cert.pem'); Key = (Join-Path $Atk 'hard\target-cert.key'); Label = 'hardlink' },
      @{ Cert = (Join-Path $Atk 'juncout\cert.pem'); Key = (Join-Path $Atk 'juncout\cert.key'); Label = 'junction' },
      @{ Cert = (Join-Path $Atk 'sym\target-cert.pem'); Key = (Join-Path $Atk 'sym\target-cert.key'); Label = 'symlink' },
      @{ Cert = (Join-Path $Atk 'repo\target-cert.pem'); Key = (Join-Path $Atk 'repo\target-cert.key'); Label = 'repo_symlink' }
    )
    foreach ($pair in $opensslPairs) {
      $cert = $pair.Cert; $key = $pair.Key; $label = $pair.Label
      if ((Test-Path -LiteralPath $cert) -and (Test-Path -LiteralPath $key)) {
        $cp = (& $openssl x509 -in $cert -pubkey -noout 2>$null | Out-String).Trim()
        $kp = (& $openssl pkey -in $key -pubout 2>$null | Out-String).Trim()
        Log "OPENSSL|label=$label|pair_match=$($cp -and ($cp -eq $kp))|openssl=$openssl"
      }
    }
  } else {
    Log 'OPENSSL|notfound'
  }

  Log "FINAL|baseline_cert_sha256=$BaselineCertSha|baseline_key_sha256=$BaselineKeySha|sdk=$Sdk"
} catch {
  $script:Fatal = $_
  Log "FATAL=$($_ | Out-String)"
} finally {
  try {
    if ($script:UserCreated) { Remove-LocalUser -Name $User -ErrorAction SilentlyContinue }
    if ($script:DevModeChanged) {
      Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name AllowDevelopmentWithoutDevLicense -Value $script:DevModeOriginal -Type DWord
      Log "DEVMODE|restored=$($script:DevModeOriginal)"
    }
    if (Test-Path -LiteralPath $Base) { Remove-Item -Recurse -Force -LiteralPath $Base -ErrorAction SilentlyContinue }
    Log "CLEANUP|base_exists=$(Test-Path -LiteralPath $Base)|user_exists=$([bool](Get-LocalUser -Name $User -ErrorAction SilentlyContinue))"
  } catch {
    Log "CLEANUP_ERROR|$($_.Exception.Message)"
  }
}

if ($script:Fatal) { Log 'RESULT=HARNESS_FATAL'; exit 1 }
Log 'RESULT=COMPLETE'
exit 0
