param(
    [Parameter(Mandatory = $true)][ValidateSet('default', 'toolallowed')][string]$PolicyMode,
    [Parameter(Mandatory = $true)][string]$OsLabel
)

# Round-2 finding 10: signed, production-style WDAC policy tests.
# Marker-only payloads. Owner-controlled ephemeral GitHub-hosted runner.

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$lab = 'C:\wdaclab'
$out = Join-Path $lab 'out'
$filesDir = Join-Path $lab 'files'
$markers = Join-Path $lab 'markers'
$psModules = Join-Path $lab 'psmodules'
$rawDir = Join-Path $out 'raw'
foreach ($d in @($lab, $out, $filesDir, $markers, $psModules, $rawDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
$log = Join-Path $out "run-$PolicyMode-$OsLabel.log"
Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
$script:LogPath = $log
$emptyStdin = Join-Path $lab 'empty.txt'
Set-Content -LiteralPath $emptyStdin -Value '' -Encoding ASCII

function Log([string]$m) {
    $line = "$(Get-Date -Format 'o') $m"
    Write-Output $line
    try { Add-Content -LiteralPath $script:LogPath -Value $line -ErrorAction Stop } catch { Write-Output ("LOG_WRITE_FAIL " + $_.Exception.Message) }
}
function Short([string]$s, [int]$n = 500) {
    if ($null -eq $s) { return '' }
    $t = ($s -replace '\s+', ' ').Trim()
    if ($t.Length -gt $n) { return $t.Substring(0, $n) + '...' }
    return $t
}
function LogLines([string]$label, $lines) {
    Log "${label}: BEGIN"
    foreach ($l in @($lines)) { Log ("  " + [string]$l) }
    Log "${label}: END"
}
function Invoke-Child {
    param([string]$Exe, [string[]]$Arguments, [string]$Marker = '', [string]$Tag, [int]$TimeoutMs = 240000)
    $so = Join-Path $out ("raw\$Tag.stdout.txt")
    $se = Join-Path $out ("raw\$Tag.stderr.txt")
    Remove-Item -LiteralPath $so, $se -Force -ErrorAction SilentlyContinue
    $oldMk = $env:MK
    if ($Marker -ne '') { $env:MK = $Marker } else { Remove-Item Env:MK -ErrorAction SilentlyContinue }
    $timedOut = $false
    $p = $null
    $startErr = ''
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -PassThru -WindowStyle Hidden `
            -RedirectStandardInput $emptyStdin -RedirectStandardOutput $so -RedirectStandardError $se -ErrorAction Stop
        if (-not $p.WaitForExit($TimeoutMs)) {
            $timedOut = $true
            try { $p.Kill() } catch { }
        }
        else { $p.WaitForExit() }
    }
    catch { $startErr = $_.Exception.Message }
    $exit = -1
    if ($p) { try { $exit = $p.ExitCode } catch { } }
    $o = if (Test-Path -LiteralPath $so) { [IO.File]::ReadAllText($so) } else { '' }
    $e = if (Test-Path -LiteralPath $se) { [IO.File]::ReadAllText($se) } else { '' }
    if ($oldMk -ne $null) { $env:MK = $oldMk } else { Remove-Item Env:MK -ErrorAction SilentlyContinue }
    return [pscustomobject]@{ Exit = $exit; Out = $o; Err = $e; TimedOut = $timedOut; StartError = $startErr }
}
function Invoke-Encoded {
    param([string]$Exe, [string]$Code, [string]$Marker = '', [string]$Tag, [int]$TimeoutMs = 240000)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
    return Invoke-Child -Exe $Exe -Arguments @('-NoProfile', '-NonInteractive', '-EncodedCommand', $b64) -Marker $Marker -Tag $Tag -TimeoutMs $TimeoutMs
}
function Get-FreshMode {
    param([string]$Exe, [string]$Tag)
    $r = Invoke-Encoded -Exe $Exe -Code '$ExecutionContext.SessionState.LanguageMode' -Marker '' -Tag $Tag
    $m = [regex]::Match($r.Out, '(?m)^\s*(FullLanguage|ConstrainedLanguage|RestrictedLanguage|NoLanguage)\s*$')
    if ($m.Success) { return $m.Groups[1].Value }
    return ("UNKNOWN(exit=$($r.Exit) out=$(Short $r.Out 160) err=$(Short $r.Err 160))")
}

Log '=== ENVIRONMENT ==='
Log "LABEL $OsLabel MODE $PolicyMode"
Log "HostPS=$($PSVersionTable.PSVersion) Edition=$($PSVersionTable.PSEdition) HostLanguageMode=$($ExecutionContext.SessionState.LanguageMode)"
$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Log "User=$([Security.Principal.WindowsIdentity]::GetCurrent().Name) Admin=$isAdmin"
Log "RunnerOS=$env:RUNNER_OS Workspace=$env:GITHUB_WORKSPACE RunnerTemp=$env:RUNNER_TEMP RunnerName=$env:RUNNER_NAME"
Log "OS=$([Environment]::OSVersion.VersionString)"
try { Log "BuildLabEx=$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').BuildLabEx)" } catch { Log "BuildLabEx ERR $($_.Exception.Message)" }
try { $sb = Confirm-SecureBootUEFI; Log "SecureBoot=$sb" } catch { Log "SecureBoot ERR $($_.Exception.Message)" }
try { Log "OSArchitecture=$([Runtime.InteropServices.RuntimeInformation]::OSArchitecture)" } catch { Log "OSArchitecture ERR $($_.Exception.Message)" }
Log "Machine __PSLockdownPolicy=[$([Environment]::GetEnvironmentVariable('__PSLockdownPolicy','Machine'))]"
$ciTool = Join-Path $env:windir 'System32\CiTool.exe'
Log "CiTool=$(Test-Path -LiteralPath $ciTool) path=$ciTool"
try {
    $dg = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
    Log "DeviceGuard CodeIntegrityPolicyEnforcementStatus=$($dg.CodeIntegrityPolicyEnforcementStatus) UsermodeCodeIntegrityPolicyEnforcementStatus=$($dg.UsermodeCodeIntegrityPolicyEnforcementStatus) SecurityServicesRunning=$($dg.SecurityServicesRunning -join ',')"
} catch { Log "DeviceGuard ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Stage lab inputs
# ---------------------------------------------------------------------------
Copy-Item -Path (Join-Path $PSScriptRoot '..\files\*') -Destination $filesDir -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'settings-clm.psd1') -Destination (Join-Path $lab 'settings-clm.psd1') -Force
try {
    New-Item -ItemType Directory -Force -Path (Join-Path $env:ProgramFiles 'PowerShell') | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'liveness.ps1') -Destination (Join-Path $env:ProgramFiles 'PowerShell\r2-10-liveness.ps1') -Force
    Log 'LIVENESS_COPIED'
} catch { Log "LIVENESS_COPY_ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Download in-scope PowerShell builds (official GitHub release assets)
# ---------------------------------------------------------------------------
$arch = if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'arm64' } else { 'x64' }
$pwshHashes = @{
    '7.7.1' = @{ 'x64' = '8f4c3878c8da9a5a599c23294fd585ab3c4269a4ec140cf18b7904cdca132a48'; 'arm64' = 'b0717912547d5ec7c1cf02ab61543fe1034ac6d1e91a4bba96d317cab5b9fe42' }
    '7.6.11' = @{ 'x64' = '6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a'; 'arm64' = 'ae726960c8259f5423cae95a2043c45550320077f4f24df5d75affc5f4d1e268' }
}
function Get-Pwsh {
    param([string]$Version, [string]$Dir)
    $zip = Join-Path $env:RUNNER_TEMP "PowerShell-$Version-win-$arch.zip"
    if (-not (Test-Path -LiteralPath $zip)) {
        & curl.exe -fsSL --retry 3 -o $zip "https://github.com/PowerShell/PowerShell/releases/download/v$Version/PowerShell-$Version-win-$arch.zip"
        Log "CURL pwsh $Version exit=$LASTEXITCODE"
    }
    $h = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $pwshHashes[$Version][$arch]
    Log "PWSH_ZIP $Version arch=$arch sha256=$h expected=$expected"
    if ($h -ne $expected) { throw "PowerShell $Version hash mismatch" }
    if (-not (Test-Path -LiteralPath (Join-Path $Dir 'pwsh.exe'))) {
        New-Item -ItemType Directory -Force -Path $Dir | Out-Null
        Expand-Archive -LiteralPath $zip -DestinationPath $Dir -Force
    }
    Log "PWSH_EXE $Version $(Test-Path -LiteralPath (Join-Path $Dir 'pwsh.exe')) at $Dir"
}
$ps771Dir = Join-Path $env:ProgramFiles 'PowerShell\7.7.1'
$ps761Dir = Join-Path $env:ProgramFiles 'PowerShell\7.6.11'
try {
    Get-Pwsh -Version '7.7.1' -Dir $ps771Dir
    Get-Pwsh -Version '7.6.11' -Dir $ps761Dir
} catch { Log "PWSH_DOWNLOAD_ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Download checker modules into an explicitly non-allowed directory
# ---------------------------------------------------------------------------
function Get-ModulePackage {
    param([string]$Name, [string]$Version, [string]$Sha)
    $dest = Join-Path $psModules "$Name\$Version"
    if (Test-Path -LiteralPath (Join-Path $dest "$Name.psd1")) { Log "MODULE_PRESENT $Name $Version"; return }
    $zip = Join-Path $env:RUNNER_TEMP "$Name-$Version.zip"
    & curl.exe -fsSL --retry 3 -o $zip "https://www.powershellgallery.com/api/v2/package/$Name/$Version"
    Log "CURL_MODULE $Name $Version exit=$LASTEXITCODE bytes=$(if (Test-Path $zip) { (Get-Item $zip).Length } else { -1 })"
    if (-not (Test-Path -LiteralPath $zip)) { throw "module download failed: $Name $Version" }
    $h = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    Log "MODULE_PACKAGE $Name $Version sha256=$h expected=$Sha"
    if ($h -ne $Sha) { throw "module hash mismatch: $Name $Version" }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
    Log "MODULE_READY $Name $Version manifest=$(Test-Path -LiteralPath (Join-Path $dest "$Name.psd1"))"
}
try {
    Get-ModulePackage -Name 'PSScriptAnalyzer' -Version '1.25.0' -Sha '14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60'
    Get-ModulePackage -Name 'Az.Tools.Validator' -Version '0.1.0' -Sha 'a818b003931f736922077c50013f8b1adb4c31454ced18e9d05849c33b4af651'
} catch { Log "MODULE_DOWNLOAD_ERR $($_.Exception.Message)" }

$pssaModule = Join-Path $psModules 'PSScriptAnalyzer\1.25.0\PSScriptAnalyzer.psd1'
$azModule = Join-Path $psModules 'Az.Tools.Validator\0.1.0\Az.Tools.Validator.psd1'
$settingsPath = Join-Path $lab 'settings-clm.psd1'

# Also install the same verified checkers under the all-users PowerShell module
# directory before the policy is deployed (the common Install-Module -Scope
# AllUsers layout). The signed policy allows the PowerShell install tree for the
# runtime; these cells test whether that common rule also allows the checker.
$pfModules = Join-Path $env:ProgramFiles 'PowerShell\Modules'
$pfPssaDir = Join-Path $pfModules 'PSScriptAnalyzer\1.25.0'
$pfAzDir = Join-Path $pfModules 'Az.Tools.Validator\0.1.0'
try {
    if (Test-Path -LiteralPath (Join-Path $psModules 'PSScriptAnalyzer\1.25.0\PSScriptAnalyzer.psd1')) {
        New-Item -ItemType Directory -Force -Path $pfPssaDir | Out-Null
        Copy-Item -Path (Join-Path $psModules 'PSScriptAnalyzer\1.25.0\*') -Destination $pfPssaDir -Recurse -Force
    }
    if (Test-Path -LiteralPath (Join-Path $psModules 'Az.Tools.Validator\0.1.0\Az.Tools.Validator.psd1')) {
        New-Item -ItemType Directory -Force -Path $pfAzDir | Out-Null
        Copy-Item -Path (Join-Path $psModules 'Az.Tools.Validator\0.1.0\*') -Destination $pfAzDir -Recurse -Force
    }
    Log "PF_MODULES_READY PSSA=$(Test-Path -LiteralPath (Join-Path $pfPssaDir 'PSScriptAnalyzer.psd1')) AZ=$(Test-Path -LiteralPath (Join-Path $pfAzDir 'Az.Tools.Validator.psd1'))"
} catch { Log "PF_MODULES_COPY_ERR $($_.Exception.Message)" }
$pssaModulePF = Join-Path $pfPssaDir 'PSScriptAnalyzer.psd1'
$azModulePF = Join-Path $pfAzDir 'Az.Tools.Validator.psd1'
$pwsh771 = Join-Path $ps771Dir 'pwsh.exe'
$pwsh761 = Join-Path $ps761Dir 'pwsh.exe'
Log "MODULE_PATHS stagedPSSA=$pssaModule exists=$(Test-Path -LiteralPath $pssaModule) stagedAZ=$azModule exists=$(Test-Path -LiteralPath $azModule) pfPSSA=$pssaModulePF exists=$(Test-Path -LiteralPath $pssaModulePF) pfAZ=$azModulePF exists=$(Test-Path -LiteralPath $azModulePF)"
Log "PWSH_PATHS 7.7.1=$(Test-Path -LiteralPath $pwsh771) 7.6.11=$(Test-Path -LiteralPath $pwsh761)"

# Signatures of checker files are part of the policy-allow analysis.
foreach ($m in @('PSScriptAnalyzer', 'Az.Tools.Validator')) {
    $root = Join-Path $psModules $m
    $items = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.dll' })
    $groups = @($items | ForEach-Object { (Get-AuthenticodeSignature -LiteralPath $_.FullName).Status.ToString() } | Group-Object | ForEach-Object { "$($_.Name)=$($_.Count)" })
    Log "MODULE_SIGNATURES $m files=$($items.Count) statuses=$($groups -join ',')"
    foreach ($i in $items) {
        if ($i.Extension -in '.dll', '.psd1') {
            try { Log "MODULE_FILE_SIG $m $($i.Name) status=$((Get-AuthenticodeSignature -LiteralPath $i.FullName).Status)" } catch { }
        }
    }
}

# Rule inventory for the released PSSA version (not source main).
try {
    $ruleCode = "Import-Module '$pssaModulePF' -ErrorAction Stop; (Get-ScriptAnalyzerRule).RuleName | Where-Object { `$_ -match 'GlobalAliases|ConstrainedLanguage|ArrayList|Dynamically' } | Sort-Object"
    $rr = Invoke-Encoded -Exe $pwsh771 -Code $ruleCode -Marker '' -Tag 'rule-inventory-pre'
    Log "RULE_INVENTORY exit=$($rr.Exit) rules=$(Short $rr.Out 400) err=$(Short $rr.Err 200)"
} catch { Log "RULE_INVENTORY_ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Pre-policy fixture diagnostics
# ---------------------------------------------------------------------------
$codePssa = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { Import-Module '__MODULE__' -ErrorAction Stop; 'IMPORT=OK' } catch { 'IMPORT=ERR ' + $_.Exception.Message; exit 3 }
try { $r = @(Invoke-ScriptAnalyzer -Path '__FILE__' -ErrorAction Continue); 'FINDINGS=' + @($r).Count; 'RULES=' + ((@($r.RuleName) | Sort-Object -Unique) -join ',') } catch { 'ANALYZER_ERR ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@
$codePssaClm = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { Import-Module '__MODULE__' -ErrorAction Stop; 'IMPORT=OK' } catch { 'IMPORT=ERR ' + $_.Exception.Message; exit 3 }
try { $r = @(Invoke-ScriptAnalyzer -Path '__FILE__' -Settings '__SETTINGS__' -ErrorAction Continue); 'FINDINGS=' + @($r).Count; 'RULES=' + ((@($r.RuleName) | Sort-Object -Unique) -join ',') } catch { 'ANALYZER_ERR ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@
$codePssaScriptDef = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { Import-Module '__MODULE__' -ErrorAction Stop; 'IMPORT=OK' } catch { 'IMPORT=ERR ' + $_.Exception.Message; exit 3 }
try { $t = [IO.File]::ReadAllText('__FILE__'); $r = @(Invoke-ScriptAnalyzer -ScriptDefinition $t -Settings '__SETTINGS__' -ErrorAction Continue); 'FINDINGS=' + @($r).Count; 'RULES=' + ((@($r.RuleName) | Sort-Object -Unique) -join ',') } catch { 'ANALYZER_ERR ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@
$codeAzPath = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { Import-Module '__MODULE__' -ErrorAction Stop; 'IMPORT=OK' } catch { 'IMPORT=ERR ' + $_.Exception.Message; exit 3 }
try { $r = Test-AzScript -Path '__FILE__'; 'STATUS=' + $r.Status; 'RESULTS=' + ((@($r.Results) | ForEach-Object { $_.Status }) -join ','); 'COUNT=' + @($r.Results).Count } catch { 'AZ_ERR ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@
$codeAzString = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { Import-Module '__MODULE__' -ErrorAction Stop; 'IMPORT=OK' } catch { 'IMPORT=ERR ' + $_.Exception.Message; exit 3 }
try { $t = [IO.File]::ReadAllText('__FILE__'); $r = Test-AzScript -Script $t; 'STATUS=' + $r.Status; 'RESULTS=' + ((@($r.Results) | ForEach-Object { $_.Status }) -join ','); 'COUNT=' + @($r.Results).Count } catch { 'AZ_ERR ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@
$codeDirect = @'
$ErrorActionPreference = 'Continue'
$env:WC_SESSIONMODE = [string]$ExecutionContext.SessionState.LanguageMode
"SESSIONMODE=$($env:WC_SESSIONMODE)"
"PID=$PID"
"PSVERSION=$($PSVersionTable.PSVersion.ToString())"
try { [IO.File]::WriteAllText($env:MK, 'direct'); 'DIRECT=WROTE' } catch { 'DIRECT=REFUSED ' + $_.Exception.Message }
try { $v = ([Lazy[object]][Func[object]]{ [IO.File]::WriteAllText($env:MK, 'lazy') }).Value; 'LAZY=WROTE' } catch { 'LAZY=REFUSED ' + $_.Exception.Message }
"ENDSESSION=$($ExecutionContext.SessionState.LanguageMode)"
'@

function Get-PssaCode { param([string]$File, [string]$Module) return $codePssa.Replace('__MODULE__', $Module).Replace('__FILE__', $File) }
function Get-PssaClmCode { param([string]$File, [string]$Module) return $codePssaClm.Replace('__MODULE__', $Module).Replace('__FILE__', $File).Replace('__SETTINGS__', $settingsPath) }
function Get-PssaScriptDefCode { param([string]$File, [string]$Module) return $codePssaScriptDef.Replace('__MODULE__', $Module).Replace('__FILE__', $File).Replace('__SETTINGS__', $settingsPath) }
function Get-AzPathCode { param([string]$File, [string]$Module) return $codeAzPath.Replace('__MODULE__', $Module).Replace('__FILE__', $File) }
function Get-AzStringCode { param([string]$File, [string]$Module) return $codeAzString.Replace('__MODULE__', $Module).Replace('__FILE__', $File) }

function Write-PreDiagnostic {
    param([string]$Name, [string]$Code, [string]$Build, [string]$Exe)
    $mk = Join-Path $markers "pre-$Name.txt"
    Remove-Item -LiteralPath $mk -Force -ErrorAction SilentlyContinue
    $r = Invoke-Encoded -Exe $Exe -Code $Code -Marker $mk -Tag "pre-$Name" -TimeoutMs 180000
    $content = if (Test-Path -LiteralPath $mk) { [IO.File]::ReadAllText($mk).Trim() } else { '' }
    Log "PREDIAG|name=$Name|build=$Build|marker=$(Test-Path -LiteralPath $mk)|content=$(Short $content 260)|exit=$($r.Exit)"
    if ($r.Out.Trim()) { Log ("  PREDIAG_OUT " + (Short $r.Out 800)) }
    if ($r.Err.Trim()) { Log ("  PREDIAG_ERR " + (Short $r.Err 800)) }
}
Log '=== PRE-POLICY DIAGNOSTICS ==='
Log "PRE_MODE_771 $(Get-FreshMode -Exe $pwsh771 -Tag 'pre-mode-771')"
Log "PRE_MODE_761 $(Get-FreshMode -Exe $pwsh761 -Tag 'pre-mode-761')"
Write-PreDiagnostic -Name 'pssa-default' -Code (Get-PssaCode -File (Join-Path $filesDir 'evil.psm1') -Module $pssaModulePF) -Build '7.7.1' -Exe $pwsh771
Write-PreDiagnostic -Name 'pssa-clm' -Code (Get-PssaClmCode -File (Join-Path $filesDir 'evil-clm.ps1') -Module $pssaModulePF) -Build '7.7.1' -Exe $pwsh771
Write-PreDiagnostic -Name 'az-path' -Code (Get-AzPathCode -File (Join-Path $filesDir 'evil-az.ps1') -Module $azModulePF) -Build '7.7.1' -Exe $pwsh771

# ---------------------------------------------------------------------------
# Lab policy certificate
# ---------------------------------------------------------------------------
$runId = if ($env:GITHUB_RUN_ID) { $env:GITHUB_RUN_ID } else { (Get-Date -Format 'yyyyMMddHHmmss') }
$certSubject = "CN=R2-10 Lab Policy Signer $runId $PolicyMode"
try {
    $cert = New-SelfSignedCertificate -Subject $certSubject -Type Custom -KeyUsage DigitalSignature -KeyAlgorithm RSA -KeyLength 2048 `
        -HashAlgorithm SHA256 -KeyExportPolicy Exportable -CertStoreLocation 'Cert:\CurrentUser\My' `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.79.1') -NotAfter (Get-Date).AddDays(2) -ErrorAction Stop
    $certCer = Join-Path $lab 'r2-10-signer.cer'
    Export-Certificate -Cert $cert -FilePath $certCer -Force | Out-Null
    Import-Certificate -FilePath $certCer -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $certCer -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
    Log "CERT subject=$($cert.Subject) thumbprint=$($cert.Thumbprint) hasPrivateKey=$($cert.HasPrivateKey)"
    try { Log "CERT_EKU $((@($cert.EnhancedKeyUsageList) | ForEach-Object { $_.ObjectId }) -join ',')" } catch { Log "CERT_EKU_ERR $($_.Exception.Message)" }
} catch {
    Log "CERT_ERR $($_.Exception.Message)"
    throw
}

# ---------------------------------------------------------------------------
# Build and sign the policy
# ---------------------------------------------------------------------------
$template = Join-Path $env:windir 'schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Enforced.xml'
if (-not (Test-Path -LiteralPath $template)) { $template = Join-Path $PSScriptRoot 'DefaultWindows_Enforced.xml' }
Log "POLICY_TEMPLATE $template exists=$(Test-Path -LiteralPath $template)"
$ps51 = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
$buildScript = Join-Path $PSScriptRoot 'build-policy.ps1'
$br = Invoke-Child -Exe $ps51 -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $buildScript, '-Mode', $PolicyMode, '-TemplateXml', $template, '-OutDir', $lab, '-CertCerPath', $certCer, '-CertSubject', ('"' + $certSubject + '"'), '-CertThumbprint', $cert.Thumbprint) -Tag 'build-policy' -TimeoutMs 300000
Log "BUILD_POLICY exit=$($br.Exit)"
LogLines 'build-policy out' ($br.Out -split "`r?`n")
if ($br.Err.Trim()) { LogLines 'build-policy err' ($br.Err -split "`r?`n") }

$infoPath = Join-Path $lab "r2-10-$PolicyMode.info.json"
if (-not (Test-Path -LiteralPath $infoPath)) {
    Log 'POLICY_INFO_MISSING'
    throw 'policy build produced no info json'
}
$policyInfo = Get-Content -LiteralPath $infoPath -Raw | ConvertFrom-Json
$signedCip = [string]$policyInfo.signedCip
$policyId = [string]$policyInfo.policyId
Log "POLICY_ID $policyId"
Log "POLICY_SIGNED_FILE $signedCip exists=$(Test-Path -LiteralPath $signedCip) sha256=$($policyInfo.sha256) size=$(if (Test-Path -LiteralPath $signedCip) { (Get-Item -LiteralPath $signedCip).Length } else { -1 })"
Log "POLICY_OPTIONS $($policyInfo.options -join ', ')"
Log "POLICY_FILE_RULES $($policyInfo.fileRuleCount) SIGNERS $($policyInfo.signerRules)"
Log "POLICY_FILEPATH_RULES $($policyInfo.filePathRules -join ',')"
Log "POLICY_SIGN_METHOD $($policyInfo.signMethod)"
try {
    Add-Type -AssemblyName System.Security.Cryptography.Pkcs -ErrorAction Stop
    $cmsBytes = [IO.File]::ReadAllBytes($signedCip)
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms
    $cms.Decode($cmsBytes)
    Log "SIGNED_CMS contentType=$($cms.ContentInfo.ContentType.Value) cmsVersion=$($cms.Version) signers=$($cms.SignerInfos.Count) certs=$($cms.Certificates.Count)"
    foreach ($si in $cms.SignerInfos) { Log "SIGNED_CMS_SIGNER digest=$($si.DigestAlgorithm.Value) sidType=$($si.SignerIdentifier.Type)" }
    foreach ($c in $cms.Certificates) { Log "SIGNED_CMS_CERT subject=$($c.Subject) thumbprint=$($c.Thumbprint)" }
} catch { Log "SIGNED_CMS_ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Deploy the signed policy and verify enforcement
# ---------------------------------------------------------------------------
Log '=== DEPLOY SIGNED POLICY ==='
$up = Invoke-Child -Exe $ciTool -Arguments @('--update-policy', $signedCip) -Tag 'citool-update' -TimeoutMs 180000
Log "CITOOL_UPDATE exit=$($up.Exit) out=$(Short $up.Out 800) err=$(Short $up.Err 800)"
Start-Sleep -Seconds 4

function Get-PolicyListText {
    $lp = Invoke-Child -Exe $ciTool -Arguments @('--list-policies') -Tag 'citool-list'
    return [pscustomobject]@{ Exit = $lp.Exit; Text = (($lp.Out) + "`n" + ($lp.Err)) }
}
$list = Get-PolicyListText
LogLines 'CiTool list AFTER update' ($list.Text -split "`r?`n")
Log "POLICY_LIST exit=$($list.Exit) signed_true=$([bool]($list.Text -match 'Policy is Signed:\s*true')) enforced_true=$([bool]($list.Text -match 'Is Currently Enforced:\s*true'))"

$m1 = Get-FreshMode -Exe $pwsh771 -Tag 'mode-after-wdac-1'
Log "POST_WDAC_MODE_771_AFTER_UPDATE $m1"
if ($m1 -notlike 'ConstrainedLanguage*') {
    $rf = Invoke-Child -Exe $ciTool -Arguments @('--refresh') -Tag 'citool-refresh' -TimeoutMs 120000
    Log "CITOOL_REFRESH exit=$($rf.Exit) out=$(Short $rf.Out 500) err=$(Short $rf.Err 500)"
    Start-Sleep -Seconds 4
    $m1b = Get-FreshMode -Exe $pwsh771 -Tag 'mode-after-wdac-refresh'
    Log "POST_WDAC_MODE_771_AFTER_REFRESH $m1b"
    if ($m1b -like 'ConstrainedLanguage*') { $m1 = $m1b }
}
if ($m1 -notlike 'ConstrainedLanguage*') {
    try {
        $activeDir = Join-Path $env:windir 'System32\CodeIntegrity\CiPolicies\Active'
        New-Item -ItemType Directory -Force -Path $activeDir | Out-Null
        Copy-Item -LiteralPath $signedCip -Destination (Join-Path $activeDir "$policyId.cip") -Force
        Log "COPIED_ACTIVE $activeDir\$policyId.cip exists=$(Test-Path -LiteralPath (Join-Path $activeDir "$policyId.cip"))"
        Start-Sleep -Seconds 2
        $rf2 = Invoke-Child -Exe $ciTool -Arguments @('--refresh') -Tag 'citool-refresh-2' -TimeoutMs 120000
        Log "CITOOL_REFRESH_2 exit=$($rf2.Exit) out=$(Short $rf2.Out 500) err=$(Short $rf2.Err 500)"
        Start-Sleep -Seconds 4
        $m1c = Get-FreshMode -Exe $pwsh771 -Tag 'mode-after-wdac-activecopy'
        Log "POST_WDAC_MODE_771_AFTER_ACTIVECOPY $m1c"
        if ($m1c -like 'ConstrainedLanguage*') { $m1 = $m1c }
    } catch { Log "WDAC_ACTIVECOPY_ERR $($_.Exception.Message)" }
}
$boundary = 'none'
if ($m1 -like 'ConstrainedLanguage*') { $boundary = 'wdac-signed'; Log 'APP_CONTROL_SIGNED_WDAC_ENFORCED ConstrainedLanguage confirmed in a new pwsh process' }
else { Log 'APP_CONTROL_SIGNED_WDAC_NOT_ENFORCED' }
Log "POST_WDAC_MODE_761 $(Get-FreshMode -Exe $pwsh761 -Tag 'mode-after-wdac-761')"

try {
    $dg2 = Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName 'Win32_DeviceGuard' -ErrorAction Stop
    Log "DeviceGuard AFTER CodeIntegrityPolicyEnforcementStatus=$($dg2.CodeIntegrityPolicyEnforcementStatus) Usermode=$($dg2.UsermodeCodeIntegrityPolicyEnforcementStatus)"
} catch { Log "DeviceGuard AFTER ERR $($_.Exception.Message)" }
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-10) } -MaxEvents 30 -ErrorAction Stop
    LogLines 'CodeIntegrity events' ($ev | ForEach-Object { "$($_.TimeCreated.ToString('o')) id=$($_.Id) level=$($_.LevelDisplayName) $($_.Message)" })
} catch { Log "CODEINTEGRITY_EVENT_ERR $($_.Exception.Message)" }

# ---------------------------------------------------------------------------
# Post-policy cells
# ---------------------------------------------------------------------------
$builds = @(
    [pscustomobject]@{ Label = '7.7.1'; Exe = $pwsh771; Both = $true },
    [pscustomobject]@{ Label = '7.6.11'; Exe = $pwsh761; Both = $true }
)
$fileEvil = Join-Path $filesDir 'evil.psm1'
$fileNoValue = Join-Path $filesDir 'ctl-novalue.psm1'
$fileHonest = Join-Path $filesDir 'ctl-honest.psm1'
$filePs1 = Join-Path $filesDir 'ctl-ps1.ps1'
$fileClm = Join-Path $filesDir 'evil-clm.ps1'
$fileAz = Join-Path $filesDir 'evil-az.ps1'
$fileAzNoValue = Join-Path $filesDir 'ctl-novalue-az.ps1'
$fileAzHonest = Join-Path $filesDir 'ctl-honest-az.ps1'
$fileDirect = Join-Path $filesDir 'direct.ps1'
$liveness = Join-Path $env:ProgramFiles 'PowerShell\r2-10-liveness.ps1'

$cells = @(
    [pscustomobject]@{ Name = 'linter-default'; Kind = 'pssa'; File = $fileEvil; Module = 'pf'; Expect = 'marker'; Both = $true },
    [pscustomobject]@{ Name = 'linter-novalue'; Kind = 'pssa'; File = $fileNoValue; Module = 'pf'; Expect = 'no-marker'; Both = $true },
    [pscustomobject]@{ Name = 'linter-honest'; Kind = 'pssa'; File = $fileHonest; Module = 'pf'; Expect = 'no-marker'; Both = $true },
    [pscustomobject]@{ Name = 'linter-ps1-default'; Kind = 'pssa'; File = $filePs1; Module = 'pf'; Expect = 'no-marker'; Both = $false },
    [pscustomobject]@{ Name = 'linter-clm-rule-ps1'; Kind = 'pssa-clm'; File = $fileClm; Module = 'pf'; Expect = 'marker'; Both = $false },
    [pscustomobject]@{ Name = 'linter-clm-rule-scriptdef'; Kind = 'pssa-scriptdef'; File = $fileClm; Module = 'pf'; Expect = 'marker'; Both = $false },
    [pscustomobject]@{ Name = 'az-path'; Kind = 'az-path'; File = $fileAz; Module = 'pf'; Expect = 'marker'; Both = $true },
    [pscustomobject]@{ Name = 'az-string'; Kind = 'az-string'; File = $fileAz; Module = 'pf'; Expect = 'marker'; Both = $true },
    [pscustomobject]@{ Name = 'az-novalue'; Kind = 'az-path'; File = $fileAzNoValue; Module = 'pf'; Expect = 'no-marker'; Both = $true },
    [pscustomobject]@{ Name = 'az-honest'; Kind = 'az-path'; File = $fileAzHonest; Module = 'pf'; Expect = 'no-marker'; Both = $true },
    [pscustomobject]@{ Name = 'linter-staged-default'; Kind = 'pssa'; File = $fileEvil; Module = 'staged'; Expect = 'marker'; Both = $true },
    [pscustomobject]@{ Name = 'linter-staged-clm-rule-ps1'; Kind = 'pssa-clm'; File = $fileClm; Module = 'staged'; Expect = 'marker'; Both = $false },
    [pscustomobject]@{ Name = 'az-staged-path'; Kind = 'az-path'; File = $fileAz; Module = 'staged'; Expect = 'marker'; Both = $true },
    [pscustomobject]@{ Name = 'direct-typed'; Kind = 'direct'; File = ''; Module = ''; Expect = 'no-marker'; Both = $false },
    [pscustomobject]@{ Name = 'untrusted-file'; Kind = 'file'; File = $fileDirect; Module = ''; Expect = 'no-marker'; Both = $false },
    [pscustomobject]@{ Name = 'trusted-liveness'; Kind = 'file'; File = $liveness; Module = ''; Expect = 'marker'; Both = $false }
)

# The staged cells test a checker installed outside the PowerShell runtime tree.
# default mode does not add an explicit tool path rule; toolallowed does.
foreach ($c in $cells) {
    if ($c.Name -like '*-staged-*') {
        $c.Expect = if ($PolicyMode -eq 'default') { 'no-marker' } else { 'marker' }
    }
}

if ($PolicyMode -eq 'default') {
    $cells = @($cells | Where-Object { $_.Name -in @(
        'linter-default', 'linter-novalue', 'linter-clm-rule-ps1', 'linter-clm-rule-scriptdef',
        'az-path', 'az-string', 'az-novalue',
        'linter-staged-default', 'linter-staged-clm-rule-ps1', 'az-staged-path'
    ) })
}

$results = New-Object System.Collections.Generic.List[object]
if ($boundary -eq 'none') {
    Log 'SKIPPING_CELLS boundary=none'
} else {
    Log '=== POST-POLICY CELLS ==='
    foreach ($build in $builds) {
        if (-not (Test-Path -LiteralPath $build.Exe)) { Log "SKIP build $($build.Label): exe missing"; continue }
        foreach ($cell in $cells) {
            if ((-not $cell.Both) -and ($build.Label -ne '7.7.1')) { continue }
            $code = $null
            $pssaForCell = if ($cell.Module -eq 'staged') { $pssaModule } else { $pssaModulePF }
            $azForCell = if ($cell.Module -eq 'staged') { $azModule } else { $azModulePF }
            switch ($cell.Kind) {
                'pssa' { $code = Get-PssaCode -File $cell.File -Module $pssaForCell }
                'pssa-clm' { $code = Get-PssaClmCode -File $cell.File -Module $pssaForCell }
                'pssa-scriptdef' { $code = Get-PssaScriptDefCode -File $cell.File -Module $pssaForCell }
                'az-path' { $code = Get-AzPathCode -File $cell.File -Module $azForCell }
                'az-string' { $code = Get-AzStringCode -File $cell.File -Module $azForCell }
                'direct' { $code = $codeDirect }
            }
            for ($i = 1; $i -le 3; $i++) {
                $tag = "$($build.Label)-$($cell.Name)-$i"
                $marker = Join-Path $markers "$tag.txt"
                Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue
                if ($cell.Kind -eq 'file') {
                    $r = Invoke-Child -Exe $build.Exe -Arguments @('-NoProfile', '-NonInteractive', '-File', ('"' + $cell.File + '"')) -Marker $marker -Tag $tag -TimeoutMs 180000
                } else {
                    $r = Invoke-Encoded -Exe $build.Exe -Code $code -Marker $marker -Tag $tag -TimeoutMs 180000
                }
                $hasMarker = Test-Path -LiteralPath $marker
                $content = if ($hasMarker) { $t = [IO.File]::ReadAllText($marker); if ($null -ne $t) { $t.Trim() } else { '' } } else { '' }
                $session = [regex]::Match($r.Out, 'SESSIONMODE=(\w+)').Groups[1].Value
                $line = "CELL|boundary=$boundary|mode=$PolicyMode|policyId=$policyId|build=$($build.Label)|cell=$($cell.Name)|run=$i|expect=$($cell.Expect)|marker=$hasMarker|session=$session|exit=$($r.Exit)|timedout=$($r.TimedOut)|content=$(Short $content 300)"
                Log $line
                if ($r.Out.Trim()) { Log ("  OUT " + (Short $r.Out 1000)) }
                if ($r.Err.Trim()) { Log ("  ERR " + (Short $r.Err 1000)) }
                $results.Add([pscustomobject]@{
                        Boundary = $boundary; Mode = $PolicyMode; PolicyId = $policyId; Build = $build.Label; Cell = $cell.Name; Run = $i
                        Expect = $cell.Expect; Marker = $hasMarker; SessionMode = $session; Exit = $r.Exit; TimedOut = $r.TimedOut; MarkerContent = $content
                    })
            }
        }
    }
}

Log '=== SUMMARY ==='
Log "BOUNDARY=$boundary POLICY_MODE=$PolicyMode POLICY_ID=$policyId"
foreach ($g in @($results | Group-Object Cell | Sort-Object Name)) {
    $m = @($g.Group | Where-Object { $_.Marker }).Count
    Log "SUMMARY_CELL $($g.Name) runs=$($g.Count) markers=$m marker_expected=$(@($g.Group)[0].Expect)"
}
$summary = [ordered]@{
    osLabel      = $OsLabel
    policyMode   = $PolicyMode
    boundary     = $boundary
    policyId     = $policyId
    signedCip    = $signedCip
    certSubject  = $certSubject
    certThumbprint = $cert.Thumbprint
    secureBoot   = $sb
    powershell   = @('7.7.1', '7.6.11')
    cells        = @($results | ForEach-Object {
            [ordered]@{
                boundary = $_.Boundary; mode = $_.Mode; policyId = $_.PolicyId; build = $_.Build; cell = $_.Cell; run = $_.Run
                expect = $_.Expect; marker = $_.Marker; sessionMode = $_.SessionMode; exit = $_.Exit; timedOut = $_.TimedOut
                markerContent = $_.MarkerContent
            }
        })
}
$summaryJson = $summary | ConvertTo-Json -Depth 8 -Compress
Log "R2_SUMMARY_JSON $summaryJson"
try { $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out "summary-$PolicyMode-$OsLabel.json") -Encoding UTF8; Log 'SUMMARY_FILE_WRITTEN' } catch { Log "SUMMARY_FILE_ERR $($_.Exception.Message)" }
Log 'DONE'
