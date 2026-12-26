param(
    [Parameter(Mandatory = $true)][string]$Mode,
    [Parameter(Mandatory = $true)][string]$TemplateXml,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$CertCerPath,
    [Parameter(Mandatory = $true)][string]$CertSubject,
    [Parameter(Mandatory = $true)][string]$CertThumbprint
)

# Builds a signed base App Control (WDAC) policy for the round-2 lab.
# Starting point: the Windows "Default Windows" example policy (Microsoft signer
# rules + UMCI). Adds a file rule for the PowerShell runtime (and, in
# toolallowed mode, a file rule for the staged checker modules), removes the
# unsigned-policy option, adds an UpdatePolicySigner for the lab certificate,
# converts and signs with SignTool. Runs under Windows PowerShell 5.1 (ConfigCI).

$ErrorActionPreference = 'Stop'
Import-Module ConfigCI -ErrorAction Stop

if ($Mode -notin @('default', 'toolallowed')) { throw "unknown mode: $Mode" }
if (-not (Test-Path -LiteralPath $TemplateXml)) { throw "template missing: $TemplateXml" }
if (-not (Test-Path -LiteralPath $CertCerPath)) { throw "cert missing: $CertCerPath" }
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

$policyXml = Join-Path $OutDir "r2-10-$Mode.xml"
$mergedXml = Join-Path $OutDir "r2-10-$Mode.merged.xml"

$paths = @('C:\Program Files\PowerShell\*', 'C:\actions-runner\*', 'C:\hostedtoolcache\*')
if ($Mode -eq 'toolallowed') { $paths += 'C:\wdaclab\psmodules\*' }
$paths = @($paths | Sort-Object -Unique)

$rules = @()
foreach ($p in $paths) {
    $rules += New-CIPolicyRule -FilePathRule $p -ErrorAction Stop
    Write-Output "FILEPATH_RULE $p"
}

Merge-CIPolicy -PolicyPaths @($TemplateXml) -Rules $rules -OutputFilePath $mergedXml | Out-Null
Copy-Item -LiteralPath $mergedXml -Destination $policyXml -Force

# Enforce, no-reboot update; ensure audit and "Script Enforcement disabled" are off.
Set-RuleOption -FilePath $policyXml -Option 0
Set-RuleOption -FilePath $policyXml -Option 16
foreach ($o in 3, 11, 6) {
    try { Set-RuleOption -FilePath $policyXml -Option $o -Delete -ErrorAction Stop; Write-Output "OPTION_DELETE $o" }
    catch { Write-Output "OPTION_DELETE_SKIP $o :: $($_.Exception.Message)" }
}

Add-SignerRule -FilePath $policyXml -CertificatePath $CertCerPath -Update
# Add-SignerRule must not leave the unsigned-policy option behind.
try { Set-RuleOption -FilePath $policyXml -Option 6 -Delete -ErrorAction Stop; Write-Output 'OPTION_DELETE_6_AFTER_SIGNER' } catch { Write-Output "OPTION_DELETE_6_AFTER_SIGNER_SKIP :: $($_.Exception.Message)" }

$idOutput = [string](Set-CIPolicyIdInfo -FilePath $policyXml -ResetPolicyID)
$m = [regex]::Match($idOutput, '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}')
if (-not $m.Success) {
    $raw = Get-Content -LiteralPath $policyXml -Raw
    $m = [regex]::Match($raw, '<PolicyID>\{?([^<}]+)\}?</PolicyID>')
}
if (-not $m.Success) { throw "could not determine policy ID: $idOutput" }
$guid = $m.Groups[1].Value.Trim()
Write-Output "POLICY_ID $guid"

$raw = Get-Content -LiteralPath $policyXml -Raw
$options = @([regex]::Matches($raw, '<Option>([^<]+)</Option>') | ForEach-Object { $_.Groups[1].Value })
$fileRules = ([regex]::Matches($raw, '<Allow\b')).Count
$signers = ([regex]::Matches($raw, '<Signer\b')).Count
Write-Output "POLICY_OPTIONS $($options -join ', ')"
Write-Output "POLICY_FILE_RULES $fileRules SIGNERS $signers"

$unsignedCip = Join-Path $OutDir "$guid.unsigned.cip"
$signedCip = Join-Path $OutDir "$guid.cip"
ConvertFrom-CIPolicy -XmlFilePath $policyXml -BinaryFilePath $unsignedCip | Out-Null
Write-Output "UNSIGNED_CIP $unsignedCip size=$((Get-Item -LiteralPath $unsignedCip).Length)"

function Sign-CipWithCms {
    param([string]$UnsignedCip, [string]$Thumbprint, [string]$OutCip)
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint" -ErrorAction Stop
    $bytes = [IO.File]::ReadAllBytes($UnsignedCip)
    $oid = [System.Security.Cryptography.Oid]::new('1.3.6.1.4.1.311.79.1')
    $contentInfo = [System.Security.Cryptography.Pkcs.ContentInfo]::new($oid, $bytes)
    $signedCms = [System.Security.Cryptography.Pkcs.SignedCms]::new($contentInfo, $false)
    $signer = [System.Security.Cryptography.Pkcs.CmsSigner]::new($cert)
    $signer.DigestAlgorithm = [System.Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
    $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $signer.SignerIdentifierType = [System.Security.Cryptography.Pkcs.SubjectIdentifierType]::IssuerAndSerialNumber
    $signedCms.ComputeSignature($signer, $false)
    $encoded = $signedCms.Encode()
    $patched = $false
    for ($i = 0; $i -lt ($encoded.Length - 2); $i++) {
        if ($encoded[$i] -eq 0x02 -and $encoded[$i + 1] -eq 0x01 -and $encoded[$i + 2] -eq 0x03) {
            $encoded[$i + 2] = 0x01
            $patched = $true
            break
        }
    }
    [IO.File]::WriteAllBytes($OutCip, $encoded)
    Write-Output "CMS_FALLBACK out=$OutCip bytes=$($encoded.Length) patched=$patched"
}

# Locate SignTool.
$signtool = $null
$cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($cmd) { $signtool = $cmd.Source }
if (-not $signtool) {
    $sdkRoot = 'C:\Program Files (x86)\Windows Kits\10\bin'
    if (Test-Path -LiteralPath $sdkRoot) {
        $dirs = Get-ChildItem -LiteralPath $sdkRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending
        foreach ($d in $dirs) {
            foreach ($arch in @('arm64', 'x64', 'x86')) {
                $cand = Join-Path (Join-Path $d.FullName $arch) 'signtool.exe'
                if (Test-Path -LiteralPath $cand) { $signtool = $cand; break }
            }
            if ($signtool) { break }
        }
    }
}
$signMethod = 'none'
if ($signtool) {
    Write-Output "SIGNTOOL $signtool"
    $p7Before = @(Get-ChildItem -LiteralPath $OutDir -Filter '*.p7' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    Push-Location -LiteralPath $OutDir
    try {
        $signOutput = @(& $signtool sign /v /n $CertSubject /p7 . /p7co 1.3.6.1.4.1.311.79.1 /fd sha256 $unsignedCip 2>&1)
        $signExit = $LASTEXITCODE
        if ($signExit -ne 0) {
            Write-Output "SIGNTOOL_N_FIRST_FAILED exit=$signExit"
            $signOutput = @(& $signtool sign /v /sha1 $CertThumbprint /p7 . /p7co 1.3.6.1.4.1.311.79.1 /fd sha256 $unsignedCip 2>&1)
            $signExit = $LASTEXITCODE
        }
    }
    finally {
        Pop-Location
    }
    foreach ($line in $signOutput) { Write-Output "SIGNTOOL_OUT $line" }
    Write-Output "SIGNTOOL_EXIT $signExit"
    if ($signExit -eq 0) {
        $p7 = @(Get-ChildItem -LiteralPath $OutDir -Filter '*.p7' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
        $newP7 = @($p7 | Where-Object { $p7Before -notcontains $_.FullName })
        if ($newP7.Count -eq 0) { $newP7 = $p7 }
        if ($newP7.Count -gt 0) {
            $signedSource = $newP7[0].FullName
            Write-Output "SIGNED_P7 $signedSource size=$((Get-Item -LiteralPath $signedSource).Length)"
            Copy-Item -LiteralPath $signedSource -Destination $signedCip -Force
            $signMethod = 'signtool'
        }
    } else {
        Write-Output 'SIGNTOOL_FAILED_TRY_CMS'
    }
}
if ($signMethod -eq 'none') {
    Sign-CipWithCms -UnsignedCip $unsignedCip -Thumbprint $CertThumbprint -OutCip $signedCip
    $signMethod = 'cms-fallback'
}
Remove-Item -LiteralPath $unsignedCip -Force -ErrorAction SilentlyContinue

$sha = (Get-FileHash -LiteralPath $signedCip -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "SIGNED_CIP $signedCip sha256=$sha size=$((Get-Item -LiteralPath $signedCip).Length)"
Write-Output "SIGN_METHOD $signMethod"

$info = [ordered]@{
    mode          = $Mode
    policyId      = $guid
    policyXml     = $policyXml
    signedCip     = $signedCip
    sha256        = $sha
    options       = $options
    fileRuleCount = $fileRules
    signerRules   = $signers
    filePathRules = $paths
    certSubject   = $CertSubject
    certThumbprint = $CertThumbprint
    signtool      = $signtool
    signMethod    = $signMethod
}
$info | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutDir "r2-10-$Mode.info.json") -Encoding UTF8
Write-Output 'BUILD_SIGNED_POLICY_DONE'
