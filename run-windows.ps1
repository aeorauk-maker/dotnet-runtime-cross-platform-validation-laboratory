$ErrorActionPreference = 'Stop'
$root = 'C:\eop425r4'
New-Item -ItemType Directory -Force -Path $root, "$root\out", "$root\svc", "$root\trusted", "$root\logs", "$root\ipc" | Out-Null
& icacls.exe $root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q | Out-Null
& icacls.exe "$root\out" /grant '*S-1-5-32-545:(OI)(CI)M' /T /Q | Out-Null

$guid = [guid]::NewGuid().ToString('N')
Set-Content -Path "$root\out\lab-guid.txt" -Value $guid
Write-Output "LAB_GUID=$guid"

$u = 'eopl425r4u'
$pw = 'EOPL425R4-' + [Guid]::NewGuid().ToString('N') + '!aA1'
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction SilentlyContinue
if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue }
New-LocalUser -Name $u -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -AccountNeverExpires -PasswordNeverExpires -ErrorAction Stop | Out-Null
Add-LocalGroupMember -Group 'Users' -Member $u -ErrorAction SilentlyContinue
$admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
$isAdmin = [bool]($admins | Where-Object { $_.Name -like "*\$u" })
if ($isAdmin) { throw 'synthetic test user is unexpectedly an administrator' }
Start-Service seclogon -ErrorAction SilentlyContinue
Write-Output "USER_CREATED u=$u isAdmin=$isAdmin"

$arms = @(
    @{ Tag = 'R8';  Tfm = 'net8.0';  Base = 16500; Fwk = 0 },
    @{ Tag = 'R9';  Tfm = 'net9.0';  Base = 16520; Fwk = 0 },
    @{ Tag = 'R10'; Tfm = 'net10.0'; Base = 16540; Fwk = 0 },
    @{ Tag = 'R11'; Tfm = 'net11.0'; Base = 16560; Fwk = 1 }
)
if ($env:EOP_R4_ONLY) { $arms = @($arms | Where-Object { $_.Tag -eq $env:EOP_R4_ONLY }) }
$fail = 0
foreach ($a in $arms)
{
    $exe = Join-Path $root ("bin\" + $a.Tfm + "\eop425r4.exe")
    if (-not (Test-Path $exe)) { Write-Output "MISSING_EXE $exe"; $fail++; continue }
    Write-Output "RUN_BEGIN tag=$($a.Tag) tfm=$($a.Tfm) port=$($a.Base) fwk=$($a.Fwk)"
    & $exe run $a.Tag $guid $root $u $pw $a.Base $a.Fwk 2>&1 | Tee-Object -FilePath "$root\lab.log" -Append
    $rc = $LASTEXITCODE
    Write-Output "RUN_END tag=$($a.Tag) exit=$rc"
    if ($rc -ne 0) { $fail++ }
}
Write-Output "LAB_FAILURES=$fail"
exit $fail
