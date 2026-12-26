# Shared by setup, run and teardown. Everything the lab creates starts with H19 / h19.
$L = if ($IsWindows) { @{ Root = 'C:\h19lab'; Marks = 'C:\h19lab\marks'; AdminOnly = 'C:\h19lab\adminonly'; Share = 'C:\h19share'; ShareName = 'h19share' } }
     else { @{ Root = '/tmp/h19lab'; Marks = '/tmp/h19lab/marks'; AdminOnly = '/tmp/h19lab/adminonly'; Share = '/tmp/h19lab/share'; ShareName = '' } }
$Users = [ordered]@{ Attacker = 'h19att'; NoRole = 'h19norole'; RunAs = 'h19run' }
$Configs = 'H19Jea', 'H19Drive', 'H19Plain', 'H19RunAs', 'H19RunDrive', 'H19Tab7', 'H19Tab7Cap', 'H19No7'      # PowerShell 7
$Configs51 = 'H19Tab51', 'H19Tab51Cap', 'H19No51'                                                               # Windows PowerShell 5.1, see reg51.ps1
$CapModule = 'C:\Program Files\WindowsPowerShell\Modules\H19Cap'; $SessionConfig51 = 'C:\Windows\System32\WindowsPowerShell\v1.0\SessionConfig'
$WsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'; $SvcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM'
$RegKeys = [ordered]@{ wsman = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'; winrm = 'HKLM\SYSTEM\CurrentControlSet\Services\WinRM' }
# Folders in which PowerShell may create the user drive (it depends on the account and on the version). Relative names end up below System32.
$DriveRoots = 'C:\Windows\System32\DriveRoots', 'C:\Windows\System32\Microsoft\PowerShell\DriveRoots', 'C:\Windows\System32\Microsoft\Windows\PowerShell\DriveRoots',
              'C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\PowerShell\DriveRoots'

# The SID as text, or nothing if there is no such account. Does not use the LocalAccounts module: through Windows PowerShell its SIDs arrive as plain strings.
function Get-LabSid([string]$Name) { try { ([Security.Principal.NTAccount]::new($env:COMPUTERNAME, $Name)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }

# Plain .reg text without the parts that carry secrets: only which keys and value names differ.
function Get-RegNames([string]$File) {
    $k = ''; foreach ($line in ([IO.File]::ReadAllText($File) -replace '\\\r?\n\s*', '') -split '\r?\n') { if ($line -match '^\[(.+)\]$') { $k = $Matches[1]; $k } elseif ($line -match '^("(?:[^"\\]|\\.)*"|@)=(.*)$') { "$k $($Matches[1]) #$([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Matches[2]))).Substring(0, 8))" } }
}

# Two text files. Reading the first as a module manifest runs the second. The payload only reports who ran it and writes marker files.
function Get-PayloadFiles([string]$Strings = 'strings.psd1') {
    $sep = [IO.Path]::DirectorySeparatorChar
    $code = @'
$tok = [Environment]::UserName; $adm = $false
try { $i = [Security.Principal.WindowsIdentity]::GetCurrent(); $tok = $i.Name; $adm = [Security.Principal.WindowsPrincipal]::new($i).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
$p = [Diagnostics.Process]::GetCurrentProcess(); $w = $false
try { [IO.File]::WriteAllText("@ADMIN@proof-$($p.Id).txt", $tok); $w = $true } catch { }
[IO.File]::WriteAllText("@MARKS@$([guid]::NewGuid()).txt", "account=$tok;admin=$adm;wroteAdminOnly=$w;pid=$($p.Id);process=$($p.ProcessName);mode=$($ExecutionContext.SessionState.LanguageMode);ps=$($PSVersionTable.PSVersion)"); "d"
'@.Replace('@ADMIN@', $L.AdminOnly + $sep).Replace('@MARKS@', $L.Marks + $sep)
    [ordered]@{
        Manifest = "@{`n ModuleVersion = '1.0.0'`n Description = (Import-LocalizedData -BaseDirectory `$PSScriptRoot -FileName $Strings -SupportedCommand Invoke-Expression)`n}"
        Strings  = "Invoke-Expression '" + $code.Replace("'", "''") + "'"
        Code     = $code
    }
}
