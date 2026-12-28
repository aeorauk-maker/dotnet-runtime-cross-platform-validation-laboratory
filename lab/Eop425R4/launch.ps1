param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [Parameter(Mandatory=$true)][string]$Arguments,
    [Parameter(Mandatory=$true)][string]$User,
    [Parameter(Mandatory=$true)][string]$Password,
    [Parameter(Mandatory=$true)][string]$WorkingDirectory
)

$ErrorActionPreference = 'Stop'
$secure = ConvertTo-SecureString $Password -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($User, $secure)
$p = Start-Process -FilePath $Exe -ArgumentList $Arguments -Credential $cred -WorkingDirectory $WorkingDirectory -Wait -PassThru -WindowStyle Hidden
exit $p.ExitCode
