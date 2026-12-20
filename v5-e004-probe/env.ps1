$ErrorActionPreference = 'Continue'
function Section([string]$name) { Write-Output ""; Write-Output "=== $name ===" }

Section 'HOST'
try {
  $os = Get-CimInstance Win32_OperatingSystem
  Write-Output "OS=$($os.Caption) Version=$($os.Version) Build=$($os.BuildNumber)"
  $nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  Write-Output "ProductName=$($nt.ProductName) DisplayVersion=$($nt.DisplayVersion)"
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $pr = [Security.Principal.WindowsPrincipal]::new($id)
  Write-Output "USER=$($id.Name) ADMIN=$($pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
  Write-Output "PS=$($PSVersionTable.PSVersion.ToString())"
} catch { Write-Output "HOST-ERR=$($_.Exception.Message)" }

Section 'IIS-BINARIES'
foreach ($p in @("$env:windir\System32\inetsrv\appcmd.exe", "$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\System32\inetsrv\urlauthz.dll", "$env:windir\System32\inetsrv\aspnetcorev2.dll", 'C:\Program Files\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll', 'C:\Program Files\IIS\Asp.Net Core Module\V2\aspnetcorev2_inprocess.dll')) {
  Write-Output "PATH=$p EXISTS=$(Test-Path $p)"
  if (Test-Path $p) { try { Write-Output "  VERSION=$((Get-Item $p).VersionInfo.FileVersion)" } catch {} }
}

Section 'IIS-SERVICE'
try { Get-Service W3SVC -ErrorAction Stop | Format-List Name,Status,StartType | Out-String | Write-Output } catch { Write-Output "W3SVC-ERR=$($_.Exception.Message)" }
try { & "$env:windir\System32\inetsrv\appcmd.exe" list site 2>&1 | Write-Output } catch { Write-Output "APPCMD-SITE-ERR=$($_.Exception.Message)" }
try { & "$env:windir\System32\inetsrv\appcmd.exe" list modules 2>&1 | Select-String -Pattern 'AspNetCore|UrlAuthz|DynamicCompression|RequestFiltering' | ForEach-Object { Write-Output "MODULE=$($_.Line.Trim())" } } catch { Write-Output "APPCMD-MODULE-ERR=$($_.Exception.Message)" }

Section 'WINDOWS-FEATURES'
try {
  Get-WindowsFeature -Name Web-Server, Web-WebServer, Web-Security, Web-Url-Auth, Web-Filtering, Web-Http-Logging, Web-Mgmt-Tools | Select-Object Name, DisplayName, InstallState | Format-Table -AutoSize | Out-String | Write-Output
} catch { Write-Output "FEATURE-ERR=$($_.Exception.Message)" }
try {
  Write-Output "INSTALL-WINDOWSF EATURE=$(Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)"
} catch { Write-Output "INSTALL-CMD-ERR=$($_.Exception.Message)" }

Section 'DOTNET'
try {
  & dotnet --info 2>&1 | Write-Output
  & dotnet --list-sdks 2>&1 | Write-Output
  & dotnet --list-runtimes 2>&1 | Write-Output
} catch { Write-Output "DOTNET-ERR=$($_.Exception.Message)" }

Section 'HOSTING-BUNDLE-REGISTRY'
try {
  $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
  Get-ItemProperty $paths -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'Hosting Bundle|ASP\.NET Core' } |
    Select-Object DisplayName, DisplayVersion, InstallLocation | Format-Table -AutoSize | Out-String | Write-Output
} catch { Write-Output "REG-ERR=$($_.Exception.Message)" }
try {
  Get-ChildItem 'C:\Program Files\dotnet\shared\Microsoft.AspNetCore.App' -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name | Sort-Object | ForEach-Object { Write-Output "ASPNETCORE-RUNTIME=$_" }
  Get-ChildItem 'C:\Program Files\dotnet\shared\Microsoft.NETCore.App' -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name | Sort-Object | ForEach-Object { Write-Output "NETCORE-RUNTIME=$_" }
} catch { Write-Output "RUNTIME-DIR-ERR=$($_.Exception.Message)" }

Section 'DONE'
Write-Output "PROBE_COMPLETE_UTC=$(Get-Date -Format o)"
