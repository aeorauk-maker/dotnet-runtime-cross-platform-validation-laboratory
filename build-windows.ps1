$ErrorActionPreference = 'Stop'
$root = 'C:\eop425r4'
$src = $PSScriptRoot
New-Item -ItemType Directory -Force -Path $root, "$root\bin", "$root\out", "$root\svc", "$root\trusted", "$root\logs", "$root\fwk" | Out-Null
Copy-Item (Join-Path $src 'lab\Eop425R4\launch.ps1') (Join-Path $root 'launch.ps1') -Force
& dotnet --info
& dotnet --list-runtimes
foreach ($tfm in @('net8.0', 'net9.0', 'net10.0', 'net11.0')) {
  Write-Output "PUBLISH_BEGIN $tfm"
  & dotnet publish (Join-Path $src 'lab\Eop425R4\Eop425R4.csproj') -c Release -f $tfm -r win-x64 --self-contained false -o "$root\bin\$tfm" --nologo
  if ($LASTEXITCODE -ne 0) { throw "publish $tfm failed" }
}
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /platform:x64 /target:exe /optimize+ /out:"$root\fwk\FwBroker.exe" /r:System.dll /r:System.Core.dll (Join-Path $src 'lab\FwBroker.cs') 2>&1 | Tee-Object -FilePath "$root\out\fwk-compile.txt"
if ($LASTEXITCODE -ne 0) { throw 'FwBroker compile failed' }
$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
Write-Output "NETFRAMEWORK_RELEASE=$rel"
& icacls.exe $root /grant '*S-1-5-32-545:(OI)(CI)RX' /T /Q | Out-Null
& icacls.exe "$root\out" /grant '*S-1-5-32-545:(OI)(CI)M' /T /Q | Out-Null
Write-Output 'BUILD_OK'
