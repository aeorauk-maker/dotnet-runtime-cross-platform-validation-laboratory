$ErrorActionPreference = "Stop"
$P = Split-Path -Parent $MyInvocation.MyCommand.Path
$OUT = Join-Path $env:RUNNER_TEMP "e019"
if (Test-Path $OUT) { Remove-Item -Recurse -Force $OUT }
New-Item -ItemType Directory -Path "$OUT/feed", "$OUT/pkg-fr/contentFiles/any/any" -Force | Out-Null
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"
$env:DOTNET_NOLOGO = "1"
$cfg = "$OUT/NuGet.Config"
@"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$OUT/feed" />
    <add key="nuget" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
"@ | Set-Content -Encoding UTF8 $cfg

function Invoke-DotNet {
    param([string[]]$CmdArgs)
    Write-Host "DOTNET: $($CmdArgs -join ' ')"
    & dotnet @CmdArgs
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed ($LASTEXITCODE): $($CmdArgs -join ' ')" }
}

Write-Host "=== VERSIONS ==="
Invoke-DotNet @("--version")
Invoke-DotNet @("--list-runtimes")

Write-Host "=== BUILD GEN ==="
Invoke-DotNet @("build", "$P/gen/Gen.csproj", "-c", "Release", "--nologo", "-v", "m")
$GEN = "$P/gen/bin/Release/net11.0/Gen.dll"
$EVIL_ASM = "EvilLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"
Invoke-DotNet @($GEN, "resources", "$OUT/Evil.resources", $EVIL_ASM, "EvilLib.Evil")
Invoke-DotNet @($GEN, "resx", "$OUT/Resources.fr.resx", $EVIL_ASM, "EvilLib.Evil", "Logo")

Write-Host "=== BUILD DATA-ONLY PACKAGE ==="
Copy-Item "$OUT/Resources.fr.resx" "$OUT/pkg-fr/contentFiles/any/any/Resources.fr.resx"
Copy-Item "$P/data-pkg/Contoso.DataOnly.nuspec" "$OUT/pkg-fr/Contoso.DataOnly.nuspec"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = "$OUT/feed/Contoso.DataOnly.1.0.0.nupkg"
if (Test-Path $zip) { Remove-Item $zip }
[System.IO.Compression.ZipFile]::CreateFromDirectory("$OUT/pkg-fr", $zip)

Write-Host "=== RESTORE + BUILD WINCONSUMER (in-box WindowsDesktop) ==="
Invoke-DotNet @("restore", "$P/winconsumer/WinConsumer.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/winconsumer/WinConsumer.csproj", "-c", "Release", "--no-restore", "--nologo", "-v", "m")
$W = "$P/winconsumer/bin/Release/net11.0-windows/WinConsumer.dll"
Get-ChildItem "$P/winconsumer/bin/Release/net11.0-windows" -File | Select-Object -ExpandProperty Name
Invoke-DotNet @($GEN, "manifest", $W)
Get-ChildItem "$P/winconsumer/bin/Release/net11.0-windows" -Recurse -Filter "*.resources.dll" | ForEach-Object {
    Write-Host "SATELLITE $($_.FullName)"
    Invoke-DotNet @($GEN, "manifest", $_.FullName)
}

foreach ($c in @("fr", "fr-FR")) {
    $marker = "$OUT/marker-win-$c.txt"
    if (Test-Path $marker) { Remove-Item $marker }
    Write-Host "=== ARM winforms-$c ==="
    $env:E019_MARKER = $marker
    & dotnet $W $c 2>&1 | Tee-Object -FilePath "$OUT/arm-win-$c.log"
    $present = Test-Path $marker
    Write-Host "ARM_RESULT winforms-$c marker=$present"
    Select-String -Path "$OUT/arm-win-$c.log" -Pattern "EXCEPTION=|GETOBJECT_TYPE=|EVIL_|SWITCH\[|MARKER_|NEUTRAL_LOGO=|EXTENSIONS_ASSEMBLY=|WINFORMS_ASSEMBLY="
    Remove-Item Env:E019_MARKER
}

Write-Host "=== CONTROL: AllowCustomResourceTypes=false in WinConsumer ==="
Invoke-DotNet @("restore", "$P/winconsumer/WinConsumer.csproj", "-p:DenyCustom=true", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/winconsumer/WinConsumer.csproj", "-c", "Release", "--no-restore", "-p:DenyCustom=true", "-p:BaseOutputPath=bin-deny/", "--nologo", "-v", "m")
$WD = "$P/winconsumer/bin-deny/Release/net11.0-windows/WinConsumer.dll"
$markerD = "$OUT/marker-win-deny.txt"
if (Test-Path $markerD) { Remove-Item $markerD }
$env:E019_MARKER = $markerD
& dotnet $WD fr 2>&1 | Tee-Object -FilePath "$OUT/arm-win-deny.log"
Write-Host "ARM_RESULT winforms-deny marker=$(Test-Path $markerD)"
Select-String -Path "$OUT/arm-win-deny.log" -Pattern "EXCEPTION=|GETOBJECT_TYPE=|EVIL_|SWITCH\[|MARKER_|NEUTRAL_LOGO="
Remove-Item Env:E019_MARKER

Write-Host "=== DONE WIN ==="
