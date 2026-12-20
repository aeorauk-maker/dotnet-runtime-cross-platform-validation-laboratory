$ErrorActionPreference = "Stop"
$P = Split-Path -Parent $MyInvocation.MyCommand.Path
$R1 = Join-Path (Split-Path -Parent $P) "e019-r1"
$OUT = Join-Path $env:RUNNER_TEMP "e019r2"
if (Test-Path $OUT) { Remove-Item -Recurse -Force $OUT }
New-Item -ItemType Directory -Path "$OUT/feed", "$OUT/pkg-enum/contentFiles/any/any", "$OUT/pkg-benign/contentFiles/any/any" -Force | Out-Null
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

function Run-Arm {
    param([string]$Name, [string]$Dll, [string]$Mode, [string]$Culture)
    $marker = "$OUT/marker-$Name.txt"
    if (Test-Path $marker) { Remove-Item $marker }
    Write-Host "=== ARM $Name ==="
    $env:E019_MARKER = $marker
    if ($Culture -ne "") {
        & dotnet $Dll $Culture 2>&1 | Tee-Object -FilePath "$OUT/arm-$Name.log"
    }
    else {
        & dotnet $Dll $Mode 2>&1 | Tee-Object -FilePath "$OUT/arm-$Name.log"
    }
    Write-Host "ARM_RESULT $Name marker=$(Test-Path $marker)"
    Select-String -Path "$OUT/arm-$Name.log" -Pattern "EXCEPTION=|GETOBJECT_TYPE=|GETSTRING_|EVIL_|SWITCH\[|MARKER_|FORM_TEXT=|FORM_CONSTRUCTED|CULTURE=|EXTENSIONS_ASSEMBLY=|WINFORMS_ASSEMBLY=|RUNTIME=" | ForEach-Object { $_.Line }
    Remove-Item Env:E019_MARKER
}

Write-Host "=== VERSIONS ==="
Invoke-DotNet @("--version")
Invoke-DotNet @("--list-runtimes")

Write-Host "=== BUILD GEN + EVIL RESOURCES ==="
Invoke-DotNet @("build", "$R1/gen/Gen.csproj", "-c", "Release", "--nologo", "-v", "m")
$GEN = "$R1/gen/bin/Release/net11.0/Gen.dll"
$EVIL_ASM = "EvilLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"
Invoke-DotNet @($GEN, "resources", "$OUT/Evil.resources", $EVIL_ASM, "EvilLib.Evil")
Invoke-DotNet @($GEN, "resources", "$OUT/EvilCore.resources", $EVIL_ASM, "EvilLib.Evil")
Invoke-DotNet @($GEN, "resx", "$OUT/Form1.en.resx", $EVIL_ASM, "EvilLib.Evil", "E019R2")
Invoke-DotNet @($GEN, "resx", "$OUT/Form1.fr.resx", $EVIL_ASM, "EvilLib.Evil", "E019R2")
Invoke-DotNet @($GEN, "resx", "$OUT/Form1.de.resx", $EVIL_ASM, "EvilLib.Evil", "E019R2")

Write-Host "=== DIRECT UNSET-SWITCH CONSUMER (net11) ==="
Invoke-DotNet @("restore", "$P/consumer-unset/Consumer.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/consumer-unset/Consumer.csproj", "-c", "Release", "--no-restore", "--nologo", "-v", "m",
    "-p:EvilResourcesPath=$OUT/Evil.resources", "-p:EvilCoreResourcesPath=$OUT/EvilCore.resources")
$CONSUMER = "$P/consumer-unset/bin/Release/net11.0/Consumer.dll"
Run-Arm "unset-default" $CONSUMER "object" ""
Run-Arm "unset-core" $CONSUMER "core" ""
Run-Arm "unset-benign" $CONSUMER "benign" ""
Invoke-DotNet @("restore", "$P/consumer-unset/Consumer.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/consumer-unset/Consumer.csproj", "-c", "Release", "--no-restore", "-p:DenyCustom=true", "-p:BaseOutputPath=bin-deny/", "--nologo", "-v", "m",
    "-p:EvilResourcesPath=$OUT/Evil.resources", "-p:EvilCoreResourcesPath=$OUT/EvilCore.resources")
Run-Arm "unset-deny" "$P/consumer-unset/bin-deny/Release/net11.0/Consumer.dll" "object" ""

Write-Host "=== DIRECT UNSET-SWITCH CONSUMER (net10) ==="
Invoke-DotNet @("restore", "$P/consumer-unset10/Consumer.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/consumer-unset10/Consumer.csproj", "-c", "Release", "--no-restore", "--nologo", "-v", "m",
    "-p:EvilResourcesPath=$OUT/Evil.resources", "-p:EvilCoreResourcesPath=$OUT/EvilCore.resources")
Run-Arm "unset-net10-default" "$P/consumer-unset10/bin/Release/net10.0/Consumer.dll" "object" ""

Write-Host "=== BUILD DATA-ONLY PACKAGES ==="
Copy-Item "$OUT/Form1.en.resx" "$OUT/pkg-enum/contentFiles/any/any/Form1.en.resx"
Copy-Item "$OUT/Form1.fr.resx" "$OUT/pkg-enum/contentFiles/any/any/Form1.fr.resx"
Copy-Item "$OUT/Form1.de.resx" "$OUT/pkg-enum/contentFiles/any/any/Form1.de.resx"
Copy-Item "$P/data-pkg-enum/Contoso.DataOnlyWinEnum.nuspec" "$OUT/pkg-enum/Contoso.DataOnlyWinEnum.nuspec"
Copy-Item "$P/data-pkg-enum-benign/contentFiles/any/any/Form1.en.resx" "$OUT/pkg-benign/contentFiles/any/any/Form1.en.resx"
Copy-Item "$P/data-pkg-enum-benign/Contoso.DataOnlyWinEnumBenign.nuspec" "$OUT/pkg-benign/Contoso.DataOnlyWinEnumBenign.nuspec"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip1 = "$OUT/feed/Contoso.DataOnlyWinEnum.1.0.0.nupkg"
if (Test-Path $zip1) { Remove-Item $zip1 }
[System.IO.Compression.ZipFile]::CreateFromDirectory("$OUT/pkg-enum", $zip1)
$zip2 = "$OUT/feed/Contoso.DataOnlyWinEnumBenign.1.0.0.nupkg"
if (Test-Path $zip2) { Remove-Item $zip2 }
[System.IO.Compression.ZipFile]::CreateFromDirectory("$OUT/pkg-benign", $zip2)

Write-Host "=== WINENUM: ComponentResourceManager enumeration via data-only package ==="
Invoke-DotNet @("restore", "$P/winenum/WinEnum.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/winenum/WinEnum.csproj", "-c", "Release", "-f", "net11.0-windows", "--no-restore", "--nologo", "-v", "m")
$W11 = "$P/winenum/bin/Release/net11.0-windows/WinEnum.dll"
Get-ChildItem "$P/winenum/bin/Release/net11.0-windows" -Recurse -Filter "*.resources.dll" | ForEach-Object {
    Write-Host "SATELLITE $($_.FullName)"
    Invoke-DotNet @($GEN, "manifest", $_.FullName)
}
Run-Arm "win11-enUS" $W11 "" "en-US"
Run-Arm "win11-fr" $W11 "" "fr"
Run-Arm "win11-de" $W11 "" "de"

Invoke-DotNet @("build", "$P/winenum/WinEnum.csproj", "-c", "Release", "-f", "net10.0-windows", "--no-restore", "--nologo", "-v", "m")
Run-Arm "win10-enUS" "$P/winenum/bin/Release/net10.0-windows/WinEnum.dll" "" "en-US"

Write-Host "=== WINENUM DENY CONTROL (AllowCustomResourceTypes=false) ==="
Invoke-DotNet @("restore", "$P/winenum/WinEnum.csproj", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/winenum/WinEnum.csproj", "-c", "Release", "-f", "net11.0-windows", "--no-restore", "-p:DenyCustom=true", "-p:BaseOutputPath=bin-deny/", "--nologo", "-v", "m")
Run-Arm "win11-deny" "$P/winenum/bin-deny/Release/net11.0-windows/WinEnum.dll" "" "en-US"

Write-Host "=== WINENUM BENIGN PACKAGE CONTROL (string-only satellite) ==="
Invoke-DotNet @("restore", "$P/winenum/WinEnum.csproj", "-p:UseBenign=true", "--configfile", $cfg, "--nologo", "-v", "m")
Invoke-DotNet @("build", "$P/winenum/WinEnum.csproj", "-c", "Release", "-f", "net11.0-windows", "--no-restore", "-p:UseBenign=true", "-p:BaseOutputPath=bin-benign/", "--nologo", "-v", "m")
Run-Arm "win11-benign" "$P/winenum/bin-benign/Release/net11.0-windows/WinEnum.dll" "" "en-US"

Write-Host "=== DONE R2 ==="
