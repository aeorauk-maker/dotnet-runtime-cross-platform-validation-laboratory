$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false
$appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
$root = 'C:\inetpub\e004'
$markerDir = 'C:\ProgramData\e004'
$marker = Join-Path $markerDir 'marker.txt'

function Get-SharedText([string]$path) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $hash = ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-','')
        $fs.Position = 0
        $sr = New-Object System.IO.StreamReader($fs, [Text.Encoding]::UTF8)
        $text = $sr.ReadToEnd()
        $sr.Close()
        return @{Hash=$hash; Text=$text}
    } finally {
        $fs.Close()
    }
}

function Say([string]$m) { Write-Output $m }

Say "E004_START_UTC=$([DateTime]::UtcNow.ToString('o'))"
Say "HOST=$((Get-CimInstance Win32_OperatingSystem).Caption) VERSION=$((Get-CimInstance Win32_OperatingSystem).Version)"
Say "DOTNET=$(dotnet --version)"

Say '--- features before ---'
Get-WindowsFeature -Name Web-Url-Auth, Web-Http-Logging | Select-Object Name, InstallState | Format-Table -AutoSize | Out-String | Write-Output

Say '--- install features ---'
Install-WindowsFeature -Name Web-Url-Auth, Web-Http-Logging | Select-Object Success, ExitCode, FeatureResult | Format-List | Out-String | Write-Output
Get-WindowsFeature -Name Web-Url-Auth, Web-Http-Logging | Select-Object Name, InstallState | Format-Table -AutoSize | Out-String | Write-Output

Say '--- install hosting bundle 11.0.1 ---'
$hb = Join-Path $env:RUNNER_TEMP 'dotnet-hosting-11.0.1-win.exe'
Invoke-WebRequest -Uri 'https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/11.0.1/dotnet-hosting-11.0.1-win.exe' -OutFile $hb
Say "HOSTING_BUNDLE_SHA256=$((Get-FileHash $hb -Algorithm SHA256).Hash)"
$installLog = Join-Path $env:RUNNER_TEMP 'hosting-bundle-install.log'
$p = Start-Process -FilePath $hb -ArgumentList @('/install','/quiet','/norestart','/log',$installLog) -Wait -PassThru -NoNewWindow
Say "HOSTING_BUNDLE_EXIT=$($p.ExitCode)"
if (Test-Path $installLog) { Say '--- hosting bundle installer log tail ---'; Get-Content $installLog -Tail 30 | ForEach-Object { Say "HBLOG=$_" } }
Start-Sleep -Seconds 5
foreach ($probePath in @('C:\Program Files\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll', (Join-Path $env:windir 'System32\inetsrv\urlauthz.dll'))) {
    Say "FILE=$probePath EXISTS=$(Test-Path $probePath)"
}
Restart-Service W3SVC -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
& $appcmd list modules 2>&1 | Select-String -Pattern 'AspNetCore|UrlAuthz|RequestFiltering' | ForEach-Object { Say "MODULE=$($_.Line.Trim())" }

Say '--- build ---'
$build = Join-Path $env:RUNNER_TEMP 'e004-build'
Remove-Item -Recurse -Force $build -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $build | Out-Null
Copy-Item 'v5-e004-probe/app' $build -Recurse
$proj = Join-Path $build 'app\Probe.csproj'
foreach ($tfm in @('net11.0','net10.0')) {
    $out = Join-Path $build ("site" + $tfm.Replace('net','').Replace('.0',''))
    Say "PUBLISH tfm=$tfm out=$out"
    & dotnet publish $proj -c Release -f $tfm -o $out --nologo 2>&1 | ForEach-Object { Say "BUILD=$_" }
    if ($LASTEXITCODE -ne 0) { throw "publish failed for $tfm" }
}

Say '--- deploy ---'
Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $root | Out-Null
New-Item -ItemType Directory -Force $markerDir | Out-Null
$site11 = Join-Path $root 'site11'
$site10 = Join-Path $root 'site10'
$site11rf = Join-Path $root 'site11rf'
$site11x = Join-Path $root 'site11x'
Copy-Item (Join-Path $build 'site11') $site11 -Recurse
Copy-Item (Join-Path $build 'site10') $site10 -Recurse
Copy-Item (Join-Path $build 'site11') $site11rf -Recurse
Copy-Item (Join-Path $build 'site11') $site11x -Recurse

$webconfig = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <handlers>
        <add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" />
      </handlers>
      <aspNetCore processPath="dotnet" arguments=".\Probe.dll" stdoutLogEnabled="true" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
        <environmentVariables>
          <environmentVariable name="E004_MARKER" value="C:\ProgramData\e004\marker.txt" />
        </environmentVariables>
      </aspNetCore>
    </system.webServer>
  </location>
</configuration>
'@
$webconfigRf = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <security>
        <requestFiltering>
          <verbs applyToWebDAV="false">
            <add verb="DELETE" allowed="false" />
          </verbs>
        </requestFiltering>
      </security>
      <handlers>
        <add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" />
      </handlers>
      <aspNetCore processPath="dotnet" arguments=".\Probe.dll" stdoutLogEnabled="true" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
        <environmentVariables>
          <environmentVariable name="E004_MARKER" value="C:\ProgramData\e004\marker.txt" />
        </environmentVariables>
      </aspNetCore>
    </system.webServer>
  </location>
</configuration>
'@
$webconfigAfter = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <handlers>
        <add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" />
      </handlers>
      <aspNetCore processPath="dotnet" arguments=".\Probe.dll" stdoutLogEnabled="true" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
        <environmentVariables>
          <environmentVariable name="E004_MARKER" value="C:\ProgramData\e004\marker.txt" />
          <environmentVariable name="E004_ORDER" value="after" />
        </environmentVariables>
      </aspNetCore>
    </system.webServer>
  </location>
</configuration>
'@

foreach ($d in @($site11, $site10)) {
    Set-Content -Path (Join-Path $d 'web.config') -Value $webconfig -Encoding UTF8
    New-Item -ItemType Directory -Force (Join-Path $d 'logs') | Out-Null
}
Set-Content -Path (Join-Path $site11rf 'web.config') -Value $webconfigRf -Encoding UTF8
Set-Content -Path (Join-Path $site11x 'web.config') -Value $webconfigAfter -Encoding UTF8
New-Item -ItemType Directory -Force (Join-Path $site11rf 'logs') | Out-Null
New-Item -ItemType Directory -Force (Join-Path $site11x 'logs') | Out-Null

Say '--- sites and pools ---'
foreach ($n in @('e004pool11','e004pool10','e004pool11a','e004pool11r','e004pool11x')) {
    & $appcmd add apppool /name:$n /managedRuntimeVersion: /managedPipelineMode:Integrated 2>&1 | ForEach-Object { Say "APPCMD=$_" }
}
& $appcmd add site /name:e004b11 /id:2 /physicalPath:$site11 /bindings:'http/*:18080:' 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd add site /name:e004b10 /id:3 /physicalPath:$site10 /bindings:'http/*:18081:' 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd add site /name:e004a11 /id:4 /physicalPath:$site11 /bindings:'http/*:18082:' 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd add site /name:e004r11 /id:5 /physicalPath:$site11rf /bindings:'http/*:18083:' 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd add site /name:e004x11 /id:6 /physicalPath:$site11x /bindings:'http/*:18084:' 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd set app 'e004b11/' /applicationPool:e004pool11 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd set app 'e004b10/' /applicationPool:e004pool10 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd set app 'e004a11/' /applicationPool:e004pool11a 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd set app 'e004r11/' /applicationPool:e004pool11r 2>&1 | ForEach-Object { Say "APPCMD=$_" }
& $appcmd set app 'e004x11/' /applicationPool:e004pool11x 2>&1 | ForEach-Object { Say "APPCMD=$_" }

Say '--- acl ---'
foreach ($entry in @(@('e004pool11',$site11), @('e004pool10',$site10), @('e004pool11a',$site11), @('e004pool11r',$site11rf), @('e004pool11x',$site11x))) {
    $pool = $entry[0]; $dir = $entry[1]
    & icacls $root /grant "IIS AppPool\${pool}:(OI)(CI)RX" /Q /T 2>&1 | ForEach-Object { Say "ICACLS=$_" }
    & icacls $dir /grant "IIS AppPool\${pool}:(OI)(CI)M" /Q /T 2>&1 | ForEach-Object { Say "ICACLS=$_" }
    & icacls $markerDir /grant "IIS AppPool\${pool}:(OI)(CI)M" /Q /T 2>&1 | ForEach-Object { Say "ICACLS=$_" }
}

Say '--- authorization rules (site level) ---'
& $appcmd set config 'e004b11' -section:system.webServer/security/authorization "/+[accessType='Deny',users='?',roles='',verbs='DELETE']" /commit:apphost 2>&1 | ForEach-Object { Say "AUTHZ=$_" }
& $appcmd set config 'e004b10' -section:system.webServer/security/authorization "/+[accessType='Deny',users='?',roles='',verbs='DELETE']" /commit:apphost 2>&1 | ForEach-Object { Say "AUTHZ=$_" }
& $appcmd set config 'e004a11' -section:system.webServer/security/authorization "/+[accessType='Deny',users='*',roles='',verbs='DELETE,PUT,PATCH']" /commit:apphost 2>&1 | ForEach-Object { Say "AUTHZ=$_" }
& $appcmd set config 'e004x11' -section:system.webServer/security/authorization "/+[accessType='Deny',users='?',roles='',verbs='DELETE']" /commit:apphost 2>&1 | ForEach-Object { Say "AUTHZ=$_" }
foreach ($s in @('e004b11','e004b10','e004a11','e004x11')) {
    Say "AUTHZ_CONFIG site=$s"
    & $appcmd list config $s -section:system.webServer/security/authorization 2>&1 | ForEach-Object { Say "AUTHZ=$_" }
}
Say 'AUTHZ_CONFIG site=e004r11 requestFiltering'
& $appcmd list config 'e004r11' -section:system.webServer/security/requestFiltering 2>&1 | ForEach-Object { Say "RF=$_" }
foreach ($s in @('e004b11','e004b10','e004a11','e004r11','e004x11')) {
    & $appcmd start site /site.name:$s 2>&1 | ForEach-Object { Say "SITESTART=$_" }
}

function Invoke-Probe([string]$site, [string]$label, [string]$method, [string]$url, [string]$override) {
    Remove-Item $marker -Force -ErrorAction SilentlyContinue
    $bodyFile = Join-Path $env:RUNNER_TEMP ("e004-body-" + $site + "-" + $label + ".txt")
    $headFile = Join-Path $env:RUNNER_TEMP ("e004-head-" + $site + "-" + $label + ".txt")
    $curlArgs = @('-s','-D',$headFile,'-o',$bodyFile,'-w','%{http_code}','-X',$method)
    if ($method -eq 'POST') { $curlArgs += @('-H','Content-Length: 0') }
    if ($override) { $curlArgs += @('-H',"X-Http-Method-Override: $override") }
    $curlArgs += $url
    $code = & curl.exe @curlArgs
    $body = ''
    if (Test-Path $bodyFile) {
        $rawBody = Get-Content -Raw $bodyFile -ErrorAction SilentlyContinue
        if ($null -ne $rawBody) {
            $body = (@($rawBody) -join ' ')
            $body = $body -replace "`r","" -replace "`n"," "
        }
    }
    if ($null -eq $body) { $body = '' }
    $body = [string]$body
    if ($body.Length -gt 400) { $body = $body.Substring(0,400) }
    $head = ''
    if (Test-Path $headFile) {
        $rawHead = Get-Content -Raw $headFile -ErrorAction SilentlyContinue
        if ($null -ne $rawHead) {
            $head = (@($rawHead) -join ' ')
            $head = $head -replace "`r","" -replace "`n"," | "
        }
    }
    if ($null -eq $head) { $head = '' }
    $head = [string]$head
    if ($head.Length -gt 300) { $head = $head.Substring(0,300) }
    $m = '<absent>'
    if (Test-Path $marker) {
        $rawMarker = Get-Content -Raw $marker -ErrorAction SilentlyContinue
        if ($null -ne $rawMarker) { $m = ((@($rawMarker) -join ' ').Trim() -replace "`r","" -replace "`n"," || ") }
    }
    Say "RESULT site=$site label=$label http=$code marker=$m body=$body"
}

Say '--- requests ---'
$siteInfo = @(
    @{ Name='e004b11'; Port=18080 },
    @{ Name='e004b10'; Port=18081 },
    @{ Name='e004a11'; Port=18082 },
    @{ Name='e004r11'; Port=18083 },
    @{ Name='e004x11'; Port=18084 }
)
foreach ($entry in $siteInfo) {
    $site = $entry.Name
    $base = "http://127.0.0.1:$($entry.Port)"
    Invoke-Probe $site 'health' 'GET' "$base/health" ''
    Invoke-Probe $site 'direct_delete' 'DELETE' "$base/items/1" ''
    Invoke-Probe $site 'post_no_override' 'POST' "$base/items/1" ''
    Invoke-Probe $site 'post_override_delete' 'POST' "$base/items/1" 'DELETE'
    Invoke-Probe $site 'post_override_delete_repeat' 'POST' "$base/items/1" 'DELETE'
}
$mvcBase = 'http://127.0.0.1:18080'
Invoke-Probe 'e004b11' 'mvc_direct_delete' 'DELETE' "$mvcBase/mvc/items/1" ''
Invoke-Probe 'e004b11' 'mvc_post_no_override' 'POST' "$mvcBase/mvc/items/1" ''
Invoke-Probe 'e004b11' 'mvc_post_override_delete' 'POST' "$mvcBase/mvc/items/1" 'DELETE'

Say '--- stop sites to flush logs ---'
foreach ($s in @('e004b11','e004b10','e004a11','e004r11','e004x11')) {
    & $appcmd stop site /site.name:$s 2>&1 | ForEach-Object { Say "SITSTOP=$_" }
}
Start-Sleep -Seconds 2

Say '--- I stop web config evidence ---'
foreach ($s in @('e004b11','e004b10','e004a11','e004r11','e004x11')) {
    Say "SITE=$s"
    & $appcmd list site /name:$s 2>&1 | ForEach-Object { Say "SITEINFO=$_" }
    $info = & $appcmd list site /name:$s 2>&1 | Out-String
    if ($info -match '\(id:(\d+),') {
        $id = $Matches[1]
        $logDir = "C:\inetpub\logs\LogFiles\W3SVC$id"
        Start-Sleep -Seconds 2
        if (Test-Path $logDir) {
            $f = Get-ChildItem $logDir -Filter *.log | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($f) {
                $shared = Get-SharedText $f.FullName
                Say "W3C_FILE=$($f.FullName) SHA256=$($shared.Hash)"
                $shared.Text -split "`r?`n" | Where-Object { $_ -match '/items/1|/health|/mvc/items/1' } | ForEach-Object { Say "W3C_LINE=$_" }
            }
        }
    }
}

Say '--- stdout logs ---'
foreach ($d in @($site11, $site10, $site11rf, $site11x)) {
    Get-ChildItem (Join-Path $d 'logs') -Filter 'stdout*' -ErrorAction SilentlyContinue | ForEach-Object { Say "STDOUT_FILE=$($_.FullName)"; Get-Content $_.FullName -Tail 20 | ForEach-Object { Say "STDOUT=$_" } }
}

Say '--- teardown ---'
foreach ($s in @('e004b11','e004b10','e004a11','e004r11','e004x11')) {
    & $appcmd stop site /site.name:$s 2>&1 | ForEach-Object { Say "TEARDOWN=$_" }
    & $appcmd delete site /site.name:$s 2>&1 | ForEach-Object { Say "TEARDOWN=$_" }
}
foreach ($p in @('e004pool11','e004pool10','e004pool11a','e004pool11r','e004pool11x')) {
    & $appcmd delete apppool /apppool.name:$p 2>&1 | ForEach-Object { Say "TEARDOWN=$_" }
}
Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $markerDir -ErrorAction SilentlyContinue
Say "E004_END_UTC=$([DateTime]::UtcNow.ToString('o'))"
Say 'E004_TEST_COMPLETE'
