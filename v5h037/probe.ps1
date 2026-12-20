$ErrorActionPreference = 'Continue'
$share = 'C:\v5h037\share'
New-Item -ItemType Directory -Force -Path $share | Out-Null
& icacls $share /grant '*S-1-5-32-545:(OI)(CI)F' /grant '*S-1-5-18:(OI)(CI)F' | Out-Null
New-Item -ItemType Directory -Force -Path 'C:\v5h037\victim' | Out-Null
Set-Content -Encoding ASCII 'C:\v5h037\victim\app.cs' 'Console.WriteLine("benign");'
& icacls 'C:\v5h037' /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
& net user v5low 'V5Low!Pass123' /add /y *>&1 | Out-File "$share\setup.log" -Append
$labels = [ordered]@{ 'SYSTEM'='NT AUTHORITY\SYSTEM'; 'LOCALSERVICE'='NT AUTHORITY\LOCAL SERVICE'; 'NETWORKSERVICE'='NT AUTHORITY\NETWORK SERVICE'; 'LOWPRIV'='v5low' }
foreach ($k in $labels.Keys) {
  $probe = "$share\probe-$k.cmd"
  @"
@echo off
whoami > "$share\probe-$k.txt"
echo TEMP=%TEMP% >> "$share\probe-$k.txt"
echo TMP=%TMP% >> "$share\probe-$k.txt"
echo USERPROFILE=%USERPROFILE% >> "$share\probe-$k.txt"
powershell -NoProfile -Command "'TEMPPATH=' + [IO.Path]::GetTempPath()" >> "$share\probe-$k.txt"
"@ | Set-Content -Encoding ASCII $probe
  $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$probe`""
  if ($k -eq 'LOWPRIV') {
    $principal = New-ScheduledTaskPrincipal -UserId $labels[$k] -LogonType Password -Password 'V5Low!Pass123'
  } else {
    $principal = New-ScheduledTaskPrincipal -UserId $labels[$k] -LogonType ServiceAccount
  }
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
  Register-ScheduledTask -TaskName "V5H037-$k" -Action $action -Principal $principal -Settings $settings -Force *>&1 | Out-File "$share\task-$k.log" -Append
  Start-ScheduledTask -TaskName "V5H037-$k" *>&1 | Out-File "$share\task-$k.log" -Append
  Start-Sleep -Seconds 8
}
foreach ($k in $labels.Keys) {
  if (Test-Path "$share\probe-$k.txt") {
    $lines = Get-Content "$share\probe-$k.txt"
    $tempLine = $lines | Where-Object { $_ -like 'TEMPPATH=*' } | Select-Object -Last 1
    if ($tempLine) {
      $temp = $tempLine.Substring(9)
      $w = "$share\write-$k.cmd"
      @"
@echo off
echo START > "$share\write-$k.txt"
whoami >> "$share\write-$k.txt"
mkdir "$temp\v5h037-$k" >> "$share\write-$k.txt" 2>&1
echo hello > "$temp\v5h037-$k\x.txt" >> "$share\write-$k.txt" 2>&1
if exist "$temp\v5h037-$k\x.txt" (echo WRITE_OK >> "$share\write-$k.txt") else (echo WRITE_FAIL >> "$share\write-$k.txt")
"@ | Set-Content -Encoding ASCII $w
      $wa = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$w`""
      $wp = New-ScheduledTaskPrincipal -UserId 'v5low' -LogonType Password -Password 'V5Low!Pass123'
      $ws = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
      Register-ScheduledTask -TaskName "V5H037-WRITE-$k" -Action $wa -Principal $wp -Settings $ws -Force *>&1 | Out-File "$share\task-write-$k.log" -Append
      Start-ScheduledTask -TaskName "V5H037-WRITE-$k" *>&1 | Out-File "$share\task-write-$k.log" -Append
      Start-Sleep -Seconds 6
    }
  }
}
function Show($p) { if (Test-Path $p) { Write-Output "===== $p"; Get-Content $p } else { Write-Output "===== MISSING $p" } }
Get-ChildItem $share -File | Sort-Object Name | ForEach-Object { Write-Output "===== $($_.Name)"; Get-Content $_.FullName }
Get-ChildItem "$share" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Write-Output "===== ACL $($_.FullName)"; & icacls $_.FullName }
