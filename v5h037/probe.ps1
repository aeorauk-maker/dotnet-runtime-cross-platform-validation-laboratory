$ErrorActionPreference = 'Continue'
$share = 'C:\v5h037\share'
New-Item -ItemType Directory -Force -Path $share | Out-Null
& icacls $share /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
New-Item -ItemType Directory -Force -Path 'C:\v5h037\victim' | Out-Null
Set-Content -Encoding ASCII 'C:\v5h037\victim\app.cs' 'Console.WriteLine("benign");'
& icacls 'C:\v5h037' /grant '*S-1-1-0:(OI)(CI)RX' | Out-Null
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
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
  try {
    if ($k -eq 'LOWPRIV') {
      Register-ScheduledTask -TaskName "V5H037-$k" -Action $action -User 'v5low' -Password 'V5Low!Pass123' -Settings $settings -Force -ErrorAction Stop | Out-Null
    } else {
      $principal = New-ScheduledTaskPrincipal -UserId $labels[$k] -LogonType ServiceAccount
      Register-ScheduledTask -TaskName "V5H037-$k" -Action $action -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
    }
    Start-ScheduledTask -TaskName "V5H037-$k" -ErrorAction Stop
  } catch {
    "TASKFAIL $k : $($_.Exception.Message)" | Out-File "$share\task-$k.log" -Append
  }
  Start-Sleep -Seconds 5
}
Start-Sleep -Seconds 10
foreach ($k in $labels.Keys) {
  if (Test-Path "$share\probe-$k.txt") {
    Write-Output "===== PROBE $k"; Get-Content "$share\probe-$k.txt"
    $tempLine = Get-Content "$share\probe-$k.txt" | Where-Object { $_ -like 'TEMPPATH=*' } | Select-Object -Last 1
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
      $ws = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
      try {
        Register-ScheduledTask -TaskName "V5H037-WRITE-$k" -Action $wa -User 'v5low' -Password 'V5Low!Pass123' -Settings $ws -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName "V5H037-WRITE-$k" -ErrorAction Stop
      } catch {
        "WRITETASKFAIL $k : $($_.Exception.Message)" | Out-File "$share\task-write-$k.log" -Append
      }
      Start-Sleep -Seconds 5
    }
  }
}
Start-Sleep -Seconds 5
foreach ($f in Get-ChildItem $share -File | Sort-Object Name) { Write-Output "===== $($f.Name)"; Get-Content $f.FullName }
