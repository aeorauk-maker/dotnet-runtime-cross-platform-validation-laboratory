$ErrorActionPreference = 'Continue'
$share = 'C:\v5h037\share'
New-Item -ItemType Directory -Force -Path $share | Out-Null
& icacls $share /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
& net user v5low 'Qz7!mK2@wR9#pX4' /add *>&1 | Out-File "$share\setup.log" -Append
$tempMap = [ordered]@{
  'SYSTEM' = 'C:\Windows\SystemTemp'
  'LOCALSERVICE' = 'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp'
  'NETWORKSERVICE' = 'C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp'
  'WINSTEMP' = 'C:\Windows\TEMP'
}
foreach ($k in $tempMap.Keys) {
  $p = $tempMap[$k]
  Write-Output "===== ACL $p"
  & icacls $p *>&1 | Out-String | Write-Output
  $w = "$share\write-$k.cmd"
  @"
@echo off
echo START > "$share\write-$k.txt"
whoami >> "$share\write-$k.txt"
mkdir "$p\v5h037-$k" >> "$share\write-$k.txt" 2>&1
echo hello > "$p\v5h037-$k\x.txt" >> "$share\write-$k.txt" 2>&1
if exist "$p\v5h037-$k\x.txt" (echo WRITE_OK >> "$share\write-$k.txt") else (echo WRITE_FAIL >> "$share\write-$k.txt")
"@ | Set-Content -Encoding ASCII $w
  $wa = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$w`""
  $ws = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
  try {
    Register-ScheduledTask -TaskName "V5H037-WRITE-$k" -Action $wa -User 'v5low' -Password 'Qz7!mK2@wR9#pX4' -Settings $ws -Force -ErrorAction Stop | Out-Null
    Start-ScheduledTask -TaskName "V5H037-WRITE-$k" -ErrorAction Stop
  } catch {
    "WRITETASKFAIL $k : $($_.Exception.Message)" | Out-File "$share\write-$k.txt" -Append
  }
  Start-Sleep -Seconds 5
}
Start-Sleep -Seconds 5
foreach ($f in Get-ChildItem $share -File | Sort-Object Name) { Write-Output "===== $($f.Name)"; Get-Content $f.FullName }
exit 0
