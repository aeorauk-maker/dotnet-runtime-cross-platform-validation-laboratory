param(
  [Parameter(Mandatory=$true)][string]$Action,
  [string]$Arg1 = '',
  [string]$Arg2 = '',
  [string]$Arg3 = '',
  [string]$LogFile = ''
)

$ErrorActionPreference = 'Continue'

function Log($m) {
  $line = 'E314-ATK ' + $m
  Write-Host $line
  if ($LogFile) {
    try { Add-Content -LiteralPath $LogFile -Value $line -Encoding ASCII } catch { }
  }
}

if ($LogFile) {
  $parent = Split-Path -Parent $LogFile
  if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
}
$dev = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue
$priv = (whoami.exe /priv | Out-String)
Log "action=$Action whoami=$((whoami.exe) -join ' ') devmode=$($dev.AllowDevelopmentWithoutDevLicense) symlink_priv=$($priv -match 'SeCreateSymbolicLinkPrivilege')"
$groups = (whoami.exe /groups | Out-String)
Log "admin_group=$($groups -match 'BUILTIN\\Administrators')"

function Sha256($path) {
  try {
    if (Test-Path -LiteralPath $path) {
      return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
    }
  } catch { }
  return ''
}

function ReadProbe($path) {
  try {
    $bytes = [IO.File]::ReadAllBytes($path)
    $sha = Sha256 $path
    $head = [Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min(32, $bytes.Length))
    $isPrivate = $head -match 'PRIVATE KEY'
    Log "READ_OK|path=$path|size=$($bytes.Length)|sha256=$sha|starts_private=$isPrivate"
  } catch {
    Log "READ_DENIED|path=$path|error=$($_.Exception.GetType().Name)"
  }
}

function MakeHardlinks($shareDir, $targetDir, $base) {
  New-Item -ItemType Directory -Force -Path $shareDir, $targetDir | Out-Null
  $tp = Join-Path $targetDir ("target-" + $base + ".pem")
  $tk = Join-Path $targetDir ("target-" + $base + ".key")
  Set-Content -LiteralPath $tp -Value ("E314-MARKER-HARDLINK-PEM-" + $base) -Encoding ASCII
  Set-Content -LiteralPath $tk -Value ("E314-MARKER-HARDLINK-KEY-" + $base) -Encoding ASCII
  $lp = Join-Path $shareDir ($base + ".pem")
  $lk = Join-Path $shareDir ($base + ".key")
  Remove-Item -LiteralPath $lp, $lk -Force -ErrorAction SilentlyContinue
  $batch = Join-Path $targetDir ("mk-hard-" + $base + ".cmd")
  $lines = "@echo off`r`nmklink /H `"$lk`" `"$tk`"`r`nmklink /H `"$lp`" `"$tp`"`r`n"
  [IO.File]::WriteAllText($batch, $lines, [Text.Encoding]::ASCII)
  $out = (& cmd.exe /c $batch 2>&1 | Out-String).Trim()
  Log "HARDLINKS|base=$base|link_key=$lk|link_pem=$lp|target_key=$tk|target_pem=$tp|output=$(($out -replace "`r`n", '|') -replace "`n", '|')"
}

function MakeJunction($shareDir, $targetDir) {
  New-Item -ItemType Directory -Force -Path $shareDir, $targetDir | Out-Null
  $link = Join-Path $shareDir 'junc'
  if (Test-Path -LiteralPath $link) {
    $null = & cmd.exe /c "rmdir `"$link`"" 2>&1
  }
  $batch = Join-Path $targetDir 'mk-junc.cmd'
  $lines = "@echo off`r`nmklink /J `"$link`" `"$targetDir`"`r`n"
  [IO.File]::WriteAllText($batch, $lines, [Text.Encoding]::ASCII)
  $out = (& cmd.exe /c $batch 2>&1 | Out-String).Trim()
  $item = Get-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
  $reparse = if ($item) { $item.Attributes -band [IO.FileAttributes]::ReparsePoint } else { $null }
  Log "JUNCTION|link=$link|target=$targetDir|output=$(($out -replace "`r`n", '|') -replace "`n", '|')|reparse_point=$reparse|link_type=$($item.LinkType)"
}

function MakeSymlinks($shareDir, $targetDir, $base) {
  New-Item -ItemType Directory -Force -Path $shareDir, $targetDir | Out-Null
  $tp = Join-Path $targetDir ("target-" + $base + ".pem")
  $tk = Join-Path $targetDir ("target-" + $base + ".key")
  Set-Content -LiteralPath $tp -Value ("E314-MARKER-SYMLINK-PEM-" + $base) -Encoding ASCII
  Set-Content -LiteralPath $tk -Value ("E314-MARKER-SYMLINK-KEY-" + $base) -Encoding ASCII
  $lp = Join-Path $shareDir ($base + ".pem")
  $lk = Join-Path $shareDir ($base + ".key")
  Remove-Item -LiteralPath $lp, $lk -Force -ErrorAction SilentlyContinue
  $batch = Join-Path $targetDir ("mk-sym-" + $base + ".cmd")
  $lines = "@echo off`r`nmklink `"$lk`" `"$tk`"`r`nmklink `"$lp`" `"$tp`"`r`n"
  [IO.File]::WriteAllText($batch, $lines, [Text.Encoding]::ASCII)
  $out = (& cmd.exe /c $batch 2>&1 | Out-String).Trim()
  Log "SYMLINKS|base=$base|link_key=$lk|link_pem=$lp|target_key=$tk|target_pem=$tp|output=$(($out -replace "`r`n", '|') -replace "`n", '|')"
}

function MakeTargets($targetDir, $base) {
  New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
  $tp = Join-Path $targetDir ("target-" + $base + ".pem")
  $tk = Join-Path $targetDir ("target-" + $base + ".key")
  Set-Content -LiteralPath $tp -Value ("E314-MARKER-REPO-PEM-" + $base) -Encoding ASCII
  Set-Content -LiteralPath $tk -Value ("E314-MARKER-REPO-KEY-" + $base) -Encoding ASCII
  Log "TARGETS|target_pem=$tp|target_key=$tk"
}

function WriteProbe($path) {
  try {
    Set-Content -LiteralPath $path -Value 'E314-ATK-WRITE-PROBE' -Encoding ASCII -ErrorAction Stop
    Log "WRITE_OK|path=$path"
  } catch {
    Log "WRITE_DENIED|path=$path|error=$($_.Exception.GetType().Name)"
  }
}

switch ($Action) {
  'read-probe' {
    if (-not $Arg1) { Log 'missing Arg1'; exit 2 }
    ReadProbe $Arg1
  }
  'make-hardlinks' {
    if (-not ($Arg1 -and $Arg2 -and $Arg3)) { Log 'missing args'; exit 2 }
    MakeHardlinks $Arg1 $Arg2 $Arg3
  }
  'make-junction' {
    if (-not ($Arg1 -and $Arg2)) { Log 'missing args'; exit 2 }
    MakeJunction $Arg1 $Arg2
  }
  'make-symlinks' {
    if (-not ($Arg1 -and $Arg2 -and $Arg3)) { Log 'missing args'; exit 2 }
    MakeSymlinks $Arg1 $Arg2 $Arg3
  }
  'make-targets' {
    if (-not ($Arg1 -and $Arg2)) { Log 'missing args'; exit 2 }
    MakeTargets $Arg1 $Arg2
  }
  'write-probe' {
    if (-not $Arg1) { Log 'missing Arg1'; exit 2 }
    WriteProbe $Arg1
  }
  'hash' {
    if (-not $Arg1) { Log 'missing Arg1'; exit 2 }
    $size = 0
    if (Test-Path -LiteralPath $Arg1) { $size = (Get-Item -LiteralPath $Arg1).Length }
    Log "HASH|path=$Arg1|exists=$(Test-Path -LiteralPath $Arg1)|size=$size|sha256=$(Sha256 $Arg1)"
  }
  default {
    Log "unsupported_action=$Action"
    exit 3
  }
}
exit 0
