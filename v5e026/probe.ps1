# V5-E026 inert probe: Aspire CLI agent-config lock sidecar symlink (entry #34)
# Synthetic/inert only: all targets are canary files created by this probe.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$dotnet = $env:DOTNET
if ([string]::IsNullOrWhiteSpace($dotnet)) { Write-Output 'PROBE_ERROR=DOTNET_MISSING'; exit 0 }
$sdkDir = Split-Path $dotnet
$env:DOTNET_ROOT = $sdkDir
$env:PATH = $sdkDir + [IO.Path]::PathSeparator + $env:PATH
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:ASPIRE_CLI_TELEMETRY_OPTOUT = 'true'

$root = Join-Path $env:RUNNER_TEMP 'v5e026'
$tools = Join-Path $root 'tools'
$edition = [System.Environment]::OSVersion.VersionString
Write-Output ("PROBE_OS=" + $edition + " IS_WINDOWS=" + $IsWindows + " PS=" + $PSVersionTable.PSVersion)
Write-Output ("USERPROFILE=" + $env:USERPROFILE)
Write-Output ("GIT_VERSION=" + (git --version))
Write-Output ("GIT_SYSTEM_SYMLINKS=" + (git config --system --get core.symlinks 2>$null))
Write-Output ("GIT_GLOBAL_SYMLINKS=" + (git config --global --get core.symlinks 2>$null))
Write-Output ("GIT_EFFECTIVE_SYMLINKS=" + (git config --get core.symlinks 2>$null))
$devMode = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue
Write-Output ("ALLOW_DEVELOPER_MODE=" + $devMode.AllowDevelopmentWithoutDevLicense)

New-Item -ItemType Directory -Force -Path $tools | Out-Null
$install = & $dotnet tool install --tool-path $tools Aspire.Cli --version 17.0.2 2>&1
Write-Output ("TOOL_INSTALL_EXIT=" + $LASTEXITCODE)
$install | Select-Object -Last 6 | ForEach-Object { Write-Output ("TOOL_INSTALL: " + $_) }
$aspire = Join-Path $tools 'aspire.exe'
if (-not (Test-Path -LiteralPath $aspire)) { $aspire = Join-Path $tools 'aspire' }
if (-not (Test-Path -LiteralPath $aspire)) { $aspire = Join-Path $tools 'aspire.cmd' }
if (-not (Test-Path -LiteralPath $aspire)) {
  Get-ChildItem -LiteralPath $tools -Force -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ("TOOLS_FILE: " + $_.Name) }
  Write-Output 'ASPIRE_TOOL_MISSING'; exit 0
}
Write-Output ("ASPIRE_EXE=" + $aspire)
$env:PATH = $tools + [IO.Path]::PathSeparator + $env:PATH
$ver = & $aspire --version 2>&1
Write-Output ("ASPIRE_VERSION_EXIT=" + $LASTEXITCODE)
$ver | Select-Object -First 3 | ForEach-Object { Write-Output ("ASPIRE_VERSION: " + $_) }

function Get-LinkInfo([string]$p) {
  $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
  if ($null -eq $item) { return 'ITEM=MISSING' }
  $lt = $null
  try { $lt = $item.LinkTarget } catch {}
  $len = 'na'
  try { if ($item.PSIsContainer) { $len = 'dir' } else { $len = $item.Length } } catch {}
  $type = 'file'
  try { if ($item.PSIsContainer) { $type = 'dir' } } catch {}
  return ("ITEM=$type LINKTARGET=" + $lt + " LEN=" + $len + " ATTRS=" + $item.Attributes)
}

function New-Canary([string]$path, [string]$tag) {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
  Set-Content -LiteralPath $path -Value ("V5E026-CANARY-" + $tag) -NoNewline
  Add-Content -LiteralPath $path -Value ("`nsecond-line-" + $tag)
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
}

function Show-Canary([string]$path, [string]$beforeHash) {
  $ex = [System.IO.File]::Exists($path)
  $hash = 'MISSING'
  if ($ex) { $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash }
  Write-Output ("  CANARY=" + $path + " EXISTS_AFTER=" + $ex + " HASH_AFTER=" + $hash + " CHANGED=" + ($hash -ne $beforeHash))
}

function New-SeedRepo([string]$name, [string]$linkRelPath, [string]$linkTarget) {
  $seed = Join-Path $root ("seeds\" + $name)
  New-Item -ItemType Directory -Force -Path $seed | Out-Null
  git -C $seed init -q
  git -C $seed config user.email 'v5e026@example.invalid'
  git -C $seed config user.name 'v5e026'
  Set-Content -LiteralPath (Join-Path $seed 'README.md') -Value ("V5-E026 inert fixture " + $name)
  git -C $seed add README.md
  $tmp = Join-Path $root ("linktarget-" + $name + ".txt")
  Set-Content -LiteralPath $tmp -Value $linkTarget -NoNewline
  $sha = git -C $seed hash-object -w $tmp
  git -C $seed update-index --add --cacheinfo ("120000," + $sha + "," + $linkRelPath)
  git -C $seed commit -q -m ("V5-E026 inert fixture " + $name)
  Write-Output ("SEED=" + $seed + " ENTRY=" + $linkRelPath + " MODE120000 TARGET=" + $linkTarget)
  git -C $seed ls-files -s | ForEach-Object { Write-Output ("  SEED_INDEX: " + $_) }
  return $seed
}

function New-Clone([string]$seed, [string]$name, [string]$symlinks) {
  $dest = Join-Path $root ("clones\" + $name)
  if ($symlinks) {
    & git -c ("core.symlinks=" + $symlinks) clone -q $seed $dest 2>&1 | ForEach-Object { Write-Output ("  CLONE: " + $_) }
  } else {
    & git clone -q $seed $dest 2>&1 | ForEach-Object { Write-Output ("  CLONE: " + $_) }
  }
  return $dest
}

function Invoke-Aspire([string]$arm, [string[]]$extraArgs, [string]$label) {
  Write-Output ("ARM=" + $label + " CWD=" + $arm + " EXTRA=" + ($extraArgs -join ' '))
  $out = Join-Path $root ("cli-" + $label + ".log")
  Push-Location $arm
  & $aspire --non-interactive agent init @extraArgs *> $out
  $code = $LASTEXITCODE
  Pop-Location
  Write-Output ("  CLI_EXIT=" + $code)
  if (Test-Path -LiteralPath $out) {
    Get-Content -LiteralPath $out -ErrorAction SilentlyContinue | Select-Object -Last 18 | ForEach-Object { Write-Output ("    CLI: " + $_) }
  }
}

New-Item -ItemType Directory -Force -Path (Join-Path $root 'clones') | Out-Null

# --- Arm 1: git-committed symlink, checkout with core.symlinks=true, stock agent init (no --mcp) ---
$c1 = Join-Path $root 'canary-arm1.txt'
$h1 = New-Canary $c1 'arm1-gitlink'
$s1 = New-SeedRepo 'arm1' '.claude/.settings.json.aspire.lock' $c1
$d1 = New-Clone $s1 'arm1' 'true'
$side1 = Join-Path $d1 '.claude\.settings.json.aspire.lock'
Write-Output ("ARM1_PRE_SIDECAR=" + (Get-LinkInfo $side1))
Write-Output ("ARM1_GIT_INDEX=" + ((git -C $d1 ls-files -s '.claude/.settings.json.aspire.lock') -join ' '))
Invoke-Aspire $d1 @('--agents', 'claude') 'arm1-gitlink-defaultcmd'
Show-Canary $c1 $h1
Write-Output ("ARM1_AFTER_SIDECAR=" + (Get-LinkInfo $side1))
Write-Output ("ARM1_SETTINGS_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d1 '.claude\settings.json')))
Write-Output ("ARM1_MCP_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d1 '.mcp.json')))

# --- Arm 2: git-committed symlink, DEFAULT git clone config on Windows, stock agent init ---
$c2 = Join-Path $root 'canary-arm2.txt'
$h2 = New-Canary $c2 'arm2-gitdefault'
$s2 = New-SeedRepo 'arm2' '.claude/.settings.json.aspire.lock' $c2
$d2 = New-Clone $s2 'arm2' ''
$side2 = Join-Path $d2 '.claude\.settings.json.aspire.lock'
Write-Output ("ARM2_CLONE_CORE_SYMLINKS=" + ((git -C $d2 config --get core.symlinks) -join ''))
Write-Output ("ARM2_PRE_SIDECAR=" + (Get-LinkInfo $side2))
if (Test-Path -LiteralPath $side2) {
  try { Write-Output ("ARM2_PRE_SIDECAR_CONTENT=" + (Get-Content -LiteralPath $side2 -Raw -ErrorAction SilentlyContinue)) } catch {}
}
Invoke-Aspire $d2 @('--agents', 'claude') 'arm2-gitdefault-defaultcmd'
Show-Canary $c2 $h2
Write-Output ("ARM2_AFTER_SIDECAR=" + (Get-LinkInfo $side2))
Write-Output ("ARM2_SETTINGS_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d2 '.claude\settings.json')))

# --- Arm 3: git checkout with core.symlinks=false (negative prerequisite control) ---
$c3 = Join-Path $root 'canary-arm3.txt'
$h3 = New-Canary $c3 'arm3-nosymlink'
$s3 = New-SeedRepo 'arm3' '.claude/.settings.json.aspire.lock' $c3
$d3 = New-Clone $s3 'arm3' 'false'
$side3 = Join-Path $d3 '.claude\.settings.json.aspire.lock'
Write-Output ("ARM3_PRE_SIDECAR=" + (Get-LinkInfo $side3))
if (Test-Path -LiteralPath $side3) {
  try { Write-Output ("ARM3_PRE_SIDECAR_CONTENT=" + (Get-Content -LiteralPath $side3 -Raw -ErrorAction SilentlyContinue)) } catch {}
}
Invoke-Aspire $d3 @('--agents', 'claude') 'arm3-gitnosymlink'
Show-Canary $c3 $h3
Write-Output ("ARM3_AFTER_SIDECAR=" + (Get-LinkInfo $side3))

# --- Arm 4: --mcp-only (skills none), MCP sidecar symlink ---
$c4 = Join-Path $root 'canary-arm4.txt'
$h4 = New-Canary $c4 'arm4-mcp'
$d4 = Join-Path $root 'clones\arm4-mcp'
New-Item -ItemType Directory -Force -Path $d4 | Out-Null
$side4 = Join-Path $d4 '..mcp.json.aspire.lock'
New-Item -ItemType SymbolicLink -Path $side4 -Target $c4 -Force | Out-Null
Write-Output ("ARM4_PRE_SIDECAR=" + (Get-LinkInfo $side4))
Invoke-Aspire $d4 @('--agents', 'claude', '--skills', 'none', '--mcp') 'arm4-mcp-only'
Show-Canary $c4 $h4
Write-Output ("ARM4_AFTER_SIDECAR=" + (Get-LinkInfo $side4))
Write-Output ("ARM4_MCP_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d4 '.mcp.json')))

# --- Arm 5: negative control (would-be-fixed validator rejects a symlinked config file) ---
$c5 = Join-Path $root 'canary-arm5.txt'
$h5 = New-Canary $c5 'arm5-config-guard'
$d5 = Join-Path $root 'clones\arm5-config-guard'
New-Item -ItemType Directory -Force -Path (Join-Path $d5 '.claude') | Out-Null
$cfg5 = Join-Path $d5 '.claude\settings.json'
New-Item -ItemType SymbolicLink -Path $cfg5 -Target $c5 -Force | Out-Null
Write-Output ("ARM5_PRE_CONFIG=" + (Get-LinkInfo $cfg5))
Invoke-Aspire $d5 @('--agents', 'claude') 'arm5-config-symlink'
Show-Canary $c5 $h5
Write-Output ("ARM5_AFTER_CONFIG=" + (Get-LinkInfo $cfg5))

# --- Arm 6: regular sidecar files (benign control; legitimate config write) ---
$d6 = Join-Path $root 'clones\arm6-regular'
New-Item -ItemType Directory -Force -Path (Join-Path $d6 '.claude') | Out-Null
$side6a = Join-Path $d6 '.claude\.settings.json.aspire.lock'
Set-Content -LiteralPath $side6a -Value 'regular-lock'
Write-Output ("ARM6_PRE_SIDECAR=" + (Get-LinkInfo $side6a))
Invoke-Aspire $d6 @('--agents', 'claude') 'arm6-regular-sidecar'
Write-Output ("ARM6_AFTER_SIDECAR=" + (Get-LinkInfo $side6a))
Write-Output ("ARM6_SETTINGS_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d6 '.claude\settings.json')))

# --- Arm 7: relative symlink traversal outside the workspace (no absolute path knowledge) ---
$c7 = Join-Path $root 'outside-rel-canary.txt'
$h7 = New-Canary $c7 'arm7-relative-outside'
$s7 = New-SeedRepo 'arm7' '.claude/.settings.json.aspire.lock' '..\..\..\outside-rel-canary.txt'
$d7 = New-Clone $s7 'arm7' 'true'
$side7 = Join-Path $d7 '.claude\.settings.json.aspire.lock'
Write-Output ("ARM7_PRE_SIDECAR=" + (Get-LinkInfo $side7))
Write-Output ("ARM7_RESOLVES_TO_EXISTS=" + (Test-Path -LiteralPath $c7))
Invoke-Aspire $d7 @('--agents', 'claude') 'arm7-relative-traversal'
Show-Canary $c7 $h7

# --- Arm 8: absolute target in the user profile (outside workspace) ---
$c8 = Join-Path $env:USERPROFILE 'v5e026-home-canary.txt'
$h8 = New-Canary $c8 'arm8-home'
$d8 = Join-Path $root 'clones\arm8-home'
New-Item -ItemType Directory -Force -Path (Join-Path $d8 '.claude') | Out-Null
$side8 = Join-Path $d8 '.claude\.settings.json.aspire.lock'
New-Item -ItemType SymbolicLink -Path $side8 -Target $c8 -Force | Out-Null
Write-Output ("ARM8_PRE_SIDECAR=" + (Get-LinkInfo $side8))
Invoke-Aspire $d8 @('--agents', 'claude') 'arm8-home-target'
Show-Canary $c8 $h8

# --- Arm 9: default agent selection (no --agents, no --skills, no --scope, no --mcp) ---
$cClaude = Join-Path $root 'canary-arm9-claude.txt'
$hClaude = New-Canary $cClaude 'arm9-claude'
$cCopilot = Join-Path $root 'canary-arm9-copilot.txt'
$hCopilot = New-Canary $cCopilot 'arm9-copilot'
$cOpencode = Join-Path $root 'canary-arm9-opencode.txt'
$hOpencode = New-Canary $cOpencode 'arm9-opencode'
$d9 = Join-Path $root 'clones\arm9-defaults'
New-Item -ItemType Directory -Force -Path (Join-Path $d9 '.claude') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $d9 '.github\copilot') | Out-Null
New-Item -ItemType SymbolicLink -Path (Join-Path $d9 '.claude\.settings.json.aspire.lock') -Target $cClaude -Force | Out-Null
New-Item -ItemType SymbolicLink -Path (Join-Path $d9 '.github\copilot\.settings.json.aspire.lock') -Target $cCopilot -Force | Out-Null
New-Item -ItemType SymbolicLink -Path (Join-Path $d9 '.opencode.jsonc.aspire.lock') -Target $cOpencode -Force | Out-Null
Write-Output ("ARM9_PRE_CLAUDE=" + (Get-LinkInfo (Join-Path $d9 '.claude\.settings.json.aspire.lock')))
Write-Output ("ARM9_PRE_COPILOT=" + (Get-LinkInfo (Join-Path $d9 '.github\copilot\.settings.json.aspire.lock')))
Write-Output ("ARM9_PRE_OPENCODE=" + (Get-LinkInfo (Join-Path $d9 '.opencode.jsonc.aspire.lock')))
Invoke-Aspire $d9 @() 'arm9-default-agent-selection'
Show-Canary $cClaude $hClaude
Show-Canary $cCopilot $hCopilot
Show-Canary $cOpencode $hOpencode
Write-Output ("ARM9_SETTINGS_CLAUDE=" + (Test-Path -LiteralPath (Join-Path $d9 '.claude\settings.json')) + " SETTINGS_COPILOT=" + (Test-Path -LiteralPath (Join-Path $d9 '.github\copilot\settings.json')) + " OPENCODE_JSONC=" + (Test-Path -LiteralPath (Join-Path $d9 'opencode.jsonc')) + " OPENCODE_JSON=" + (Test-Path -LiteralPath (Join-Path $d9 'opencode.json')))

# --- Arm 10: simulated fixed control (pre-open LinkTarget refusal + positive regular path) ---
$c10 = Join-Path $root 'canary-arm10-fixed-sim.txt'
$h10 = New-Canary $c10 'arm10-fixed-sim'
$d10 = Join-Path $root 'clones\arm10-fixed-sim'
New-Item -ItemType Directory -Force -Path (Join-Path $d10 '.claude') | Out-Null
$side10 = Join-Path $d10 '.claude\.settings.json.aspire.lock'
New-Item -ItemType SymbolicLink -Path $side10 -Target $c10 -Force | Out-Null
$lt10 = (Get-Item -LiteralPath $side10 -Force).LinkTarget
if ($null -ne $lt10) {
  Write-Output ("ARM10_FIXED_SIM_REFUSED=" + $true + " SIDECAR_LINKTARGET=" + $lt10)
  Write-Output 'ARM10_CLI_SKIPPED=fixed-policy'
} else {
  Invoke-Aspire $d10 @('--agents', 'claude') 'arm10-fixed-sim'
}
Show-Canary $c10 $h10
$d10b = Join-Path $root 'clones\arm10-fixed-sim-regular'
New-Item -ItemType Directory -Force -Path (Join-Path $d10b '.claude') | Out-Null
Set-Content -LiteralPath (Join-Path $d10b '.claude\.settings.json.aspire.lock') -Value 'regular-lock'
$side10b = Join-Path $d10b '.claude\.settings.json.aspire.lock'
if ($null -eq (Get-Item -LiteralPath $side10b -Force).LinkTarget) {
  Invoke-Aspire $d10b @('--agents', 'claude') 'arm10-fixed-sim-regular'
}
Write-Output ("ARM10_REGULAR_SETTINGS_EXISTS=" + (Test-Path -LiteralPath (Join-Path $d10b '.claude\settings.json')))

Write-Output 'PROBE_DONE'
