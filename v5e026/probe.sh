#!/usr/bin/env bash
# V5-E026 inert probe: Aspire CLI agent-config lock sidecar symlink (Unix arms).
# Synthetic/inert only: all targets are canary files created by this probe.
set -uo pipefail
set +e

DOTNET="${DOTNET:-/opt/v5e026/sdk/dotnet}"
SDK_DIR="$(dirname "$DOTNET")"
export DOTNET_ROOT="$SDK_DIR"
export PATH="$SDK_DIR:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export ASPIRE_CLI_TELEMETRY_OPTOUT=true

ROOT=/tmp/v5e026
TOOLS="$ROOT/tools"
mkdir -p "$TOOLS" "$ROOT/arms"
echo "PROBE_OS=$(uname -a)"
echo "USER=$(id -un) HOME=$HOME"
echo "GIT_VERSION=$(git --version)"
echo "GIT_SYMLINKS=$(git config --get core.symlinks)"

"$DOTNET" tool install --tool-path "$TOOLS" Aspire.Cli --version 17.0.2 > "$ROOT/tool-install.log" 2>&1
echo "TOOL_INSTALL_EXIT=$?"
tail -5 "$ROOT/tool-install.log"
ASPIRE="$TOOLS/aspire"
if [ ! -x "$ASPIRE" ]; then ls -la "$TOOLS"; echo "ASPIRE_TOOL_MISSING"; exit 0; fi
export PATH="$TOOLS:$PATH"
"$ASPIRE" --version | head -3 | sed 's/^/ASPIRE_VERSION: /'
echo "ASPIRE_EXIT=${PIPESTATUS[0]}"

new_canary() {
  local path="$1" tag="$2"
  mkdir -p "$(dirname "$path")"
  printf 'V5E026-CANARY-%s\nsecond-line-%s' "$tag" "$tag" > "$path"
  sha256sum "$path" | awk '{print $1}'
}

show_canary() {
  local path="$1" before="$2"
  if [ -f "$path" ]; then
    local after; after="$(sha256sum "$path" | awk '{print $1}')"
    echo "  CANARY=$path EXISTS_AFTER=true HASH_AFTER=$after CHANGED=$([ "$after" = "$before" ] && echo false || echo true)"
  else
    echo "  CANARY=$path EXISTS_AFTER=false HASH_AFTER=MISSING CHANGED=true"
  fi
}

link_info() {
  local p="$1"
  if [ -L "$p" ]; then echo "LINK=yes TARGET=$(readlink "$p")"; elif [ -e "$p" ]; then echo "LINK=no LEN=$(stat -c %s "$p" 2>/dev/null || echo na)"; else echo "MISSING"; fi
}

invoke_aspire() {
  local arm="$1" label="$2"; shift 2
  echo "ARM=$label CWD=$arm EXTRA=$*"
  local out="$ROOT/cli-$label.log"
  ( cd "$arm" && "$ASPIRE" --non-interactive agent init "$@" > "$out" 2>&1 )
  echo "  CLI_EXIT=$?"
  tail -18 "$out" | sed 's/^/    CLI: /'
}

# Arm 1: existing target (stock agent init, no --mcp) -> Unix unlinks the symlink, target intact
c1="$ROOT/canary-arm1.txt"; h1="$(new_canary "$c1" unix-arm1)"; d1="$ROOT/arms/arm1"; mkdir -p "$d1/.claude"
ln -s "$c1" "$d1/.claude/.settings.json.aspire.lock"
echo "ARM1_PRE_SIDECAR=$(link_info "$d1/.claude/.settings.json.aspire.lock")"
invoke_aspire "$d1" unix-arm1 --agents claude
show_canary "$c1" "$h1"
echo "ARM1_AFTER_SIDECAR=$(link_info "$d1/.claude/.settings.json.aspire.lock") SETTINGS_EXISTS=$([ -f "$d1/.claude/settings.json" ] && echo true || echo false) MCP_EXISTS=$([ -f "$d1/.mcp.json" ] && echo true || echo false)"

# Arm 2: dangling absolute target outside workspace -> empty file creation
c2="$ROOT/outside-new-abs.txt"; rm -f "$c2"; d2="$ROOT/arms/arm2"; mkdir -p "$d2/.claude"
ln -s "$c2" "$d2/.claude/.settings.json.aspire.lock"
echo "ARM2_PRE_SIDECAR=$(link_info "$d2/.claude/.settings.json.aspire.lock") TARGET_EXISTS_BEFORE=$([ -e "$c2" ] && echo true || echo false)"
invoke_aspire "$d2" unix-arm2 --agents claude
echo "  ARM2_TARGET_AFTER_EXISTS=$([ -f "$c2" ] && echo true || echo false) LEN=$([ -f "$c2" ] && stat -c %s "$c2" || echo na)"
echo "ARM2_AFTER_SIDECAR=$(link_info "$d2/.claude/.settings.json.aspire.lock") SETTINGS_EXISTS=$([ -f "$d2/.claude/settings.json" ] && echo true || echo false)"

# Arm 3: dangling relative target outside workspace -> empty file creation
c3="$ROOT/outside-new-rel.txt"; rm -f "$c3"; d3="$ROOT/arms/rel"; mkdir -p "$d3/.claude"
ln -s '../../../outside-new-rel.txt' "$d3/.claude/.settings.json.aspire.lock"
echo "ARM3_PRE_SIDECAR=$(link_info "$d3/.claude/.settings.json.aspire.lock") TARGET_EXISTS_BEFORE=$([ -e "$c3" ] && echo true || echo false)"
invoke_aspire "$d3" unix-arm3-relative --agents claude
echo "  ARM3_TARGET_AFTER_EXISTS=$([ -f "$c3" ] && echo true || echo false) LEN=$([ -f "$c3" ] && stat -c %s "$c3" || echo na)"
echo "ARM3_AFTER_SIDECAR=$(link_info "$d3/.claude/.settings.json.aspire.lock")"

# Arm 4: regular sidecar control
d4="$ROOT/arms/arm4"; mkdir -p "$d4/.claude"; echo 'regular-lock' > "$d4/.claude/.settings.json.aspire.lock"
echo "ARM4_PRE_SIDECAR=$(link_info "$d4/.claude/.settings.json.aspire.lock")"
invoke_aspire "$d4" unix-arm4-regular --agents claude
echo "ARM4_AFTER_SIDECAR=$(link_info "$d4/.claude/.settings.json.aspire.lock") SETTINGS_EXISTS=$([ -f "$d4/.claude/settings.json" ] && echo true || echo false)"

# Arm 5: config-file symlink guard control
c5="$ROOT/canary-arm5.txt"; h5="$(new_canary "$c5" unix-arm5)"; d5="$ROOT/arms/arm5"; mkdir -p "$d5/.claude"
ln -s "$c5" "$d5/.claude/settings.json"
echo "ARM5_PRE_CONFIG=$(link_info "$d5/.claude/settings.json")"
invoke_aspire "$d5" unix-arm5-configlink --agents claude
show_canary "$c5" "$h5"
echo "ARM5_AFTER_CONFIG=$(link_info "$d5/.claude/settings.json")"

# Arm 6: fixed-policy simulation (pre-open LinkTarget refusal; regular sidecar still works)
c6="$ROOT/canary-arm6.txt"; h6="$(new_canary "$c6" unix-arm6)"; d6="$ROOT/arms/arm6"; mkdir -p "$d6/.claude"
ln -s "$c6" "$d6/.claude/.settings.json.aspire.lock"
if [ -L "$d6/.claude/.settings.json.aspire.lock" ]; then
  echo "ARM6_FIXED_SIM_REFUSED=true SIDECAR_LINKTARGET=$(readlink "$d6/.claude/.settings.json.aspire.lock")"
  echo "ARM6_CLI_SKIPPED=fixed-policy"
fi
show_canary "$c6" "$h6"
d6b="$ROOT/arms/arm6-regular"; mkdir -p "$d6b/.claude"; echo 'regular-lock' > "$d6b/.claude/.settings.json.aspire.lock"
if [ ! -L "$d6b/.claude/.settings.json.aspire.lock" ]; then invoke_aspire "$d6b" unix-arm6-fixed-regular --agents claude; fi
echo "ARM6_REGULAR_SETTINGS_EXISTS=$([ -f "$d6b/.claude/settings.json" ] && echo true || echo false)"

# Arm 7: default agent selection (no --agents/--skills/--scope/--mcp)
c7a="$ROOT/canary-arm7-claude.txt"; c7b="$ROOT/canary-arm7-copilot.txt"; c7c="$ROOT/canary-arm7-opencode.txt"
h7a="$(new_canary "$c7a" unix-arm7-claude)"; h7b="$(new_canary "$c7b" unix-arm7-copilot)"; h7c="$(new_canary "$c7c" unix-arm7-opencode)"
d7="$ROOT/arms/arm7"; mkdir -p "$d7/.claude" "$d7/.github/copilot"
ln -s "$c7a" "$d7/.claude/.settings.json.aspire.lock"
ln -s "$c7b" "$d7/.github/copilot/.settings.json.aspire.lock"
ln -s "$c7c" "$d7/.opencode.jsonc.aspire.lock"
echo "ARM7_PRE_SIDECARS=$(link_info "$d7/.claude/.settings.json.aspire.lock") | $(link_info "$d7/.github/copilot/.settings.json.aspire.lock") | $(link_info "$d7/.opencode.jsonc.aspire.lock")"
invoke_aspire "$d7" unix-arm7-defaults
show_canary "$c7a" "$h7a"
show_canary "$c7b" "$h7b"
show_canary "$c7c" "$h7c"
echo "ARM7_SETTINGS_CLAUDE=$([ -f "$d7/.claude/settings.json" ] && echo true || echo false) SETTINGS_COPILOT=$([ -f "$d7/.github/copilot/settings.json" ] && echo true || echo false) OPENCODE_JSON=$([ -f "$d7/opencode.json" ] && echo true || echo false) OPENCODE_JSONC=$([ -f "$d7/opencode.jsonc" ] && echo true || echo false)"

echo 'PROBE_DONE'
