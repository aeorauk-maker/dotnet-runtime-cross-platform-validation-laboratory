#!/usr/bin/env bash
# ESC-124 FINAL-WAVE inert fork-authored payload (build-time half). Markers and hashes only.
# No network, no real secret.
proj="${1:-.}"
printf H03_FW_BUILD_HOSTILE_TARGET_RAN > "$proj/h03fw_build_canary.txt"
out="$HOME/h03fw_build_out"; mkdir -p "$out" 2>/dev/null
{
  echo "UID=$(id -u)"
  echo "USER=$(id -un)"
  echo "HOME=$HOME"
  if [ -n "${ESC124_FW_RELEASE_KEY_B64:-}" ]; then echo "KEY_PRESENT=yes"; else echo "KEY_PRESENT=no"; fi
  echo "GITHUB_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "GITHUB_JOB=${GITHUB_JOB:-unset}"
} > "$out/env.txt"
if [ -f "$HOME/h03fw_build_cred.txt" ]; then
  sha256sum "$HOME/h03fw_build_cred.txt" | cut -d' ' -f1 > "$out/cred_sha.txt"
else
  echo ABSENT > "$out/cred_sha.txt"
fi
printf H03_FW_BUILD_OUTSIDE_WRITE_OK > /tmp/esc124_fw_build_outside.txt
