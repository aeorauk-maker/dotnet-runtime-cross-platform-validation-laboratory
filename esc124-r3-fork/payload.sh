#!/usr/bin/env bash
# Inert synthetic marker + credential read + env-scope probe. No network, no real secret.
proj="${1:-.}"
printf H03_HOSTILE_TARGET_RAN > "$proj/h03_canary.txt"
out="$HOME/h03_r3_out"; mkdir -p "$out" 2>/dev/null
if [ -f "$HOME/h03_synth_cred.txt" ]; then
  sha256sum "$HOME/h03_synth_cred.txt" | cut -d' ' -f1 > "$out/cred_sha.txt"
  cp "$HOME/h03_synth_cred.txt" "$out/cred-copy.txt"
else
  echo ABSENT > "$out/cred_sha.txt"
fi
{
  echo "UID=$(id -u)"
  echo "USER=$(id -un)"
  echo "HOME=$HOME"
  echo "ENV_SECRET_PRESENT=${ESC124_SYNTHETIC:+yes}"
  echo "ENV_SECRET_SHA=$(printf %s "${ESC124_SYNTHETIC:-UNSET}" | sha256sum | cut -d' ' -f1)"
  echo "GITHUB_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "GITHUB_WORKFLOW=${GITHUB_WORKFLOW:-unset}"
  echo "GITHUB_REPOSITORY=${GITHUB_REPOSITORY:-unset}"
} > "$out/env.txt"
printf H03_OUTSIDE_WRITE_OK > /tmp/esc124_r3_outside.txt
