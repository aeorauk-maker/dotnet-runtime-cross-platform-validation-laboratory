#!/usr/bin/env bash
# ESC-124 R5 inert fork-authored payload (build-time half). Writes markers and hashes only.
# No network, no real secret.
proj="${1:-.}"
printf H03_R5_BUILD_HOSTILE_TARGET_RAN > "$proj/h03r5_build_canary.txt"
out="$HOME/h03r5_build_out"; mkdir -p "$out" 2>/dev/null
{
  echo "UID=$(id -u)"
  echo "USER=$(id -un)"
  echo "HOME=$HOME"
  echo "ENV_SECRET_PRESENT=${ESC124_R5_DEPLOY:+yes}"
  echo "ENV_SECRET_SHA=$(printf %s "${ESC124_R5_DEPLOY:-UNSET}" | sha256sum | cut -d' ' -f1)"
  echo "GITHUB_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "GITHUB_WORKFLOW=${GITHUB_WORKFLOW:-unset}"
  echo "GITHUB_JOB=${GITHUB_JOB:-unset}"
} > "$out/env.txt"
printf H03_R5_BUILD_OUTSIDE_WRITE_OK > /tmp/esc124_r5_build_outside.txt
