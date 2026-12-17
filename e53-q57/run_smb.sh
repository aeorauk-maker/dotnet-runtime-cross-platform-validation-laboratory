#!/bin/bash
# Inert WSL2-side SMB2 capture server for the E53 Q57 UNC stylesheet probe.
set -euo pipefail
cd "$(dirname "$0")"
export Q57_SMB_CAPTURE="${1:?capture json path required}"
SHARE_PATH="${2:?share path required}"
exec /opt/e53venv/bin/python smb_capture.py --share-path "$SHARE_PATH" --listen 0.0.0.0 --port 445
