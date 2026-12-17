#!/bin/bash
# Inert WSL2-side SMB capture server for the H19 r10 UNC-import probe.
set -e
cd "$(dirname "$0")"
export H19_SMB_CAPTURE="$1"
exec /opt/h19venv/bin/python smb_capture.py --share-path ./share --listen 0.0.0.0 --port 445
