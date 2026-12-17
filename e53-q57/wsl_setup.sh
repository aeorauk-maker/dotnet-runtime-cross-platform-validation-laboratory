#!/bin/bash
# Prepare an inert WSL2 capture-server environment for the E53 Q57 probe.
set -euo pipefail
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
python3 -m venv /opt/e53venv
/opt/e53venv/bin/pip install -q --disable-pip-version-check impacket==0.13.1
/opt/e53venv/bin/python -c "import impacket; print('Q57_IMPACKET_OK')"
