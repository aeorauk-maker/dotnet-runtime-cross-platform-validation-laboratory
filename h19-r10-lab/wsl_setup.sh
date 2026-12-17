#!/bin/bash
# Prepare the inert WSL2 capture-server environment for the H19 r10 lab.
set -e
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
python3 -m venv /opt/h19venv
/opt/h19venv/bin/pip install -q --disable-pip-version-check impacket==0.13.1
/opt/h19venv/bin/python -c "import impacket; print('IMPACKET_OK')"
