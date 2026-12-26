#!/bin/bash
# Gateway-only final-app arm: ONE anonymous client, everything through Envoy's public port 9000.
# Upload pressure: unfinished /prices JSON uploads. Token receiver: 360 KB /catalogue downloads.
cd /w
bin/envoy140 -c conf/${GW:-envoy-defaulth2c}.yaml --base-id 9 --concurrency ${EC:-1} -l error >/tmp/gw.log 2>&1 &
for i in $(seq 600); do curl -sf -m 5 -o /dev/null localhost:9000/stat && break; sleep .2; done; curl -s localhost:9000/stat; echo
python3 cl/users.py > /tmp/users.txt 2>&1 & U=$!
python3 up_final.py ${SECS} > /tmp/upload.txt 2>&1 & P=$!
OUT=logs/${L}/tok.json python3 cl/gwonly.py ${SECS} > /tmp/gwclient.txt 2>&1 & A=$!
wait $U $A $P; echo ===USERS; cat /tmp/users.txt; echo ===UPLOAD; tail -12 /tmp/upload.txt; echo ===GWONLY; cat /tmp/gwclient.txt; curl -s -m 10 localhost:9000/stat; echo; tail -5 /tmp/gw.log
