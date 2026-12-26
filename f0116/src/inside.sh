#!/bin/bash
cd /w; case $GW in
 yarp) dotnet yarp/bin/Release/net10.0/yarp.dll >/tmp/gw.log 2>&1 & export TLS=1 H2PORT=9443 ;;
 envoy-*) bin/envoy140 -c conf/$GW.yaml --base-id 9 --concurrency ${EC:-2} -l error >/tmp/gw.log 2>&1 & ;;
 envoy132-*) envoy -c conf/envoy-${GW#*-}.yaml --base-id 9 --concurrency ${EC:-2} -l error >/tmp/gw.log 2>&1 & ;;
 traefik) bin/traefik --configFile=conf/traefik.yaml >/tmp/gw.log 2>&1 & export TLS=1 H2PORT=9443 ;;
 haproxy) haproxy -f conf/haproxy.cfg >/tmp/gw.log 2>&1 & export TLS=1 H2PORT=9443 ;;
esac
for i in $(seq 300); do curl -sf -m 5 -o /dev/null localhost:9000/stat && break; sleep .3; done; curl -s localhost:9000/stat; echo
python3 cl/users.py & a=$!; sleep 3; OUT=logs/$L/tok.json python3 cl/${CL:-atk4.py} & b=$!
[ -n "$SIDE" ] && { ( e=$((SECONDS+SECS)); while [ $SECONDS -lt $e ]; do timeout $((e-SECONDS+1)) python3 cl/press.py --port 8443 --tls --mb $SIDE --edge --pause ${SP:-.2} --secs ${SL:-45} > /tmp/press.txt 2>&1; tail -1 /tmp/press.txt >> logs/$L/press.txt; sleep .5; done ) & }   # pressure through the server's own public HTTPS port
( sleep $((SECS/2)); curl -sk -m 9 https://localhost:8443/stat; echo ) & wait $a $b; curl -sk -m 10 https://localhost:8443/stat; echo; tail -c 1500 /tmp/gw.log
