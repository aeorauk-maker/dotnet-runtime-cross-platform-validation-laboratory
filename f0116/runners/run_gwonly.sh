#!/bin/bash
# run_gwonly.sh <label> <10|11> <seconds> [VAR=value ...]  -- all attacker and victim traffic via Envoy, final bearer app
W=${W:-/tmp/f0116-run/w}; l=$1 v=$2 T=$3; shift 3; g=f0116-gw-$l s=f0116-srv-$l; D=$W/logs/$l; mkdir -p $D; ev=(); for x in "$@"; do ev+=(-e "$x"); done
docker rm -f $g $s >/dev/null 2>&1
docker run -d --init --network none --name $g --memory 2g --cpus 3 -v $W:/w -e SECS=$T -e L=$l "${ev[@]}" f0116-lab:latest sleep 100000 >/dev/null
docker run -d --init --network container:$g --name $s --memory 384m --memory-swap 384m --cpus 1 --restart always -v $W:/w:ro "${ev[@]}" f0116-lab:latest dotnet /w/srv/bin/Release/net$v.0/srv.dll >/dev/null
docker exec $g timeout $((T+150)) bash /w/gwonly_inside.sh > $D/out.txt 2>&1
docker logs $s > $D/srv.log 2>&1; r=$(docker inspect -f '{{.RestartCount}} kernelkill={{.State.OOMKilled}}' $s)
echo "$l $v t=$T $* | restarts=$r cuts=$(grep -c 'WriteDataUnsynchronized' $D/srv.log) ev63=$(grep -c 'failed unexpectedly' $D/srv.log) | $(grep 'client: OTHER USERS TOKENS' $D/out.txt | head -1) | $(grep -h '^USERS' $D/out.txt) | $(grep -h 'limit=' $D/out.txt | tail -1)" | tee -a $W/logs/gwonly.log
docker rm -f $g $s >/dev/null 2>&1; true
