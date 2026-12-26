#!/bin/bash
# Local independent rerun of the F-0116 final harness. Same server, client and Envoy config as the finding pack.
# runlocal.sh <label> <10|11> <memory> <cpus> <gateway> <seconds> [VAR=value ...]
W=${W:-/tmp/f0116-run/w}; l=$1 v=$2 M=$3 C=$4 G=$5 T=$6; shift 6; g=f0116-gw-$l s=f0116-srv-$l; ev=(); for x in "$@"; do ev+=(-e "$x"); done
D=$W/logs/$l; mkdir -p $D; docker rm -f $g $s >/dev/null 2>&1
docker run -d --init --network none --name $g --memory 2g --cpus 3 -v $W:/w -e SECS=$T -e L=$l -e GW=$G "${ev[@]}" f0116-lab:latest sleep 100000 >/dev/null
docker run -d --platform linux/amd64 --init --network container:$g --name $s --memory $M --memory-swap $M --cpus $C --restart always -v $W:/w:ro "${ev[@]}" f0116-srv-amd64:latest dotnet /w/srv/bin/Release/net$v.0/srv.dll >/dev/null
docker exec $g timeout $((T+150)) bash /w/inside.sh > $D/out.txt 2>&1
[ "${CHAIN:-0}" = 1 ] && grep -q '", true,' $D/tok.json 2>/dev/null && { docker exec -d -w /w $g bash gwup.sh; sleep 6; docker exec -w /w $g timeout 100 python3 cl/chain.py logs/$l/tok.json before; echo "--- docker restart of the server"; docker restart -t 2 $s >/dev/null; sleep 4; docker exec -w /w $g timeout 100 python3 cl/chain.py logs/$l/tok.json after; } > $D/chain.txt 2>&1
docker logs $s > $D/srv.log 2>&1; r=$(docker inspect -f '{{.RestartCount}} kernelkill={{.State.OOMKilled}}' $s)
echo "$l $v mem=$M cpus=$C gw=$G t=$T $* | restarts=$r cuts=$(grep -c 'WriteDataUnsynchronized' $D/srv.log) ev63=$(grep -c 'failed unexpectedly' $D/srv.log) guard=$(grep -c '^GUARD' $D/srv.log) | $(grep -h '^ATK' $D/out.txt) | $(grep -h '^USERS' $D/out.txt) | $(grep -h limit= $D/out.txt | tail -1)" | tee -a $W/logs/all.log
docker rm -f $g $s >/dev/null 2>&1; true
