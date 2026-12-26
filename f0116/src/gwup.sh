#!/bin/bash
# the gateway once more, in the foreground of its own docker exec -d (the first one ends with the shell that started it)
cd /w; case $GW in envoy-*) exec bin/envoy140 -c conf/$GW.yaml --base-id 9 --concurrency 2 -l error ;; traefik) exec bin/traefik --configFile=conf/traefik.yaml ;; esac
