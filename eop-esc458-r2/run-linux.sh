#!/usr/bin/env bash
# EOP-458 R2 synthetic/inert Linux lab.
# Root Unix-socket broker (SO_PEERCRED caller), real non-root local user, stock
# Environment.SetEnvironmentVariable, stock .NET worker, R2 startup hook. R2 runs the
# most permissive realistic guard (exact denylist of privileged names only) and the R1
# suffix guard, and records the new Linux boot-unit/broker-unit persistence effects.
# Usage: run-linux.sh <label> <dotnetPath> [suite]
set -uo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABEL="${1:-ship}"
DOTNET="${2:-$(command -v dotnet)}"
ROOT="/tmp/eop458r2-$LABEL"
OUT="$ROOT/out"
EVID="$LAB/out"
MEMBER="eop458user"
ROUNDS=20
SOCK="$ROOT/eop458.sock"

say() { echo "$@"; }

set_config() {
    local train="$1" guard="$2"
    cat > "$ROOT/config/broker-$train.json" <<EOF
{"guard":"$guard","socket":"$SOCK","root":"$ROOT","allowedSuffix":"TENANT","hookLog":"$OUT/hook-net$train.log","dotnetPath":"$DOTNET","workerDll":"$ROOT/bin/net$train/Eop458Unix.dll"}
EOF
}

stop_broker() {
    sudo -n pkill -f "$ROOT/bin/net.*/Eop458Unix.dll broker" 2>/dev/null || true
    for _ in $(seq 1 30); do
        if ! pgrep -f "$ROOT/bin/net.*/Eop458Unix.dll broker" >/dev/null 2>&1; then break; fi
        sleep 0.2
    done
    rm -f "$SOCK" 2>/dev/null || true
}

start_broker() {
    local train="$1"
    stop_broker
    rm -f "$SOCK"
    sudo -n env DOTNET_ROLL_FORWARD=LatestMajor DOTNET_ROLL_FORWARD_TO_PRERELEASE=1 "$DOTNET" "$ROOT/bin/net$train/Eop458Unix.dll" broker "$ROOT/config/broker-$train.json" > "$OUT/broker-$train.out" 2>&1 &
    for _ in $(seq 1 100); do
        if [ -S "$SOCK" ]; then break; fi
        sleep 0.15
    done
    say "BROKER_STARTED train=$train dotnet=$DOTNET socket=$([ -S "$SOCK" ] && echo yes || echo no) pid=$(pgrep -f "Eop458Unix.dll broker" | head -1)"
}

run_client() {
    local train="$1" mode="$2" rounds="$3" tag="$4"
    local hook="$ROOT/share/hook/net$train/Eop458Hook.dll"
    local hooklog="$OUT/hook-net$train.log"
    local selflog="$OUT/self-hook-net$train.log"
    local outfile="$OUT/$tag-$train.txt"
    local client="$ROOT/bin/net$train/Eop458Unix.dll"
    if [[ "$mode" == "attack" || "$mode" == "post" || "$mode" == "shape" || "$mode" == "trailing" || "$mode" == "suffixother" ]]; then rm -f "$hooklog"; fi
    if [[ "$mode" == "self" ]]; then rm -f "$selflog"; fi
    rm -f "$outfile"
    sudo -n -u "$MEMBER" -H env DOTNET_ROLL_FORWARD=LatestMajor DOTNET_ROLL_FORWARD_TO_PRERELEASE=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 "$DOTNET" "$client" client "$mode" "$rounds" "$outfile" "$hook" "$hooklog" "$selflog" "$DOTNET" "$client" "$SOCK" > "$OUT/$tag-$train.stdout.txt" 2>&1
    local rc=$?
    say "CLIENT tag=$tag mode=$mode train=$train exit=$rc"
    if [ -f "$outfile" ]; then
        while IFS= read -r line; do say "RESULT train=$train arm=$tag $line"; done < "$outfile"
    else
        say "CLIENT_OUTPUT_MISSING tag=$tag train=$train"
        cat "$OUT/$tag-$train.stdout.txt" 2>/dev/null || true
    fi
    return 0
}

count_sudo_root() {
    local n="$1" ok=0 out
    for _ in $(seq 1 "$n"); do
        out="$(sudo -n -u "$MEMBER" sudo -n id 2>/dev/null || true)"
        if echo "$out" | grep -q 'uid=0(root)'; then ok=$((ok+1)); fi
    done
    echo "$ok"
}

count_root_read() {
    local n="$1" ok=0 out
    for _ in $(seq 1 "$n"); do
        out="$(sudo -n -u "$MEMBER" sudo -n cat /root/eop458-root-secret.txt 2>/dev/null || true)"
        if echo "$out" | grep -q 'SYNTH-EOP458-ROOT'; then ok=$((ok+1)); fi
    done
    echo "$ok"
}

cleanup() {
    stop_broker
    sudo -n rm -f /etc/sudoers.d/eop458r2 /etc/sudoers.d/eop458direct /root/eop458-root-secret.txt /root/eop458-hook-wrote.txt /root/eop458r2-boot-proof.txt 2>/dev/null || true
    sudo -n systemctl disable eop458r2-boot.service eop458r2-broker.service 2>/dev/null || true
    sudo -n rm -f /etc/systemd/system/eop458r2-boot.service /etc/systemd/system/eop458r2-broker.service /etc/systemd/system/multi-user.target.wants/eop458r2-boot.service /etc/systemd/system/multi-user.target.wants/eop458r2-broker.service 2>/dev/null || true
    sudo -n systemctl daemon-reload 2>/dev/null || true
    if id "$MEMBER" >/dev/null 2>&1; then sudo -n userdel -r "$MEMBER" >/dev/null 2>&1 || true; fi
    sudo -n rm -rf "$ROOT" /var/lib/eop458r2-share 2>/dev/null || true
    say "CLEANUP user_exists=$([ "$(id "$MEMBER" >/dev/null 2>&1; echo $?)" = "0" ] && echo True || echo False) sudoers=$(sudo -n test -f /etc/sudoers.d/eop458r2 && echo True || echo False) root_secret=$(sudo -n test -f /root/eop458-root-secret.txt && echo True || echo False) hook_wrote=$(sudo -n test -f /root/eop458-hook-wrote.txt && echo True || echo False) bootunit=$(sudo -n test -f /etc/systemd/system/eop458r2-boot.service && echo True || echo False) brokerunit=$(sudo -n test -f /etc/systemd/system/eop458r2-broker.service && echo True || echo False) dir_exists=$([ -d "$ROOT" ] && echo True || echo False) member_dir_exists=$([ -d "/home/$MEMBER" ] && echo True || echo False)"
}

trap cleanup EXIT

say "=== BUILD label=$LABEL dotnet=$DOTNET ==="
"$DOTNET" --info 2>&1 | sed -n '1,35p'
rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/config" "$ROOT/out" "$ROOT/share/hook/net11"
chmod 777 "$ROOT/out"
"$DOTNET" publish "$LAB/Eop458Unix/Eop458Unix.csproj" -c Release -f net11.0 --self-contained false -o "$ROOT/bin/net11" 2>&1 | tail -3
"$DOTNET" publish "$LAB/Eop458Hook/Eop458Hook.csproj" -c Release -f net11.0 --self-contained false -o "$ROOT/share/hook/net11" 2>&1 | tail -3
if [ ! -f "$ROOT/bin/net11/Eop458Unix.dll" ] || [ ! -f "$ROOT/share/hook/net11/Eop458Hook.dll" ]; then say BUILD_FAILED; exit 1; fi
say 'BUILD_OK'
say "RUNTIME_UNDER_TEST=$("$DOTNET" --version)"

say '=== SETUP ==='
if id "$MEMBER" >/dev/null 2>&1; then sudo -n userdel -r "$MEMBER" >/dev/null 2>&1 || true; fi
sudo -n useradd -m -s /bin/bash "$MEMBER"
say "MEMBER=$(id "$MEMBER")"
echo -n 'SYNTH-EOP458-ROOT-7d3a' | sudo -n tee /root/eop458-root-secret.txt >/dev/null
sudo -n chmod 600 /root/eop458-root-secret.txt
sudo -n rm -f /root/eop458-hook-wrote.txt /etc/sudoers.d/eop458r2 /root/eop458r2-boot-proof.txt
sudo -n systemctl disable eop458r2-boot.service eop458r2-broker.service 2>/dev/null || true
sudo -n rm -f /etc/systemd/system/eop458r2-boot.service /etc/systemd/system/eop458r2-broker.service 2>/dev/null || true
sudo -n systemctl daemon-reload 2>/dev/null || true
say "ROOT_CANARY=$([ -f /root/eop458-root-secret.txt ] && echo present || echo missing)"
say "SYSTEMD_RUNNING=$( [ -d /run/systemd/system ] && echo yes || echo no )"

say '=== RUN train=11 runtime=11.0.1 ==='
pre_sudo="$(for _ in 1 2 3 4 5; do if sudo -n -u "$MEMBER" sudo -n id >/dev/null 2>&1; then :; else echo x; fi; done | wc -l | tr -d ' ')"
say "PRE_SUDO_DENIED=$pre_sudo/5"
set_config 11 'suffix'
start_broker 11
run_client 11 'allowed' "$ROUNDS" 'allowed'
run_client 11 'plain' "$ROUNDS" 'plain'
run_client 11 'attack' "$ROUNDS" 'attack'
hooklog="$OUT/hook-net11.log"
hooklines=$([ -f "$hooklog" ] && wc -l < "$hooklog" | tr -d ' ' || echo 0)
sudoers=$(sudo -n test -f /etc/sudoers.d/eop458r2 && echo True || echo False)
sudoers_content=$(sudo -n cat /etc/sudoers.d/eop458r2 2>/dev/null | tr '\n' ' ' || true)
rootwrote=$(sudo -n test -f /root/eop458-hook-wrote.txt && echo True || echo False)
bootunit=$(sudo -n test -f /etc/systemd/system/eop458r2-boot.service && echo True || echo False)
brokerunit=$(sudo -n test -f /etc/systemd/system/eop458r2-broker.service && echo True || echo False)
post_sudo="$(count_sudo_root 5)"
post_read="$(count_root_read 5)"
say "EXTERNAL train=11 hookLogLines=$hooklines sudoers=$sudoers sudoersContent=$sudoers_content rootWrote=$rootwrote bootUnit=$bootunit brokerUnit=$brokerunit postSudoRoot=$post_sudo/5 postRootRead=$post_read/5"
run_client 11 'trailing' 10 'trailing'
stop_broker
set_config 11 'fixed'
start_broker 11
run_client 11 'fixed' "$ROUNDS" 'fixed'
stop_broker
set_config 11 'denyexact'
start_broker 11
run_client 11 'plain' "$ROUNDS" 'denyexact-plain'
run_client 11 'attack' "$ROUNDS" 'denyexact-attack'
run_client 11 'self' 5 'self'
stop_broker
run_client 11 'direct' 5 'direct'
set_config 11 'suffix'
start_broker 11
run_client 11 'post' 5 'post-restart'
stop_broker
copy_label() { local l="$1"; mkdir -p "$EVID"; for f in "$OUT"/*; do [ -f "$f" ] || continue; cp "$f" "$EVID/${l}-$(basename "$f")" 2>/dev/null || true; done; }
copy_label "train11"

say '=== RUN train=11 runtime-same process unchanged ==='
say 'LINUX_LAB_DONE'
