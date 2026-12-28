#!/usr/bin/env bash
# EOP-458 R1 synthetic/inert Linux parity lab.
# A root broker (started with sudo) accepts a caller-supplied environment-variable
# name from a real non-root local user, applies the same modeled suffix allowlist
# and calls stock System.Environment.SetEnvironmentVariable(name, value); the root
# worker .NET process inherits DOTNET_STARTUP_HOOKS and loads the inert startup hook.
# Everything here is synthetic and cleaned up at the end.
set -uo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="/tmp/eop458-r1"
OUT="$ROOT/out"
EVID="$LAB/out"
DOTNET="$(command -v dotnet)"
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
    sudo -n pkill -f "Eop458Unix.dll broker" 2>/dev/null || true
    for _ in $(seq 1 30); do
        if ! pgrep -f "Eop458Unix.dll broker" >/dev/null 2>&1; then break; fi
        sleep 0.2
    done
    rm -f "$SOCK" 2>/dev/null || true
}

start_broker() {
    local train="$1"
    stop_broker
    rm -f "$SOCK"
    sudo -n "$DOTNET" "$ROOT/bin/net$train/Eop458Unix.dll" broker "$ROOT/config/broker-$train.json" > "$OUT/broker-$train.out" 2>&1 &
    for _ in $(seq 1 80); do
        if [ -S "$SOCK" ]; then break; fi
        sleep 0.15
    done
    say "BROKER_STARTED train=$train socket=$([ -S "$SOCK" ] && echo yes || echo no) pid=$(pgrep -f "Eop458Unix.dll broker" | head -1)"
}

run_client() {
    local train="$1" mode="$2" rounds="$3" tag="$4"
    local hook="$ROOT/share/hook/net$train/Eop458Hook.dll"
    local hooklog="$OUT/hook-net$train.log"
    local selflog="$OUT/self-hook-net$train.log"
    local outfile="$OUT/$tag-$train.txt"
    local client="$ROOT/bin/net$train/Eop458Unix.dll"
    if [[ "$mode" == "attack" || "$mode" == "post" || "$mode" == "shape" ]]; then rm -f "$hooklog"; fi
    if [[ "$mode" == "self" ]]; then rm -f "$selflog"; fi
    rm -f "$outfile"
    sudo -n -u "$MEMBER" -H env DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 "$DOTNET" "$client" client "$mode" "$rounds" "$outfile" "$hook" "$hooklog" "$selflog" "$DOTNET" "$client" "$SOCK" > "$OUT/$tag-$train.stdout.txt" 2>&1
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

copy_evidence() {
    local label="$1"
    mkdir -p "$EVID"
    for f in "$OUT"/*; do
        [ -f "$f" ] || continue
        cp "$f" "$EVID/${label}-$(basename "$f")" 2>/dev/null || true
    done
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
    sudo -n rm -f /etc/sudoers.d/eop458r1 /etc/sudoers.d/eop458direct /root/eop458-root-secret.txt /root/eop458-hook-wrote.txt 2>/dev/null || true
    if id "$MEMBER" >/dev/null 2>&1; then sudo -n userdel -r "$MEMBER" >/dev/null 2>&1 || true; fi
    sudo -n rm -rf "$ROOT" /tmp/eop458-lab 2>/dev/null || true
    say "CLEANUP user_exists=$([ "$(id "$MEMBER" >/dev/null 2>&1; echo $?)" = "0" ] && echo True || echo False) sudoers=$(sudo -n test -f /etc/sudoers.d/eop458r1 && echo True || echo False) root_secret=$(sudo -n test -f /root/eop458-root-secret.txt && echo True || echo False) hook_wrote=$(sudo -n test -f /root/eop458-hook-wrote.txt && echo True || echo False) dir_exists=$([ -d "$ROOT" ] && echo True || echo False) member_dir_exists=$([ -d "/home/$MEMBER" ] && echo True || echo False)"
}

trap cleanup EXIT

say '=== BUILD ==='
say "DOTNET=$DOTNET"
"$DOTNET" --info 2>&1 | sed -n '1,40p'
rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/config" "$ROOT/out" "$ROOT/share/hook/net11" "$ROOT/share/hook/net10"
chmod 777 "$ROOT/out"
for train in 11 10; do
    say "PUBLISH train=$train"
    "$DOTNET" publish "$LAB/Eop458Unix/Eop458Unix.csproj" -c Release -f "net$train.0" --self-contained false -o "$ROOT/bin/net$train" 2>&1 | tail -5
    "$DOTNET" publish "$LAB/Eop458Hook/Eop458Hook.csproj" -c Release -f "net$train.0" --self-contained false -o "$ROOT/share/hook/net$train" 2>&1 | tail -5
done
if [ ! -f "$ROOT/bin/net11/Eop458Unix.dll" ] || [ ! -f "$ROOT/bin/net10/Eop458Unix.dll" ] || [ ! -f "$ROOT/share/hook/net11/Eop458Hook.dll" ] || [ ! -f "$ROOT/share/hook/net10/Eop458Hook.dll" ]; then say BUILD_FAILED; exit 1; fi
say 'BUILD_OK'

say '=== SETUP ==='
if id "$MEMBER" >/dev/null 2>&1; then sudo -n userdel -r "$MEMBER" >/dev/null 2>&1 || true; fi
sudo -n useradd -m -s /bin/bash "$MEMBER"
say "MEMBER=$(id "$MEMBER")"
echo -n 'SYNTH-EOP458-ROOT-7d3a' | sudo -n tee /root/eop458-root-secret.txt >/dev/null
sudo -n chmod 600 /root/eop458-root-secret.txt
sudo -n rm -f /root/eop458-hook-wrote.txt /etc/sudoers.d/eop458r1
say "ROOT_CANARY=$([ -f /root/eop458-root-secret.txt ] && echo present || echo missing)"

for train in 11 10; do
    runtime="$([ "$train" = "11" ] && echo 11.0.1 || echo 10.0.16)"
    say "=== RUN train=$train runtime=$runtime ==="
    sudo -n rm -f /etc/sudoers.d/eop458r1 /root/eop458-hook-wrote.txt
    rm -f "$OUT"/hook-net*.log "$OUT"/self-hook-net*.log "$OUT"/persist* 2>/dev/null || true

    pre_sudo="$(for _ in 1 2 3 4 5; do if sudo -n -u "$MEMBER" sudo -n id >/dev/null 2>&1; then :; else echo x; fi; done | wc -l | tr -d ' ')"
    say "PRE_SUDO_DENIED=$pre_sudo/5"

    set_config "$train" 'suffix'
    start_broker "$train"
    run_client "$train" 'allowed' "$ROUNDS" 'allowed'
    run_client "$train" 'plain' "$ROUNDS" 'plain'
    run_client "$train" 'wrongsuffix' "$ROUNDS" 'wrongsuffix'
    run_client "$train" 'prefix' "$ROUNDS" 'prefix'
    stop_broker
    run_client "$train" 'direct' 5 'direct'

    set_config "$train" 'fixed'
    start_broker "$train"
    run_client "$train" 'fixed' "$ROUNDS" 'fixed'
    stop_broker

    set_config "$train" 'suffix'
    start_broker "$train"
    run_client "$train" 'self' 5 'self'
    stop_broker

    start_broker "$train"
    run_client "$train" 'attack' "$ROUNDS" 'attack'
    hooklog="$OUT/hook-net$train.log"
    hooklines=$([ -f "$hooklog" ] && wc -l < "$hooklog" | tr -d ' ' || echo 0)
    sudoers=$(sudo -n test -f /etc/sudoers.d/eop458r1 && echo True || echo False)
    sudoers_content=$(sudo -n cat /etc/sudoers.d/eop458r1 2>/dev/null | tr '\n' ' ' || true)
    visudo_rc=1
    if [ -f /etc/sudoers.d/eop458r1 ]; then sudo -n /usr/sbin/visudo -cf /etc/sudoers.d/eop458r1 >/dev/null 2>&1 && visudo_rc=0; fi
    rootwrote=$(sudo -n test -f /root/eop458-hook-wrote.txt && echo True || echo False)
    post_sudo="$(count_sudo_root 5)"
    post_read="$(count_root_read 5)"
    say "EXTERNAL train=$train hookLogLines=$hooklines sudoers=$sudoers visudoOk=$([ "$visudo_rc" = "0" ] && echo True || echo False) sudoersContent=$sudoers_content rootWrote=$rootwrote postSudoRoot=$post_sudo/5 postRootRead=$post_read/5"
    copy_evidence "train$train"
    stop_broker

    start_broker "$train"
    run_client "$train" 'post' 5 'post-restart'
    persist_sudo="$(count_sudo_root 3)"
    say "PERSIST_VERIFY train=$train sudoers=$(sudo -n test -f /etc/sudoers.d/eop458r1 && echo True || echo False) postSudoRoot=$persist_sudo/3"
    stop_broker

    for g in contains regex denylist trim; do
        set_config "$train" "$g"
        start_broker "$train"
        run_client "$train" 'shape' "$ROUNDS" "shape-$g"
        stop_broker
    done
    copy_evidence "train$train"
done

say 'LINUX_LAB_DONE'
