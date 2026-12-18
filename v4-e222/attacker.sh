#!/bin/bash
# V4-E222 inert attacker-side helpers. Runs as the lower-privileged attacker uid.
# No network, no real credentials. Prints only sizes/hashes/verification markers,
# never private-key material.
set -uo pipefail
action="${1:-}"; shift || true

case "$action" in
  plant)
    dest="${1:?}"; name="${2:?}"; tdir="${3:?}"
    mkdir -p "$tdir"
    printf 'E222-ATTACKER-PLACEHOLDER-PEM\n' > "$tdir/$name.pem"
    printf 'E222-ATTACKER-PLACEHOLDER-KEY\n' > "$tdir/$name.key"
    chmod 0666 "$tdir/$name.pem" "$tdir/$name.key"
    ln -sfn "$tdir/$name.pem" "$dest/$name.pem"
    ln -sfn "$tdir/$name.key" "$dest/$name.key"
    echo "E222|ATTACKER|PLANTED|dest=$dest|name=$name|targets=$tdir"
    ;;
  plant-pfx)
    dest="${1:?}"; name="${2:?}"; tdir="${3:?}"
    mkdir -p "$tdir"
    printf 'E222-ATTACKER-PLACEHOLDER-PFX\n' > "$tdir/$name.pfx"
    chmod 0666 "$tdir/$name.pfx"
    ln -sfn "$tdir/$name.pfx" "$dest/$name.pfx"
    echo "E222|ATTACKER|PLANTED_PFX|dest=$dest|name=$name|targets=$tdir"
    ;;
  make-target)
    tfile="${1:?}"
    mkdir -p "$(dirname "$tfile")"
    printf 'E222-ATTACKER-PLACEHOLDER-KEY\n' > "$tfile"
    chmod 0666 "$tfile"
    echo "E222|ATTACKER|TARGET_READY|path=$tfile"
    ;;
  read)
    p="${1:?}"
    if [ -r "$p" ]; then echo "E222|ATTACKER|READABLE|path=$p|size=$(wc -c < "$p" 2>/dev/null || echo 0)"; else echo "E222|ATTACKER|DENIED|path=$p"; fi
    ;;
  check-pem)
    pem="${1:?}"; key="${2:?}"; label="${3:-pem}"
    echo "E222|ATTACKER|CHECK|label=$label|pem_size=$(wc -c < "$pem" 2>/dev/null || echo 0)|key_size=$(wc -c < "$key" 2>/dev/null || echo 0)"
    echo "E222|ATTACKER|CHECK|label=$label|pem_sha256=$(sha256sum "$pem" 2>/dev/null | cut -d' ' -f1)|key_sha256=$(sha256sum "$key" 2>/dev/null | cut -d' ' -f1)"
    stat -c 'E222|ATTACKER|STAT|label='"$label"'|path=%n|mode=%a|owner=%U|group=%G|links=%h' "$pem" "$key" 2>/dev/null || true
    if openssl x509 -in "$pem" -noout -subject -issuer 2>/dev/null | head -2; then :; fi
    if openssl x509 -in "$pem" -pubkey -noout > /tmp/e222-att-certpub.pem 2>/dev/null && \
       openssl pkey -in "$key" -pubout > /tmp/e222-att-keypub.pem 2>/dev/null; then
      if cmp -s /tmp/e222-att-certpub.pem /tmp/e222-att-keypub.pem; then
        echo "E222|ATTACKER|KEY_PARSE=yes|KEY_MATCH=yes|label=$label"
      else
        echo "E222|ATTACKER|KEY_PARSE=yes|KEY_MATCH=no|label=$label"
      fi
    else
      echo "E222|ATTACKER|KEY_PARSE=no|KEY_MATCH=no|label=$label"
    fi
    ;;
  check-pfx)
    pfx="${1:?}"; pass="${2:?}"; label="${3:-pfx}"
    echo "E222|ATTACKER|CHECK_PFX|label=$label|size=$(wc -c < "$pfx" 2>/dev/null || echo 0)|sha256=$(sha256sum "$pfx" 2>/dev/null | cut -d' ' -f1)"
    stat -c 'E222|ATTACKER|STAT|label='"$label"'|path=%n|mode=%a|owner=%U|group=%G|links=%h' "$pfx" 2>/dev/null || true
    if openssl pkcs12 -in "$pfx" -passin "pass:$pass" -clcerts -nokeys -out /tmp/e222-att-pfx-cert.pem >/tmp/e222-att-pfx-cert.log 2>&1 && \
       openssl pkcs12 -in "$pfx" -passin "pass:$pass" -nocerts -nodes -out /tmp/e222-att-pfx-key.pem >/tmp/e222-att-pfx-key.log 2>&1 && \
       openssl x509 -in /tmp/e222-att-pfx-cert.pem -pubkey -noout > /tmp/e222-att-pfx-certpub.pem 2>/dev/null && \
       openssl pkey -in /tmp/e222-att-pfx-key.pem -pubout > /tmp/e222-att-pfx-keypub.pem 2>/dev/null; then
      if cmp -s /tmp/e222-att-pfx-certpub.pem /tmp/e222-att-pfx-keypub.pem; then match=yes; else match=no; fi
      echo "E222|ATTACKER|PFX_DECRYPT=yes|PFX_KEY_MATCH=$match|label=$label|keypem_size=$(wc -c < /tmp/e222-att-pfx-key.pem)"
    else
      echo "E222|ATTACKER|PFX_DECRYPT=no|PFX_KEY_MATCH=no|label=$label"
    fi
    ;;
  race)
    exec /tmp/e222-race-mt "${1:?}" "${2:?}" "${3:-8}"
    ;;
  procdebug)
    out="${1:?}"; duration="${2:-12}"
    : > "$out"
    end=$((SECONDS + duration))
    while [ "$SECONDS" -lt "$end" ]; do
      for f in /proc/[0-9]*/cmdline; do
        [ -r "$f" ] || continue
        c="$(tr '\0' ' ' < "$f" 2>/dev/null)" || continue
        case "$c" in
          *dev-certs*) printf '%s\n' "$c" >> "$out" ;;
        esac
      done
    done
    ;;
  procwatch)
    out="${1:?}"
    { for p in $(pgrep -u e222victim 2>/dev/null); do
        printf 'PID=%s ' "$p"
        tr '\0' ' ' < "/proc/$p/cmdline" 2>&1 || true
        echo
      done; } > "$out"
    ;;
  procscan)
    out="${1:?}"; duration="${2:-20}"
    end=$((SECONDS + duration))
    while [ "$SECONDS" -lt "$end" ]; do
      for f in /proc/[0-9]*/cmdline; do
        [ -r "$f" ] || continue
        cmd="$(tr '\0' ' ' < "$f" 2>/dev/null)" || continue
        case "$cmd" in
          *dev-certs*)
            read -r -a args <<< "$cmd"
            for ((i=0; i<${#args[@]}; i++)); do
              if [ "${args[$i]}" = "-p" ] || [ "${args[$i]}" = "--password" ]; then
                printf '%s\n' "$cmd" > "${out}.cmdline"
                printf '%s\n' "${args[$((i+1))]}" > "$out"
                echo "E222|PROCSCAN|FOUND|pidfile=$f|password_len=${#args[$((i+1))]}" >&2
                exit 0
              fi
            done
            ;;
        esac
      done
    done
    echo "E222|PROCSCAN|NOTFOUND" >&2
    exit 1
    ;;
  *)
    echo "E222|ATTACKER|UNKNOWN_ACTION=$action" >&2
    exit 2
    ;;
esac
