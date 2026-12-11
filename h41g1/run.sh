#!/usr/bin/env bash
# H41 G-1 — inert key-separation probe on the OFFICIAL shipped Aspire Dashboard 17.0.1 binary.
#
# Question: does the *telemetry reader* credential (Dashboard:Api:PrimaryApiKey) stay disjoint
# from the *telemetry sender* credential (Dashboard:Otlp:PrimaryApiKey) on the shipped binary,
# and is the read API exposed on the sender-facing listeners?
#
# Inert, sanitized, loopback-only. Every token/key is a literal marker string, not a secret.
# No external targets, no customer data, no report narrative, no MSRC contact.

set -uo pipefail

WORK="${RUNNER_TEMP:-/tmp}/h41g1"
mkdir -p "$WORK"
DASH="$WORK/dash/tools/Aspire.Dashboard"
DATA1="$WORK/data1"
DATA2="$WORK/data2"
FP=18888            # frontend
GP=18889            # OTLP/gRPC
HP=18890            # OTLP/HTTP

K_OTLP="h41g-otlp-key-inert-not-secret-0001"
K_API="h41g-api-key-inert-not-secret-0002"
BTOKEN="h41g-browser-token-inert-not-secret-0003"
BTOKEN2="h41g-browser-token-inert-not-secret-0004"
MARKER="H41G_SECRET_MARKER_9c1f"
MARKER2="H41G_SECRET_MARKER_2ndserver"

SERVER_PID=""
RESULT="$WORK/results.tsv"
: >"$RESULT"

log() { printf '%s\n' "$*"; }
hr()  { printf '%s\n' "------------------------------------------------------------------------"; }
arm() { printf '%s\t%s\n' "$1" "$2" >>"$RESULT"; }

stop_server() {
  if [ -n "${SERVER_PID}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 "${SERVER_PID}" 2>/dev/null || break; sleep 0.2; done
    kill -9 "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  SERVER_PID=""
}

start_server() { # <tag> <api-authmode> <api-key> <otlp-key> <browser-token> <data-dir>
  local tag="$1" apimode="$2" apikey="$3" otlpkey="$4" btok="$5" data="$6"
  local logfile="$WORK/server-$tag.log"
  stop_server
  rm -rf "$data"; mkdir -p "$data"
  local extra=()
  if [ -n "$apikey" ]; then extra+=(DASHBOARD__API__PRIMARYAPIKEY="$apikey"); fi
  env -i \
    PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin \
    HOME="$HOME" \
    ASPNETCORE_URLS="http://127.0.0.1:$FP" \
    ASPNETCORE_ENVIRONMENT=Production \
    ASPIRE_DASHBOARD_OTLP_ENDPOINT_URL="http://127.0.0.1:$GP" \
    ASPIRE_DASHBOARD_OTLP_HTTP_ENDPOINT_URL="http://127.0.0.1:$HP" \
    DASHBOARD__OTLP__AUTHMODE=ApiKey \
    DASHBOARD__OTLP__PRIMARYAPIKEY="$otlpkey" \
    DASHBOARD__API__AUTHMODE="$apimode" \
    "${extra[@]}" \
    DASHBOARD__FRONTEND__AUTHMODE=BrowserToken \
    DASHBOARD__FRONTEND__BROWSERTOKEN="$btok" \
    DASHBOARD__DATA__DIRECTORY="$data" \
    ASPIRE_DASHBOARD_TELEMETRY_OPTOUT=true \
    "$DASH" >"$logfile" 2>&1 &
  SERVER_PID=$!
  local code="" started=no
  for _ in $(seq 1 90); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$FP/health" 2>/dev/null || true)"
    if [ "$code" = "200" ]; then started=yes; break; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 1
  done
  log "SERVER[$tag] STARTED=$started HEALTH=$code APIMODE=$apimode OTlPKEY=${otlpkey:0:8}.. APIKEY=${apikey:0:8}.."
  if [ "$started" != "yes" ]; then
    log "---- server log tail ----"; tail -n 30 "$logfile" 2>/dev/null || true
  else
    grep -aE "Now listening|OTLP/(gRPC|HTTP) listening|unsecured|warn" "$logfile" 2>/dev/null | head -n 8 || true
  fi
}

otlp_payload() { # <marker> <service>
  python3 - "$1" "$2" <<'PY'
import json, sys
marker, svc = sys.argv[1], sys.argv[2]
doc = {
  "resourceLogs": [{
    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
    "scopeLogs": [{
      "scope": {"name": "h41g"},
      "logRecords": [{
        "timeUnixNano": "1770000000000000000",
        "severityNumber": 9,
        "severityText": "INFO",
        "body": {"stringValue": "inert canary " + marker + " for H41 G-1 key-separation probe"}
      }]
    }]
  }]
}
print(json.dumps(doc))
PY
}

post_otlp() { # <port> <header-name> <header-value-or-empty> <marker> <svc> -> prints "HTTP=<n> MARKER=<0|1>"
  local port="$1" hname="$2" hval="$3" marker="$4" svc="$5" body="$WORK/otlp.json" out="$WORK/otlp.out"
  otlp_payload "$marker" "$svc" >"$body"
  local args=(-sS -o "$out" -w '%{http_code}' --max-time 20 -X POST "http://127.0.0.1:$port/v1/logs" -H 'Content-Type: application/json' --data-binary @"$body")
  if [ -n "$hval" ]; then args+=(-H "$hname: $hval"); fi
  local code; code="$(curl "${args[@]}" || true)"
  local hit=0; grep -q "$marker" "$out" 2>/dev/null && hit=1
  printf 'HTTP=%s BODY=%s' "${code:-000}" "$(head -c 120 "$out" 2>/dev/null | tr -d '\n')"
  [ "$hit" = "1" ] && printf ' MARKER_BODY=1'
}

read_api() { # <port> <header-name> <header-value-or-empty> <marker> -> prints HTTP + marker presence + body head
  local port="$1" hname="$2" hval="$3" marker="$4" out="$WORK/api.json"
  local args=(-sS -o "$out" -w '%{http_code}' --max-time 20 "http://127.0.0.1:$port/api/telemetry/logs?limit=50")
  if [ -n "$hval" ]; then args+=(-H "$hname: $hval"); fi
  local code; code="$(curl "${args[@]}" || true)"
  local hit=0; grep -q "$marker" "$out" 2>/dev/null && hit=1
  printf 'HTTP=%s MARKER_IN_BODY=%s BODY=%s' "${code:-000}" "$hit" "$(head -c 160 "$out" 2>/dev/null | tr -d '\n')"
}

get_path() { # <port> <path> [curl extra...]
  local port="$1" path="$2"; shift 2
  curl -sS -o "$WORK/path.out" -w 'HTTP=%{http_code}' --max-time 15 "http://127.0.0.1:$port$path" "$@" 2>&1 | tr -d '\n'
  printf ' BODY=%s' "$(head -c 100 "$WORK/path.out" 2>/dev/null | tr -d '\n')"
}

post_token() { # <port> <path> <token> -> HTTP + whether K_API appears in the body
  local port="$1" path="$2" tok="$3" out="$WORK/tok.json"
  printf '{"token":"%s"}' "$tok" >"$WORK/tok.req"
  local code; code="$(curl -sS -o "$out" -w '%{http_code}' --max-time 15 -X POST "http://127.0.0.1:$port$path" -H 'Content-Type: application/json' --data-binary @"$WORK/tok.req" || true)"
  local leak=0; grep -q "$K_API" "$out" 2>/dev/null && leak=1
  printf 'HTTP=%s APIKEY_IN_BODY=%s BODY=%s' "${code:-000}" "$leak" "$(head -c 140 "$out" 2>/dev/null | tr -d '\n')"
}

# ---------------------------------------------------------------- fetch (done by workflow)

hr; log "## ENV"; uname -a; curl --version | head -1; python3 --version
log "DASH=$DASH"; ls -l "$DASH" 2>/dev/null || true

# ================================================================ SERVER A: AppHost shape
hr; log "## SERVER A — AppHost shape: frontend=BrowserToken, OTLP=ApiKey(K_OTLP), API=ApiKey(K_API)"
start_server A ApiKey "$K_API" "$K_OTLP" "$BTOKEN" "$DATA1"

log; log "### SEED — OTLP/HTTP ingest with the SENDER key (positive control)"
arm "I1_otlp_http_sender_key" "$(post_otlp "$HP" x-otlp-api-key "$K_OTLP" "$MARKER" h41g-svc)"

log; log "### INGEST MATRIX (sender-facing OTLP/HTTP listener :$HP)"
arm "I2_otlp_http_reader_key"  "$(post_otlp "$HP" x-otlp-api-key "$K_API"  "$MARKER" h41g-svc)"
arm "I3_otlp_http_no_key"      "$(post_otlp "$HP" x-otlp-api-key ""        "$MARKER" h41g-svc)"
arm "I4_otlp_http_apikey_hdr"  "$(post_otlp "$HP" x-api-key      "$K_API"  "$MARKER" h41g-svc)"

log; log "### READ MATRIX (frontend listener :$FP, /api/telemetry/logs)"
arm "R1_readswith_reader_key"  "$(read_api "$FP" x-api-key      "$K_API"  "$MARKER")"
arm "R2_readswith_sender_key"  "$(read_api "$FP" x-api-key      "$K_OTLP" "$MARKER")"
arm "R3_read_otlpkey_header"   "$(read_api "$FP" x-otlp-api-key "$K_OTLP" "$MARKER")"
arm "R4_read_no_key"           "$(read_api "$FP" ""             ""        "$MARKER")"
CODE_R5="$(curl -sS -o "$WORK/api.json" -w '%{http_code}' --max-time 20 "http://127.0.0.1:$FP/api/telemetry/logs?limit=50" -H "x-api-key: $K_OTLP" -H "x-otlp-api-key: $K_OTLP" || true)"
R5HIT=0; grep -q "$MARKER" "$WORK/api.json" 2>/dev/null && R5HIT=1
arm "R5_read_both_sender_headers" "HTTP=${CODE_R5:-000} MARKER_IN_BODY=$R5HIT"

log; log "### CROSS-LISTENER (negative space: is the read API served on the sender-facing ports?)"
arm "X1_read_on_otlp_http_with_reader_key" "$(read_api "$HP" x-api-key "$K_API" "$MARKER")"
arm "X2_read_on_otlp_http_with_sender_key" "$(read_api "$HP" x-api-key "$K_OTLP" "$MARKER")"
arm "X3_health_on_otlp_http"  "$(get_path "$HP" /health)"
arm "X4_health_on_frontend"   "$(get_path "$FP" /health)"
arm "X5_read_on_grpc_port_reader_key" "$(curl -sS --http2-prior-knowledge -o "$WORK/grpc.json" -w 'HTTP=%{http_code}' --max-time 15 "http://127.0.0.1:$GP/api/telemetry/logs?limit=5" -H "x-api-key: $K_API" 2>&1 | tr -d '\n') BODY=$(head -c 80 "$WORK/grpc.json" 2>/dev/null | tr -d '\n')"

log; log "### TOKEN EXCHANGE (browser token -> API key)"
arm "T1_validateToken_browser_token" "$(post_token "$FP" /api/telemetry/validateToken "$BTOKEN")"
arm "T2_validateToken_wrong_token"   "$(post_token "$FP" /api/telemetry/validateToken "h41g-wrong-inert-token")"
arm "T3_validateToken_sender_key"    "$(post_token "$FP" /api/telemetry/validateToken "$K_OTLP")"
arm "T4_login_validatetoken"         "$(post_token "$FP" /api/validatetoken "$BTOKEN")"

log; log "### HEADERS (frontend /) — CSP frame-ancestors / X-Frame-Options"
curl -sS -D "$WORK/hdr.txt" -o /dev/null --max-time 15 "http://127.0.0.1:$FP/" || true
grep -aiE "^(content-security-policy|x-frame-options|referrer-policy|x-content-type-options|set-cookie):" "$WORK/hdr.txt" 2>/dev/null | sed 's/^/  /' || log "  (no matching headers)"
CSP="$(grep -ai '^content-security-policy:' "$WORK/hdr.txt" 2>/dev/null | tr -d '\r' || true)"
case "$CSP" in *frame-ancestors*) FA=present;; *) FA=ABSENT;; esac
XFO="$(grep -ai '^x-frame-options:' "$WORK/hdr.txt" 2>/dev/null | tr -d '\r' || true)"
arm "H1_csp_frame_ancestors" "$FA"
arm "H2_x_frame_options" "${XFO:-ABSENT}"

# ================================================================ SERVER B: reverse control
hr; log "## SERVER B — one factor changed: API=Unsecured (reverse control for the 401s)"
stop_server
start_server B Unsecured "" "$K_OTLP" "$BTOKEN2" "$DATA2"
arm "B0_seed_sender_key" "$(post_otlp "$HP" x-otlp-api-key "$K_OTLP" "$MARKER2" h41g-svc)"
arm "B1_read_no_key_unsecured_api"   "$(read_api "$FP" ""         ""        "$MARKER2")"
arm "B2_read_sender_key_unsecured"   "$(read_api "$FP" x-api-key  "$K_OTLP" "$MARKER2")"
arm "B3_ingest_still_sender_key_only" "$(post_otlp "$HP" x-otlp-api-key "$K_API" "$MARKER2" h41g-svc)"

# ================================================================ teardown
hr; log "## RESULTS"; column -t -s $'\t' "$RESULT" 2>/dev/null || cat "$RESULT"
hr; log "## TEARDOWN"
stop_server
pkill -f 'tools/Aspire.Dashboard' 2>/dev/null || true
sleep 1
ps -ef | grep -i 'Aspire.Dashboard' | grep -v grep || log "NO_DASHBOARD_PROCESS"
rm -rf "$DATA1" "$DATA2" "$WORK/otlp.json" "$WORK/api.json" "$WORK/tok.req" "$WORK/tok.json" "$WORK/hdr.txt"
log "CLEANED_LOCAL_TEMP=yes"
log "H41G_DONE"
