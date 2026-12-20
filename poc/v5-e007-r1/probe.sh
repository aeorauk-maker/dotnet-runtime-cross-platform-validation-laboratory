#!/usr/bin/env bash
set -euo pipefail

TFM="$1"
WORK="$RUNNER_TEMP/v5e007r1-$TFM"
rm -rf "$WORK"
mkdir -p "$WORK/app" "$WORK/attack"
cp "$(dirname "$0")/Program.cs" "$WORK/app/Program.cs"
sed "s/__TFM__/$TFM/" "$(dirname "$0")/Probe.csproj" > "$WORK/app/Probe.csproj"
cp "$(dirname "$0")/cross.html" "$WORK/attack/cross.html"
cp "$(dirname "$0")/same.html" "$WORK/attack/same.html"
cp "$(dirname "$0")/cross-none.html" "$WORK/attack/cross-none.html"

cd "$WORK/app"
echo "TFM=$TFM"
dotnet --version
dotnet --info | sed -n '1,12p'
if ! dotnet build -c Release -v q > "$WORK/build.log" 2>&1; then
  tail -80 "$WORK/build.log"
  echo "BUILD_FAILED=1"
  exit 1
fi
echo "BUILD_OK=1"

start_app() {
  local name="$1" port="$2" mode="$3"
  PROBE_MODE="$mode" \
  PROBE_EXEC_LOG="$WORK/exec-$name.log" \
  PROBE_REQ_LOG="$WORK/req-$name.log" \
  ASPNETCORE_URLS="http://localhost:$port" \
  dotnet run --no-build --no-restore -c Release --project "$WORK/app/Probe.csproj" \
    > "$WORK/app-$name.log" 2>&1 &
  echo $!
}

wait_port() {
  local port="$1"
  for _ in $(seq 1 100); do
    if curl -sS -o /dev/null "http://localhost:$port/ping" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

PID_FORM=$(start_app form 5099 form)
PID_HEADER=$(start_app header 5101 header)
PID_REPAIR=$(start_app repair 5102 repair)

cleanup() {
  kill "$PID_FORM" "$PID_HEADER" "$PID_REPAIR" 2>/dev/null || true
  pkill -f "Probe.csproj" 2>/dev/null || true
  pkill -f "http.server 5100" 2>/dev/null || true
}
trap cleanup EXIT

for pair in "form:5099" "header:5101" "repair:5102"; do
  name="${pair%%:*}"
  port="${pair##*:}"
  if wait_port "$port"; then
    echo "READY_${name}=1"
  else
    echo "READY_${name}=0"
    echo "== APP LOG ${name} =="
    sed -n '1,120p' "$WORK/app-$name.log" || true
    exit 1
  fi
done

login() {
  local port="$1" jar="$2" tag="$3"
  curl -sS -c "$jar" "http://localhost:$port/login" > "$WORK/login-$tag.txt"
  curl -sS -b "$jar" -c "$jar" "http://localhost:$port/probe/whoami" > "$WORK/whoami-$tag.txt"
  curl -sS -b "$jar" -c "$jar" "http://localhost:$port/probe/token" > "$WORK/token-$tag.txt"
}

JAR_FORM="$WORK/jar-form.txt"
JAR_HEADER="$WORK/jar-header.txt"
JAR_REPAIR="$WORK/jar-repair.txt"
login 5099 "$JAR_FORM" form
login 5101 "$JAR_HEADER" header
login 5102 "$JAR_REPAIR" repair

TOKEN_FORM=$(tr -d '\r\n' < "$WORK/token-form.txt")
TOKEN_REPAIR=$(tr -d '\r\n' < "$WORK/token-repair.txt")
echo "WHOAMI_FORM=$(cat "$WORK/whoami-form.txt")"
echo "WHOAMI_HEADER=$(cat "$WORK/whoami-header.txt")"
echo "WHOAMI_REPAIR=$(cat "$WORK/whoami-repair.txt")"
echo "TOKEN_FORM_LEN=${#TOKEN_FORM}"
echo "TOKEN_REPAIR_LEN=${#TOKEN_REPAIR}"
echo "COOKIE_FORM_NAMES=$(awk '!/^#/ && NF {printf "%s,", $6}' "$JAR_FORM")"

hit() {
  local label="$1" port="$2" path="$3" jar="$4"
  shift 4
  local code
  if [ -n "$jar" ]; then
    code=$(curl -sS -o "$WORK/body-$label.txt" -w '%{http_code}' -X POST -b "$jar" "http://localhost:$port$path" "$@")
  else
    code=$(curl -sS -o "$WORK/body-$label.txt" -w '%{http_code}' -X POST "http://localhost:$port$path" "$@")
  fi
  printf '%s' "$code" > "$WORK/code-$label.txt"
  printf '%s HTTP=%s BODY=%s\n' "$label" "$code" "$(tr -d '\r\n' < "$WORK/body-$label.txt" | head -c 160)"
}

echo "== FORM-MODE ARMS =="
hit NO_OVERRIDE 5099 /probe/auto/no "$JAR_FORM" --data-urlencode "x=1"
hit OVERRIDE_GET 5099 /probe/auto/get "$JAR_FORM" --data-urlencode "_method=GET"
hit OVERRIDE_GET_LOWER 5099 /probe/auto/getlower "$JAR_FORM" --data-urlencode "_method=get"
hit OVERRIDE_GET_MULTIPART 5099 /probe/auto/getmp "$JAR_FORM" -F "_method=GET"
hit OVERRIDE_DELETE 5099 /probe/auto/delete "$JAR_FORM" --data-urlencode "_method=DELETE"
hit OVERRIDE_POST 5099 /probe/auto/post "$JAR_FORM" --data-urlencode "_method=POST"
hit OVERRIDE_QUERY 5099 /probe/auto/query "$JAR_FORM" --data-urlencode "_method=QUERY"
hit OVERRIDE_HEAD 5099 /probe/auto/head "$JAR_FORM" --data-urlencode "_method=HEAD"
hit OVERRIDE_OPTIONS 5099 /probe/auto/options "$JAR_FORM" --data-urlencode "_method=OPTIONS"
hit STRICT_GET 5099 /probe/strict/strict "$JAR_FORM" --data-urlencode "_method=GET"
hit VALID_TOKEN 5099 /probe/auto/valid "$JAR_FORM" --data-urlencode "_method=POST" --data-urlencode "__RequestVerificationToken=$TOKEN_FORM"
hit NO_COOKIE 5099 /probe/auto/nocookie "" --data-urlencode "_method=GET"
hit CROSS_HEADERS_AUTO 5099 /probe/auto/cross "$JAR_FORM" -H "Origin: https://evil.example" -H "Sec-Fetch-Site: cross-site" --data-urlencode "_method=GET"

if [ "$TFM" = "net11.0" ]; then
  echo "== NET11 MINIMAL-FORM ARMS =="
  hit CROSS_HEADERS_MINIMAL 5099 /minimal/form "" -H "Origin: https://evil.example" -H "Sec-Fetch-Site: cross-site" --data-urlencode "note=x"
  hit SAME_ORIGIN_MINIMAL 5099 /minimal/form "" -H "Origin: http://localhost:5099" -H "Sec-Fetch-Site: same-origin" --data-urlencode "note=x"
  hit NO_HEADERS_MINIMAL 5099 /minimal/form "" --data-urlencode "note=x"
fi

echo "== HEADER-MODE ARMS =="
hit HEADER_GET_WITH_HEADER 5101 /probe/auto/header "$JAR_HEADER" -H "X-HTTP-Method-Override: GET" --data-urlencode "x=1"
hit HEADER_GET_NO_HEADER 5101 /probe/auto/header2 "$JAR_HEADER" --data-urlencode "x=1"

echo "== REPAIR-ORDER ARMS =="
hit REPAIR_OVERRIDE_GET 5102 /probe/auto/repair-get "$JAR_REPAIR" --data-urlencode "_method=GET"
hit REPAIR_NO_TOKEN 5102 /probe/auto/repair-no "$JAR_REPAIR" --data-urlencode "x=1"
hit REPAIR_VALID_TOKEN 5102 /probe/auto/repair-valid "$JAR_REPAIR" --data-urlencode "_method=POST" --data-urlencode "__RequestVerificationToken=$TOKEN_REPAIR"

echo "== EXEC BEFORE BROWSER =="
cat "$WORK/exec-form.log" 2>/dev/null || true

echo "== BROWSER =="
(cd "$WORK/attack" && python3 -m http.server 5100 --bind 127.0.0.1 > "$WORK/attack.log" 2>&1 &)
sleep 1
npm init -y > /dev/null 2>&1 || true
if ! npm i puppeteer-core@24 > "$WORK/npm.log" 2>&1; then
  tail -20 "$WORK/npm.log"
  echo "NPM_FAIL=1"
fi
cat > "$WORK/browser.js" <<'JS'
const puppeteer = require('puppeteer-core');
const fs = require('fs');
(async () => {
  const cands = ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser'];
  const exe = cands.find(p => fs.existsSync(p));
  if (!exe) { console.log('NO_CHROME_BIN'); return; }
  const browser = await puppeteer.launch({executablePath: exe, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage']});
  const page = await browser.newPage();
  await page.goto('http://localhost:5099/login', {waitUntil: 'load', timeout: 30000});
  console.log('LOGIN_LAX=' + (await page.evaluate(() => document.body.innerText)).trim());
  await page.goto('http://localhost:5099/probe/whoami', {waitUntil: 'load', timeout: 30000});
  console.log('WHOAMI_LAX=' + (await page.evaluate(() => document.body.innerText)).trim());
  await page.goto('http://127.0.0.1:5100/cross.html', {waitUntil: 'load', timeout: 30000});
  await new Promise(r => setTimeout(r, 4000));
  await page.goto('http://localhost:5100/same.html', {waitUntil: 'load', timeout: 30000});
  await new Promise(r => setTimeout(r, 4000));
  const cdp = await page.createCDPSession();
  await cdp.send('Network.clearBrowserCookies');
  await page.goto('http://localhost:5099/login-none', {waitUntil: 'load', timeout: 30000});
  console.log('LOGIN_NONE=' + (await page.evaluate(() => document.body.innerText)).trim());
  await page.goto('http://localhost:5099/probe/whoami', {waitUntil: 'load', timeout: 30000});
  console.log('WHOAMI_NONE=' + (await page.evaluate(() => document.body.innerText)).trim());
  await page.goto('http://127.0.0.1:5100/cross-none.html', {waitUntil: 'load', timeout: 30000});
  await new Promise(r => setTimeout(r, 4000));
  await browser.close();
  console.log('BROWSER_DONE');
})().catch(e => { console.log('BROWSER_ERR ' + e.message); });
JS
node "$WORK/browser.js" 2>&1 | head -80

echo "== REQ BROWSER LINES =="
grep -E "browser-(cross|same)" "$WORK/req-form.log" 2>/dev/null || true
echo "== EXEC FINAL =="
cat "$WORK/exec-form.log" 2>/dev/null || true

NO_OVERRIDE_CODE=$(cat "$WORK/code-NO_OVERRIDE.txt" 2>/dev/null || echo x)
OVERRIDE_GET_CODE=$(cat "$WORK/code-OVERRIDE_GET.txt" 2>/dev/null || echo x)
OVERRIDE_QUERY_CODE=$(cat "$WORK/code-OVERRIDE_QUERY.txt" 2>/dev/null || echo x)
STRICT_GET_CODE=$(cat "$WORK/code-STRICT_GET.txt" 2>/dev/null || echo x)
VALID_TOKEN_CODE=$(cat "$WORK/code-VALID_TOKEN.txt" 2>/dev/null || echo x)
CROSS_HEADERS_AUTO_CODE=$(cat "$WORK/code-CROSS_HEADERS_AUTO.txt" 2>/dev/null || echo x)
REPAIR_OVERRIDE_GET_CODE=$(cat "$WORK/code-REPAIR_OVERRIDE_GET.txt" 2>/dev/null || echo x)

echo "SUMMARY TFM=$TFM NO_OVERRIDE=$NO_OVERRIDE_CODE OVERRIDE_GET=$OVERRIDE_GET_CODE OVERRIDE_QUERY=$OVERRIDE_QUERY_CODE STRICT_GET=$STRICT_GET_CODE VALID_TOKEN=$VALID_TOKEN_CODE CROSS_HEADERS_AUTO=$CROSS_HEADERS_AUTO_CODE REPAIR_OVERRIDE_GET=$REPAIR_OVERRIDE_GET_CODE"

if [ "$TFM" = "net11.0" ]; then
  CROSS_HEADERS_MINIMAL_CODE=$(cat "$WORK/code-CROSS_HEADERS_MINIMAL.txt" 2>/dev/null || echo x)
  echo "SUMMARY_MINIMAL TFM=$TFM CROSS_HEADERS_MINIMAL=$CROSS_HEADERS_MINIMAL_CODE"
fi

echo "DONE"
