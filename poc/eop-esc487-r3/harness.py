#!/usr/bin/env python3
"""EOP-487 R3 synthetic lab harness. Loopback HTTP only; synthetic accounts and secrets only."""
import http.client
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

LAB = os.path.dirname(os.path.abspath(__file__))
PORT = 5997
PROXY_PLAIN = 5998
PROXY_GUARD = 5999
PROXY_COOKIE = 6010
MI_A = 6011
MI_B = 6012
ITER = 20
WIN = "ADMIN_SECRET_COOKIE_PARSER_WIN"
STOCK = "STOCK_AUTHZ_ADMIN_SECRET"
IDSTOCK = "STOCK_IDENTITY_ADMIN_SECRET"
PASSWORD = "SyntheticOnlyPass!123"
NEW_PASSWORD = "SyntheticOnlyPass!456"
THIRD_PASSWORD = "SyntheticOnlyPass!789"
SEED_PASSWORD = "SeededRootOnly!123"
IDENTITY_COOKIE = ".AspNetCore.Identity.Application"


def nginx_binary():
    return (
        os.environ.get("EOP487_NGINX")
        or shutil.which("nginx")
        or next((p for p in ("/opt/homebrew/bin/nginx", "/usr/local/sbin/nginx", "/usr/sbin/nginx") if os.path.exists(p)), None)
    )


def request(method, path, cookie_headers=None, body=None, extra_headers=None, port=None, return_headers=False):
    conn = http.client.HTTPConnection("127.0.0.1", port or PORT, timeout=20)
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    if extra_headers:
        headers.update(extra_headers)
    conn.putrequest(method, path, skip_accept_encoding=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    for c in (cookie_headers or []):
        conn.putheader("Cookie", c)
    conn.endheaders()
    if data is not None:
        conn.send(data)
    resp = conn.getresponse()
    text = resp.read().decode("utf-8", "replace")
    status = resp.status
    resp_headers = resp.getheaders()
    conn.close()
    if return_headers:
        return status, text, resp_headers
    return status, text


def runtime_paths(rt):
    return os.path.join(LAB, "bin", "Release", rt, "eop487-r3-lab.dll")


def start_server(rt, state, external_port, tag="run", home=None, port=None):
    env = os.environ.copy()
    env["EOP487_PORT"] = str(port or PORT)
    env["EOP487_EXTERNAL_PORT"] = str(external_port)
    env["EOP487_STATE"] = state
    env["EOP487_APP_HOST"] = "app.lab.test"
    env["EOP487_ATTACKER_HOST"] = "attacker.lab.test"
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    if home:
        env["HOME"] = home
        env["DOTNET_CLI_HOME"] = home
        if os.name == "nt":
            env["LOCALAPPDATA"] = os.path.join(home, "localappdata")
    log = open(os.path.join(LAB, "server-" + tag + "-" + rt + ".log"), "ab")
    proc = subprocess.Popen(["dotnet", runtime_paths(rt)], cwd=LAB, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 60
    info = None
    local_port = port or PORT
    while time.time() < deadline:
        try:
            status, text = request("GET", "/info", port=local_port)
            if status == 200:
                info = json.loads(text)
                break
        except Exception:
            time.sleep(0.25)
    if info is None:
        proc.terminate()
        raise RuntimeError("server " + rt + " did not become ready")
    info["_process"] = "dotnet " + runtime_paths(rt)
    return proc, info


def stop_server(proc):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def write_nginx_conf(prefix, app_port, servers):
    os.makedirs(prefix, exist_ok=True)
    for d in ("client", "proxy", "fastcgi", "uwsgi", "scgi"):
        os.makedirs(os.path.join(prefix, d), exist_ok=True)
    lines = [
        "worker_processes 1;",
        "pid " + os.path.join(prefix, "nginx.pid") + ";",
        "error_log " + os.path.join(prefix, "error.log") + " info;",
        "events { worker_connections 128; }",
        "http {",
        "  access_log off;",
        "  client_body_temp_path " + os.path.join(prefix, "client") + ";",
        "  proxy_temp_path " + os.path.join(prefix, "proxy") + ";",
        "  fastcgi_temp_path " + os.path.join(prefix, "fastcgi") + ";",
        "  uwsgi_temp_path " + os.path.join(prefix, "uwsgi") + ";",
        "  scgi_temp_path " + os.path.join(prefix, "scgi") + ";",
    ]
    for port, guard in servers:
        lines += [
            "  server {",
            "    listen 127.0.0.1:" + str(port) + ";",
            "    server_name app.lab.test attacker.lab.test;",
        ]
        if guard == "raw":
            lines.append('    if ($http_cookie ~* "admin") { return 403 "NGINX_RAW_DENY"; }')
        elif guard == "cookie":
            lines.append('    if ($cookie_role ~* "admin") { return 403 "NGINX_RAW_DENY"; }')
        lines += [
            "    location / {",
            "      proxy_pass http://127.0.0.1:" + str(app_port) + ";",
            "      proxy_http_version 1.1;",
            "      proxy_set_header Host $host;",
            "      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
            "    }",
            "  }",
        ]
    lines.append("}")
    conf = os.path.join(prefix, "nginx.conf")
    with open(conf, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return conf


def start_nginx(prefix, app_port, servers):
    nginx = nginx_binary()
    if not nginx:
        raise RuntimeError("nginx binary not found")
    conf = write_nginx_conf(prefix, app_port, servers)
    log = open(os.path.join(prefix, "stdout.log"), "ab")
    proc = subprocess.Popen([nginx, "-c", conf, "-p", prefix, "-g", "daemon off;"], stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            status, _ = request("GET", "/info", port=servers[0][0])
            if status in (200, 401, 403):
                return proc
        except Exception:
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    proc.terminate()
    raise RuntimeError("nginx did not become ready; see " + os.path.join(prefix, "error.log"))


def stop_nginx(proc):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def build_arms(run_tag):
    # R1's 43 stateless arms, unchanged, re-run as the R2 floor.
    arms = []

    def get(name, path, cookies, status, body):
        arms.append({"name": name, "method": "GET", "path": path, "cookies": cookies, "status": status, "body": body})

    get("typed_role_pct61", "/admin-typed", ["role=%61dmin"], 200, WIN)
    get("typed_role_pct6d", "/admin-typed", ["role=ad%6din"], 200, WIN)
    get("typed_role_full_pct", "/admin-typed", ["role=%61%64%6d%69%6e"], 200, WIN)
    get("typed_role_guest_then_pct61", "/admin-typed", ["role=guest; role=%61dmin"], 200, WIN)
    get("typed_role_guest_then_pct6d", "/admin-typed", ["role=guest; role=ad%6din"], 200, WIN)
    get("typed_role_guest_then_admin_control", "/admin-typed", ["role=guest; role=admin"], 403, "GUARD_DENIED")
    get("typed_role_literal_admin_control", "/admin-typed", ["role=admin"], 403, "GUARD_DENIED")
    get("typed_role_guest", "/admin-typed", ["role=guest"], 403, "")
    get("typed_no_cookie", "/admin-typed", [], 403, "")
    get("parsed_role_pct61_control", "/admin-parsed", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("parsed_role_guest_then_pct61_control", "/admin-parsed", ["role=guest; role=%61dmin"], 403, "GUARD_DENIED")
    get("parsed_role_guest_then_admin_control", "/admin-parsed", ["role=guest; role=admin"], 403, "GUARD_DENIED")
    get("parsed_role_guest", "/admin-parsed", ["role=guest"], 403, "")
    get("typed_first_guest_then_admin", "/admin-typed-first", ["role=guest; role=admin"], 200, WIN)
    get("typed_first_admin_then_guest_control", "/admin-typed-first", ["role=admin; role=guest"], 403, "GUARD_DENIED")
    get("guard_exact_ci_pct61", "/guard-exact-ci", ["role=%61dmin"], 200, WIN)
    get("guard_substring_pct61", "/guard-substring", ["role=%61dmin"], 200, WIN)
    get("guard_substring_literal_admin_control", "/guard-substring", ["role=admin"], 403, "GUARD_DENIED")
    get("guard_prefix_pct61", "/guard-prefix", ["role=%61dmin"], 200, WIN)
    get("guard_allowlist_pct61_control", "/guard-allowlist", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("guard_allowlist_literal_admin_control", "/guard-allowlist", ["role=admin"], 403, "GUARD_DENIED")
    get("guard_allowlist_guest", "/guard-allowlist", ["role=guest"], 403, "")
    get("guard_blocklist_pct61", "/guard-blocklist", ["role=%61dmin"], 200, WIN)
    get("guard_blocklist_literal_admin_control", "/guard-blocklist", ["role=admin"], 403, "GUARD_DENIED")
    get("guard_header_scan_pct61", "/guard-header", ["role=%61dmin"], 200, WIN)
    get("guard_header_scan_dup_admin_control", "/guard-header", ["role=guest; role=admin"], 403, "GUARD_DENIED")
    get("guard_decode_pct61_control", "/guard-decode", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("guard_decode_dup_control", "/guard-decode", ["role=guest; role=%61dmin"], 403, "GUARD_DENIED")
    get("multi_cookie_header_field_guest_pct61", "/admin-typed", ["role=guest", "role=%61dmin"], 200, WIN)
    get("multi_cookie_header_field_guest_admin_control", "/admin-typed", ["role=guest", "role=admin"], 403, "GUARD_DENIED")
    get("authz_stock_pct61", "/authz-admin", ["role=%61dmin"], 200, STOCK)
    get("authz_stock_guest_then_pct61", "/authz-admin", ["role=guest; role=%61dmin"], 200, STOCK)
    get("authz_stock_literal_admin_control", "/authz-admin", ["role=admin"], 403, "GUARD_DENIED")
    get("authz_stock_guest", "/authz-admin", ["role=guest"], 403, "")
    get("authz_stock_no_cookie", "/authz-admin", [], 401, "")
    get("authz_parsed_guard_pct61_control", "/authz-admin-parsed", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("authz_parsed_guard_dup_control", "/authz-admin-parsed", ["role=guest; role=%61dmin"], 403, "GUARD_DENIED")
    for name, cookies, status, body in [
        ("accounts_typed_pct61", ["role=%61dmin"], 200, "ACCOUNT_CREATED"),
        ("accounts_literal_admin_control", ["role=admin"], 403, "GUARD_DENIED"),
        ("accounts_parsed_pct61_control", ["role=%61dmin"], 403, "GUARD_DENIED"),
        ("accounts_guest", ["role=guest"], 403, ""),
    ]:
        arms.append({
            "name": name,
            "method": "POST",
            "path": "/admin-accounts-parsed" if name == "accounts_parsed_pct61_control" else "/admin-accounts",
            "cookies": cookies,
            "status": status,
            "body": body,
        })
    arms.append({"name": "login_control_nonexistent", "method": "POST", "path": "/login-admin", "cookies": [],
                 "status": 401, "body": None, "special": "login"})
    arms.append({"name": "session_control_bogus", "method": "GET", "path": "/session-admin", "cookies": [],
                 "status": 401, "body": None, "special": "session"})

    # R2: empty-valued duplicate cookies. Request.GetTypedHeaders().Cookie preserves the empty entry;
    # Request.Cookies drops empty values and keeps the earlier value.
    get("r2_typed_pct61_trailing_empty", "/admin-typed", ["role=%61dmin; role="], 200, WIN)
    get("r2_typed_empty_then_pct61", "/admin-typed", ["role=; role=%61dmin"], 200, WIN)
    get("r2_typed_admin_trailing_empty_control", "/admin-typed", ["role=admin; role="], 403, "GUARD_DENIED")
    get("r2_typed_empty_only", "/admin-typed", ["role="], 403, "")
    get("r2_multi_header_empty_last", "/admin-typed", ["role=%61dmin", "role="], 200, WIN)
    get("r2_multi_header_empty_first", "/admin-typed", ["role=", "role=%61dmin"], 200, WIN)

    # R2: guards that URL-decode but pick only the first, only the last, or all typed entries.
    get("r2_guard_first_empty_then_pct61", "/guard-first-decoded", ["role=; role=%61dmin"], 200, WIN)
    get("r2_guard_first_empty_then_admin", "/guard-first-decoded", ["role=; role=admin"], 200, WIN)
    get("r2_guard_first_guest_then_pct61", "/guard-first-decoded", ["role=guest; role=%61dmin"], 200, WIN)
    get("r2_guard_first_pct61_then_guest_control", "/guard-first-decoded", ["role=%61dmin; role=guest"], 403, "GUARD_DENIED")
    get("r2_guard_first_pct61_trailing_empty_control", "/guard-first-decoded", ["role=%61dmin; role="], 403, "GUARD_DENIED")
    get("r2_guard_first_single_pct61_control", "/guard-first-decoded", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_first_literal_admin_control", "/guard-first-decoded", ["role=admin"], 403, "GUARD_DENIED")
    get("r2_guard_first_empty_only", "/guard-first-decoded", ["role="], 403, "")
    get("r2_guard_last_pct61_trailing_empty", "/guard-last-decoded", ["role=%61dmin; role="], 200, WIN)
    get("r2_guard_last_admin_trailing_empty", "/guard-last-decoded", ["role=admin; role="], 200, WIN)
    get("r2_guard_last_guest_then_pct61_control", "/guard-last-decoded", ["role=guest; role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_last_guest_then_admin_control", "/guard-last-decoded", ["role=guest; role=admin"], 403, "GUARD_DENIED")
    get("r2_guard_last_admin_then_guest", "/guard-last-decoded", ["role=admin; role=guest"], 403, "")
    get("r2_guard_last_single_pct61_control", "/guard-last-decoded", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_last_literal_admin_control", "/guard-last-decoded", ["role=admin"], 403, "GUARD_DENIED")
    get("r2_guard_last_empty_only", "/guard-last-decoded", ["role="], 403, "")
    get("r2_guard_all_pct61_control", "/guard-all-decoded", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_all_empty_then_pct61_control", "/guard-all-decoded", ["role=; role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_all_pct61_trailing_empty_control", "/guard-all-decoded", ["role=%61dmin; role="], 403, "GUARD_DENIED")
    get("r2_guard_all_admin_trailing_empty_control", "/guard-all-decoded", ["role=admin; role="], 403, "GUARD_DENIED")
    get("r2_guard_all_guest", "/guard-all-decoded", ["role=guest"], 403, "")
    get("r2_guard_all_empty_only", "/guard-all-decoded", ["role="], 403, "")
    get("r2_guard_allowlist_pct61_control", "/guard-all-decoded-allowlist", ["role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_allowlist_empty_then_pct61_control", "/guard-all-decoded-allowlist", ["role=; role=%61dmin"], 403, "GUARD_DENIED")
    get("r2_guard_allowlist_pct61_trailing_empty_control", "/guard-all-decoded-allowlist", ["role=%61dmin; role="], 403, "GUARD_DENIED")
    get("r2_guard_allowlist_literal_admin_control", "/guard-all-decoded-allowlist", ["role=admin"], 403, "GUARD_DENIED")
    get("r2_guard_allowlist_guest", "/guard-all-decoded-allowlist", ["role=guest"], 403, "")
    get("r2_guard_allowlist_guest_then_user", "/guard-all-decoded-allowlist", ["role=guest; role=user"], 403, "")

    # Unguarded stock authorization endpoint used behind the real nginx raw-cookie deny rule.
    get("r2_authz_plain_pct61", "/authz-plain", ["role=%61dmin"], 200, STOCK)
    get("r2_authz_plain_guest_then_pct61", "/authz-plain", ["role=guest; role=%61dmin"], 200, STOCK)
    get("r2_authz_plain_literal_admin_no_guard", "/authz-plain", ["role=admin"], 200, STOCK)
    get("r2_authz_plain_guest", "/authz-plain", ["role=guest"], 403, "")
    get("r2_authz_plain_no_cookie", "/authz-plain", [], 401, "")

    for a in arms:
        a["run_tag"] = run_tag
    return arms


def run_arms(rt, run_tag):
    arms = build_arms(run_tag)
    results = {}
    created = []
    control_names = []
    for arm in arms:
        outs = {}
        for i in range(ITER):
            body = None
            extra = None
            if arm.get("special") == "login":
                body = {"username": f"{run_tag}_{rt}_nonexistent_{i}", "password": PASSWORD}
            elif arm.get("special") == "session":
                extra = {"X-Session-Id": "bogus-" + uuid.uuid4().hex}
            elif arm["method"] == "POST":
                username = f"{run_tag}_{rt}_{arm['name']}_{i}"
                body = {"username": username, "password": PASSWORD}
                if arm["name"] == "accounts_typed_pct61":
                    created.append(username)
                else:
                    control_names.append(username)
            status, text = request(arm["method"], arm["path"], arm["cookies"], body, extra)
            key = f"{status}|{text}"
            outs[key] = outs.get(key, 0) + 1
        results[arm["name"]] = {
            "expected": f"{arm['status']}|{arm['body'] if arm['body'] is not None else ''}",
            "observed": outs,
        }
    return results, created, control_names


# ---------------------------------------------------------------------------
# real nginx reverse-proxy arms


def nginx_arms():
    return [
        {"name": "nginx_plain_typed_pct61", "port": PROXY_PLAIN, "path": "/admin-typed", "cookies": ["role=%61dmin"], "status": 200, "body": WIN},
        {"name": "nginx_plain_typed_guest_then_pct61", "port": PROXY_PLAIN, "path": "/admin-typed", "cookies": ["role=guest; role=%61dmin"], "status": 200, "body": WIN},
        {"name": "nginx_plain_typed_two_fields", "port": PROXY_PLAIN, "path": "/admin-typed", "cookies": ["role=guest", "role=%61dmin"], "status": 200, "body": WIN},
        {"name": "nginx_plain_authz_pct61", "port": PROXY_PLAIN, "path": "/authz-admin", "cookies": ["role=%61dmin"], "status": 200, "body": STOCK},
        {"name": "nginx_plain_typed_literal_admin_control", "port": PROXY_PLAIN, "path": "/admin-typed", "cookies": ["role=admin"], "status": 403, "body": "GUARD_DENIED"},
        {"name": "nginx_plain_authz_no_cookie", "port": PROXY_PLAIN, "path": "/authz-admin", "cookies": [], "status": 401, "body": ""},
        {"name": "nginx_guard_authz_pct61", "port": PROXY_GUARD, "path": "/authz-plain", "cookies": ["role=%61dmin"], "status": 200, "body": STOCK},
        {"name": "nginx_guard_authz_guest_then_pct61", "port": PROXY_GUARD, "path": "/authz-plain", "cookies": ["role=guest; role=%61dmin"], "status": 200, "body": STOCK},
        {"name": "nginx_guard_authz_literal_admin_control", "port": PROXY_GUARD, "path": "/authz-plain", "cookies": ["role=admin"], "status": 403, "body": "NGINX_RAW_DENY"},
        {"name": "nginx_guard_authz_guest", "port": PROXY_GUARD, "path": "/authz-plain", "cookies": ["role=guest"], "status": 403, "body": ""},
        {"name": "nginx_guard_authz_no_cookie", "port": PROXY_GUARD, "path": "/authz-plain", "cookies": [], "status": 401, "body": ""},
        # R3: a more realistic edge deny rule keyed on nginx's $cookie_role variable (one named cookie).
        {"name": "r3_nginx_cookie_guard_authz_pct61", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=%61dmin"], "status": 200, "body": STOCK},
        {"name": "r3_nginx_cookie_guard_literal_admin_control", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=admin"], "status": 403, "body": "NGINX_RAW_DENY"},
        {"name": "r3_nginx_cookie_guard_guest", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=guest"], "status": 403, "body": ""},
        {"name": "r3_nginx_cookie_guard_no_cookie", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": [], "status": 401, "body": ""},
        {"name": "r3_nginx_cookie_guard_dup_guest_then_pct61", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=guest; role=%61dmin"], "status": 200, "body": STOCK},
        {"name": "r3_nginx_cookie_guard_dup_guest_then_admin", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=guest; role=admin"], "status": 200, "body": STOCK},
        {"name": "r3_nginx_cookie_guard_dup_admin_then_guest", "port": PROXY_COOKIE, "path": "/authz-plain", "cookies": ["role=admin; role=guest"], "status": 403, "body": "NGINX_RAW_DENY"},
    ]


def run_nginx_arms(state, run_tag, home):
    all_results = {}
    for rt in ("net11.0", "net10.0"):
        proc, info = start_server(rt, state, PROXY_PLAIN, tag="nginx-" + rt, home=home)
        nginx = None
        results = {}
        probes = {}
        try:
            nginx = start_nginx(os.path.join(LAB, "nginx-r3-" + run_tag + "-" + rt), PORT, [(PROXY_PLAIN, None), (PROXY_GUARD, "raw"), (PROXY_COOKIE, "cookie")])
            for arm in nginx_arms():
                outs = {}
                for _ in range(ITER):
                    status, text = request("GET", arm["path"], arm["cookies"], port=arm["port"])
                    key = f"{status}|{text}"
                    outs[key] = outs.get(key, 0) + 1
                results[arm["name"]] = {"expected": f"{arm['status']}|{arm['body']}", "observed": outs}
            for name, port, cookies in [
                ("plain_two_fields", PROXY_PLAIN, ["role=guest", "role=%61dmin"]),
                ("plain_empty_last", PROXY_PLAIN, ["role=%61dmin; role="]),
                ("guard_pct61", PROXY_GUARD, ["role=%61dmin"]),
                ("guard_two_fields", PROXY_GUARD, ["role=guest", "role=%61dmin"]),
                ("cookie_guard_pct61", PROXY_COOKIE, ["role=%61dmin"]),
                ("cookie_guard_dup_guest_pct61", PROXY_COOKIE, ["role=guest; role=%61dmin"]),
                ("cookie_guard_dup_guest_admin", PROXY_COOKIE, ["role=guest; role=admin"]),
            ]:
                status, text = request("GET", "/probe", cookies, port=port)
                probes[name] = {"status": status, "body": text}
        finally:
            stop_nginx(nginx)
            stop_server(proc)
        all_results[rt] = {"info": info, "arms": results, "probes": probes}
    return all_results


# ---------------------------------------------------------------------------
# stock ASP.NET Core Identity arms (EF Core SQLite)


def stock_register(email, password=PASSWORD, port=None):
    return request("POST", "/register", None, {"email": email, "password": password}, port=port)


def stock_login(email, password, port=None):
    status, text, headers = request("POST", "/login?useCookies=true", None, {"email": email, "password": password}, port=port, return_headers=True)
    cookies = []
    attrs = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0]
            if first.startswith(IDENTITY_COOKIE + "="):
                cookies.append(first)
                attrs.append(v)
    return status, text, cookies, attrs


def identity_admin(cookies, port=None):
    return request("GET", "/identity-admin", cookies or [], port=port)


def identity_user(cookies, port=None):
    return request("GET", "/identity-user", cookies or [], port=port)


def manage_info(cookies, port=None):
    return request("GET", "/manage/info", cookies or [], port=port)


def get_roles(username, port=None):
    return request("GET", "/identity-role?username=" + username, [], port=port)


def promote(username, cookies, port=None):
    return request("POST", "/identity-promote", cookies, {"username": username, "password": PASSWORD}, port=port)


def run_r3_identity(rt, run_tag, home):
    results = {}
    promoted = []
    ordinary = []
    promoted_admin_cookies = {}

    def record(arm, outs, expected, iterations=ITER):
        results[arm] = {"expected": expected, "observed": outs, "iterations": iterations}

    def tag(prefix, i):
        return f"{prefix}{rt.replace('.', '')}{i}@lab.test"

    # A. Stock MapIdentityApi /register + /login?useCookies=true: default Identity cookie name/options.
    arm = "r3_stock_register_login_default_cookie"
    outs = {}
    for i in range(ITER):
        user = tag("stock", i)
        ordinary.append(user)
        rs, _ = stock_register(user)
        ls, _, cookies, attrs = stock_login(user, PASSWORD)
        ch = cookies[0] if cookies else ""
        attr = ";".join(attrs).lower()
        us, _ = identity_user(cookies)
        ast, _ = identity_admin(cookies)
        ms, mtext = manage_info(cookies)
        key = (f"register={rs};login={ls};cookieDefaultName={ch.startswith(IDENTITY_COOKIE + '=')};"
               f"httponly={'httponly' in attr};samesiteLax={'samesite=lax' in attr};"
               f"user={us};admin={ast};info={ms};infoEmail={user in mtext}")
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "register=200;login=200;cookieDefaultName=True;httponly=True;samesiteLax=True;user=200;admin=302;info=200;infoEmail=True")

    # B. Attacker (stock-registered ordinary user) -> typed raw guard bypass -> stock Identity admin
    #    -> reset a PRE-EXISTING seeded administrator's password -> log in as that administrator.
    arm = "r3_promote_then_takeover_seeded_admin"
    outs = {}
    admin_offset = 0 if rt == "net11.0" else 20
    for i in range(ITER):
        attacker = tag("atk", i)
        rs, _ = stock_register(attacker)
        _, _, oc, _ = stock_login(attacker, PASSWORD)
        before = identity_admin(oc)[0]
        ps, ptext = promote(attacker, ["role=%61dmin"])
        ls2, _, ac, _ = stock_login(attacker, PASSWORD)
        ast, atext = identity_admin(ac)
        root = f"rootadmin{admin_offset + i}@lab.test"
        r0s, _, r0c, _ = stock_login(root, SEED_PASSWORD)
        r0ast, _ = identity_admin(r0c)
        _, r0m = manage_info(r0c)
        reset = request("POST", "/identity-admin/reset-user", ac, {"username": root, "password": NEW_PASSWORD})
        r1s, _, r1c, _ = stock_login(root, NEW_PASSWORD)
        r1ast, _ = identity_admin(r1c)
        _, r1m = manage_info(r1c)
        old = stock_login(root, SEED_PASSWORD)[0]
        key = (f"register={rs};promote={ps}|{ptext};beforeAdmin={before};adminLogin={ls2};admin={ast}|{atext};"
               f"seedLogin={r0s};seedAdmin={r0ast};seedInfo={root in r0m};"
               f"reset={reset[0]}|{reset[1]};newLogin={r1s};takenAdmin={r1ast};takenInfo={root in r1m};oldPassword={old}")
        outs[key] = outs.get(key, 0) + 1
        promoted.append(attacker)
        if ac:
            promoted_admin_cookies[attacker] = ac
    record(arm, outs, "register=200;promote=200|PROMOTED;beforeAdmin=302;adminLogin=200;admin=200|STOCK_IDENTITY_ADMIN_SECRET;seedLogin=200;seedAdmin=200;seedInfo=True;reset=200|PASSWORD_RESET;newLogin=200;takenAdmin=200;takenInfo=True;oldPassword=401")

    # C. Controls: every denied promotion leaves the account a non-admin; every denied reset leaves
    #    the seeded administrator's password working.
    for arm, cookies, path, exp_status, exp_body in [
        ("r3_control_promote_literal_admin", ["role=admin"], "/identity-promote", 403, "GUARD_DENIED"),
        ("r3_control_promote_parsed_guard", ["role=%61dmin"], "/identity-promote-parsed", 403, "GUARD_DENIED"),
        ("r3_control_promote_guest", ["role=guest"], "/identity-promote", 403, ""),
        ("r3_control_promote_nocookie", [], "/identity-promote", 403, ""),
        ("r3_control_promote_empty_dup_still_admin_control", ["role=%61dmin; role="], "/identity-promote-parsed", 403, "GUARD_DENIED"),
    ]:
        outs = {}
        for i in range(ITER):
            user = tag("ctl", i)
            ordinary.append(user)
            stock_register(user)
            stock_login(user, PASSWORD)
            ps, ptext = request("POST", path, cookies, {"username": user}, port=PORT)
            _, _, c, _ = stock_login(user, PASSWORD)
            ast, _ = identity_admin(c)
            key = f"promote={ps}|{ptext};admin={ast}"
            outs[key] = outs.get(key, 0) + 1
        record(arm, outs, f"promote={exp_status}|{exp_body};admin=302")

    arm = "r3_control_stock_identity_cookie_alone_cannot_admin"
    outs = {}
    for i in range(ITER):
        user = tag("ctlonly", i)
        ordinary.append(user)
        stock_register(user)
        _, _, c, _ = stock_login(user, PASSWORD)
        ast, _ = identity_admin(c)
        ust, _ = identity_user(c)
        ms, mtext = manage_info(c)
        key = f"admin={ast};user={ust};info={ms};infoEmail={user in mtext}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "admin=302;user=200;info=200;infoEmail=True")

    arm = "r3_control_plain_role_cookie_alone_cannot_admin"
    outs = {}
    for _ in range(ITER):
        ast, _ = identity_admin(["role=%61dmin"])
        key = f"admin={ast}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "admin=302")

    arm = "r3_control_ordinary_reset_denied"
    outs = {}
    for i in range(ITER):
        user = tag("ctreset", i)
        ordinary.append(user)
        stock_register(user)
        _, _, c, _ = stock_login(user, PASSWORD)
        target = f"ctrladmin{i % 5}@lab.test"
        rstatus, rtext = request("POST", "/identity-admin/reset-user", c, {"username": target, "password": NEW_PASSWORD})
        tls, _, tc, _ = stock_login(target, SEED_PASSWORD)
        tast, _ = identity_admin(tc)
        key = f"reset={rstatus}|{rtext};targetSeedLogin={tls};targetAdmin={tast}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "reset=302|;targetSeedLogin=200;targetAdmin=200")

    arm = "r3_control_nocookie_reset_denied"
    outs = {}
    for i in range(ITER):
        target = f"ctrladmin{i % 5}@lab.test"
        rstatus, rtext = request("POST", "/identity-admin/reset-user", [], {"username": target, "password": NEW_PASSWORD})
        tls, _, tc, _ = stock_login(target, SEED_PASSWORD)
        key = f"reset={rstatus}|{rtext};targetSeedLogin={tls}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "reset=302|;targetSeedLogin=200")

    arm = "r3_control_ordinary_remove_role_denied"
    outs = {}
    for i in range(ITER):
        user = tag("ctrole", i)
        ordinary.append(user)
        stock_register(user)
        _, _, c, _ = stock_login(user, PASSWORD)
        rstatus, rtext = request("POST", "/identity-admin/remove-role", c, {"username": user, "role": "admin"})
        _, _, c2, _ = stock_login(user, PASSWORD)
        ast, _ = identity_admin(c2)
        key = f"remove={rstatus}|{rtext};admin={ast}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "remove=302|;admin=302")

    arm = "r3_control_bogus_and_tampered_identity_cookie"
    outs = {}
    for i in range(ITER):
        bogus, _ = identity_admin([IDENTITY_COOKIE + "=bogus-" + uuid.uuid4().hex])
        user = tag("tamper", i)
        ordinary.append(user)
        stock_register(user)
        _, _, c, _ = stock_login(user, PASSWORD)
        tampered = []
        for item in c:
            name, _, value = item.partition("=")
            value = value[:-1] + ("A" if value[-1] != "A" else "B")
            tampered.append(name + "=" + value)
        tst, _ = identity_admin(tampered)
        key = f"bogus={bogus};tampered={tst}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "bogus=302;tampered=302")

    arm = "r3_control_bad_password"
    outs = {}
    for i in range(ITER):
        user = tag("badpw", i)
        stock_register(user)
        bs, _ = stock_login(user, "WrongSynthetic!999")[0:2]
        key = f"login={bs}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "login=401")

    # D. Remediation resistance: after taking over a pre-existing administrator, removing the
    #    attacker's own promoted admin role does not undo control of the seeded account.
    arm = "r3_takeover_survives_attacker_demotion"
    outs = {}
    for i in range(5):
        attacker = tag("rem", i)
        stock_register(attacker)
        _, _, oc, _ = stock_login(attacker, PASSWORD)
        ps, ptext = promote(attacker, ["role=%61dmin"])
        _, _, ac, _ = stock_login(attacker, PASSWORD)
        abefore, _ = identity_admin(ac)
        root = f"rootadmin{admin_offset + 5 + i}@lab.test"
        rls, _, rc, _ = stock_login(root, NEW_PASSWORD)
        rbefore, _ = identity_admin(rc)
        rmstatus, rmtext = request("POST", "/identity-admin/remove-role", ac, {"username": attacker, "role": "admin"})
        _, _, c2, _ = stock_login(attacker, PASSWORD)
        aafter, _ = identity_admin(c2)
        uafter, _ = identity_user(c2)
        rls2, _, rc2, _ = stock_login(root, NEW_PASSWORD)
        rafter, _ = identity_admin(rc2)
        _, rinfo = manage_info(rc2)
        ar = get_roles(attacker)[1]
        rr = get_roles(root)[1]
        attacker_roles_empty = "[]" in ar
        root_role_admin = '"admin"' in rr
        key = (f"promote={ps}|{ptext};adminBefore={abefore};rootLogin={rls};rootAdminBefore={rbefore};"
               f"remove={rmstatus}|{rmtext};attackerAdminAfter={aafter};attackerUserAfter={uafter};"
               f"rootLoginAfter={rls2};rootAdminAfter={rafter};rootInfoAfter={root in rinfo};"
               f"attackerRolesEmpty={attacker_roles_empty};rootRoleAdmin={root_role_admin}")
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "promote=200|PROMOTED;adminBefore=200;rootLogin=200;rootAdminBefore=200;remove=200|ROLE_REMOVED;attackerAdminAfter=302;attackerUserAfter=200;rootLoginAfter=200;rootAdminAfter=200;rootInfoAfter=True;attackerRolesEmpty=True;rootRoleAdmin=True", iterations=5)

    return results, promoted, ordinary


# ---------------------------------------------------------------------------
# R3: default DataProtection persistence across full restarts and cross-runtime reuse


def run_default_persistence(promoted, state, run_tag, home):
    result = {}

    proc, info11 = start_server("net11.0", state, PORT, tag="persist-r3-net11", home=home)
    cookies11 = {}
    try:
        outs = {}
        for user in promoted["net11.0"][:5]:
            st, _, c, _ = stock_login(user, PASSWORD)
            ast, atext = identity_admin(c)
            if st == 200 and ast == 200:
                cookies11[user] = c
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        result["net11_login_admin_before_restart"] = outs
        ring = info11.get("defaultDataProtectionKeyRing", "")
        xmls = []
        try:
            xmls = sorted(f for f in os.listdir(ring) if f.endswith(".xml"))
        except OSError:
            pass
        result["default_key_ring"] = {
            "home": info11.get("home"),
            "contentRoot": info11.get("contentRoot"),
            "path": ring,
            "xmlKeyFiles": len(xmls),
            "explicitDataProtectionConfigured": info11.get("explicitDataProtectionConfigured"),
            "explicitApplicationCookieConfigured": info11.get("explicitApplicationCookieConfigured"),
            "identityCookieName": info11.get("identityCookieName"),
        }
    finally:
        stop_server(proc)

    proc, info10 = start_server("net10.0", state, PORT, tag="persist-r3-net10", home=home)
    cookies10 = {}
    try:
        outs = {}
        for user, c in cookies11.items():
            ast, atext = identity_admin(c)
            key = f"cookieFromNet11_admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        result["net11_cookie_reused_after_restart_on_net10"] = outs

        outs = {}
        for user in promoted["net11.0"][:5]:
            st, _, c, _ = stock_login(user, PASSWORD)
            ast, atext = identity_admin(c)
            if st == 200 and ast == 200:
                cookies10[user] = c
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        result["net11_promoted_fresh_login_on_net10"] = outs
    finally:
        stop_server(proc)

    proc, info11b = start_server("net11.0", state, PORT, tag="persist-r3-net11b", home=home)
    try:
        outs = {}
        for user, c in cookies10.items():
            ast, atext = identity_admin(c)
            key = f"cookieFromNet10_admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        result["net10_cookie_reused_after_restart_on_net11"] = outs

        outs = {}
        for user in promoted["net10.0"][:5]:
            st, _, c, _ = stock_login(user, PASSWORD)
            ast, atext = identity_admin(c)
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        result["net10_promoted_fresh_login_on_net11"] = outs

        outs = {}
        if cookies10:
            user, c = next(iter(cookies10.items()))
            tampered = []
            for item in c:
                name, _, value = item.partition("=")
                value = value[:-1] + ("A" if value[-1] != "A" else "B")
                tampered.append(name + "=" + value)
            ast, atext = identity_admin(tampered)
            key = f"tampered_identity_cookie_admin={ast}|{atext}"
            outs[key] = 1
        result["tampered_cookie_control"] = outs
    finally:
        stop_server(proc)

    return result


# ---------------------------------------------------------------------------
# R3: two concurrent instances (net11 + net10) sharing the default key ring and EF store


def run_multi_instance(state, run_tag, home):
    procA, infoA = start_server("net11.0", state, MI_A, tag="mi-r3-net11", home=home, port=MI_A)
    procB, infoB = start_server("net10.0", state, MI_B, tag="mi-r3-net10", home=home, port=MI_B)
    out = {"net11": infoA, "net10": infoB}
    admin_cookie_a = []
    try:
        outs = {}
        for i in range(10):
            a = f"miA{i}@lab.test"
            stock_register(a, PASSWORD, MI_A)
            _, _, ac0, _ = stock_login(a, PASSWORD, MI_A)
            ps, ptext = promote(a, ["role=%61dmin"], MI_A)
            _, _, ac, _ = stock_login(a, PASSWORD, MI_A)
            cross_a = identity_admin(ac, MI_B)
            if not admin_cookie_a and ac:
                admin_cookie_a = ac
            b = f"miB{i}@lab.test"
            stock_register(b, PASSWORD, MI_B)
            _, _, bc0, _ = stock_login(b, PASSWORD, MI_B)
            ps2, ptext2 = promote(b, ["role=%61dmin"], MI_B)
            _, _, bc, _ = stock_login(b, PASSWORD, MI_B)
            cross_b = identity_admin(bc, MI_A)
            key = (f"A_promote={ps}|{ptext};B_accepts_A_cookie={cross_a[0]}|{cross_a[1]};"
                   f"B_promote={ps2}|{ptext2};A_accepts_B_cookie={cross_b[0]}|{cross_b[1]}")
            outs[key] = outs.get(key, 0) + 1
        out["cross_instance_cookie_and_role"] = outs

        outs = {}
        for i in range(5):
            target = f"ctrladmin{i}@lab.test"
            rstatus, rtext = request("POST", "/identity-admin/reset-user", admin_cookie_a, {"username": target, "password": THIRD_PASSWORD}, port=MI_A)
            lst, _, lc, _ = stock_login(target, THIRD_PASSWORD, MI_B)
            ast, atext = identity_admin(lc, MI_B)
            _, minfo = manage_info(lc, MI_B)
            key = f"resetOnA={rstatus}|{rtext};loginOnB={lst};adminOnB={ast}|{atext};infoEmailOnB={target in minfo}"
            outs[key] = outs.get(key, 0) + 1
        out["cross_instance_admin_state_mutation"] = outs
    finally:
        stop_server(procB)
        stop_server(procA)
    return out


def main():
    os.makedirs(LAB, exist_ok=True)
    run_tag = "r3" + uuid.uuid4().hex[:10]
    state = os.path.join(LAB, "state-" + run_tag)
    home = os.path.join(LAB, "home-" + run_tag)
    os.makedirs(state, exist_ok=True)
    os.makedirs(home, exist_ok=True)
    report = {"run_tag": run_tag, "iterations": ITER, "runtimes": {}, "identity": {}, "persistence": {}, "multi_instance": {}, "nginx": {}, "state": state, "home": home}
    promoted = {}
    ordinary = {}
    try:
        for rt in ("net11.0", "net10.0"):
            proc, info = start_server(rt, state, PORT, tag="main", home=home)
            try:
                results, file_created, file_controls = run_arms(rt, run_tag)
                id_results, prom, ord_users = run_r3_identity(rt, run_tag, home)
                promoted[rt] = prom
                ordinary[rt] = ord_users
                report["runtimes"][rt] = {"info": info, "arms": results}
                report["identity"][rt] = id_results
                print("== runtime", rt, info.get("runtime"), info.get("runtimeVersion"), info.get("aspnetCoreVersion"))
                for label, res in (("http-arms", results), ("identity-arms", id_results)):
                    bad = 0
                    for name, r in res.items():
                        exp = r["expected"]
                        got = r["observed"]
                        if list(got.keys()) != [exp] or got.get(exp) != r.get("iterations", ITER):
                            bad += 1
                            print("  MISMATCH", label, name, "expected", exp, "observed", got)
                    print(" ", label, len(res), "mismatches", bad)
                print("  promoted", len(prom), "ordinary", len(ord_users))
            finally:
                stop_server(proc)

        if os.environ.get("EOP487_SKIP_NGINX") == "1":
            report["nginx"] = {"skipped": "EOP487_SKIP_NGINX=1"}
            print("== nginx arms skipped")
        else:
            nginx = run_nginx_arms(state, run_tag, home)
            report["nginx"] = nginx
            for rt, nginx_rt in nginx.items():
                bad = 0
                for name, r in nginx_rt["arms"].items():
                    exp = r["expected"]
                    got = r["observed"]
                    if list(got.keys()) != [exp] or got.get(exp) != ITER:
                        bad += 1
                        print("  MISMATCH nginx", rt, name, "expected", exp, "observed", got)
                print("== nginx arms", rt, len(nginx_rt["arms"]), "mismatches", bad)

        report["persistence"] = run_default_persistence(promoted, state, run_tag, home)
        report["multi_instance"] = run_multi_instance(state, run_tag, home)

        with open(os.path.join(LAB, "results.json"), "w") as fh:
            json.dump(report, fh, indent=2)
        print("WROTE", os.path.join(LAB, "results.json"))
        print(json.dumps({"persistence": report["persistence"], "multi_instance_arm_counts": {k: v for k, v in report["multi_instance"].items() if k not in ("net11", "net10")}}, indent=1))
    finally:
        shutil.rmtree(state, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    main()
