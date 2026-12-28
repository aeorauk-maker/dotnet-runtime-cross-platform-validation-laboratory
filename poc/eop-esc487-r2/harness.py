#!/usr/bin/env python3
"""EOP-487 R2 synthetic lab harness. Loopback HTTP only; synthetic accounts and secrets only."""
import http.client
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

LAB = os.path.dirname(os.path.abspath(__file__))
PORT = 5987
PROXY_PLAIN = 5988
PROXY_GUARD = 5989
ITER = 20
WIN = "ADMIN_SECRET_COOKIE_PARSER_WIN"
STOCK = "STOCK_AUTHZ_ADMIN_SECRET"
IDSTOCK = "STOCK_IDENTITY_ADMIN_SECRET"
PASSWORD = "SyntheticOnlyPass!123"
NEW_PASSWORD = "SyntheticOnlyPass!456"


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
    return os.path.join(LAB, "bin", "Release", rt, "eop487-r2-lab.dll")


def start_server(rt, state, external_port, tag="run"):
    env = os.environ.copy()
    env["EOP487_PORT"] = str(PORT)
    env["EOP487_EXTERNAL_PORT"] = str(external_port)
    env["EOP487_STATE"] = state
    env["EOP487_APP_HOST"] = "app.lab.test"
    env["EOP487_ATTACKER_HOST"] = "attacker.lab.test"
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    log = open(os.path.join(LAB, "server-" + tag + "-" + rt + ".log"), "ab")
    proc = subprocess.Popen(["dotnet", runtime_paths(rt)], cwd=LAB, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 60
    info = None
    while time.time() < deadline:
        try:
            status, text = request("GET", "/info")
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
        if guard:
            lines.append('    if ($http_cookie ~* "admin") { return 403 "NGINX_RAW_DENY"; }')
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
    ]


def run_nginx_arms(state, run_tag):
    all_results = {}
    for rt in ("net11.0", "net10.0"):
        proc, info = start_server(rt, state, PROXY_PLAIN, tag="nginx-" + rt)
        nginx = None
        results = {}
        probes = {}
        try:
            nginx = start_nginx(os.path.join(LAB, "nginx-" + run_tag + "-" + rt), PORT, [(PROXY_PLAIN, False), (PROXY_GUARD, True)])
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


def identity_login(username, password):
    status, text, headers = request("POST", "/identity-login", None, {"username": username, "password": password}, return_headers=True)
    cookies = []
    for k, v in headers:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0]
            if first.startswith("EOP487.Identity"):
                cookies.append(first)
    return status, text, cookies


def identity_register(username, password=PASSWORD):
    return request("POST", "/identity-register", None, {"username": username, "password": password})


def identity_admin(cookies):
    return request("GET", "/identity-admin", cookies or [])


def identity_user(cookies):
    return request("GET", "/identity-user", cookies or [])


def run_identity_arms(rt, run_tag):
    results = {}
    promoted = []
    ordinary = []

    def new_user(arm, i):
        return f"u{run_tag}{rt.replace('.', '')}{arm}{i}".replace("_", "")[:100]

    def record(arm, outs, expected):
        results[arm] = {"expected": expected, "observed": outs}

    # Successful promotion arms: typed raw guard + Request.Cookies action then stock UserManager.AddToRoleAsync.
    for arm, cookies, suffix in [
        ("identity_promote_typed_pct61", ["role=%61dmin"], "PROMOTED"),
        ("identity_promote_typed_dup", ["role=guest; role=%61dmin"], "PROMOTED"),
        ("identity_promote_typed_empty_dup", ["role=%61dmin; role="], "PROMOTED"),
    ]:
        outs = {}
        for i in range(ITER):
            user = new_user(arm, i)
            identity_register(user)
            status, text = request("POST", "/identity-promote", cookies, {"username": user, "password": PASSWORD})
            key = f"{status}|{text}"
            outs[key] = outs.get(key, 0) + 1
            if status == 200 and text == "PROMOTED":
                promoted.append(user)
        record(arm, outs, "200|PROMOTED")

    # Promotion controls: the action must deny with a GUARD_DENIED/empty 403, and the account must stay role=user.
    for arm, path, cookies, exp_status, exp_body in [
        ("identity_promote_literal_admin_control", "/identity-promote", ["role=admin"], 403, "GUARD_DENIED"),
        ("identity_promote_parsed_pct61_control", "/identity-promote-parsed", ["role=%61dmin"], 403, "GUARD_DENIED"),
        ("identity_promote_guest_control", "/identity-promote", ["role=guest"], 403, ""),
        ("identity_promote_no_cookie_control", "/identity-promote", [], 403, ""),
    ]:
        outs = {}
        for i in range(ITER):
            user = new_user(arm, i)
            ordinary.append(user)
            identity_register(user)
            status, text = request("POST", path, cookies, {"username": user, "password": PASSWORD})
            key = f"promote={status}|{text}"
            if status == 200:
                key += "|UNEXPECTED_PROMOTE"
            lstatus, _, lcookies = identity_login(user, PASSWORD)
            astatus, atext = identity_admin(lcookies)
            key += f";login={lstatus};admin={astatus}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        record(arm, outs, f"promote={exp_status}|{exp_body};login=200;admin=403|")

    # Stock Identity: an authenticated ordinary user is not an admin; admin endpoints require a valid cookie.
    arm = "identity_user_unauth_admin_control"
    outs = {}
    for i in range(ITER):
        user = new_user(arm, i)
        ordinary.append(user)
        identity_register(user)
        lstatus, _, lcookies = identity_login(user, PASSWORD)
        astatus, atext = identity_admin(lcookies)
        ustatus, utext = identity_user(lcookies)
        key = f"login={lstatus};admin={astatus}|{atext};user={ustatus}|{utext == 'IDENTITY_USER_OK:' + user}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "login=200;admin=403|;user=200|True")

    arm = "identity_admin_no_cookie_control"
    outs = {}
    for _ in range(ITER):
        status, text = identity_admin([])
        key = f"{status}|{text}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "401|")

    arm = "identity_admin_bogus_cookie_control"
    outs = {}
    for _ in range(ITER):
        status, text = request("GET", "/identity-admin", ["EOP487.Identity=bogus-" + uuid.uuid4().hex])
        key = f"{status}|{text}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "401|")

    arm = "identity_login_bad_password_control"
    outs = {}
    for i in range(ITER):
        user = new_user(arm, i)
        identity_register(user)
        status, text = request("POST", "/identity-login", None, {"username": user, "password": "WrongSynthetic!999"})
        key = f"{status}|{text}"
        outs[key] = outs.get(key, 0) + 1
    record(arm, outs, "401|")

    return results, promoted, ordinary


def run_persistence(created, ordinary, state, run_tag):
    # created: {"net11.0": [...], "net10.0": [...]}; ordinary users registered without admin.
    persistence = {}
    cookies_11 = {}
    cookies_10 = {}

    # Login on net11 after the identity arms, then restart into net10 with the same state dir.
    proc, info = start_server("net11.0", state, PORT, tag="persist-net11")
    try:
        outs = {}
        for user in created["net11.0"][:5]:
            st, _, cookies = identity_login(user, PASSWORD)
            ast, atext = identity_admin(cookies)
            if st == 200 and ast == 200:
                cookies_11[user] = cookies
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["net11_login_admin_before_restart"] = outs
    finally:
        stop_server(proc)

    proc, info = start_server("net10.0", state, PORT, tag="persist-net10")
    try:
        # Cookies issued by net11 must remain valid after the full restart and on the other runtime.
        outs = {}
        for user, cookies in cookies_11.items():
            ast, atext = identity_admin(cookies)
            key = f"cookie_from_net11_admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["net11_cookie_reuse_after_restart_on_net10"] = outs

        outs = {}
        for user in created["net11.0"][:5]:
            st, _, cookies = identity_login(user, PASSWORD)
            ast, atext = identity_admin(cookies)
            if st == 200 and ast == 200:
                cookies_10[user] = cookies
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["net11_promoted_fresh_login_on_net10"] = outs

        outs = {}
        for user in ordinary[:5]:
            st, _, cookies = identity_login(user, PASSWORD)
            ast, atext = identity_admin(cookies)
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["ordinary_control_login_admin_on_net10"] = outs
    finally:
        stop_server(proc)

    proc, info = start_server("net11.0", state, PORT, tag="persist-net11b")
    try:
        outs = {}
        for user, cookies in cookies_10.items():
            ast, atext = identity_admin(cookies)
            key = f"cookie_from_net10_admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["net10_cookie_reuse_after_restart_on_net11"] = outs

        outs = {}
        for user in created["net10.0"][:5]:
            st, _, cookies = identity_login(user, PASSWORD)
            ast, atext = identity_admin(cookies)
            key = f"login={st};admin={ast}|{atext}"
            outs[key] = outs.get(key, 0) + 1
        persistence["net10_promoted_fresh_login_on_net11"] = outs

        # Tamper control: one changed character in the protected Identity cookie must fail.
        outs = {}
        if cookies_11:
            user, cookies = next(iter(cookies_11.items()))
            tampered = []
            for c in cookies:
                name, _, value = c.partition("=")
                value = value[:-1] + ("A" if value[-1] != "A" else "B")
                tampered.append(name + "=" + value)
            ast, atext = identity_admin(tampered)
            key = f"tampered_identity_cookie_admin={ast}|{atext}"
            outs[key] = 1
        persistence["tampered_cookie_control"] = outs

        # Admin reset of another named user through stock UserManager.
        admin_user = created["net11.0"][0] if created["net11.0"] else None
        astatus, _, admin_cookies = identity_login(admin_user, PASSWORD)
        reset_out = {}
        for i in range(5):
            bob = f"b{run_tag}reset{i}"[:100]
            identity_register(bob)
            bst, _, bcookies = identity_login(bob, PASSWORD)
            before = identity_admin(bcookies)
            rstatus, rtext = request("POST", "/identity-admin/reset-user", admin_cookies, {"username": bob, "password": NEW_PASSWORD})
            nst, _, ncookies = identity_login(bob, NEW_PASSWORD)
            nust, nutext = identity_user(ncookies)
            ost, otext = request("POST", "/identity-login", None, {"username": bob, "password": PASSWORD})
            key = f"bob_before={bst};admin_before={before[0]};reset={rstatus}|{rtext};newlogin={nst};user={nust}|{nutext == 'IDENTITY_USER_OK:' + bob};oldlogin={ost}"
            reset_out[key] = reset_out.get(key, 0) + 1
        persistence["admin_reset_named_user_via_stock_usermanager"] = reset_out

        ctrl_out = {}
        ordinary_user = ordinary[0] if ordinary else None
        if ordinary_user:
            ost, _, ocookies = identity_login(ordinary_user, PASSWORD)
            for i in range(5):
                bob = f"b{run_tag}ctrl{i}"[:100]
                identity_register(bob)
                rstatus, rtext = request("POST", "/identity-admin/reset-user", ocookies, {"username": bob, "password": NEW_PASSWORD})
                lst, ltext = request("POST", "/identity-login", None, {"username": bob, "password": PASSWORD})
                key = f"ordinary_reset={rstatus}|{rtext};bob_original_login={lst}"
                ctrl_out[key] = ctrl_out.get(key, 0) + 1
            for _ in range(5):
                status, text = request("POST", "/identity-admin/reset-user", None, {"username": ordinary_user, "password": NEW_PASSWORD})
                key = f"no_cookie_reset={status}|{text}"
                ctrl_out[key] = ctrl_out.get(key, 0) + 1
        persistence["reset_controls"] = ctrl_out
    finally:
        stop_server(proc)
    return persistence


def main():
    os.makedirs(LAB, exist_ok=True)
    run_tag = "r2" + uuid.uuid4().hex[:10]
    state = os.path.join(LAB, "state-" + run_tag)
    os.makedirs(state, exist_ok=True)
    report = {"run_tag": run_tag, "iterations": ITER, "runtimes": {}, "identity": {}, "persistence": {}, "nginx": {}, "state": state}
    created = {}
    ordinary = {}
    try:
        for rt in ("net11.0", "net10.0"):
            proc, info = start_server(rt, state, PORT, tag="main")
            try:
                results, file_created, file_controls = run_arms(rt, run_tag)
                id_results, promoted, ord_users = run_identity_arms(rt, run_tag)
                created[rt] = promoted
                ordinary[rt] = ord_users
                report["runtimes"][rt] = {"info": info, "arms": results}
                report["identity"][rt] = id_results
                print("== runtime", rt, info.get("runtime"), info.get("runtimeVersion"), info.get("aspnetCoreVersion"))
                for label, res in (("http-arms", results), ("identity-arms", id_results)):
                    bad = 0
                    for name, r in res.items():
                        exp = r["expected"]
                        got = r["observed"]
                        if list(got.keys()) != [exp] or got.get(exp) != ITER:
                            bad += 1
                            print("  MISMATCH", label, name, "expected", exp, "observed", got)
                    print(" ", label, len(res), "mismatches", bad)
                print("  promoted", len(promoted), "ordinary", len(ord_users))
            finally:
                stop_server(proc)

        if os.environ.get("EOP487_SKIP_NGINX") == "1":
            report["nginx"] = {"skipped": "EOP487_SKIP_NGINX=1"}
            print("== nginx arms skipped")
        else:
            report["nginx"] = run_nginx_arms(state, run_tag)
            for rt, nginx_rt in report["nginx"].items():
                bad = 0
                for name, r in nginx_rt["arms"].items():
                    exp = r["expected"]
                    got = r["observed"]
                    if list(got.keys()) != [exp] or got.get(exp) != ITER:
                        bad += 1
                        print("  MISMATCH nginx", rt, name, "expected", exp, "observed", got)
                print("== nginx arms", rt, len(nginx_rt["arms"]), "mismatches", bad)

        report["persistence"] = run_persistence(created, ordinary["net11.0"], state, run_tag)

        with open(os.path.join(LAB, "results.json"), "w") as fh:
            json.dump(report, fh, indent=2)
        print("WROTE", os.path.join(LAB, "results.json"))
        print(json.dumps(report["persistence"], indent=1))
    finally:
        # Leave evidence files only; remove synthetic DB/keys/accounts.
        shutil.rmtree(state, ignore_errors=True)


if __name__ == "__main__":
    main()
