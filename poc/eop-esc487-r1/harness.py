#!/usr/bin/env python3
"""EOP-487 R1 synthetic lab harness. Loopback HTTP only; synthetic accounts and secrets only."""
import http.client
import json
import os
import subprocess
import sys
import time
import uuid

LAB = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(LAB, "state")
PORT = 5977
ITER = 20
WIN = "ADMIN_SECRET_COOKIE_PARSER_WIN"
STOCK = "STOCK_AUTHZ_ADMIN_SECRET"
PASSWORD = "SyntheticOnlyPass!123"


def runtime_paths(rt):
    dll = os.path.join(LAB, "bin", "Release", rt, "eop487-r1-lab.dll")
    return dll


def request(method, path, cookie_headers=None, body=None, extra_headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    headers = {}
    if cookie_headers:
        for c in cookie_headers:
            headers.setdefault("Cookie", [])
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    else:
        data = None
    if extra_headers:
        headers.update(extra_headers)
    conn.putrequest(method, path, skip_accept_encoding=True)
    for k, v in headers.items():
        if isinstance(v, list):
            for item in v:
                conn.putheader(k, item)
        else:
            conn.putheader(k, v)
    for c in (cookie_headers or []):
        conn.putheader("Cookie", c)
    conn.endheaders()
    if data is not None:
        conn.send(data)
    resp = conn.getresponse()
    text = resp.read().decode("utf-8", "replace")
    status = resp.status
    conn.close()
    return status, text


def start_server(rt, state):
    env = os.environ.copy()
    env["EOP487_PORT"] = str(PORT)
    env["EOP487_STATE"] = state
    env["EOP487_APP_HOST"] = "app.lab.test"
    env["EOP487_ATTACKER_HOST"] = "attacker.lab.test"
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    log = open(os.path.join(LAB, "server-" + rt + ".log"), "ab")
    proc = subprocess.Popen(["dotnet", runtime_paths(rt)], cwd=LAB, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 30
    info = None
    while time.time() < deadline:
        try:
            status, text = request("GET", "/info")
            if status == 200:
                info = json.loads(text)
                break
        except Exception:
            time.sleep(0.2)
    if info is None:
        proc.terminate()
        raise RuntimeError("server " + rt + " did not become ready")
    info["_process"] = "dotnet " + runtime_paths(rt)
    return proc, info


def stop_server(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)


def build_arms(run_tag):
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


def login_and_session(username):
    status, text = request("POST", "/login-admin", None, {"username": username, "password": PASSWORD})
    if status != 200:
        return status, text, None
    info = json.loads(text)
    sid = info.get("session")
    sstatus, stext = request("GET", "/session-admin", None, None, {"X-Session-Id": sid})
    return status, text, (sstatus, stext)


def main():
    os.makedirs(STATE, exist_ok=True)
    run_tag = "r1" + uuid.uuid4().hex[:10]
    report = {"run_tag": run_tag, "iterations": ITER, "runtimes": {}, "persistence": {}}
    created = {}
    controls = {}
    for rt in ("net11.0", "net10.0"):
        proc, info = start_server(rt, STATE)
        try:
            results, created[rt], controls[rt] = run_arms(rt, run_tag)
            report["runtimes"][rt] = {"info": info, "arms": results}
            print("== runtime", rt, info.get("runtime"), info.get("runtimeVersion"), info.get("aspnetCoreVersion"))
            bad = 0
            for name, r in results.items():
                exp = r["expected"]
                got = r["observed"]
                if list(got.keys()) != [exp] or got.get(exp) != ITER:
                    bad += 1
                    print("  MISMATCH", name, "expected", exp, "observed", got)
            print("  arms", len(results), "mismatches", bad, "created", len(created[rt]))
        finally:
            stop_server(proc)

    # Persistence: password-hashed admin accounts created through the bypass on one runtime are
    # still valid after a full process restart and a different runtime, via a normal login flow.
    persistence = {"net11_created_login_after_restart_on_net10": {}, "net11_created_login_after_restart_on_net11": {},
                   "control_accounts_login": {}}
    for target_rt in ("net10.0", "net11.0"):
        proc, info = start_server(target_rt, STATE)
        try:
            outs = {}
            for name in created["net11.0"][:5]:
                st, txt, ss = login_and_session(name)
                key = f"login={st}|{txt if st != 200 else 'LOGIN_OK'}; session={ss[0] if ss else None}|{ss[1] if ss else ''}"
                outs[key] = outs.get(key, 0) + 1
            persistence["net11_created_login_after_restart_on_" + target_rt.replace(".", "")] = outs
            ctrl = {}
            for control_rt in ("net11.0", "net10.0"):
                # Names from the literal-admin, parsed-guard and guest arms were never created.
                for arm_name in ("accounts_literal_admin_control", "accounts_parsed_pct61_control", "accounts_guest"):
                    prefix = f"{run_tag}_{control_rt}_{arm_name}_"
                    names = [n for n in controls[control_rt] if n.startswith(prefix)]
                    for name in names[:2]:
                        st, txt = request("POST", "/login-admin", None, {"username": name, "password": PASSWORD})
                        key = f"{control_rt}:{arm_name}:{st}|{txt}"
                        ctrl[key] = ctrl.get(key, 0) + 1
            persistence["control_accounts_login"] = ctrl
        finally:
            stop_server(proc)
    report["persistence"] = persistence

    with open(os.path.join(LAB, "results.json"), "w") as fh:
        json.dump(report, fh, indent=2)
    print("WROTE", os.path.join(LAB, "results.json"))
    print(json.dumps(persistence, indent=1))


if __name__ == "__main__":
    main()
