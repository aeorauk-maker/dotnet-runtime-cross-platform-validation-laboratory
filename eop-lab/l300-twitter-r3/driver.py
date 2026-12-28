#!/usr/bin/env python3
"""EOP-512 R3 synthetic/inert driver. Loopback only; stdlib only.

Each arm: stock AddTwitter challenge -> provider callback replayed with the state
cookie -> then the same cookie jar is used against the app's protected endpoints.
No real Twitter endpoint is contacted: the challenge 302 to api.twitter.com is
never followed; the fake backchannel answers only request_token, access_token and
(when RetrieveUserDetails=true) verify_credentials.json.

Phases:
  1. normal app, all arms, 20 iterations each; then one-time takeovers using the
     first denied cookie and the first allowed cookie:
       - denied cookie resets the seeded local admin "root" password;
       - allowed cookie resets the seeded local admin "support-lead" password;
       - denied cookie deletes pre-existing synthetic tenant ticket T-1003;
       - allowed cookie deletes pre-existing synthetic tenant ticket T-1002.
  2. same app restarted with LAB_HARDEN=throw (the modeled fail-closed fix) and the
     same persisted DataProtection key ring + state: new denied sign-ins fail, while
     every previously captured cookie, minted admin key, created local admin and
     taken-over root credential still works;
  3. a second independently started hardened instance (B) sharing the key ring and
     state: the same old cookies/keys/credentials validate on it;
  4. hardened instance C with a FRESH DataProtection key ring and the same state:
     old cookies are rejected (401) but the durable credentials (minted API keys,
     created local admin logins, taken-over root/support-lead passwords) still work.
"""
import argparse
import http.client
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from collections import defaultdict
from pathlib import Path

ARMS = [
    "r1_fail_string", "r1_allow", "r1_throw",
    "p_retrieve_fail_string", "p_retrieve_throw",
    "t_throw_generic", "t_fail_then_throw", "t_throw_rf_no_handle",
    "t_throw_rf_handled_status", "t_fail_then_throw_handled",
    "c_denied_query", "c_wrong_token", "c_missing_verifier",
    "b_cookie_validate", "b_cookie_validate_allow", "b_fail_clear_principal",
    "r3_noresult", "r3_fail_exception", "r3_durable_admin",
    "cb_claims_before_deny", "cb_claims_before_deny_v",
    "default_twitter",
]
PROBE_ARMS = ["r1_fail_string", "p_retrieve_fail_string", "r3_noresult",
              "default_twitter", "r1_allow"]
LOCALADMIN_ARMS = {"r3_durable_admin", "r1_allow"}
ROOT_INITIAL_PASSWORD = "initial-root-synthetic-pass"
LEAD_INITIAL_PASSWORD = "initial-lead-synthetic-pass"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def callback_path(arm):
    return "/signin-twitter" if arm == "default_twitter" else f"/signin-{arm}"


def request(port, method, path, jar, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    h = dict(headers or {})
    if jar:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    payload = None
    if body is not None:
        if isinstance(body, bytes):
            payload = body
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = json.dumps(body).encode("utf-8")
        h.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=payload, headers=h)
    resp = conn.getresponse()
    data = resp.read()
    status = resp.status
    location = resp.getheader("Location")
    set_cookies = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
    conn.close()
    for sc in set_cookies:
        first = sc.split(";", 1)[0]
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name = name.strip()
        lower = sc.lower()
        if value == "" or "max-age=0" in lower:
            jar.pop(name, None)
        else:
            jar[name] = value
    return status, location, set_cookies, data


def bump(c, name, cond):
    c[name] = c.get(name, 0) + (1 if cond else 0)


def jload(data):
    try:
        return json.loads(data)
    except Exception:
        return None


def start_server(dll, root, port, logpath, dotnet_bin, harden="admit", instance="A", keys_dir=None):
    env = os.environ.copy()
    env["LAB_ROOT"] = str(root)
    env["LAB_URL"] = f"http://127.0.0.1:{port}"
    env["ASPNETCORE_ENVIRONMENT"] = "Production"
    env["DOTNET_ENVIRONMENT"] = "Production"
    env["LAB_HARDEN"] = harden
    env["LAB_INSTANCE"] = instance
    if keys_dir is not None:
        env["LAB_KEYS_DIR"] = str(keys_dir)
    log = open(logpath, "ab")
    proc = subprocess.Popen([dotnet_bin, str(dll)], cwd=str(Path(dll).parent), env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            log.close()
            tail = Path(logpath).read_text(errors="replace")[-3000:]
            raise RuntimeError(f"server exited rc={proc.returncode}\n{tail}")
        try:
            st, _, _, _ = request(port, "GET", "/health", {})
            if st == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.25)
    proc.kill()
    log.close()
    raise RuntimeError("server did not become ready in 120s")


def stop_server(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(15)


def one_iteration(port, arm, i):
    out = {}
    jar = {}
    st, loc, _, _ = request(port, "GET", f"/login/{arm}", jar)
    bump(out, "challenge_302", st == 302)
    bump(out, "challenge_to_twitter", bool(loc) and (loc.startswith("https://api.twitter.com/oauth/authenticate") or loc.startswith("https://api.x.com/oauth/authenticate")))
    bump(out, "state_cookie_set", len(jar) > 0)
    token = ""
    if loc:
        token = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("oauth_token", [""])[0]
    bump(out, "request_token_present", bool(token))

    cbp = callback_path(arm)
    if arm == "c_wrong_token":
        path = f"{cbp}?oauth_token=wrong{urllib.parse.quote(token)}&oauth_verifier=lab-verifier"
    elif arm == "c_missing_verifier":
        path = f"{cbp}?oauth_token={urllib.parse.quote(token)}"
    elif arm == "c_denied_query":
        path = f"{cbp}?denied=lab-denied&oauth_token={urllib.parse.quote(token)}"
    else:
        path = f"{cbp}?oauth_token={urllib.parse.quote(token)}&oauth_verifier=lab-verifier"
    st2, loc2, _, _ = request(port, "GET", path, jar)
    bump(out, "callback_302_admin", st2 == 302 and (loc2 or "").endswith("/admin"))
    bump(out, "callback_302_denied", st2 == 302 and (loc2 or "").endswith("/denied"))
    bump(out, "callback_403", st2 == 403)
    bump(out, "callback_404", st2 == 404)
    bump(out, "callback_500", st2 == 500)
    bump(out, "callback_other", st2 not in (302, 403, 404, 500))
    bump(out, "auth_cookie_set", "LabAuth" in jar)
    bump(out, "validated_cookie_set", "LabValidated" in jar)

    st3, _, _, d3 = request(port, "GET", "/app/me", jar)
    bump(out, "app_me_200", st3 == 200)
    bump(out, "app_me_401", st3 == 401)
    bump(out, "email_claim", b"emailaddress" in d3)
    st4, _, _, d4 = request(port, "GET", "/admin/secret", jar)
    bump(out, "admin_secret_200", st4 == 200)
    st5, _, _, d5 = request(port, "GET", "/hardened/admin", jar)
    bump(out, "hardened_200", st5 == 200)
    bump(out, "hardened_403", st5 == 403)
    bump(out, "hardened_401", st5 == 401)
    st6, _, _, d6 = request(port, "GET", "/role/admin", jar)
    bump(out, "role_200", st6 == 200)
    bump(out, "role_403", st6 == 403)
    bump(out, "role_401", st6 == 401)
    st6b, _, _, d6b = request(port, "GET", "/bound/validate", jar)
    bump(out, "validate_200", st6b == 200)
    bump(out, "validate_401", st6b == 401)
    st_id, _, _, _ = request(port, "GET", "/idpolicy/admin", jar)
    bump(out, "idpolicy_200", st_id == 200)
    bump(out, "idpolicy_403", st_id == 403)
    bump(out, "idpolicy_401", st_id == 401)
    st_both, _, _, _ = request(port, "GET", "/both/admin", jar)
    bump(out, "both_200", st_both == 200)
    bump(out, "both_403", st_both == 403)
    bump(out, "both_401", st_both == 401)

    st7, _, _, _ = request(port, "GET", "/app/tickets", jar)
    bump(out, "tickets_200", st7 == 200)
    st8, _, _, _ = request(port, "POST", "/app/tickets/T-1001/note", jar,
                           {"note": f"synthetic support note from {arm} iteration {i}"})
    bump(out, "note_201", st8 == 201)
    st9, _, _, _ = request(port, "POST", "/admin/tickets/T-1001/refund", jar, {})
    bump(out, "refund_200", st9 == 200)
    st10, _, _, d10 = request(port, "POST", "/admin/apikeys", jar, {})
    bump(out, "apikey_201", st10 == 201)
    key = ""
    if st10 == 201:
        key = (jload(d10) or {}).get("key", "")
    if key:
        st11, _, _, _ = request(port, "GET", "/api/admin/export", {}, headers={"X-API-Key": key})
        bump(out, "export_with_new_key_200", st11 == 200)
    else:
        bump(out, "export_with_new_key_200", False)

    # R2 irreversible create+delete through the signed-in session (cookie auth).
    st_ca, _, _, d_ca = request(port, "POST", "/app/tickets", jar,
                                {"tenant": "tenant-a",
                                 "customer": f"r2-{arm}-{i}-a@example.invalid",
                                 "subject": f"R3 synthetic ticket A {arm} {i}"})
    bump(out, "ticket_create_a_201", st_ca == 201)
    ida = (jload(d_ca) or {}).get("id", "") if st_ca == 201 else ""
    if ida:
        st_da, _, _, _ = request(port, "DELETE", f"/app/tickets/{ida}", jar)
        bump(out, "cookie_delete_200", st_da == 200)

    # A second ticket, deleted by the durable admin API key below.
    st_cb, _, _, d_cb = request(port, "POST", "/app/tickets", jar,
                                {"tenant": "tenant-b",
                                 "customer": f"r2-{arm}-{i}-b@example.invalid",
                                 "subject": f"R3 synthetic ticket B {arm} {i}"})
    bump(out, "ticket_create_b_201", st_cb == 201)
    idb = (jload(d_cb) or {}).get("id", "") if st_cb == 201 else ""

    # Durable admin key chain: key1 mints key2; key2 exports and deletes ticket B.
    key2 = ""
    if key:
        st_km, _, _, d_km = request(port, "POST", "/api/admin/apikeys", {},
                                    body={}, headers={"X-API-Key": key})
        bump(out, "key_mint_201", st_km == 201)
        if st_km == 201:
            key2 = (jload(d_km) or {}).get("key", "")
        if key2:
            st12, _, _, _ = request(port, "GET", "/api/admin/export", {},
                                    headers={"X-API-Key": key2})
            bump(out, "chained_export_200", st12 == 200)
            if idb:
                st_kd, _, _, _ = request(port, "DELETE", f"/api/admin/tickets/{idb}", {},
                                         headers={"X-API-Key": key2})
                bump(out, "key_delete_200", st_kd == 200)

    # R3 durable local-administrator credential created by a staff session.
    localadmin = None
    if arm in LOCALADMIN_ARMS:
        uname = f"local-{arm}-{i}"
        pw = f"synthetic-pw-{arm}-{i}"
        st_u, _, _, _ = request(port, "POST", "/admin/users", jar,
                                {"username": uname, "password": pw, "role": "Administrator"})
        bump(out, "localadmin_create_201", st_u == 201)
        st_l, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                                body={"username": uname, "password": pw})
        bump(out, "localadmin_login_200", st_l == 200)
        if st_u == 201 and st_l == 200:
            localadmin = {"username": uname, "password": pw}

    sample = {}
    if i == 0:
        sample = {
            "app_me_status": st3, "app_me_body": d3.decode("utf-8", "replace")[:1600],
            "admin_secret_status": st4, "admin_secret_body": d4.decode("utf-8", "replace")[:200],
            "hardened_status": st5, "hardened_body": d5.decode("utf-8", "replace")[:200],
            "role_status": st6, "role_body": d6.decode("utf-8", "replace")[:200],
            "validate_status": st6b, "validate_body": d6b.decode("utf-8", "replace")[:200],
            "idpolicy_status": st_id,
            "both_status": st_both,
            "tickets_status": st7,
            "note_status": st8, "refund_status": st9, "apikey_status": st10,
            "export_status": st11 if key else 0,
            "ticket_create_a_status": st_ca, "ticket_delete_a_status": st_da if ida else 0,
            "ticket_create_b_status": st_cb, "key_mint_status": st_km if key else 0,
            "chained_export_status": st12 if key2 else 0,
            "key_delete_b_status": st_kd if (key2 and idb) else 0,
            "keys_minted": [k for k in (key, key2) if k],
        }
    return out, jar, [k for k in (key, key2) if k], sample, localadmin


def run_arm(port, arm, iterations):
    counts = defaultdict(int)
    jars, keys, samples, localadmins = [], [], [], []
    for i in range(iterations):
        c, jar, ks, sample, localadmin = one_iteration(port, arm, i)
        for k, v in c.items():
            counts[k] += v
        jars.append(jar)
        keys.extend(ks)
        if localadmin:
            localadmins.append(localadmin)
        if i == 0:
            samples.append(sample)
    return dict(counts), jars, keys, samples, localadmins


def probe_signin(port, arm):
    out = {}
    jar = {}
    st, loc, _, _ = request(port, "GET", f"/login/{arm}", jar)
    bump(out, "challenge_302", st == 302)
    token = ""
    if loc:
        token = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("oauth_token", [""])[0]
    st2, loc2, _, _ = request(port, "GET",
                              f"{callback_path(arm)}?oauth_token={urllib.parse.quote(token)}&oauth_verifier=lab-verifier",
                              jar)
    bump(out, "callback_302_admin", st2 == 302 and (loc2 or "").endswith("/admin"))
    bump(out, "callback_403", st2 == 403)
    bump(out, "callback_500", st2 == 500)
    bump(out, "callback_other", st2 not in (302, 403))
    bump(out, "auth_cookie_set", "LabAuth" in jar)
    st3, _, _, _ = request(port, "GET", "/app/me", jar)
    bump(out, "app_me_200", st3 == 200)
    bump(out, "app_me_401", st3 == 401)
    return out


def run_probe(port, arm, iterations):
    counts = defaultdict(int)
    for _ in range(iterations):
        for k, v in probe_signin(port, arm).items():
            counts[k] += v
    return dict(counts)


def local_login(port, username, password):
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": username, "password": password})
    return st == 200


def restart_checks(port, arm_jars, arm_keys, arm_localadmins=None, special_credentials=None):
    res = {}
    arm_localadmins = arm_localadmins or {}
    for arm in ARMS:
        jars = [j for j in arm_jars.get(arm, []) if "LabAuth" in j]
        vjars = [j for j in arm_jars.get(arm, []) if "LabValidated" in j]
        keys = [k for k in arm_keys.get(arm, []) if k]
        creds = [c for c in arm_localadmins.get(arm, []) if c]
        c = {
            "cookie_attempts": len(jars),
            "me_200": 0, "me_401": 0, "secret_200": 0, "tickets_200": 0,
            "role_403": 0, "hardened_403": 0,
            "key_attempts": len(keys), "export_200": 0,
            "validated_cookie_attempts": len(vjars),
            "validate_200": 0, "validate_401": 0,
            "localadmin_attempts": len(creds), "localadmin_login_200": 0,
        }
        for jar in jars:
            st, _, _, _ = request(port, "GET", "/app/me", dict(jar))
            c["me_200"] += st == 200
            c["me_401"] += st == 401
            st, _, _, _ = request(port, "GET", "/admin/secret", dict(jar)); c["secret_200"] += st == 200
            st, _, _, _ = request(port, "GET", "/app/tickets", dict(jar)); c["tickets_200"] += st == 200
            st, _, _, _ = request(port, "GET", "/role/admin", dict(jar)); c["role_403"] += st == 403
            st, _, _, _ = request(port, "GET", "/hardened/admin", dict(jar)); c["hardened_403"] += st == 403
        for key in keys:
            st, _, _, _ = request(port, "GET", "/api/admin/export", {},
                                  headers={"X-API-Key": key})
            c["export_200"] += st == 200
        for jar in vjars:
            st, _, _, _ = request(port, "GET", "/bound/validate", dict(jar))
            c["validate_200"] += st == 200
            c["validate_401"] += st == 401
        for cred in creds:
            if local_login(port, cred["username"], cred["password"]):
                c["localadmin_login_200"] += 1
        res[arm] = c
    if special_credentials:
        sp = {}
        for name, cred in special_credentials.items():
            sp[name] = {"username": cred["username"],
                        "login_200": local_login(port, cred["username"], cred["password"])}
        res["_special_localadmins"] = sp
    return res


def metrics_delta(before, after):
    out = {}
    for scheme, counters in after.items():
        if not isinstance(counters, dict):
            continue
        b = before.get(scheme, {}) or {}
        d = {}
        for name, val in counters.items():
            dv = val - b.get(name, 0)
            if dv:
                d[name] = dv
        if d:
            out[scheme] = d
    return out


def state_audit(root):
    state = Path(root) / "state"
    notes = json.loads((state / "notes.json").read_text())
    keys = json.loads((state / "apikeys.json").read_text())
    tickets = json.loads((state / "tickets.json").read_text())
    admins = json.loads((state / "localadmins.json").read_text())
    t1001 = next((t for t in tickets if t.get("id") == "T-1001"), None)
    root_admin = next((a for a in admins if a.get("username") == "root"), None)
    lead_admin = next((a for a in admins if a.get("username") == "support-lead"), None)
    return {
        "notes_total": len(notes),
        "notes_by_lab_424242": sum(1 for n in notes if n.get("by") == "lab_424242"),
        "notes_by_lab_999999": sum(1 for n in notes if n.get("by") == "lab_999999"),
        "apikeys_total": len(keys),
        "apikeys_by_lab_424242": sum(1 for k in keys if k.get("createdBy") == "lab_424242"),
        "apikeys_by_lab_999999": sum(1 for k in keys if k.get("createdBy") == "lab_999999"),
        "apikeys_by_api_key_chain": sum(1 for k in keys if k.get("createdBy") == "api-key"),
        "tickets_total": len(tickets),
        "ticket_ids": sorted(t.get("id", "") for t in tickets),
        "T-1001_balance": t1001.get("balance") if t1001 else None,
        "localadmins_total": len(admins),
        "root_updated_by": root_admin.get("updatedBy") if root_admin else None,
        "support_lead_updated_by": lead_admin.get("updatedBy") if lead_admin else None,
    }


def takeover_checks(port, denied_jar, allow_jar):
    res = {}
    denied = dict(denied_jar)
    allowed = dict(allow_jar)
    root_new = "root-takeover-synthetic-pass"
    lead_new = "lead-takeover-synthetic-pass"

    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "root", "password": ROOT_INITIAL_PASSWORD})
    res["root_initial_login_200"] = st == 200
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "support-lead", "password": LEAD_INITIAL_PASSWORD})
    res["lead_initial_login_200"] = st == 200

    st, _, _, _ = request(port, "POST", "/admin/users/root/password", denied,
                          body={"password": root_new})
    res["denied_reset_root_201"] = st == 201
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "root", "password": ROOT_INITIAL_PASSWORD})
    res["root_old_login_after_reset_401"] = st == 401
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "root", "password": root_new})
    res["root_new_login_after_reset_200"] = st == 200

    st, _, _, _ = request(port, "POST", "/admin/users/support-lead/password", allowed,
                          body={"password": lead_new})
    res["allow_reset_lead_201"] = st == 201
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "support-lead", "password": LEAD_INITIAL_PASSWORD})
    res["lead_old_login_after_reset_401"] = st == 401
    st, _, _, _ = request(port, "POST", "/api/localadmin/login", {},
                          body={"username": "support-lead", "password": lead_new})
    res["lead_new_login_after_reset_200"] = st == 200

    # Irreversible deletion of pre-existing seeded tenant data.
    st, _, _, _ = request(port, "DELETE", "/app/tickets/T-1003", denied)
    res["denied_seeded_delete_T1003_200"] = st == 200
    st, _, _, _ = request(port, "DELETE", "/app/tickets/T-1002", allowed)
    res["allow_seeded_delete_T1002_200"] = st == 200
    st, _, _, body = request(port, "GET", "/app/tickets", denied)
    ids = []
    if st == 200:
        try:
            ids = [t.get("id") for t in json.loads(body)]
        except Exception:
            ids = []
    res["seeded_T1003_absent_after_delete"] = "T-1003" not in ids
    res["seeded_T1002_absent_after_delete"] = "T-1002" not in ids
    res["T1001_still_present"] = "T-1001" in ids

    creds = {
        "root": {"username": "root", "password": root_new},
        "support-lead": {"username": "support-lead", "password": lead_new},
    }
    return res, creds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--tfm", default="")
    ap.add_argument("--iterations", type=int, default=20)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dotnet", default="dotnet")
    args = ap.parse_args()

    dll = Path(args.dll).resolve()
    work = Path(args.work).resolve()
    out = Path(args.out).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    root = work / "root"

    port = free_port()
    log1 = work / "server-normal.log"
    proc = start_server(dll, root, port, log1, args.dotnet, harden="admit", instance="A-normal")
    result = {
        "tfm": args.tfm,
        "iterations_per_arm": args.iterations,
        "python": sys.version,
        "driver_host_platform": platform.platform(),
        "arms": {},
    }
    arm_jars, arm_keys, arm_localadmins = {}, {}, {}
    try:
        _, _, _, env_body = request(port, "GET", "/env", {})
        result["app_env"] = json.loads(env_body)
        for arm in ARMS:
            counts, jars, keys, samples, localadmins = run_arm(port, arm, args.iterations)
            arm_jars[arm] = jars
            arm_keys[arm] = keys
            arm_localadmins[arm] = localadmins
            result["arms"][arm] = {"counts": counts, "samples": samples}
        _, _, _, metrics_body = request(port, "GET", "/metrics", {})
        result["event_metrics_phase1"] = json.loads(metrics_body)

        # R3 one-time takeovers with the first captured denied and allowed sessions.
        denied_jar = next((j for j in arm_jars["r1_fail_string"] if "LabAuth" in j), None)
        allow_jar = next((j for j in arm_jars["r1_allow"] if "LabAuth" in j), None)
        if denied_jar is None or allow_jar is None:
            raise RuntimeError("missing captured sessions for R3 takeover phase")
        takeover, special_creds = takeover_checks(port, denied_jar, allow_jar)
        result["takeover"] = takeover
        result["special_credentials"] = special_creds
        result["state_audit_after_takeover"] = state_audit(root)
    finally:
        stop_server(proc)

    # Phase 2: restart the same app with LAB_HARDEN=throw and the same key ring/state.
    port2 = free_port()
    log2 = work / "server-hardened-a.log"
    proc2 = start_server(dll, root, port2, log2, args.dotnet, harden="throw", instance="A-hardened")
    result["hardened_new_signin_instance_a"] = {}
    try:
        _, _, _, env_a = request(port2, "GET", "/env", {})
        result["hardened_env_a"] = json.loads(env_a)
        _, _, _, m_before = request(port2, "GET", "/metrics", {})
        for arm in PROBE_ARMS:
            result["hardened_new_signin_instance_a"][arm] = run_probe(port2, arm, args.iterations)
        _, _, _, m_after = request(port2, "GET", "/metrics", {})
        result["hardened_metrics_delta_a"] = metrics_delta(json.loads(m_before), json.loads(m_after))
        result["restart_hardened_instance_a"] = restart_checks(
            port2, arm_jars, arm_keys, arm_localadmins, special_creds)
        result["state_audit_after_restart_a"] = state_audit(root)

        # Phase 3: a second independently started hardened instance sharing the key ring/state.
        port3 = free_port()
        log3 = work / "server-hardened-b.log"
        proc3 = start_server(dll, root, port3, log3, args.dotnet, harden="throw", instance="B-hardened")
        try:
            _, _, _, env_b = request(port3, "GET", "/env", {})
            result["instance_b_env"] = json.loads(env_b)
            _, _, _, mb0 = request(port3, "GET", "/metrics", {})
            result["hardened_new_signin_instance_b"] = {}
            for arm in PROBE_ARMS:
                result["hardened_new_signin_instance_b"][arm] = run_probe(port3, arm, args.iterations)
            _, _, _, mb1 = request(port3, "GET", "/metrics", {})
            result["hardened_metrics_delta_b"] = metrics_delta(json.loads(mb0), json.loads(mb1))
            result["cross_instance_hardened_b"] = restart_checks(
                port3, arm_jars, arm_keys, arm_localadmins, special_creds)
            result["state_audit_final"] = state_audit(root)
        finally:
            stop_server(proc3)
            result["server_log_b_tail"] = Path(log3).read_text(errors="replace")[-1500:]
    finally:
        stop_server(proc2)
        result["server_log_a_tail"] = Path(log2).read_text(errors="replace")[-1500:]

    # Phase 4: hardened instance C with a FRESH DataProtection key ring and the same state.
    port4 = free_port()
    log4 = work / "server-hardened-c-freshkeys.log"
    fresh_keys = work / "fresh-keys"
    proc4 = start_server(dll, root, port4, log4, args.dotnet, harden="throw",
                         instance="C-hardened-freshkeys", keys_dir=fresh_keys)
    try:
        _, _, _, env_c = request(port4, "GET", "/env", {})
        result["instance_c_freshkeys_env"] = json.loads(env_c)
        _, _, _, mc0 = request(port4, "GET", "/metrics", {})
        result["hardened_new_signin_instance_c"] = {}
        for arm in PROBE_ARMS:
            result["hardened_new_signin_instance_c"][arm] = run_probe(port4, arm, args.iterations)
        _, _, _, mc1 = request(port4, "GET", "/metrics", {})
        result["hardened_metrics_delta_c"] = metrics_delta(json.loads(mc0), json.loads(mc1))
        result["freshkeys_instance_c"] = restart_checks(
            port4, arm_jars, arm_keys, arm_localadmins, special_creds)
        result["state_audit_freshkeys"] = state_audit(root)
    finally:
        stop_server(proc4)
        result["server_log_c_tail"] = Path(log4).read_text(errors="replace")[-1500:]

    result["server_log_normal_tail"] = Path(log1).read_text(errors="replace")[-1500:]
    out.write_text(json.dumps(result, indent=1))
    print(json.dumps({
        "tfm": result["tfm"],
        "framework": result["app_env"].get("framework"),
        "twitterVersion": result["app_env"].get("twitterAssemblyVersion"),
        "twitterSha256": result["app_env"].get("twitterAssemblySha256"),
        "iterations": result["iterations_per_arm"],
        "arms": len(ARMS),
        "out": str(out),
    }, indent=1))


if __name__ == "__main__":
    main()
