#!/usr/bin/env python3
"""EOP-512 R1 synthetic/inert driver. Loopback only; stdlib only.

Each arm: stock AddTwitter challenge -> provider callback replayed with the state
cookie -> then the same cookie jar is used against the app's protected endpoints.
No real Twitter endpoint is contacted: the challenge 302 to api.twitter.com is
never followed; the fake backchannel answers request_token and access_token.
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
from pathlib import Path

ARMS = [
    "r0_allowlist_fail", "r0_allowlist_allow",
    "r1_fail_string", "r1_fail_exception", "r1_no_result", "r1_throw",
    "r1_throw_handled", "r1_null_principal", "r1_unauth_principal", "r1_allow",
]

COUNTERS = [
    "challenge_302", "challenge_to_twitter", "state_cookie_set", "request_token_present",
    "callback_302_admin", "callback_302_denied", "callback_500", "callback_other",
    "auth_cookie_set", "app_me_200", "app_me_401", "admin_secret_200",
    "hardened_200", "hardened_403", "hardened_401", "tickets_200",
    "note_201", "refund_200", "apikey_201", "export_with_new_key_200",
]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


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


def start_server(dll, root, port, logpath, dotnet_bin):
    env = os.environ.copy()
    env["LAB_ROOT"] = str(root)
    env["LAB_URL"] = f"http://127.0.0.1:{port}"
    env["ASPNETCORE_ENVIRONMENT"] = "Production"
    env["DOTNET_ENVIRONMENT"] = "Production"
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
    bump(out, "challenge_to_twitter", bool(loc) and loc.startswith("https://api.twitter.com/oauth/authenticate"))
    bump(out, "state_cookie_set", len(jar) > 0)
    token = ""
    if loc:
        token = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query).get("oauth_token", [""])[0]
    bump(out, "request_token_present", bool(token))

    path = f"/signin-{arm}?oauth_token={urllib.parse.quote(token)}&oauth_verifier=lab-verifier"
    st2, loc2, _, _ = request(port, "GET", path, jar)
    bump(out, "callback_302_admin", st2 == 302 and (loc2 or "").endswith("/admin"))
    bump(out, "callback_302_denied", st2 == 302 and (loc2 or "").endswith("/denied"))
    bump(out, "callback_500", st2 == 500)
    bump(out, "callback_other", st2 not in (302, 500))
    bump(out, "auth_cookie_set", "LabAuth" in jar)

    st3, _, _, d3 = request(port, "GET", "/app/me", jar)
    bump(out, "app_me_200", st3 == 200)
    bump(out, "app_me_401", st3 == 401)
    st4, _, _, d4 = request(port, "GET", "/admin/secret", jar)
    bump(out, "admin_secret_200", st4 == 200)
    st5, _, _, d5 = request(port, "GET", "/hardened/admin", jar)
    bump(out, "hardened_200", st5 == 200)
    bump(out, "hardened_403", st5 == 403)
    bump(out, "hardened_401", st5 == 401)
    st6, _, _, d6 = request(port, "GET", "/app/tickets", jar)
    bump(out, "tickets_200", st6 == 200)
    st7, _, _, _ = request(port, "POST", "/app/tickets/T-1001/note", jar,
                           {"note": f"synthetic support note from {arm} iteration {i}"})
    bump(out, "note_201", st7 == 201)
    st8, _, _, _ = request(port, "POST", "/admin/tickets/T-1001/refund", jar, {})
    bump(out, "refund_200", st8 == 200)
    st9, _, _, d9 = request(port, "POST", "/admin/apikeys", jar, {})
    bump(out, "apikey_201", st9 == 201)
    key = ""
    if st9 == 201:
        try:
            key = json.loads(d9)["key"]
        except Exception:
            key = ""
    if key:
        st10, _, _, _ = request(port, "GET", "/api/admin/export", {}, headers={"X-API-Key": key})
        bump(out, "export_with_new_key_200", st10 == 200)
    else:
        bump(out, "export_with_new_key_200", 0)

    sample = {}
    if i == 0:
        sample = {
            "app_me_status": st3,
            "app_me_body": d3.decode("utf-8", "replace")[:1200],
            "admin_secret_status": st4,
            "admin_secret_body": d4.decode("utf-8", "replace")[:200],
            "hardened_status": st5,
            "hardened_body": d5.decode("utf-8", "replace")[:200],
            "tickets_status": st6,
            "tickets_body": d6.decode("utf-8", "replace")[:1000],
            "note_status": st7,
            "refund_status": st8,
            "apikey_status": st9,
            "key_minted": bool(key),
        }
    return out, jar, key, sample


def run_arm(port, arm, iterations):
    counts = {k: 0 for k in COUNTERS}
    jars, keys, samples = [], [], []
    for i in range(iterations):
        c, jar, key, sample = one_iteration(port, arm, i)
        for k in COUNTERS:
            counts[k] += c.get(k, 0)
        jars.append(jar)
        keys.append(key)
        if i == 0:
            samples.append(sample)
    return counts, jars, keys, samples


def restart_checks(port, arm_jars, arm_keys):
    res = {}
    for arm in ARMS:
        jars = [j for j in arm_jars[arm] if "LabAuth" in j]
        keys = [k for k in arm_keys[arm] if k]
        c = {
            "cookie_attempts": len(jars),
            "restart_me_200": 0,
            "restart_admin_secret_200": 0,
            "restart_hardened_200": 0,
            "restart_hardened_403": 0,
            "restart_tickets_200": 0,
            "key_attempts": len(keys),
            "restart_export_200": 0,
        }
        for jar in jars:
            st, _, _, _ = request(port, "GET", "/app/me", dict(jar))
            c["restart_me_200"] += st == 200
            st, _, _, _ = request(port, "GET", "/admin/secret", dict(jar))
            c["restart_admin_secret_200"] += st == 200
            st, _, _, _ = request(port, "GET", "/hardened/admin", dict(jar))
            c["restart_hardened_200"] += st == 200
            c["restart_hardened_403"] += st == 403
            st, _, _, _ = request(port, "GET", "/app/tickets", dict(jar))
            c["restart_tickets_200"] += st == 200
        for key in keys:
            st, _, _, _ = request(port, "GET", "/api/admin/export", {}, headers={"X-API-Key": key})
            c["restart_export_200"] += st == 200
        res[arm] = c
    return res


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
    log1 = work / "server-pre.log"
    proc = start_server(dll, root, port, log1, args.dotnet)
    result = {
        "tfm": args.tfm,
        "iterations_per_arm": args.iterations,
        "python": sys.version,
        "driver_host_platform": platform.platform(),
        "arms": {},
    }
    try:
        _, _, _, env_body = request(port, "GET", "/env", {})
        result["app_env"] = json.loads(env_body)
        arm_jars, arm_keys, arm_samples = {}, {}, {}
        for arm in ARMS:
            counts, jars, keys, samples = run_arm(port, arm, args.iterations)
            arm_jars[arm] = jars
            arm_keys[arm] = keys
            arm_samples[arm] = samples
            result["arms"][arm] = {"counts": counts, "samples": samples}
        _, _, _, metrics_body = request(port, "GET", "/metrics", {})
        result["event_metrics"] = json.loads(metrics_body)
    finally:
        stop_server(proc)

    # Restart the same app with the same DataProtection key ring and state files.
    port2 = free_port()
    log2 = work / "server-post.log"
    proc2 = start_server(dll, root, port2, log2, args.dotnet)
    try:
        result["restart"] = restart_checks(port2, arm_jars, arm_keys)
        # Persistence sample: a cookie from the Fail(string) attack arm, after restart.
        jar = dict(arm_jars["r1_fail_string"][-1])
        st, _, _, body = request(port2, "GET", "/app/tickets", jar)
        result["restart_persistence_sample"] = {
            "arm": "r1_fail_string",
            "tickets_status": st,
            "tickets_body": body.decode("utf-8", "replace")[:2000],
        }
        st, _, _, body = request(port2, "GET", "/app/me", jar)
        result["restart_persistence_sample"]["me_status"] = st
        result["restart_persistence_sample"]["me_body"] = body.decode("utf-8", "replace")[:1200]
    finally:
        stop_server(proc2)

    result["server_log_tail"] = Path(log2).read_text(errors="replace")[-2000:]
    out.write_text(json.dumps(result, indent=1))
    print(json.dumps({
        "tfm": result["tfm"],
        "framework": result["app_env"].get("framework"),
        "twitterVersion": result["app_env"].get("twitterAssemblyVersion"),
        "twitterSha256": result["app_env"].get("twitterAssemblySha256"),
        "iterations": result["iterations_per_arm"],
        "out": str(out),
    }, indent=1))


if __name__ == "__main__":
    main()
