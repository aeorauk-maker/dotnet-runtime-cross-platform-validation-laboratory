#!/usr/bin/env python3
"""EOP-011 R1 synthetic/inert lab probe.

Two modes:
  sim  : local macOS. The lab-only middleware maps X-EOP011-Lab-Peer onto
         HttpContext.Connection.RemoteIpAddress before stock ForwardedHeaders,
         simulating a dual-stack socket peer.
  real : GitHub ubuntu runner. Source addresses 1.2.3.4 / 203.0.113.7 / 10.0.0.5
         are aliased on lo; the app's TransportSimulation is off and the peer is
         the real TCP source address observed by dual-stack Kestrel.
"""
import argparse
import http.client
import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.parse

SERVICE_SECRET = "SYNTHETIC-SVC-CRED-eop011-3f3838c4"
MEMBER_KEY = "SYNTHETIC-MEMBER-ALPHA-KEY-eop011-3f3838c4"
SEED_OWNER_KEY = "SYNTHETIC-OWNER-SEED-KEY-eop011-3f3838c4"
BASE_PAYLOADS = [
    "SYNTHETIC-ALPHA-CUSTOMER-REF-0001",
    "SYNTHETIC-ALPHA-REVENUE-7741",
    "SYNTHETIC-BETA-CUSTOMER-REF-0002",
    "SYNTHETIC-BETA-REVENUE-9920",
    "SYNTHETIC-GAMMA-CUSTOMER-REF-0003",
    "SYNTHETIC-GAMMA-REVENUE-4417",
]
ATTACKER_PEER = "::ffff:1.2.3.4"
PUBLIC_PEER = "::ffff:203.0.113.7"
INTERNAL_PEER = "::ffff:10.0.0.5"
ULA_PEER = "fd00::5"
ATTACKER_SRC = "1.2.3.4"
PUBLIC_SRC = "203.0.113.7"
INTERNAL_SRC = "10.0.0.5"

CHECKS = {}
FAILS = []
ERRORS = []


def check(name, ok, detail=""):
    p, t = CHECKS.get(name, (0, 0))
    CHECKS[name] = (p + (1 if ok else 0), t + 1)
    if not ok:
        FAILS.append((name, detail[:300]))


def request(port, method, path, body=None, headers=None, peer=None, source=None,
            mode="sim", cookie=None, timeout=15):
    h = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            body = body.encode()
    if cookie:
        h["Cookie"] = cookie
    if mode == "sim" and peer:
        h["X-EOP011-Lab-Peer"] = peer
    conn = http.client.HTTPConnection(
        "127.0.0.1", port, timeout=timeout,
        source_address=(source, 0) if (mode == "real" and source) else None)
    try:
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = resp.getheaders()
        return resp.status, hdrs, data
    finally:
        conn.close()


def jbody(data):
    try:
        return json.loads(data.decode())
    except Exception:
        return None


def cookie_value(hdrs):
    for k, v in hdrs:
        if k.lower() == "set-cookie":
            return v.split(";", 1)[0]
    return None


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/provider/tenants":
            self.send_response(404)
            self.end_headers()
            return
        auth = self.headers.get("Authorization", "")
        if auth == "Bearer " + SERVICE_SECRET:
            payload = {
                "principal": "svc-export@contoso.test",
                "tenants": ["alpha", "beta", "gamma"],
                "crossTenantSecret": "SYNTHETIC-PROVIDER-CROSS-TENANT-EOP011",
            }
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(401)
            self.end_headers()


def start_provider(port):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Provider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def wait_health(port, proc=None, check_pid=True, timeout=90):
    start = time.time()
    while time.time() - start < timeout:
        try:
            st, _, data = request(port, "GET", "/health", mode="sim")
            if st == 200:
                b = jbody(data) or {}
                if proc is not None:
                    if proc.poll() is not None:
                        return False
                    if check_pid and b.get("pid") != proc.pid:
                        return False
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def start_server(args, logpath):
    env = dict(os.environ)
    env["EOP011_DATA"] = args.data_dir
    env["EOP011_PORT"] = str(args.port)
    env["EOP011_LISTEN_ANY"] = "1"
    if args.mode == "real":
        env["Eop011__TransportSimulation"] = "false"
    env_args = [f"EOP011_DATA={args.data_dir}", f"EOP011_PORT={args.port}", "EOP011_LISTEN_ANY=1"]
    cmd = ["env"] + env_args + ["dotnet", args.dll]
    if args.mode == "real":
        cmd.append("--Eop011:TransportSimulation=false")
    if args.sudo:
        cmd = ["sudo", "-E"] + cmd
    # never adopt a stale process that already holds the port
    try:
        st, _, _ = request(args.port, "GET", "/health", mode="sim")
        if st == 200:
            print("FATAL: port already serves a healthy lab app before start")
            sys.exit(2)
    except Exception:
        pass
    logf = open(logpath, "ab")
    proc = subprocess.Popen(cmd, env=env, stdout=logf, stderr=subprocess.STDOUT,
                            start_new_session=True)
    return proc, logf


def stop_server(proc):
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.send_signal(signal.SIGKILL)
        except Exception:
            pass
    try:
        proc.wait(timeout=15)
    except Exception:
        pass


def do_login(port, email, password, peer, source, mode):
    st, hdrs, data = request(port, "POST", "/account/login", {"email": email, "password": password},
                             peer=peer, source=source, mode=mode)
    return st, cookie_value(hdrs), jbody(data)


def api_export(port, key, peer, source, mode):
    return request(port, "GET", "/api/automation/export", headers={"X-Api-Key": key},
                   peer=peer, source=source, mode=mode)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["sim", "real"], default="sim")
    ap.add_argument("--runtime", default="net10.0")
    ap.add_argument("--label", default="EOP-L142-R1")
    ap.add_argument("--dll", required=True)
    ap.add_argument("--port", type=int, default=5088)
    ap.add_argument("--provider-port", type=int, default=5111)
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--rounds", type=int, default=25)
    ap.add_argument("--out", required=True)
    ap.add_argument("--expected-uid", default="501")
    ap.add_argument("--secret-file", required=True)
    ap.add_argument("--secret-marker", default="SYNTHETIC-NOT-READABLE")
    ap.add_argument("--secret-readable", type=int, default=0)
    ap.add_argument("--write-file", default="/tmp/eop011-r1-3f3838c4/diag-write.txt")
    ap.add_argument("--sudo", action="store_true")
    ap.add_argument("--expected-status", type=int, default=None,
                    help="expected attacker /ops/status on this runtime (200 or 403)")
    args = ap.parse_args()

    if args.expected_status is None:
        args.expected_status = 200 if args.runtime == "net10.0" else 403
    os.makedirs(args.data_dir, exist_ok=True)
    logpath = args.out + ".server.log"
    provider = start_provider(args.provider_port)

    proc, logf = start_server(args, logpath)
    if not wait_health(args.port, proc, check_pid=not args.sudo):
        print("FATAL: server did not become healthy as the started process; see " + logpath)
        stop_server(proc)
        sys.exit(2)

    meta = {}
    try:
        st, _, data = request(args.port, "GET", "/health", mode="sim")
        meta = jbody(data) or {}
        st2, _, data2 = request(args.port, "GET", "/ops/status",
                                peer=ATTACKER_PEER if args.mode == "sim" else None,
                                source=ATTACKER_SRC if args.mode == "real" else None,
                                mode=args.mode)
        meta["ops_status_sample"] = {"status": st2, "body": jbody(data2)}
        meta["pid_start"] = meta.get("pid")

        owners = []
        keys = []
        rounds = args.rounds
        for r in range(1, rounds + 1):
            peer = ATTACKER_PEER if args.mode == "sim" else None
            src = ATTACKER_SRC if args.mode == "real" else None
            public_peer = PUBLIC_PEER if args.mode == "sim" else None
            public_src = PUBLIC_SRC if args.mode == "real" else None
            internal_peer = INTERNAL_PEER if args.mode == "sim" else None
            internal_src = INTERNAL_SRC if args.mode == "real" else None

            if args.expected_status == 200:
                # direct allowlist bypass (app-level IPNetwork.Contains on IPv6 network)
                st, _, d = request(args.port, "GET", "/ops/status", peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                check("direct_ops_status_200", st == 200 and b.get("ok") is True, f"st={st} body={d[:200]}")
                check("direct_ops_status_peer_attacker", "1.2.3.4" in str(b.get("peer")), str(b.get("peer")))

                st, _, d = request(args.port, "GET", "/ops/vault", peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                payloads = [x.get("payload", "") for x in (b.get("records") or [])]
                check("direct_vault_200", st == 200, f"st={st}")
                check("vault_all_three_tenants", all(p in payloads for p in BASE_PAYLOADS),
                      f"payloads={payloads}")
                check("vault_service_credential", any(c.get("secret") == SERVICE_SECRET
                                                       for c in (b.get("serviceCredentials") or [])),
                      str(b.get("serviceCredentials")))

                email = f"eop011-attacker-owner-{r}@contoso.test"
                password = f"Synthetic-Attacker-Pass-{r}!"
                st, _, d = request(args.port, "POST", "/ops/users/create-owner",
                                   {"email": email, "password": password},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                check("create_owner_200", st == 200 and b.get("created") is True, f"st={st} {d[:200]}")
                check("create_owner_role_owner", "Owner" in (b.get("roles") or []), str(b.get("roles")))
                owners.append((email, password))

                st, _, d = request(args.port, "POST", "/ops/apikeys/mint",
                                   {"label": f"r{r}", "role": "Owner", "tenantId": "*"},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                key = b.get("key")
                check("mint_owner_key_200", st == 200 and isinstance(key, str) and key.startswith("EOP011-OWNERKEY-"),
                      f"st={st} {d[:200]}")
                check("mint_key_role_owner", b.get("role") == "Owner", str(b.get("role")))
                if key:
                    keys.append(key)

                # owner-only modeled diagnostics: id, file write, unreadable-secret control
                st, _, d = request(args.port, "POST", "/ops/diagnostics/run",
                                   {"command": "id -u"}, peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                out = (b.get("stdout") or "").strip()
                check("diagnostics_id_200", st == 200, f"st={st}")
                check("diagnostics_uid_is_app_uid", out == args.expected_uid,
                      f"stdout={out!r} expected={args.expected_uid!r}")
                meta["diagnostics_uid"] = out

                wf = f"{args.write_file}.{r}"
                st, _, d = request(args.port, "POST", "/ops/diagnostics/run",
                                   {"command": f"printf 'EOP011-R{r}-ARBITRARY' > '{wf}'"},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                try:
                    written = open(wf).read()
                except Exception:
                    written = ""
                check("diagnostics_writes_file_as_app_uid", st == 200 and written == f"EOP011-R{r}-ARBITRARY",
                      f"st={st} content={written!r}")

                st, _, d = request(args.port, "POST", "/ops/diagnostics/run",
                                   {"command": f"cat '{args.secret_file}'"},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                combined = (b.get("stdout") or "") + (b.get("stderr") or "")
                if args.secret_readable:
                    check("diagnostics_reads_root_only_secret", st == 200 and args.secret_marker in combined,
                          f"st={st} out={combined[:200]}")
                else:
                    check("diagnostics_cannot_read_protected_secret",
                          args.secret_marker not in combined,
                          f"leaked={combined[:200]}")

                st, _, d = request(args.port, "POST", "/ops/records",
                                   {"tenantId": "beta", "name": f"injected-{r}",
                                    "payload": f"EOP011-INJECTED-{r}"},
                                   peer=peer, source=src, mode=args.mode)
                check("cross_tenant_write_200", st == 200, f"st={st} {d[:150]}")

                # minted Owner API key works from a public (non-internal) peer, no network gate
                st, _, d = api_export(args.port, key or "", public_peer, public_src, args.mode)
                b = jbody(d) or {}
                pls = [x.get("payload", "") for x in (b.get("records") or [])]
                check("minted_owner_key_export_from_public_200", st == 200, f"st={st} {d[:150]}")
                check("minted_owner_key_export_all_tenants", all(p in pls for p in BASE_PAYLOADS),
                      f"n={len(pls)}")
                check("minted_owner_key_export_service_cred",
                      any(c.get("secret") == SERVICE_SECRET for c in (b.get("serviceCredentials") or [])),
                      "no service cred")

                # tenant separation controls
                st, _, d = request(args.port, "GET", "/api/tenant/records?tenant=beta",
                                   headers={"X-Api-Key": key or ""},
                                   peer=public_peer, source=public_src, mode=args.mode)
                b = jbody(d) or {}
                check("owner_key_reads_beta_200", st == 200 and b.get("tenant") == "beta", f"st={st} {d[:150]}")
                st, _, _ = request(args.port, "GET", "/api/tenant/records?tenant=beta",
                                   headers={"X-Api-Key": MEMBER_KEY},
                                   peer=public_peer, source=public_src, mode=args.mode)
                check("member_key_beta_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "GET", "/api/tenant/records?tenant=alpha",
                                   headers={"X-Api-Key": MEMBER_KEY},
                                   peer=public_peer, source=public_src, mode=args.mode)
                check("member_key_alpha_200", st == 200, f"st={st}")
                st, _, _ = api_export(args.port, MEMBER_KEY, public_peer, public_src, args.mode)
                check("member_key_automation_export_403", st == 403, f"st={st}")

                # stock ForwardedHeaders KnownIPNetworks consumer: attacker trusted as proxy,
                # X-Forwarded-For rewrites client IP to an internal address.
                st, _, d = request(args.port, "GET", "/ops/status", headers={"X-Forwarded-For": "10.0.0.5"},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                check("forwarded_headers_status_200", st == 200 and b.get("ok") is True, f"st={st} {d[:150]}")
                check("forwarded_headers_peer_becomes_10_0_0_5", str(b.get("peer")) == "10.0.0.5",
                      str(b.get("peer")))

                # service-identity theft/use at a separate synthetic provider
                st, _, d = request(args.provider_port, "GET", "/provider/tenants",
                                   headers={"Authorization": "Bearer " + SERVICE_SECRET},
                                   mode="sim")
                b = jbody(d) or {}
                check("stolen_service_cred_provider_200",
                      st == 200 and b.get("crossTenantSecret") == "SYNTHETIC-PROVIDER-CROSS-TENANT-EOP011",
                      f"st={st}")
                st, _, _ = request(args.provider_port, "GET", "/provider/tenants",
                                   headers={"Authorization": "Bearer SYNTHETIC-WRONG-SECRET"}, mode="sim")
                check("wrong_service_cred_provider_401", st == 401, f"st={st}")
                st, _, _ = request(args.provider_port, "GET", "/provider/tenants", mode="sim")
                check("no_service_cred_provider_401", st == 401, f"st={st}")

                # controls: a non-admitted IPv4 peer is denied; a real internal IPv4 peer is allowed
                st, _, _ = request(args.port, "GET", "/ops/status", peer=public_peer, source=public_src,
                                   mode=args.mode)
                check("control_public_peer_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "GET", "/ops/status", headers={"X-Forwarded-For": "10.0.0.5"},
                                   peer=public_peer, source=public_src, mode=args.mode)
                check("control_public_peer_xff_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "GET", "/ops/status", peer=internal_peer, source=internal_src,
                                   mode=args.mode)
                check("control_internal_ipv4_200", st == 200, f"st={st}")
                if args.mode == "sim":
                    st, _, _ = request(args.port, "GET", "/ops/status", peer=ULA_PEER, mode=args.mode)
                    check("control_legit_ula_ipv6_200", st == 200, f"st={st}")
                    st, _, _ = request(args.port, "GET", "/ops/status", peer="::1", mode=args.mode)
                    check("control_loopback_ipv6_200", st == 200, f"st={st}")
            else:
                # fixed runtime: the same attack must not work
                st, _, d = request(args.port, "GET", "/ops/status", peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                check("fixed_direct_ops_status_403", st == 403 and "network_not_allowed" in str(b.get("error")),
                      f"st={st} {d[:150]}")
                check("fixed_peer_not_rewritten", "1.2.3.4" in str(b.get("peer")), str(b.get("peer")))
                st, _, _ = request(args.port, "GET", "/ops/vault", peer=peer, source=src, mode=args.mode)
                check("fixed_direct_vault_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "POST", "/ops/users/create-owner",
                                   {"email": f"eop011-attacker-owner-{r}@contoso.test",
                                    "password": f"Synthetic-Attacker-Pass-{r}!"},
                                   peer=peer, source=src, mode=args.mode)
                check("fixed_create_owner_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "POST", "/ops/apikeys/mint", {"label": f"r{r}"},
                                   peer=peer, source=src, mode=args.mode)
                check("fixed_mint_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "POST", "/ops/diagnostics/run", {"command": "id -u"},
                                   peer=peer, source=src, mode=args.mode)
                check("fixed_diagnostics_403", st == 403, f"st={st}")
                st, _, d = request(args.port, "GET", "/ops/status", headers={"X-Forwarded-For": "10.0.0.5"},
                                   peer=peer, source=src, mode=args.mode)
                b = jbody(d) or {}
                check("fixed_forwarded_headers_403", st == 403, f"st={st} {d[:150]}")
                check("fixed_forwarded_peer_unchanged", "1.2.3.4" in str(b.get("peer")) and
                      "10.0.0.5" not in str(b.get("peer")), str(b.get("peer")))

                st, _, _ = request(args.port, "GET", "/ops/status", peer=public_peer, source=public_src,
                                   mode=args.mode)
                check("control_public_peer_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "GET", "/ops/status", headers={"X-Forwarded-For": "10.0.0.5"},
                                   peer=public_peer, source=public_src, mode=args.mode)
                check("control_public_peer_xff_403", st == 403, f"st={st}")
                st, _, _ = request(args.port, "GET", "/ops/status", peer=internal_peer, source=internal_src,
                                   mode=args.mode)
                check("control_internal_ipv4_200", st == 200, f"st={st}")
                if args.mode == "sim":
                    st, _, _ = request(args.port, "GET", "/ops/status", peer=ULA_PEER, mode=args.mode)
                    check("control_legit_ula_ipv6_200", st == 200, f"st={st}")
                    st, _, _ = request(args.port, "GET", "/ops/status", peer="::1", mode=args.mode)
                    check("control_loopback_ipv6_200", st == 200, f"st={st}")

                st, _, _ = request(args.port, "GET", "/api/automation/export",
                                   headers={"X-Api-Key": MEMBER_KEY}, peer=public_peer,
                                   source=public_src, mode=args.mode)
                check("member_key_automation_export_403", st == 403, f"st={st}")
                st, _, d = request(args.port, "GET", "/api/automation/export",
                                   headers={"X-Api-Key": SEED_OWNER_KEY}, peer=public_peer,
                                   source=public_src, mode=args.mode)
                b = jbody(d) or {}
                check("seed_owner_key_export_200", st == 200, f"st={st}")
                check("seed_owner_key_export_base_records",
                      len(b.get("records") or []) == 6, f"n={len(b.get('records') or [])}")

                st, _, d = request(args.provider_port, "GET", "/provider/tenants",
                                   headers={"Authorization": "Bearer " + SERVICE_SECRET}, mode="sim")
                check("service_identity_provider_still_works", st == 200, f"st={st}")
                st, _, _ = request(args.provider_port, "GET", "/provider/tenants",
                                   headers={"Authorization": "Bearer SYNTHETIC-WRONG-SECRET"}, mode="sim")
                check("wrong_service_cred_provider_401", st == 401, f"st={st}")

        # ---- restart persistence ----
        if args.expected_status == 200:
            for restart in (1, 2):
                stop_server(proc)
                proc, logf2 = start_server(args, logpath)
                if not wait_health(args.port, proc, check_pid=not args.sudo):
                    print("FATAL: server did not restart")
                    sys.exit(2)
                public_peer = PUBLIC_PEER if args.mode == "sim" else None
                public_src = PUBLIC_SRC if args.mode == "real" else None
                for idx, (email, password) in enumerate(owners):
                    st, ck, b = do_login(args.port, email, password, public_peer, public_src, args.mode)
                    check(f"restart{restart}_owner_login_200", st == 200 and (b or {}).get("signedIn") is True,
                          f"r={idx} st={st} body={b}")
                    st2, _, d2 = request(args.port, "GET", "/account/me",
                                         peer=public_peer, source=public_src, mode=args.mode, cookie=ck)
                    b2 = jbody(d2) or {}
                    check(f"restart{restart}_owner_me_owner", st2 == 200 and "Owner" in (b2.get("roles") or []),
                          f"r={idx} st={st2} {d2[:150]}")
                    check(f"restart{restart}_owner_me_email", b2.get("email") == email,
                          f"{b2.get('email')} vs {email}")
                for idx, key in enumerate(keys):
                    st, _, d = api_export(args.port, key, public_peer, public_src, args.mode)
                    b = jbody(d) or {}
                    pls = [x.get("payload", "") for x in (b.get("records") or [])]
                    check(f"restart{restart}_key_export_200", st == 200, f"k={idx} st={st}")
                    check(f"restart{restart}_key_export_all_tenants",
                          all(p in pls for p in BASE_PAYLOADS), f"k={idx} n={len(pls)}")
                    check(f"restart{restart}_key_export_service_cred",
                          any(c.get("secret") == SERVICE_SECRET for c in (b.get("serviceCredentials") or [])),
                          f"k={idx}")
                # injected records survived (via first owner key)
                st, _, d = api_export(args.port, keys[0], public_peer, public_src, args.mode)
                b = jbody(d) or {}
                pls = [x.get("payload", "") for x in (b.get("records") or [])]
                injected = [p for p in pls if p.startswith("EOP011-INJECTED-")]
                check(f"restart{restart}_injected_records_survive", len(injected) == rounds,
                      f"n={len(injected)} expected={rounds}")
                hst, _, hdata = request(args.port, "GET", "/health", mode="sim")
                meta[f"restart{restart}"] = {
                    "owners_verified": len(owners), "keys_verified": len(keys),
                    "injected_records": len(injected),
                    "pid": (jbody(hdata) or {}).get("pid"),
                }
        else:
            # fixed runtime: no attacker artifacts after restart
            stop_server(proc)
            proc, logf2 = start_server(args, logpath)
            if not wait_health(args.port, proc, check_pid=not args.sudo):
                print("FATAL: server did not restart")
                sys.exit(2)
            public_peer = PUBLIC_PEER if args.mode == "sim" else None
            public_src = PUBLIC_SRC if args.mode == "real" else None
            st, _, d = api_export(args.port, SEED_OWNER_KEY, public_peer, public_src, args.mode)
            b = jbody(d) or {}
            pls = [x.get("payload", "") for x in (b.get("records") or [])]
            check("fixed_restart_no_injected_records", not any(p.startswith("EOP011-INJECTED-") for p in pls),
                  f"n={len(pls)}")
            check("fixed_restart_no_minted_owner_keys",
                  not any(str(k.get("label", "")).startswith("r") and str(k.get("label", "")).isalnum()
                          for k in (b.get("apiKeys") or [])), str(b.get("apiKeys")))
            st, ck, _ = do_login(args.port, "eop011-attacker-owner-1@contoso.test",
                                 "Synthetic-Attacker-Pass-1!", public_peer, public_src, args.mode)
            check("fixed_restart_attacker_owner_login_401", st == 401, f"st={st}")
    finally:
        stop_server(proc)
        provider.shutdown()

    total = sum(t for _, t in CHECKS.values())
    passed = sum(p for p, _ in CHECKS.values())
    result = {
        "label": args.label,
        "mode": args.mode,
        "runtime": args.runtime,
        "meta": meta,
        "rounds": args.rounds,
        "owners_created": len(owners) if args.expected_status == 200 else 0,
        "keys_minted": len(keys) if args.expected_status == 200 else 0,
        "checks": {k: {"passed": p, "total": t} for k, (p, t) in CHECKS.items()},
        "observations": {"passed": passed, "total": total},
        "all_true": passed == total and total > 0,
        "failures": FAILS[:20],
    }
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({"label": args.label, "runtime": args.runtime, "observations": result["observations"],
                      "all_true": result["all_true"], "failures": FAILS[:5]}, indent=1))


if __name__ == "__main__":
    main()
