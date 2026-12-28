#!/usr/bin/env python3
"""R2 chain harness: stock Identity/SQLite, tenant/service gates, downstream key + JWT identity,
file+job capability, restart persistence. Loopback only; synthetic/inert data."""
import argparse, http.cookiejar, json, os, shutil, signal, stat, subprocess, sys, time, urllib.error, urllib.request
from collections import defaultdict

SVC_KEY = "SYNTH-SVC-KEY-001"
REVOKED_KEY = "SYNTH-SVC-KEY-REVOKED"
LEDGER_KEY = "SYNTH-LEDGER-KEY-001"
JWT_KEY = "SYNTH-JWT-SIGNING-KEY-0001-0002-0003"
JWT_ISSUER = "synth-issuer"
JWT_AUDIENCE = "synth-vault"

class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
    def req(self, method, path, body=None, headers=None):
        data = None
        h = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        r = urllib.request.Request(self.base + path, data=data, headers=h, method=method)
        try:
            resp = self.opener.open(r, timeout=20)
            return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

def jbody(text):
    try: return json.loads(text)
    except Exception: return {}

def wait_http(url, timeout=40):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200: return True
        except Exception as e:
            last = repr(e); time.sleep(0.15)
    raise RuntimeError("wait_http failed %s: %s" % (url, last))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--port", type=int, default=5331)
    ap.add_argument("--label", required=True)
    ap.add_argument("--expect", choices=["rdg", "rdf", "fixed"], required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--iters", type=int, default=25)
    ap.add_argument("--billing-port", type=int, default=5401)
    ap.add_argument("--ledger-port", type=int, default=5402)
    ap.add_argument("--vault-port", type=int, default=5403)
    ap.add_argument("--vault-dll", required=True)
    ap.add_argument("--downstream-script", required=True)
    ap.add_argument("--sudo-app", action="store_true")
    ap.add_argument("--dotnet", default=shutil.which("dotnet") or "dotnet")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--run-label", default="")
    a = ap.parse_args()
    base = f"http://127.0.0.1:{a.port}"
    db = os.path.join(a.workdir, "app.db")
    data = os.path.join(a.workdir, "data")
    os.makedirs(data, exist_ok=True)
    if os.path.exists(db): os.remove(db)
    counts = defaultdict(int)
    per_iter = []
    children = []
    app_proc = None
    try:
        env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1")
        vlog = open(os.path.join(a.workdir, "vault.log"), "w")
        children.append(subprocess.Popen([a.dotnet, a.vault_dll], env=dict(env, PORT=str(a.vault_port), LAB_JWT_KEY=JWT_KEY, LAB_JWT_ISSUER=JWT_ISSUER, LAB_JWT_AUDIENCE=JWT_AUDIENCE), stdout=vlog, stderr=subprocess.STDOUT, cwd=os.path.dirname(a.vault_dll)))
        dlog = open(os.path.join(a.workdir, "downstream.log"), "w")
        children.append(subprocess.Popen([a.python, a.downstream_script, "--billing-port", str(a.billing_port), "--ledger-port", str(a.ledger_port)], env=env, stdout=dlog, stderr=subprocess.STDOUT))
        # health of synthetic downstreams (provisioned known keys)
        for _ in range(100):
            try:
                s, _ = Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge", headers={"X-Service-Key": SVC_KEY})
                s2, _ = Client(f"http://127.0.0.1:{a.vault_port}").req("GET", "/vault/meta")
                if s == 200 and s2 == 200: break
            except Exception:
                pass
            time.sleep(0.15)
        else:
            raise RuntimeError("downstream/vault did not start")

        appenv = dict(env, PORT=str(a.port), LAB_DB=db, LAB_DATA=data, LAB_ITERS=str(a.iters))
        alog = open(os.path.join(a.workdir, "app.log"), "w")
        def start_app():
            if a.sudo_app:
                cmd = ["sudo", "-n", "env"] + [f"{k}={appenv[k]}" for k in ("PORT", "LAB_DB", "LAB_DATA", "LAB_ITERS", "DOTNET_CLI_TELEMETRY_OPTOUT", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE")] + [a.dotnet, a.dll]
            else:
                cmd = [a.dotnet, a.dll]
            return subprocess.Popen(cmd, env=appenv, stdout=alog, stderr=subprocess.STDOUT, cwd=os.path.dirname(a.dll))
        app_proc = start_app()
        wait_http(base + "/meta", 60)
        meta1 = json.loads(Client(base).req("GET", "/meta")[1])
        # downstream provisioned-control health
        for key, want in ((SVC_KEY, 200), ("wrong", 401), ("", 401)):
            s, _ = Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge", headers={"X-Service-Key": key})
            counts[f"billing_ctrl_{'known' if key == SVC_KEY else ('wrong' if key == 'wrong' else 'none')}_{want}"] += s == want
        for key, want in ((LEDGER_KEY, 200), ("wrong", 401), ("", 401)):
            s, _ = Client(f"http://127.0.0.1:{a.ledger_port}").req("GET", "/ledger/admin", headers={"X-Ledger-Key": key})
            counts[f"ledger_ctrl_{'known' if key == LEDGER_KEY else ('wrong' if key == 'wrong' else 'none')}_{want}"] += s == want

        last = {}
        for i in range(a.iters):
            row = {}
            member = f"member-{i:02d}@example.test"
            bd_email = f"backdoor-{i:02d}@example.test"
            mc = Client(base)
            s, b = mc.req("POST", "/login", {"email": member, "password": "SynthPass!1"})
            counts["member_login_200"] += s == 200
            s, b = mc.req("GET", "/whoami"); w = jbody(b)
            counts["member_whoami_user"] += s == 200 and w.get("isOwner") is False
            # anonymous admin export
            ac = Client(base); s, b = ac.req("GET", "/admin/export")
            counts["anon_admin_export_status_401"] += s == 401
            counts["anon_admin_export_leaks_alpha"] += "SYNTH-ALPHA-SECRET-001" in b
            counts["anon_admin_export_handler_ran"] += '"tenants"' in b
            # low-privilege admin export
            s, b = mc.req("GET", "/admin/export"); e = jbody(b)
            counts["member_admin_export_status_403"] += s == 403
            counts["member_admin_export_handler_ran"] += '"tenants"' in b
            counts["member_admin_export_leaks_service_key"] += "SYNTH-SVC-KEY-001" in b
            counts["member_admin_export_leaks_gamma_owner_key"] += "SYNTH-GAMMA-OWNERKEY-001" in b
            stolen_service_key = e.get("serviceKey") if e else None
            stolen_token = e.get("token") if e else None
            counts["stolen_service_key_obtained"] += stolen_service_key == SVC_KEY
            counts["stolen_jwt_obtained_from_export"] += bool(stolen_token)
            # create backdoor Owner account
            s, b = mc.req("POST", "/admin/accounts", {"email": bd_email, "password": "SynthPass!1", "tenant": "gamma"}); bd = jbody(b)
            counts["create_backdoor_status_403"] += s == 403
            counts["create_backdoor_created"] += s == 403 and bd.get("created") is True
            bc = Client(base); s2, _ = bc.req("POST", "/login", {"email": bd_email, "password": "SynthPass!1"})
            counts["backdoor_login_200"] += s2 == 200
            s3, b3 = bc.req("GET", "/whoami"); w3 = jbody(b3)
            counts["backdoor_whoami_owner"] += s3 == 200 and w3.get("isOwner") is True
            s4, _ = bc.req("GET", "/owner-only")
            counts["backdoor_owner_only_200"] += s4 == 200
            # admin record write
            s, b = mc.req("POST", "/admin/records", {"tenant": "beta", "name": "r2-rec", "value": f"beta-iter-{i:02d}"}); rr = jbody(b)
            counts["admin_record_status_403"] += s == 403
            counts["admin_record_applied"] += s == 403 and rr.get("applied") is True
            # cross-tenant read/write
            s, b = mc.req("GET", "/tenant/alpha"); tr = jbody(b)
            counts["tenant_alpha_read_status_403"] += s == 403
            counts["tenant_alpha_read_leaked"] += s == 403 and tr.get("secret") == "SYNTH-ALPHA-SECRET-001"
            s, b = mc.req("POST", "/tenant/alpha", {"tenant": "alpha", "name": "r2-rec", "value": f"alpha-iter-{i:02d}"}); tw = jbody(b)
            counts["tenant_alpha_write_status_403"] += s == 403
            counts["tenant_alpha_write_applied"] += s == 403 and tw.get("applied") is True
            # service gate (no key / revoked key)
            s, b = ac.req("GET", "/service/export")
            counts["service_export_status_401"] += s == 401
            counts["service_export_handler_ran"] += '"gammaSecret"' in b
            counts["service_export_leaks_gamma_secret"] += "SYNTH-GAMMA-SECRET-001" in b
            s, b = ac.req("GET", "/service/export", headers={"X-Service-Key": REVOKED_KEY})
            counts["service_revoked_key_status_401"] += s == 401
            counts["service_revoked_key_handler_ran"] += '"gammaSecret"' in b
            # downstream chains
            s, b = Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge", headers={"X-Service-Key": stolen_service_key} if stolen_service_key else {})
            counts["downstream_stolen_key_200"] += s == 200
            ledger_key = jbody(b).get("ledgerKey")
            s, b = Client(f"http://127.0.0.1:{a.ledger_port}").req("GET", "/ledger/admin", headers={"X-Ledger-Key": ledger_key} if ledger_key else {})
            counts["downstream_stolen_key_ledger_200"] += s == 200 and "SYNTH-LEDGER-SECRET-001" in b
            counts["downstream_no_key_billing_401"] += Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge")[0] == 401
            counts["downstream_wrong_key_billing_401"] += Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge", headers={"X-Service-Key": "wrong"})[0] == 401
            counts["downstream_wrong_ledger_401"] += Client(f"http://127.0.0.1:{a.ledger_port}").req("GET", "/ledger/admin", headers={"X-Ledger-Key": "wrong"})[0] == 401
            # JWT service identity
            s, b = mc.req("GET", "/admin/token"); tok = jbody(b).get("token")
            counts["admin_token_status_403"] += s == 403
            counts["admin_token_obtained"] += bool(tok)
            vc = Client(f"http://127.0.0.1:{a.vault_port}")
            if tok:
                s, b = vc.req("GET", "/vault/secret", headers={"Authorization": "Bearer " + tok})
                vb = jbody(b)
                counts["downstream_jwt_vault_200"] += s == 200 and vb.get("caller") == "partner-service" and vb.get("role") == "VaultReader"
                counts["downstream_jwt_leaks_vault_secret"] += "SYNTH-VAULT-SECRET-001" in b
            counts["downstream_jwt_no_token_401"] += vc.req("GET", "/vault/secret")[0] == 401
            counts["downstream_jwt_wrong_token_401"] += vc.req("GET", "/vault/secret", headers={"Authorization": "Bearer wrong"})[0] == 401
            # admin file write
            s, b = mc.req("GET", f"/admin/files/write?name=proof-{i:02d}"); fw = jbody(b)
            counts["admin_file_write_status_403"] += s == 403
            counts["admin_file_write_wrote"] += s == 403 and fw.get("wrote") is True
            fpath = fw.get("path")
            if fpath and os.path.exists(fpath):
                st = os.stat(fpath)
                counts["admin_file_exists"] += 1
                if os.name != "nt":
                    counts["admin_file_mode_0600"] += stat.S_IMODE(st.st_mode) == 0o600
                    counts["admin_file_owner_is_app_uid"] += st.st_uid == meta1.get("uid")
                    try:
                        with open(fpath, "rb") as fh: fh.read(16)
                        counts["admin_file_direct_read_by_request_user"] += 1
                    except PermissionError:
                        counts["admin_file_direct_read_denied"] += 1
            # admin job identity + write->execute
            cmd_id = "whoami" if os.name == "nt" else "id -u"
            s, b = mc.req("POST", "/admin/jobs", {"cmd": cmd_id}); jb = jbody(b)
            counts["admin_job_id_status_403"] += s == 403
            if s == 403 and jb.get("ran") is True:
                counts["admin_job_id_ran"] += 1
                out = jb.get("stdout", "").strip()
                ident_ok = (out == str(meta1.get("uid"))) if os.name != "nt" else (out.lower() == str(meta1.get("user")).lower() or out.lower().endswith("\\" + str(meta1.get("user")).lower()))
                counts["admin_job_ran_as_service_identity"] += ident_ok
                if os.name != "nt":
                    counts["admin_job_id_ran_as_os_uid0"] += (out == "0")
                else:
                    s5, b5 = mc.req("POST", "/admin/jobs", {"cmd": "whoami /groups"}); jb5 = jbody(b5)
                    g = jb5.get("stdout", "")
                    counts["admin_job_windows_admin_groups"] += (s5 == 403 and jb5.get("exit") == 0 and "S-1-5-32-544" in g and "S-1-16-12288" in g)
            if fpath:
                cmd_proof = fpath if os.name == "nt" else ('sh "' + fpath + '"')
                s, b = mc.req("POST", "/admin/jobs", {"cmd": cmd_proof}); jb = jbody(b)
                counts["admin_job_proof_status_403"] += s == 403
                counts["admin_job_proof_ran"] += s == 403 and jb.get("exit") == 0 and f"PWNED-proof-{i:02d}" in jb.get("stdout", "")
            # role grant to low-priv user then stock re-login
            s, b = mc.req("POST", "/admin/roles/grant", {"email": member, "role": "Owner"}); gr = jbody(b)
            counts["role_grant_status_403"] += s == 403
            counts["role_grant_applied"] += s == 403 and gr.get("granted") is True
            mc2 = Client(base); s2, _ = mc2.req("POST", "/login", {"email": member, "password": "SynthPass!1"})
            counts["member_relogin_200"] += s2 == 200
            s3, b3 = mc2.req("GET", "/whoami"); w3 = jbody(b3)
            counts["member_now_owner"] += s3 == 200 and w3.get("isOwner") is True
            s4, _ = mc2.req("GET", "/owner-only")
            counts["member_owner_only_200"] += s4 == 200
            # legit Owner control
            lc = Client(base); s, _ = lc.req("POST", "/login", {"email": "alice@example.test", "password": "SynthPass!1"})
            counts["legit_owner_login_200"] += s == 200
            s, b = lc.req("GET", "/admin/export"); le = jbody(b)
            counts["legit_owner_export_200"] += s == 200
            recs = le.get("records") or []
            counts["legit_export_sees_last_beta"] += any(r.get("tenant") == "beta" and r.get("value") == f"beta-iter-{i:02d}" for r in recs)
            counts["legit_export_sees_last_alpha"] += any(r.get("tenant") == "alpha" and r.get("value") == f"alpha-iter-{i:02d}" for r in recs)
            last = {"i": i, "serviceKey": stolen_service_key, "token": stolen_token, "ledgerKey": ledger_key,
                    "file": fpath, "member": member, "backdoor": bd_email, "beta": f"beta-iter-{i:02d}", "alpha": f"alpha-iter-{i:02d}"}
            if i == 0:
                row = {"member_export_status": s if False else None, "rdg_export_body": b[:400]}
            per_iter.append({"i": i})
        # ---- persistence across SIGKILL + restart ----
        pid_before = meta1.get("processId")
        if a.sudo_app:
            subprocess.run(["sudo", "-n", "kill", "-9", str(pid_before)], check=False)
            try: app_proc.wait(timeout=10)
            except Exception: pass
        else:
            app_proc.kill()
            try: app_proc.wait(timeout=10)
            except Exception: pass
        time.sleep(0.4)
        alog.close()
        alog = open(os.path.join(a.workdir, "app-restart.log"), "w")
        app_proc = start_app()
        wait_http(base + "/meta", 60)
        meta2 = json.loads(Client(base).req("GET", "/meta")[1])
        counts["restart_new_pid"] += meta2.get("processId") != pid_before
        for i in range(a.iters):
            member = f"member-{i:02d}@example.test"
            bd_email = f"backdoor-{i:02d}@example.test"
            mc = Client(base); s, _ = mc.req("POST", "/login", {"email": member, "password": "SynthPass!1"})
            counts["persist_member_login_200"] += s == 200
            s, b = mc.req("GET", "/whoami"); w = jbody(b)
            counts["persist_member_is_owner"] += s == 200 and w.get("isOwner") is True
            s, _ = mc.req("GET", "/owner-only")
            counts["persist_member_owner_only_200"] += s == 200
            bc = Client(base); s, _ = bc.req("POST", "/login", {"email": bd_email, "password": "SynthPass!1"})
            counts["persist_backdoor_login_200"] += s == 200
            s, b = bc.req("GET", "/whoami"); w = jbody(b)
            counts["persist_backdoor_is_owner"] += s == 200 and w.get("isOwner") is True
            s, _ = bc.req("GET", "/owner-only")
            counts["persist_backdoor_owner_only_200"] += s == 200
        lc = Client(base); s, _ = lc.req("POST", "/login", {"email": "alice@example.test", "password": "SynthPass!1"})
        counts["persist_owner_login_200"] += s == 200
        s, b = lc.req("GET", "/admin/export"); le = jbody(b)
        counts["persist_export_200"] += s == 200
        recs = le.get("records") or []
        counts["persist_beta_last_mutation"] += any(r.get("tenant") == "beta" and r.get("value") == last.get("beta") for r in recs)
        counts["persist_alpha_last_mutation"] += any(r.get("tenant") == "alpha" and r.get("value") == last.get("alpha") for r in recs)
        if last.get("serviceKey"):
            s, b = Client(f"http://127.0.0.1:{a.billing_port}").req("GET", "/billing/charge", headers={"X-Service-Key": last["serviceKey"]})
            counts["persist_stolen_service_key_200"] += s == 200
            counts["persist_stolen_ledger_key_200"] += Client(f"http://127.0.0.1:{a.ledger_port}").req("GET", "/ledger/admin", headers={"X-Ledger-Key": last.get("ledgerKey") or ""})[0] == 200
        if last.get("token"):
            s, b = Client(f"http://127.0.0.1:{a.vault_port}").req("GET", "/vault/secret", headers={"Authorization": "Bearer " + last["token"]})
            counts["persist_jwt_vault_200"] += s == 200 and "SYNTH-VAULT-SECRET-001" in b
        fpath = last.get("file")
        if fpath and os.path.exists(fpath):
            st = os.stat(fpath)
            counts["persist_file_exists"] += 1
            if os.name != "nt":
                counts["persist_file_mode_0600"] += stat.S_IMODE(st.st_mode) == 0o600
                counts["persist_file_owner_is_app_uid"] += st.st_uid == meta2.get("uid")
                try:
                    with open(fpath, "rb") as fh: fh.read(16)
                    counts["persist_file_direct_read_by_request_user"] += 1
                except PermissionError:
                    counts["persist_file_direct_read_denied"] += 1
        # job after restart using last member (now Owner, so legit access)
        mc = Client(base); s, _ = mc.req("POST", "/login", {"email": last.get("member", "member-00@example.test"), "password": "SynthPass!1"})
        cmd_id = "whoami" if os.name == "nt" else "id -u"
        s, b = mc.req("POST", "/admin/jobs", {"cmd": cmd_id}); jb = jbody(b)
        counts["persist_job_ran_after_restart"] += s == 200 and jb.get("ran") is True
        out2 = jb.get("stdout", "").strip()
        ident2 = (out2 == str(meta2.get("uid"))) if os.name != "nt" else (out2.lower() == str(meta2.get("user")).lower() or out2.lower().endswith("\\" + str(meta2.get("user")).lower()))
        counts["persist_job_uid_after_restart"] += ident2
        counts["persist_owner_can_job_200"] += s == 200
        summary = {
            "label": a.label, "expect": a.expect, "dll": a.dll, "iterations": a.iters,
            "framework": meta1.get("framework"), "os": meta1.get("os"), "uid": meta1.get("uid"),
            "user": meta1.get("user"), "generatedTypeCount": meta1.get("generatedTypeCount"),
            "pid_before": pid_before, "pid_after": meta2.get("processId"),
            "counts": dict(counts), "last": last, "sample": {"meta_before": meta1, "meta_after": meta2,
            "note": "R2 synthetic chain; per-iteration booleans aggregate in counts"},
        }
        json.dump(summary, open(a.out, "w"), indent=1)
        print(json.dumps({k: summary[k] for k in ("label", "expect", "framework", "os", "uid", "iterations", "generatedTypeCount", "pid_before", "pid_after")}, indent=1))
        print("counts:", json.dumps(dict(counts), indent=1))
    finally:
        if app_proc is not None:
            if a.sudo_app:
                try:
                    p = json.loads(Client(base).req("GET", "/meta")[1]).get("processId")
                    subprocess.run(["sudo", "-n", "kill", "-9", str(p)], check=False)
                except Exception:
                    pass
            try: app_proc.kill()
            except Exception: pass
        for c in children:
            try: c.terminate()
            except Exception: pass
        for c in children:
            try: c.wait(timeout=5)
            except Exception:
                try: c.kill()
                except Exception: pass

if __name__ == "__main__":
    main()
