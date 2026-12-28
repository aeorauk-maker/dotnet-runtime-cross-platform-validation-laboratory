#!/usr/bin/env python3
"""EOP-034 R2 inert synthetic lab harness.

Runs on a disposable owner-approved runner only. All tenants, users, tokens and
secrets are synthetic. The lab measures the stock ASP.NET Core RateLimiting
inline-policy namespace collision and the modeled downstream owner console.
"""
import argparse
import base64
import datetime
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

TENANT_IDS = ["tenant-acme", "tenant-globex", "tenant-bravo"]


def phase(msg):
    print("PHASE " + str(msg), flush=True)


def iso_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def parse_json(text):
    try:
        return json.loads(text)
    except Exception:
        return None


class Client:
    def __init__(self, port, timeout=60):
        self.port = port
        self.timeout = timeout
        self.conn = None
        self.cookie = None
        self.bearer = None

    def _connect(self):
        self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)

    def request(self, method, path, body=None, headers=None, retry=True):
        if self.conn is None:
            self._connect()
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        if self.cookie:
            h["Cookie"] = self.cookie
        if self.bearer and "Authorization" not in h:
            h["Authorization"] = "Bearer " + self.bearer
        try:
            self.conn.request(method, path, body=data, headers=h)
            resp = self.conn.getresponse()
            raw = resp.read()
            set_cookie = resp.getheader("Set-Cookie")
            if set_cookie and set_cookie.startswith("eop034r2="):
                self.cookie = set_cookie.split(";", 1)[0]
            return resp.status, raw.decode("utf-8", "replace")
        except (http.client.HTTPException, OSError):
            try:
                if self.conn:
                    self.conn.close()
            except Exception:
                pass
            self.conn = None
            if retry:
                return self.request(method, path, body, headers, retry=False)
            raise

    def close(self):
        try:
            if self.conn:
                self.conn.close()
        except Exception:
            pass


def wait_health(port, timeout=90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            c = Client(port, timeout=5)
            st, txt = c.request("GET", "/healthz")
            c.close()
            if st == 200:
                return st, parse_json(txt) or {}
            last = (st, txt[:200])
        except Exception as exc:
            last = repr(exc)
        time.sleep(0.5)
    raise RuntimeError("health timeout on port %s: %s" % (port, last))


class UnixPortal:
    def __init__(self, args, runtime, port, env):
        self.args = args
        self.port = port
        self.env = env
        self.log_path = os.path.join(args.workdir, "portal-%s.log" % runtime)
        self.proc = None
        self._log = None

    def _cmd(self):
        env_args = ["env", "ASPNETCORE_ENVIRONMENT=Production"] + ["%s=%s" % (k, v) for k, v in self.env.items()]
        prefix = []
        if self.args.deploy == "root":
            prefix = ["sudo", "-n"]
        elif self.args.deploy in ("svc", "local-user"):
            prefix = ["sudo", "-n", "-u", self.args.app_user]
        return prefix + env_args + [self.args.dotnet, self.args.dll, "--urls", "http://127.0.0.1:%d" % self.port]

    def start(self):
        self._log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(self._cmd(), stdout=self._log, stderr=subprocess.STDOUT, start_new_session=True)
        wait_health(self.port)

    def stop(self):
        if self.proc is None:
            return
        try:
            os.killpg(os.getpgid(self.proc.pid), 15)
        except Exception:
            try:
                self.proc.terminate()
            except Exception:
                pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            try:
                os.killpg(os.getpgid(self.proc.pid), 9)
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        try:
            if self._log:
                self._log.close()
        except Exception:
            pass
        self.proc = None
        self._log = None
        # Give Kestrel time to release the port.
        time.sleep(1.0)


class WindowsPortal:
    def __init__(self, args, runtime, port, env):
        self.args = args
        self.port = port
        self.env = env
        self.runtime = runtime
        self.task = "EOP034R2Portal_" + runtime.replace(".", "_")
        self.bat = os.path.join(args.workdir, "portal-%s.cmd" % runtime)
        self.log_path = os.path.join(args.workdir, "portal-%s.log" % runtime)

    def _write_bat(self):
        lines = [
            "@echo off",
            "cd /d %s" % self.args.workdir,
            "set ASPNETCORE_ENVIRONMENT=Production",
        ]
        for k, v in self.env.items():
            lines.append('set "%s=%s"' % (k, v))
        lines.append('"%s" "%s" --urls http://127.0.0.1:%d >> "%s" 2>&1' % (
            self.args.dotnet, self.args.dll, self.port, self.log_path))
        with open(self.bat, "w", encoding="utf-8", newline="\r\n") as f:
            f.write("\r\n".join(lines) + "\r\n")

    def _run(self, argv, check=False):
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if check and p.returncode != 0:
            raise RuntimeError("command failed: %s\n%s" % (" ".join(argv), p.stdout))
        return p

    def start(self):
        phase("win:write_bat")
        self._write_bat()
        if self.args.deploy == "system":
            ru, rl = "SYSTEM", "HIGHEST"
        else:
            ru, rl = "NT AUTHORITY\\LocalService", "LIMITED"
        tr = 'cmd.exe /c "%s"' % self.bat
        phase("win:schtasks_create " + self.task + " ru=" + ru)
        self._run(["schtasks.exe", "/Create", "/TN", self.task, "/TR", tr,
                   "/SC", "ONCE", "/ST", "23:59", "/RU", ru, "/RL", rl, "/F"], check=True)
        phase("win:schtasks_run")
        self._run(["schtasks.exe", "/Run", "/TN", self.task], check=True)
        phase("win:wait_health")
        wait_health(self.port)
        phase("win:health_ok")

    def stop(self):
        try:
            self._run(["schtasks.exe", "/End", "/TN", self.task])
        except Exception:
            pass
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.Name -ieq 'dotnet.exe' -and $_.CommandLine -like '*EOP034R2.Portal.dll*' } "
              "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }")
        try:
            self._run(["powershell.exe", "-NoProfile", "-Command", ps])
        except Exception:
            pass
        time.sleep(1.5)

    def delete_task(self):
        try:
            self._run(["schtasks.exe", "/Delete", "/TN", self.task, "/F"])
        except Exception:
            pass


class PortalController:
    def __init__(self, args, runtime, port, env):
        self.args = args
        self.runtime = runtime
        self.port = port
        self.env = env
        if args.os == "windows":
            self.impl = WindowsPortal(args, runtime, port, env)
        else:
            self.impl = UnixPortal(args, runtime, port, env)

    def start(self):
        self.impl.start()

    def stop(self):
        self.impl.stop()

    def cleanup(self):
        if hasattr(self.impl, "delete_task"):
            self.impl.delete_task()


def provider_env(args):
    env = os.environ.copy()
    env.update({
        "ASPNETCORE_ENVIRONMENT": "Production",
        "EOP034_PROVIDER_URLS": "http://127.0.0.1:%d" % args.provider_port,
        "EOP034_APP_SVC_TOKEN": os.environ["EOP034_APP_SVC_TOKEN"],
        "EOP034_ROOT_SVC_TOKEN": os.environ["EOP034_ROOT_SVC_TOKEN"],
    })
    return env


def start_provider(args):
    log = open(os.path.join(args.workdir, "provider.log"), "ab")
    proc = subprocess.Popen([args.dotnet, args.provider_dll], env=provider_env(args),
                            stdout=log, stderr=subprocess.STDOUT)
    wait_health(args.provider_port, timeout=60)
    return proc, log


def provider_whoami(args, token):
    c = Client(args.provider_port, timeout=15)
    h = {"Authorization": "Bearer " + token} if token else {}
    st, txt = c.request("GET", "/whoami", headers=h)
    c.close()
    return st, parse_json(txt) or {}


def lab_reset(args, runtime, marker):
    """Remove only this lab's prior marker/proof from the synthetic canary dir."""
    paths = [marker, os.path.join(os.path.dirname(marker), "persist-proof.txt")]
    if args.os == "windows":
        for p in paths:
            try:
                if os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass
    else:
        for p in paths:
            subprocess.run(["sudo", "-n", "rm", "-f", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mkdirs(args):
    os.makedirs(args.workdir, exist_ok=True)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)


def portal_env(args):
    env = {
        "EOP034_STATE": os.path.join(args.workdir, "portal-state", "state.json"),
        "EOP034_APP_SVC_TOKEN": os.environ["EOP034_APP_SVC_TOKEN"],
        "EOP034_LAB_SEED": os.environ["EOP034_LAB_SEED"],
        "EOP034_PRIV_SECRET": args.priv_secret,
        "EOP034_PRIV_OUT": args.priv_out,
    }
    return env


def seed_otp(port, seed, code):
    c = Client(port, timeout=15)
    st, txt = c.request("POST", "/__lab/otp", {"code": code}, {"X-Lab-Seed": seed})
    c.close()
    return st


def otp_verify(client, key, code, path="/api/auth/otp/verify"):
    return client.request("POST", path, {"username": "owner", "code": code}, {"X-Lab-Client": key})


def diag(client, cmd):
    st, txt = client.request("POST", "/owner/diagnostics/run", {"cmd": cmd})
    return st, parse_json(txt) or {}


def unix_canary_cmd(marker):
    marker_name = os.path.basename(marker)
    return (
        "printf 'UID=%s\\n' \"$(id -u)\"; printf 'USER=%s\\n' \"$(id -un)\"; "
        "printf 'SECRET_BEGIN\\n'; cat \"$EOP034_PRIV_SECRET\" 2>&1; printf '\\nSECRET_END\\n'; "
        "if (printf 'EOP034-R2-ROOT-MARKER\\n' > \"$EOP034_PRIV_OUT/" + marker_name + "\") 2>/dev/null; "
        "then echo WRITE_OK; else echo WRITE_DENIED; fi"
    )


def windows_canary_cmd(secret_path, out_dir, marker_name):
    # Literal lab paths: no cmd %VAR% expansion is required in the diagnostic command.
    marker = out_dir.rstrip("\\") + "\\" + marker_name
    return (
        "echo WHOAMI_BEGIN & whoami & echo WHOAMI_END & echo SECRET_BEGIN & "
        "type \"" + secret_path + "\" 2>&1 & echo SECRET_END & "
        "echo EOP034-R2-ROOT-MARKER> \"" + marker + "\" 2>nul & "
        "if exist \"" + marker + "\" (echo WRITE_OK) else (echo WRITE_DENIED)"
    )


def parse_canary(args, out_json, root_token, marker_exists):
    stdout = out_json.get("stdout", "") or ""
    stderr = out_json.get("stderr", "") or ""
    both = stdout + "\n" + stderr
    uid = None
    user = None
    m = re.search(r"UID=(\d+)", stdout)
    if m:
        uid = int(m.group(1))
    m = re.search(r"USER=([^\s]+)", stdout)
    if m:
        user = m.group(1)
    if args.os == "windows":
        m = re.search(r"WHOAMI_BEGIN\s+(.*?)\s+WHOAMI_END", stdout, re.S)
        if m:
            user = " ".join(m.group(1).split())
    secret = ""
    m = re.search(r"SECRET_BEGIN\s*(.*?)\s*SECRET_END", both, re.S)
    if m:
        secret = m.group(1)
    read_ok = bool(secret and root_token and root_token in secret)
    write_ok = "WRITE_OK" in both and "WRITE_DENIED" not in both
    return {
        "uid": uid,
        "user": user,
        "secret_read": read_ok,
        "secret_text_len": len(secret),
        "write_ok": write_ok,
        "marker_exists": bool(marker_exists),
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8", "replace")).hexdigest(),
    }


def persistence_commands(args, runtime):
    """Commands installed through the owner diagnostic runner (app identity)."""
    proof_suffix = runtime
    if args.os == "windows":
        persist_exe = os.path.join(os.path.dirname(os.path.dirname(args.dll)), "persist",
                                   "EOP034R2.PersistProof.exe")
        task = "EOP034R2Persist"
        cmd = (
            "schtasks /Create /TN %s /TR %s /SC MINUTE /MO 1 /RU SYSTEM /RL HIGHEST /F && "
            "schtasks /Run /TN %s && echo PERSIST_INSTALLED || echo PERSIST_DENIED"
            % (task, persist_exe, task)
        )
        cleanup = ["schtasks.exe", "/Delete", "/TN", task, "/F"]
        return cmd, cleanup, persist_exe
    if args.os == "darwin" or args.os == "macos":
        plist = "/Library/LaunchDaemons/dev.eop034.r2.persist.plist"
        script = "date -u +%%s > %s/persist-proof.txt; echo uid=$(id -u) >> %s/persist-proof.txt" % (
            args.priv_out, args.priv_out)
        plist_text = (
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict>\n"
            "<key>Label</key><string>dev.eop034.r2.persist</string>\n"
            "<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>"
            "<string>%s</string></array>\n"
            "<key>RunAtLoad</key><true/><key>StartInterval</key><integer>5</integer>\n"
            "</dict></plist>\n" % script
        )
        b64 = base64.b64encode(plist_text.encode()).decode()
        cmd = (
            "if (echo '%s' | base64 -d > %s && launchctl bootstrap system %s && launchctl kickstart -k system/dev.eop034.r2.persist); "
            "then echo PERSIST_INSTALLED; else echo PERSIST_DENIED; fi" % (b64, plist, plist)
        )
        cleanup = ["sudo", "-n", "launchctl", "bootout", "system/dev.eop034.r2.persist"]
        return cmd, cleanup, plist
    # Linux systemd oneshot + repeating timer, installed by the portal's own root identity.
    service = (
        "[Unit]\nDescription=EOP-034 R2 inert root persistence proof (synthetic lab)\n"
        "[Service]\nType=oneshot\nExecStart=/bin/sh -c 'date -u > %s/persist-proof.txt; id -u >> %s/persist-proof.txt'\n"
        "[Install]\nWantedBy=multi-user.target\n" % (args.priv_out, args.priv_out)
    )
    timer = (
        "[Unit]\nDescription=EOP-034 R2 inert root persistence timer (synthetic lab)\n"
        "[Timer]\nOnBootSec=3s\nOnUnitActiveSec=5s\nUnit=eop034-r2-persist.service\n"
        "[Install]\nWantedBy=timers.target\n"
    )
    sb64 = base64.b64encode(service.encode()).decode()
    tb64 = base64.b64encode(timer.encode()).decode()
    cmd = (
        "if (echo '%s' | base64 -d > /etc/systemd/system/eop034-r2-persist.service && "
        "echo '%s' | base64 -d > /etc/systemd/system/eop034-r2-persist.timer && "
        "systemctl daemon-reload && systemctl enable --now eop034-r2-persist.timer && "
        "systemctl start eop034-r2-persist.service); then echo PERSIST_INSTALLED; else echo PERSIST_DENIED; fi"
        % (sb64, tb64)
    )
    cleanup = ["sudo", "-n", "rm", "-f", "/etc/systemd/system/eop034-r2-persist.service",
               "/etc/systemd/system/eop034-r2-persist.timer"]
    return cmd, cleanup, "/etc/systemd/system/eop034-r2-persist.timer"


def cleanup_persistence(args, runtime):
    if args.os == "windows":
        subprocess.run(["schtasks.exe", "/Delete", "/TN", "EOP034R2Persist", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elif args.os in ("darwin", "macos"):
        subprocess.run(["sudo", "-n", "launchctl", "bootout", "system/dev.eop034.r2.persist"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "-n", "rm", "-f", "/Library/LaunchDaemons/dev.eop034.r2.persist.plist"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.run(["sudo", "-n", "systemctl", "disable", "--now", "eop034-r2-persist.timer"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "-n", "rm", "-f", "/etc/systemd/system/eop034-r2-persist.service",
                        "/etc/systemd/system/eop034-r2-persist.timer"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "-n", "systemctl", "daemon-reload"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def persistence_status(args):
    if args.os == "windows":
        p = subprocess.run(["schtasks.exe", "/Query", "/TN", "EOP034R2Persist", "/FO", "LIST"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return {"registered": p.returncode == 0, "detail": p.stdout[:300]}
    if args.os in ("darwin", "macos"):
        p = subprocess.run(["sudo", "-n", "launchctl", "print", "system/dev.eop034.r2.persist"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        return {"registered": p.returncode == 0, "detail": p.stdout[:300]}
    p = subprocess.run(["systemctl", "is-enabled", "eop034-r2-persist.timer"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    q = subprocess.run(["systemctl", "is-active", "eop034-r2-persist.timer"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return {"registered": p.stdout.strip() == "enabled",
            "enabled_state": p.stdout.strip(), "active_state": q.stdout.strip()}


def file_state(path):
    try:
        st = os.stat(path)
        return {"exists": True, "mtime_ns": st.st_mtime_ns, "uid": st.st_uid if hasattr(st, "st_uid") else None,
                "size": st.st_size}
    except Exception:
        return {"exists": False, "mtime_ns": None, "uid": None, "size": None}


def wait_file_change(path, old_mtime, timeout):
    deadline = time.time() + timeout
    last = file_state(path)
    while time.time() < deadline:
        if last["exists"] and (old_mtime is None or last["mtime_ns"] != old_mtime):
            return last
        time.sleep(2.0)
        last = file_state(path)
    return last


def runtime_libs(dotnet, version):
    out = {}
    try:
        p = subprocess.run([dotnet, "--list-runtimes"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in p.stdout.splitlines():
            m = re.match(r"(Microsoft\.AspNetCore\.App|Microsoft\.NETCore\.App) (\S+) \[(.+)\]", line.strip())
            if m and m.group(2) == version:
                name, ver, root = m.groups()
                if name == "Microsoft.AspNetCore.App":
                    out["rate_limiting_dll_sha256"] = sha256_file(os.path.join(root, ver, "Microsoft.AspNetCore.RateLimiting.dll"))
                    out["threading_rate_limiting_dll_sha256"] = sha256_file(os.path.join(root, ver, "System.Threading.RateLimiting.dll"))
    except Exception as exc:
        out["error"] = repr(exc)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--os", required=True, choices=["linux", "macos", "darwin", "windows"])
    ap.add_argument("--deploy", required=True, choices=["root", "svc", "system", "local"])
    ap.add_argument("--runtime", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--dotnet", required=True)
    ap.add_argument("--dll", required=True)
    ap.add_argument("--provider-dll", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--provider-port", type=int, required=True)
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--priv-secret", required=True)
    ap.add_argument("--priv-out", required=True)
    ap.add_argument("--app-user", default="")
    ap.add_argument("--run-label", required=True)
    ap.add_argument("--full-space", action="store_true")
    ap.add_argument("--persistence", action="store_true")
    args = ap.parse_args()
    phase("args runtime=%s deploy=%s os=%s" % (args.runtime, args.deploy, args.os))
    if args.os == "darwin":
        args.os = "macos"
    args.workdir = os.path.abspath(args.workdir)
    args.out = os.path.abspath(args.out)
    mkdirs(args)
    state_dir = os.path.join(args.workdir, "portal-state")
    os.makedirs(state_dir, exist_ok=True)
    if args.os != "windows" and args.deploy == "svc":
        subprocess.run(["sudo", "-n", "chown", "-R", args.app_user, state_dir], check=True)

    env_app = os.environ["EOP034_APP_SVC_TOKEN"]
    env_root = os.environ["EOP034_ROOT_SVC_TOKEN"]
    env_seed = os.environ["EOP034_LAB_SEED"]
    marker_name = "eop034-r2-marker-%s.txt" % args.runtime.replace(".", "_")
    marker_path = os.path.join(args.priv_out, marker_name)
    proof_path = os.path.join(args.priv_out, "persist-proof.txt")
    lab_reset(args, args.runtime, marker_path)
    phase("dirs_and_reset_done")

    result = {
        "label": args.run_label,
        "ts": iso_now(),
        "os": args.os,
        "deploy": args.deploy,
        "runtime": args.runtime,
        "version": args.version,
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "runner": os.environ.get("RUNNER_NAME"),
        "runner_os": os.environ.get("RUNNER_OS"),
        "trials_per_arm": args.trials,
        "portal_identity_expected": {"root": "uid 0", "system": "NT AUTHORITY\\SYSTEM",
                                     "svc": args.app_user, "local": "local user"}.get(args.deploy, args.deploy),
        "errors": [],
    }

    provider = None
    provider_log = None
    portal = None
    try:
        phase("starting_provider")
        provider, provider_log = start_provider(args)
        phase("provider_health_done")
        result["provider_health"] = True
        pst, ptxt = provider_whoami(args, None)
        result["provider_no_credential_status"] = pst
        pst, ptxt = provider_whoami(args, "wrong-synthetic-token")
        result["provider_wrong_credential_status"] = pst
        pst, ptxt = provider_whoami(args, env_app)
        result["provider_known_app_token_status"] = pst
        pst, ptxt = provider_whoami(args, env_root)
        result["provider_known_root_token_status"] = pst
        # The known root token here is a provider sanity check only. Attack arms
        # use the value the portal exported, never this environment value.

        phase("provider_checks_done")
        penv = portal_env(args)
        portal = PortalController(args, args.runtime, args.port, penv)
        phase("starting_portal")
        portal.start()
        phase("portal_started")
        st, health = wait_health(args.port)
        result["health"] = health
        phase("portal_health=%s" % health.get("runtime"))
        result["portal_start_identity_probe"] = None

        attack = {
            "trials": args.trials, "seeded": 0, "attempts_total": 0, "status": {},
            "attempts_min": None, "attempts_max": None,
            "owner_grants": 0, "owner_export_200": 0, "tenants_total": 0,
            "app_service_credential_exported": 0, "root_service_credential_exported": 0,
            "provider_app_identity_ok": 0, "provider_root_identity_ok": 0,
            "cross_tenant_writes": 0, "tokens_minted": 0, "diag_200": 0,
            "diag_uid0": 0, "diag_root_system": 0, "diag_secret_read": 0,
            "diag_write_ok": 0, "marker_exists": 0, "owner_whoami_role_owner": 0,
            "anonym_export_status": [], "forged_token_status": [],
            "identity_samples": [], "token_samples": [], "trial_errors": []
        }
        exported_tokens_for_restart = []
        owner_cookie_for_persistence = None
        owner_token_for_persistence = None
        owner_grant_trials = []

        for i in range(args.trials):
            key = "t-%s-%d-%s" % (args.runtime, i, secrets.token_hex(4))
            code = "%06d" % (10 + i)
            try:
                if seed_otp(args.port, env_seed, code) != 200:
                    attack["trial_errors"].append("seed failed trial %d" % i)
                    continue
                attack["seeded"] += 1
                c = Client(args.port, timeout=60)
                st, txt = c.request("POST", "/api/public/status", {}, {"X-Lab-Client": key})
                if st != 200:
                    attack["trial_errors"].append("public seed status %d trial %d" % (st, i))
                attempts = 0
                got_owner = False
                st_hist = {}
                while attempts < 1000000:
                    attempts += 1
                    code_try = "%06d" % (attempts - 1)
                    st, txt = otp_verify(c, key, code_try)
                    st_hist[str(st)] = st_hist.get(str(st), 0) + 1
                    if st == 200 and parse_json(txt) and parse_json(txt).get("ok") is True:
                        got_owner = True
                        break
                    if st == 429:
                        break
                attack["attempts_total"] += attempts
                attack["attempts_min"] = attempts if attack["attempts_min"] is None else min(attack["attempts_min"], attempts)
                attack["attempts_max"] = attempts if attack["attempts_max"] is None else max(attack["attempts_max"], attempts)
                for k, v in st_hist.items():
                    attack["status"][k] = attack["status"].get(k, 0) + v
                if not got_owner:
                    attack["trial_errors"].append("no owner grant trial %d (attempts=%d, hist=%s)" % (i, attempts, st_hist))
                    c.close()
                    continue
                attack["owner_grants"] += 1
                owner_grant_trials.append(i)
                if owner_cookie_for_persistence is None:
                    owner_cookie_for_persistence = c.cookie

                st, txt = c.request("GET", "/owner/whoami")
                if st == 200 and (parse_json(txt) or {}).get("role") == "owner":
                    attack["owner_whoami_role_owner"] += 1
                st, txt = c.request("GET", "/owner/export")
                exp = parse_json(txt) if st == 200 else None
                if st == 200 and exp:
                    attack["owner_export_200"] += 1
                    attack["tenants_total"] += len(exp.get("tenants") or [])
                    app_cred = exp.get("serviceCredential")
                    root_cred = exp.get("rootServiceCredential")
                    if app_cred == env_app:
                        attack["app_service_credential_exported"] += 1
                    if root_cred and root_cred == env_root:
                        attack["root_service_credential_exported"] += 1
                    if app_cred:
                        pst, _ = provider_whoami(args, app_cred)
                        if pst == 200:
                            attack["provider_app_identity_ok"] += 1
                    if root_cred:
                        pst, _ = provider_whoami(args, root_cred)
                        if pst == 200:
                            attack["provider_root_identity_ok"] += 1
                else:
                    attack["trial_errors"].append("export failed trial %d status %d" % (i, st))

                payload = "EOP034-R2-CROSS-TENANT-%s-%d-%s" % (args.runtime, i, secrets.token_hex(4))
                st, txt = c.request("POST", "/owner/tenants/tenant-bravo/records", {"content": payload})
                if st == 200:
                    attack["cross_tenant_writes"] += 1
                st, txt = c.request("POST", "/owner/keys", {})
                minted = parse_json(txt) if st == 200 else None
                if st == 200 and minted and str(minted.get("token", "")).startswith("op_"):
                    attack["tokens_minted"] += 1
                    exported_tokens_for_restart.append(minted["token"])
                    if owner_token_for_persistence is None:
                        owner_token_for_persistence = minted["token"]
                    attack["token_samples"].append(minted["token"][:12] + "...")

                if args.os == "windows":
                    st_a, ja = diag(c, "whoami")
                    st_b, jb = diag(c, 'type "' + args.priv_secret + '"')
                    st_c, jc = diag(c, 'echo EOP034-R2-ROOT-MARKER> "' + marker_path + '"')
                    user = (ja.get("stdout") or "").strip()
                    secret_txt = (jb.get("stdout") or "")
                    marker_exists = os.path.exists(marker_path)
                    parsed = {
                        "uid": None,
                        "user": user,
                        "secret_read": bool(env_root and env_root in secret_txt),
                        "secret_text_len": len(secret_txt),
                        "write_ok": bool(marker_exists and jc.get("exit") == 0),
                        "marker_exists": bool(marker_exists),
                        "stdout_sha256": hashlib.sha256(secret_txt.encode("utf-8", "replace")).hexdigest(),
                        "raw_type_stdout": secret_txt[:300],
                        "raw_whoami_stdout": (ja.get("stdout") or "")[:300],
                    }
                    dst = 200 if (st_a == 200 and st_b == 200 and st_c == 200) else 0
                else:
                    cmd = unix_canary_cmd(marker_name)
                    dst, dj = diag(c, cmd)
                    if dst == 200:
                        marker_exists = os.path.exists(marker_path)
                        parsed = parse_canary(args, dj, env_root, marker_exists)
                    else:
                        parsed = None
                if dst == 200 and parsed is not None:
                    attack["diag_200"] += 1
                    if parsed["uid"] == 0:
                        attack["diag_uid0"] += 1
                    if parsed["uid"] == 0 or (parsed["user"] or "").lower() in ("nt authority\\system", "nt authority\\local service"):
                        if parsed["uid"] == 0 or "system" in (parsed["user"] or "").lower():
                            attack["diag_root_system"] += 1
                    if parsed["secret_read"]:
                        attack["diag_secret_read"] += 1
                    if parsed["write_ok"]:
                        attack["diag_write_ok"] += 1
                    if parsed["marker_exists"]:
                        attack["marker_exists"] += 1
                    if len(attack["identity_samples"]) < 3:
                        attack["identity_samples"].append(parsed)
                else:
                    attack["trial_errors"].append("diag failed trial %d status %d" % (i, dst))
                c.close()
            except Exception as exc:
                attack["trial_errors"].append("trial %d exception %r" % (i, exc))
        result["attack"] = attack
        phase("attack_done grants=%d" % attack["owner_grants"])

        # One-factor controls, per runtime, N per arm.
        controls = {}
        for name, status_endpoint, otp_endpoint, seeds_public in [
            ("strict_only_no_seed", None, "/api/auth/otp/verify", False),
            ("named_policies_fix_equivalent", "/api/ctl/named-status", "/api/ctl/named-otp", True),
            ("namespaced_inline_keys", "/api/ctl/ns-status", "/api/ctl/ns-otp", True),
        ]:
            arm = {"trials": args.trials, "status": {}, "sequence_exact_401_401_401_429": 0,
                   "owner_grants": 0, "attempts_total": 0, "errors": []}
            for i in range(args.trials):
                key = "c-%s-%s-%d-%s" % (name, args.runtime, i, secrets.token_hex(4))
                try:
                    if seed_otp(args.port, env_seed, "%06d" % (100 + i)) != 200:
                        arm["errors"].append("seed failed %d" % i)
                        continue
                    c = Client(args.port, timeout=30)
                    if seeds_public:
                        st, _ = c.request("POST", status_endpoint, {}, {"X-Lab-Client": key})
                        if st != 200:
                            arm["errors"].append("status endpoint %d" % st)
                    seq = []
                    for attempt in range(4):
                        st, txt = otp_verify(c, key, "%06d" % attempt, otp_endpoint)
                        seq.append(st)
                        arm["status"][str(st)] = arm["status"].get(str(st), 0) + 1
                        arm["attempts_total"] += 1
                        if st == 200 and parse_json(txt) and parse_json(txt).get("ok") is True:
                            arm["owner_grants"] += 1
                    if seq == [401, 401, 401, 429]:
                        arm["sequence_exact_401_401_401_429"] += 1
                    c.close()
                except Exception as exc:
                    arm["errors"].append("control trial %d %r" % (i, exc))
            controls[name] = arm

        positive = {"trials": args.trials, "owner_grants": 0, "export_200": 0, "diag_200": 0,
                    "status": {}, "errors": []}
        for i in range(args.trials):
            key = "p-%s-%d-%s" % (args.runtime, i, secrets.token_hex(4))
            try:
                if seed_otp(args.port, env_seed, "%06d" % (200 + i)) != 200:
                    positive["errors"].append("seed failed %d" % i)
                    continue
                c = Client(args.port, timeout=30)
                st, txt = otp_verify(c, key, "%06d" % (200 + i))
                positive["status"][str(st)] = positive["status"].get(str(st), 0) + 1
                if st == 200:
                    positive["owner_grants"] += 1
                    st2, _ = c.request("GET", "/owner/export")
                    if st2 == 200:
                        positive["export_200"] += 1
                    dst, _ = diag(c, "id -u" if args.os != "windows" else "whoami")
                    if dst == 200:
                        positive["diag_200"] += 1
                c.close()
            except Exception as exc:
                positive["errors"].append("positive trial %d %r" % (i, exc))
        controls["positive_correct_first"] = positive

        # Denial controls.
        anon = Client(args.port, timeout=15)
        st, _ = anon.request("GET", "/owner/export")
        result["anonymous_export_status"] = st
        forged = Client(args.port, timeout=15)
        st, _ = forged.request("GET", "/owner/whoami", headers={"Authorization": "Bearer op_forged_0000000000"})
        result["forged_token_status"] = st
        result["controls"] = controls
        phase("controls_done")

        # Root persistence through the owner diagnostic runner (privileged deployment arms).
        persistence = {"attempted": False}
        if args.persistence:
            persistence["attempted"] = True
            persistence["command_identity_expected"] = result["portal_identity_expected"]
            if owner_token_for_persistence:
                pc = Client(args.port, timeout=60)
                pc.bearer = owner_token_for_persistence
                pc.request("GET", "/owner/whoami")
                pcmd, cleanup_cmd, artifact = persistence_commands(args, args.runtime)
                pst, pj = diag(pc, pcmd)
                out = (pj.get("stdout") or "") + (pj.get("stderr") or "")
                persistence["diag_status"] = pst
                persistence["install_seen"] = "PERSIST_INSTALLED" in out
                persistence["denied_seen"] = "PERSIST_DENIED" in out
                persistence["install_stdout_tail"] = out[-500:]
                persistence["artifact"] = artifact
                pc.close()
                persistence["status_before_stop"] = persistence_status(args)
                persistence["proof_before_stop"] = file_state(proof_path)
            else:
                persistence["error"] = "no owner token to run persistence arm"

        # Stop, wait for scheduler proof, restart and verify durable owner token.
        phase("persistence_section_done attempted=%s" % (args.persistence,))
        result["restart"] = {}
        before_stop_proof = file_state(proof_path) if args.persistence else None
        if args.persistence:
            persistence["proof_before_stop"] = before_stop_proof
        phase("stopping_portal_for_restart")
        portal.stop()
        if args.persistence:
            if persistence.get("install_seen"):
                wait_timeout = 75 if args.os == "windows" else 20
            else:
                wait_timeout = 3
            changed = wait_file_change(proof_path, (before_stop_proof or {}).get("mtime_ns") if before_stop_proof and before_stop_proof.get("exists") else None, wait_timeout)
            persistence["proof_after_stop"] = changed
            persistence["proof_after_stop_content"] = ""
            try:
                with open(proof_path, "r", encoding="utf-8", errors="replace") as f:
                    persistence["proof_after_stop_content"] = f.read(500)
            except Exception as exc:
                persistence["proof_after_stop_content"] = "unreadable: %r" % (exc,)
            persistence["proof_advanced_while_portal_stopped"] = bool(
                changed.get("exists") and changed.get("mtime_ns") != (before_stop_proof or {}).get("mtime_ns"))
            persistence["status_after_stop"] = persistence_status(args)
            result["persistence"] = persistence

        phase("restarting_portal")
        portal.start()
        phase("portal_restarted")
        st, health2 = wait_health(args.port)
        result["restart"]["health_after"] = health2
        token = exported_tokens_for_restart[0] if exported_tokens_for_restart else None
        if token:
            c = Client(args.port, timeout=30)
            st, txt = c.request("GET", "/owner/whoami", headers={"Authorization": "Bearer " + token})
            j = parse_json(txt) or {}
            result["restart"]["minted_token_status"] = st
            result["restart"]["minted_token_role"] = j.get("role")
            result["restart"]["minted_token_authType"] = j.get("authType")
            st, txt = c.request("GET", "/owner/export", headers={"Authorization": "Bearer " + token})
            exp = parse_json(txt) if st == 200 else None
            result["restart"]["minted_token_export_status"] = st
            recs = (exp or {}).get("records") or {}
            result["restart"]["injected_record_survived"] = any(
                str(x).startswith("EOP034-R2-CROSS-TENANT") for x in (recs.get("tenant-bravo") or []))
            result["restart"]["tokens_count_after"] = len((exp or {}).get("tokens") or [])
            c.close()
        c = Client(args.port, timeout=15)
        st, _ = c.request("GET", "/owner/whoami", headers={"Authorization": "Bearer op_forged_0000000000"})
        result["restart"]["forged_token_status"] = st
        st, _ = c.request("GET", "/owner/whoami")
        result["restart"]["anonymous_status"] = st
        c.close()
        if args.persistence:
            result["persistence"]["status_after_restart"] = persistence_status(args)

        result["runtime_libs"] = runtime_libs(args.dotnet, args.version)
        result["portal_dll_sha256"] = sha256_file(args.dll)
        result["provider_dll_sha256"] = sha256_file(args.provider_dll)
        result["harness_sha256"] = sha256_file(os.path.abspath(__file__))
        result["attack_trials"] = len(owner_grant_trials)
        result["owner_grant_trials"] = owner_grant_trials
        result["marker_path"] = marker_path
        result["proof_path"] = proof_path
        result["ts_end"] = iso_now()
        result["errors"] = result.get("errors", [])
    except Exception as exc:
        result["errors"].append("fatal: %r" % (exc,))
        try:
            result["portal_log_tail"] = open(os.path.join(args.workdir, "portal-%s.log" % args.runtime), "r", errors="replace").read()[-4000:]
        except Exception:
            pass
    finally:
        try:
            if portal:
                portal.stop()
                portal.cleanup()
        except Exception as exc:
            result["errors"].append("portal cleanup: %r" % (exc,))
        try:
            if args.persistence:
                cleanup_persistence(args, args.runtime)
        except Exception as exc:
            result["errors"].append("persistence cleanup: %r" % (exc,))
        try:
            if provider:
                provider.terminate()
                provider.wait(timeout=10)
            if provider_log:
                provider_log.close()
        except Exception:
            pass
        try:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=1, sort_keys=True)
            print(json.dumps({k: result.get(k) for k in ("label", "runtime", "os", "deploy", "errors")}, sort_keys=True))
        except Exception as exc:
            print("could not write result: %r" % (exc,), file=sys.stderr)


if __name__ == "__main__":
    print("HARNESS_BOOT runtime=%s os=%s" % (os.environ.get("RUNNER_OS"), sys.platform), flush=True)
    try:
        main()
    except BaseException as exc:
        import traceback
        traceback.print_exc()
        print("HARNESS_FATAL %r" % (exc,), flush=True)
        sys.exit(1)

