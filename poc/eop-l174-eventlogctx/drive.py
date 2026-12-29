import http.cookiejar
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request

MAIN_NAMES = [
    "attack_enable_200",
    "attack_trigger_200",
    "attack_result_found",
    "attack_handler_observed_alice",
    "attack_handler_admin_true",
    "attack_handler_allowed",
    "attack_admin_key_present",
    "attack_admin_api_200",
    "attack_admin_secret",
    "attack_admin_users_3",
    "attack_disable_200",
    "member_start_enable_200",
    "member_start_trigger_200",
    "member_start_result_found",
    "member_start_handler_observed_mallory",
    "member_start_handler_admin_false",
    "member_start_handler_allowed_false",
    "member_start_admin_key_absent",
    "member_start_disable_200",
    "suppressed_enable_200",
    "suppressed_trigger_200",
    "suppressed_result_found",
    "suppressed_handler_observed_null",
    "suppressed_handler_admin_false",
    "suppressed_handler_allowed_false",
    "suppressed_admin_key_absent",
    "suppressed_disable_200",
    "baseline_enable_200",
    "baseline_trigger_200",
    "baseline_result_found",
    "baseline_handler_observed_alice",
    "baseline_handler_admin_true",
    "baseline_handler_allowed",
    "baseline_admin_key_present",
    "baseline_disable_200",
]

BOUNDARY_NAMES = [
    "control_member_admin_enable_403",
    "control_member_admin_trigger_403",
    "control_anon_member_trigger_401",
    "control_admin_login_wrong_token_401",
    "control_admin_api_no_key_401",
    "control_admin_api_wrong_key_403",
]


def main():
    if len(sys.argv) < 2:
        print("usage: drive.py <tfm> [N]", file=sys.stderr)
        return 2
    tfm = sys.argv[1]
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    if tfm not in ("net10.0", "net11.0") or not (1 <= n <= 25):
        print(f"invalid tfm={tfm} N={n}", file=sys.stderr)
        return 2

    root = os.path.dirname(os.path.abspath(__file__))
    dll = os.path.join(root, "bin", "Release", tfm, "EventLogLab.dll")
    if not os.path.exists(dll):
        print(f"missing {dll}", file=sys.stderr)
        return 2

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    base = f"http://127.0.0.1:{port}"

    setup = secrets.token_hex(16)
    source = "EOPL174Src" + secrets.token_hex(4)
    log_path = os.path.join(root, f"server-{tfm}.log")
    result_path = os.path.join(root, f"result-{tfm}-N{n}.json")

    state = {
        "tfm": tfm,
        "N": n,
        "source": source,
        "logName": "Application",
        "runtime": None,
        "health": None,
        "counts": {name: 0 for name in MAIN_NAMES + BOUNDARY_NAMES},
        "main_expected_counter_count": len(MAIN_NAMES),
        "boundary_control_counter_count": len(BOUNDARY_NAMES),
        "http_requests": 0,
        "cleanup_status": None,
        "cleanup_source_gone": None,
        "samples": {},
        "trial_errors": [],
        "error": None,
        "failed": [],
        "server_log_tail": "",
    }

    def inc(name):
        if name not in state["counts"]:
            state["counts"][name] = 0
        state["counts"][name] += 1

    def note(message):
        print(message, flush=True)

    class Session:
        def __init__(self):
            jar = http.cookiejar.CookieJar()
            self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        def raw_call(self, method, path, body=None, headers=None):
            data = None
            hdrs = dict(headers or {})
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
            try:
                with self.opener.open(req, timeout=30) as response:
                    return response.status, response.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                return exc.code, exc.read().decode("utf-8", "replace")

    def counted(session, method, path, body=None, headers=None):
        state["http_requests"] += 1
        return session.raw_call(method, path, body=body, headers=headers)

    def parse_json(text):
        try:
            return json.loads(text)
        except Exception:
            return None

    def field(obj, camel, pascal=None):
        if not isinstance(obj, dict):
            return None
        if camel in obj:
            return obj[camel]
        if pascal and pascal in obj:
            return obj[pascal]
        return None

    def redacted_sample(obj, extra=None):
        if not isinstance(obj, dict):
            return {"response": obj, "extra": extra}
        out = dict(obj)
        key = out.pop("adminKey", None)
        if "AdminKey" in out:
            key = out.pop("AdminKey")
        out["adminKeyPresent"] = bool(key)
        if extra:
            out.update(extra)
        return out

    proc = None
    log_file = None
    pre_cleanup_attempted = False

    try:
        log_file = open(log_path, "wb")
        env = dict(
            os.environ,
            DOTNET_CLI_TELEMETRY_OPTOUT="1",
            DOTNET_NOLOGO="1",
            ASPNETCORE_ENVIRONMENT="Production",
            EOP_SETUP_TOKEN=setup,
            EOP_EVENT_LOG="Application",
            EOP_EVENT_SOURCE=source,
        )
        proc = subprocess.Popen(
            ["dotnet", dll, "--urls", base],
            cwd=root,
            env=env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )

        anon = Session()
        health = None
        for _ in range(160):
            if proc.poll() is not None:
                break
            try:
                status, text = anon.raw_call("GET", "/health")
                if status == 200:
                    health = parse_json(text)
                    break
            except Exception:
                pass
            time.sleep(0.25)

        if health is None:
            raise RuntimeError("app did not become healthy")

        state["health"] = health
        state["runtime"] = health.get("runtime")
        note(f"HEALTH runtime={state['runtime']} eventLogAssemblyVersion={health.get('eventLogAssemblyVersion')} source={source}")

        admin = Session()
        member = Session()

        status, text = counted(admin, "GET", "/login-admin", headers={"X-EOP-SETUP": setup})
        if status != 200:
            raise RuntimeError(f"admin login failed: {status} {text[:300]}")
        status, text = counted(member, "GET", "/login-member")
        if status != 200:
            raise RuntimeError(f"member login failed: {status} {text[:300]}")

        bad_admin = Session()
        status, text = counted(
            bad_admin,
            "GET",
            "/login-admin",
            headers={"X-EOP-SETUP": "wrong-" + secrets.token_hex(8)},
        )
        if status == 401:
            inc("control_admin_login_wrong_token_401")

        status, _ = counted(member, "POST", "/admin/enable/999")
        if status == 403:
            inc("control_member_admin_enable_403")

        status, _ = counted(member, "POST", "/admin/trigger/999")
        if status == 403:
            inc("control_member_admin_trigger_403")

        status, _ = counted(anon, "POST", "/member/trigger/999")
        if status == 401:
            inc("control_anon_member_trigger_401")

        status, _ = counted(anon, "GET", "/api/admin/users")
        if status == 401:
            inc("control_admin_api_no_key_401")

        status, _ = counted(
            anon,
            "GET",
            "/api/admin/users",
            headers={"X-EOP-Admin-Key": "wrong-" + secrets.token_hex(8)},
        )
        if status == 403:
            inc("control_admin_api_wrong_key_403")

        for index in range(n):
            worker_id = 1 + index

            status, _ = counted(admin, "POST", f"/admin/enable/{worker_id}")
            if status == 200:
                inc("attack_enable_200")

            status, text = counted(member, "POST", f"/member/trigger/{worker_id}")
            if status == 200:
                inc("attack_trigger_200")
                result = parse_json(text)
                if isinstance(result, dict):
                    inc("attack_result_found")
                    observed = field(result, "observed", "Observed")
                    is_admin = field(result, "isAdmin", "IsAdmin")
                    allowed = field(result, "allowed", "Allowed")
                    key = field(result, "adminKey", "AdminKey")
                    if observed == "alice":
                        inc("attack_handler_observed_alice")
                    if is_admin is True:
                        inc("attack_handler_admin_true")
                    if allowed is True:
                        inc("attack_handler_allowed")
                    if isinstance(key, str) and key:
                        inc("attack_admin_key_present")
                        api_status, api_text = counted(
                            anon,
                            "GET",
                            "/api/admin/users",
                            headers={"X-EOP-Admin-Key": key},
                        )
                        if api_status == 200:
                            inc("attack_admin_api_200")
                            if "ADMIN_EXPORT_SYNTHETIC_EVENTLOG_L174" in api_text:
                                inc("attack_admin_secret")
                            body = parse_json(api_text)
                            users = body.get("users") if isinstance(body, dict) else None
                            if isinstance(users, list) and len(users) == 3:
                                inc("attack_admin_users_3")
                            if worker_id == 1:
                                state["samples"]["attack"] = redacted_sample(
                                    result,
                                    {
                                        "adminApiStatus": api_status,
                                        "adminApiBody": body,
                                    },
                                )
                        elif worker_id == 1:
                            state["samples"]["attack"] = redacted_sample(
                                result,
                                {"adminApiStatus": api_status, "adminApiBody": api_text},
                            )
                    elif worker_id == 1:
                        state["samples"]["attack"] = redacted_sample(result)
                else:
                    state["trial_errors"].append(f"attack parse failure id={worker_id}: {text[:200]}")
            elif len(state["trial_errors"]) < 20:
                state["trial_errors"].append(f"attack trigger id={worker_id}: {status} {text[:200]}")

            status, _ = counted(admin, "POST", f"/admin/disable/{worker_id}")
            if status == 200:
                inc("attack_disable_200")

            worker_id = 26 + index
            status, _ = counted(member, "POST", f"/member/enable/{worker_id}")
            if status == 200:
                inc("member_start_enable_200")

            status, text = counted(member, "POST", f"/member/trigger/{worker_id}")
            if status == 200:
                inc("member_start_trigger_200")
                result = parse_json(text)
                if isinstance(result, dict):
                    inc("member_start_result_found")
                    if field(result, "observed", "Observed") == "mallory":
                        inc("member_start_handler_observed_mallory")
                    if field(result, "isAdmin", "IsAdmin") is False:
                        inc("member_start_handler_admin_false")
                    if field(result, "allowed", "Allowed") is False:
                        inc("member_start_handler_allowed_false")
                    if not field(result, "adminKey", "AdminKey"):
                        inc("member_start_admin_key_absent")
                    if index == 0:
                        state["samples"]["member_start"] = redacted_sample(result)
            elif len(state["trial_errors"]) < 20:
                state["trial_errors"].append(f"member_start trigger id={worker_id}: {status} {text[:200]}")

            status, _ = counted(admin, "POST", f"/admin/disable/{worker_id}")
            if status == 200:
                inc("member_start_disable_200")

            worker_id = 51 + index
            status, _ = counted(admin, "POST", f"/admin/enable-suppress/{worker_id}")
            if status == 200:
                inc("suppressed_enable_200")

            status, text = counted(member, "POST", f"/member/trigger/{worker_id}")
            if status == 200:
                inc("suppressed_trigger_200")
                result = parse_json(text)
                if isinstance(result, dict):
                    inc("suppressed_result_found")
                    if field(result, "observed", "Observed") is None:
                        inc("suppressed_handler_observed_null")
                    if field(result, "isAdmin", "IsAdmin") is False:
                        inc("suppressed_handler_admin_false")
                    if field(result, "allowed", "Allowed") is False:
                        inc("suppressed_handler_allowed_false")
                    if not field(result, "adminKey", "AdminKey"):
                        inc("suppressed_admin_key_absent")
                    if index == 0:
                        state["samples"]["suppressed"] = redacted_sample(result)
            elif len(state["trial_errors"]) < 20:
                state["trial_errors"].append(f"suppressed trigger id={worker_id}: {status} {text[:200]}")

            status, _ = counted(admin, "POST", f"/admin/disable/{worker_id}")
            if status == 200:
                inc("suppressed_disable_200")

            worker_id = 76 + index
            status, _ = counted(admin, "POST", f"/admin/enable/{worker_id}")
            if status == 200:
                inc("baseline_enable_200")

            status, text = counted(admin, "POST", f"/admin/trigger/{worker_id}")
            if status == 200:
                inc("baseline_trigger_200")
                result = parse_json(text)
                if isinstance(result, dict):
                    inc("baseline_result_found")
                    if field(result, "observed", "Observed") == "alice":
                        inc("baseline_handler_observed_alice")
                    if field(result, "isAdmin", "IsAdmin") is True:
                        inc("baseline_handler_admin_true")
                    if field(result, "allowed", "Allowed") is True:
                        inc("baseline_handler_allowed")
                    key = field(result, "adminKey", "AdminKey")
                    if isinstance(key, str) and key:
                        inc("baseline_admin_key_present")
                    if index == 0:
                        state["samples"]["baseline"] = redacted_sample(result)
            elif len(state["trial_errors"]) < 20:
                state["trial_errors"].append(f"baseline trigger id={worker_id}: {status} {text[:200]}")

            status, _ = counted(admin, "POST", f"/admin/disable/{worker_id}")
            if status == 200:
                inc("baseline_disable_200")

    except Exception as exc:
        state["error"] = f"{type(exc).__name__}: {exc}"
        print(traceback.format_exc(), file=sys.stderr)
    finally:
        # The cleanup endpoint removes the event source and disables monitoring.
        try:
            if proc is not None and proc.poll() is None and state["health"] is not None:
                pre_cleanup_attempted = True
                cleanup_session = Session()
                status, text = counted(
                    cleanup_session,
                    "GET",
                    "/cleanup",
                    headers={"X-EOP-SETUP": setup},
                )
                state["cleanup_status"] = status
                body = parse_json(text)
                if isinstance(body, dict):
                    state["cleanup_source_gone"] = body.get("sourceGone")
                if status != 200:
                    note(f"CLEANUP status={status} body={text[:400]}")
        except Exception as exc:
            state["error"] = state["error"] or f"cleanup: {type(exc).__name__}: {exc}"
            print(traceback.format_exc(), file=sys.stderr)

        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=10)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass
        if log_file is not None:
            log_file.close()

        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                log_text = fh.read()
            state["server_log_tail"] = log_text[-6000:]
        except Exception:
            pass

        failed = []
        for name in MAIN_NAMES:
            actual = state["counts"].get(name, 0)
            if actual != n:
                failed.append(f"{name}={actual} expected={n}")
        for name in BOUNDARY_NAMES:
            actual = state["counts"].get(name, 0)
            if actual != 1:
                failed.append(f"{name}={actual} expected=1")
        if state["cleanup_status"] != 200:
            failed.append(f"cleanup_status={state['cleanup_status']} expected=200")
        if state["cleanup_source_gone"] is not True:
            failed.append(f"cleanup_source_gone={state['cleanup_source_gone']} expected=True")
        if state["runtime"] is None:
            failed.append("runtime_missing")
        if state["error"]:
            failed.append("error_present")
        state["failed"] = failed

        with open(result_path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
        print(json.dumps(state, indent=2, sort_keys=True), flush=True)
        note(f"RESULT_FILE {result_path}")
        return 0 if not failed else 2


if __name__ == "__main__":
    sys.exit(main())
