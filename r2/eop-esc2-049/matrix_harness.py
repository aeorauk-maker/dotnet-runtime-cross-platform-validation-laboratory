#!/usr/bin/env python3
"""Synthetic/inert RDG vs RDF endpoint-filter status matrix harness (loopback only)."""
import argparse, http.client, json, os, signal, subprocess, sys, time, socket

CODES = [200, 201, 301, 399, 400, 401, 402, 403, 404, 405, 406, 409, 410, 413, 415, 418, 422, 429, 451, 499, 500, 501, 502, 503, 507]
ENDPOINTS = [
    ("get", "GET", "/m/get/{code}", None, "GETHANDLER"),
    ("async", "GET", "/m/async/{code}", None, "ASYNCHANDLER"),
    ("post", "POST", "/m/post/{code}", {"name": "x"}, "POSTHANDLER"),
    ("put", "PUT", "/m/put/{code}", {"name": "x"}, "PUTHDANDLER"),
    ("delete", "DELETE", "/m/delete/{code}", None, "DELETEHANDLER"),
    ("methods", "PATCH", "/m/methods/{code}", None, "METHODSHANDLER"),
    ("group", "GET", "/grp/{code}", None, "GROUPHANDLER"),
    ("two", "GET", "/m/two/{code}", None, "TWOHANDLER"),
    ("order", "GET", "/m/order/{code}", None, "ORDERHANDLER"),
    ("reset", "GET", "/m/reset/{code}", None, "RESETHANDLER"),
    ("400reset", "GET", "/m/400reset/{code}", None, "FOURHUNDREDRESETHANDLER"),
    ("nonext", "GET", "/m/nonext/{code}", None, "NEXTHANDLER"),
]

def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    b = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, b

def wait(port, proc, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError("app exited early rc=%s" % proc.poll())
        try:
            s, b = req(port, "GET", "/stats")
            if s == 200:
                return json.loads(b)
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("app did not start")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--port", type=int, default=5321)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--expect", choices=["rdg", "rdf", "fixed"], required=True)
    a = ap.parse_args()
    env = dict(os.environ, PORT=str(a.port), DOTNET_CLI_TELEMETRY_OPTOUT="1")
    log = open(a.out + ".log", "w")
    proc = subprocess.Popen(["dotnet", a.dll], env=env, stdout=log, stderr=subprocess.STDOUT, cwd=os.path.dirname(a.dll))
    try:
        first = wait(a.port, proc)
        rows = []
        for name, method, path, body, marker in ENDPOINTS:
            for code in CODES:
                p = path.replace("{code}", str(code))
                try:
                    status, text = req(a.port, method, p, body)
                    rows.append({"endpoint": name, "method": method, "code": code, "status": status,
                                 "body": text, "handler_ran": marker in text,
                                 "filtered": "FILTERED" in text, "error": None})
                except Exception as e:
                    rows.append({"endpoint": name, "method": method, "code": code, "status": None,
                                 "body": "", "handler_ran": False, "filtered": False, "error": repr(e)})
        # stock authorization ordering: default auth challenge / forbid runs before endpoint filters
        auth = []
        for code in (401, 403, 422):
            for hdr in ({}, {"X-Test-Role": "User"}, {"X-Test-Role": "Owner"}):
                try:
                    st, tx = req(a.port, "GET", f"/a/{code}", headers=hdr)
                    auth.append({"route": "requireauth", "code": code, "role": hdr.get("X-Test-Role", "anonymous"),
                                 "status": st, "body": tx, "handler_ran": "AUTHHANDLER" in tx})
                except Exception as e:
                    auth.append({"route": "requireauth", "code": code, "role": hdr.get("X-Test-Role", "anonymous"), "error": repr(e)})
            for hdr in ({}, {"X-Test-Role": "User"}):
                try:
                    st, tx = req(a.port, "GET", f"/a/filteronly/{code}", headers=hdr)
                    auth.append({"route": "filteronly", "code": code, "role": hdr.get("X-Test-Role", "anonymous"),
                                 "status": st, "body": tx, "handler_ran": "FILTERONLYHANDLER" in tx})
                except Exception as e:
                    auth.append({"route": "filteronly", "code": code, "role": hdr.get("X-Test-Role", "anonymous"), "error": repr(e)})
        final = wait(a.port, proc)
        counters = final.get("counters", {})
        # expected handler execution
        violations = []
        for r in rows:
            ep, code = r["endpoint"], r["code"]
            if r["error"]:
                violations.append({"kind": "request-error", "row": r}); continue
            if ep == "nonext":
                exp_ran, exp_status, exp_filtered = False, code, True
            elif ep == "400reset":
                exp_ran, exp_status, exp_filtered = False, 200, False
            elif ep == "reset":
                exp_ran, exp_status, exp_filtered = (code != 400) if a.expect in ("rdg", "rebuilt") else (code < 400), 200, False
            elif ep == "order":
                exp_ran, exp_status, exp_filtered = True, code, False
            else:
                exp_ran = (code != 400) if a.expect in ("rdg", "rebuilt") else (code < 400)
                exp_status = code
                exp_filtered = False
            if exp_ran != r["handler_ran"]:
                violations.append({"kind": "handler", "expected": exp_ran, "row": {k: r[k] for k in ("endpoint", "code", "status", "body", "handler_ran", "filtered")}})
            if exp_status != r["status"]:
                violations.append({"kind": "status", "expected": exp_status, "row": {k: r[k] for k in ("endpoint", "code", "status", "body")}})
            if exp_filtered != r["filtered"]:
                violations.append({"kind": "filtered", "expected": exp_filtered, "row": {k: r[k] for k in ("endpoint", "code", "body")}})
        summary = {
            "label": a.label, "expect": a.expect, "dll": a.dll, "iterations": 1,
            "request_count": len(rows) + len(auth), "generatedTypeCount": first.get("generatedTypeCount"),
            "framework": first.get("framework"), "os": first.get("os"), "uid": first.get("uid"),
            "user": first.get("user"), "pid": first.get("processId"),
            "handler_ran_greater_400": sum(1 for r in rows if r["code"] > 400 and r["handler_ran"]),
            "handler_ran_400": sum(1 for r in rows if r["code"] == 400 and r["handler_ran"]),
            "handler_ran_less_400": sum(1 for r in rows if r["code"] < 400 and r["handler_ran"]),
            "rows_greater_400": sum(1 for r in rows if r["code"] > 400),
            "violations": len(violations), "violation_details": violations[:20],
            "counters": counters, "rows": rows, "auth": auth,
        }
        json.dump(summary, open(a.out, "w"), indent=1)
        print(json.dumps({k: summary[k] for k in ("label", "expect", "generatedTypeCount", "framework", "os", "uid",
                                                    "request_count", "rows_greater_400", "handler_ran_greater_400",
                                                    "handler_ran_400", "handler_ran_less_400", "violations")}, indent=1))
    finally:
        try:
            proc.send_signal(signal.SIGTERM); proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log.close()

if __name__ == "__main__":
    main()
