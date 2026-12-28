#!/usr/bin/env python3
"""R3 NativeAOT harness: publishes nothing itself; runs an already-published synthetic
NativeAOT binary and measures RDG's filter-status gate. Loopback only, synthetic data."""
import argparse, http.client, json, os, signal, subprocess, sys, time

CODES = [399, 400, 401, 403, 422, 500]

def req(port, method, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    c.request(method, path)
    r = c.getresponse(); b = r.read().decode("utf-8", "replace"); c.close()
    return r.status, b

def wait_stats(port, proc, timeout=45):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError("aot app exited early rc=%s" % proc.poll())
        try:
            s, b = req(port, "GET", "/stats")
            if s == 200: return b
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("aot app did not start")

def parse(text):
    d = {}
    for line in text.splitlines():
        if line.startswith("c:") and "=" in line:
            k, v = line[2:].split("=", 1); d[k] = int(v)
        elif "=" in line:
            k, v = line.split("=", 1); d[k] = v
    return d

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--port", type=int, default=5391)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--iters", type=int, default=25)
    a = ap.parse_args()
    env = dict(os.environ, PORT=str(a.port), DOTNET_CLI_TELEMETRY_OPTOUT="1")
    log = open(a.out + ".log", "w")
    proc = subprocess.Popen([a.exe], env=env, stdout=log, stderr=subprocess.STDOUT, cwd=os.path.dirname(a.exe))
    counts = {}
    try:
        first = parse(wait_stats(a.port, proc))
        rows = []
        for i in range(a.iters):
            for code in CODES:
                st, body = req(a.port, "GET", f"/m/{code}")
                rows.append({"i": i, "code": code, "status": st, "body": body, "handler_ran": f"HANDLER:{code}" in body})
            st, body = req(a.port, "GET", "/m/nonext/401")
            rows.append({"i": i, "code": 401, "kind": "nonext", "status": st, "body": body, "handler_ran": "NEXTHANDLER" in body, "filtered": "FILTERED" in body})
        final = parse(wait_stats(a.port, proc))
        stats = {"label": a.label, "exe": a.exe, "iters": a.iters, "meta": first, "counts": final,
                 "requests": len(rows),
                 "handler_ran_gt400": sum(1 for r in rows if r["code"] > 400 and r.get("kind") != "nonext" and r["handler_ran"]),
                 "handler_ran_400": sum(1 for r in rows if r["code"] == 400 and r["handler_ran"]),
                 "handler_ran_lt400": sum(1 for r in rows if r["code"] < 400 and r["handler_ran"]),
                 "nonext_handler_ran": sum(1 for r in rows if r.get("kind") == "nonext" and r["handler_ran"]),
                 "nonext_filtered": sum(1 for r in rows if r.get("kind") == "nonext" and r.get("filtered")),
                 "rows_gt400": sum(1 for r in rows if r["code"] > 400 and r.get("kind") != "nonext")}
        json.dump(stats, open(a.out, "w"), indent=1)
        print(json.dumps({k: stats[k] for k in ("label", "exe", "iters", "requests", "handler_ran_gt400", "handler_ran_400", "handler_ran_lt400", "nonext_handler_ran", "nonext_filtered", "rows_gt400")}, indent=1))
        print("meta:", json.dumps(first, indent=1))
    finally:
        try: proc.send_signal(signal.SIGTERM); proc.wait(timeout=5)
        except Exception:
            try: proc.kill()
            except Exception: pass
        log.close()

if __name__ == "__main__":
    main()
