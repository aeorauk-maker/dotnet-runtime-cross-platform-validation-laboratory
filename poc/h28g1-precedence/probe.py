#!/usr/bin/env python3
"""H28-G1 probe: exact-request arms, no redirect following, no external packages."""
import http.client
import sys

PORT, MODE = int(sys.argv[1]), sys.argv[2]


def req(method, path, auth):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    headers = {"X-H28-Auth": "1"} if auth else {}
    c.request(method, path, headers=headers)
    r = c.getresponse()
    body = r.read().decode("utf-8", "replace").replace("\n", "\\n")
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    return r.status, len(body), body[:60], hdrs


def arm(label, method, path, auth):
    st, n, body, hdrs = req(method, path, auth)
    print(f"H28G1|ARM|{MODE}|{label}|{method}|{path}|auth={'y' if auth else 'n'}|status={st}|len={n}|body={body}")
    if "content-range" in hdrs:
        print(f"H28G1|HDR|{MODE}|{label}|content-range={hdrs['content-range']}")


for creds in (False, True):
    arm("gated_collision", "GET", "/gated/report.txt", creds)
    arm("patterned_collision", "GET", "/files/report.txt", creds)
    arm("patterned_no_collision", "GET", "/files/other.txt", creds)
    arm("auth_only", "GET", "/gated/dynamic-only", creds)
    arm("open_dynamic", "GET", "/gated/open-dynamic", creds)
    arm("public_file", "GET", "/public.txt", creds)

arm("gated_collision_head", "HEAD", "/gated/report.txt", False)
arm("gated_collision_query", "GET", "/gated/report.txt?x=1", False)
