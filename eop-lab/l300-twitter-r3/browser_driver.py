#!/usr/bin/env python3
"""EOP-512 R3 real-browser flow (synthetic/inert; loopback only).

Uses headless Chrome via Playwright. The browser itself performs the stock challenge
(`/login/{arm}` -> 302 to the handler's default `https://api.twitter.com/oauth/authenticate
?oauth_token=...`). To avoid contacting the real service, the browser is pointed at a
local HTTP CONNECT proxy that answers only api.twitter.com:443 / api.x.com:443 with a
self-signed certificate for those names and an immediate 302 back to the loopback
callback carrying the synthetic oauth_token/oauth_verifier. The app's fake in-process
backchannel then answers request_token/access_token. The browser follows the callback
redirect and receives the HttpOnly LabAuth cookie through its normal cookie jar, then
loads the protected pages and performs same-origin JavaScript fetch() calls with cookies.
"""
import argparse
import json
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import urllib.parse
from collections import defaultdict
from pathlib import Path

from driver import free_port, start_server, stop_server, callback_path

ARMS = ["r1_fail_string", "default_twitter", "r1_allow"]
ACTIVE = {"arm": None, "port": None, "errors": [], "hosts": []}


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(20)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
            first = data.split(b"\r\n", 1)[0].decode("latin1")
            parts = first.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            host = parts[1]
            ACTIVE["hosts"].append(host)
            if not (host.lower().startswith("api.twitter.com:") or host.lower().startswith("api.x.com:")):
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(ACTIVE["cert"], ACTIVE["key"])
            tls = ctx.wrap_socket(self.request, server_side=True)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                req += chunk
            line = req.split(b"\r\n", 1)[0].decode("latin1")
            mp = line.split()
            path = mp[1] if len(mp) > 1 else "/"
            q = urllib.parse.parse_qs(urllib.parse.urlparse(path).query)
            token = q.get("oauth_token", [""])[0]
            arm = ACTIVE["arm"]
            port = ACTIVE["port"]
            target = (f"http://127.0.0.1:{port}{callback_path(arm)}"
                      f"?oauth_token={urllib.parse.quote(token)}&oauth_verifier=lab-verifier")
            resp = (f"HTTP/1.1 302 Found\r\nLocation: {target}\r\n"
                    f"Content-Length: 0\r\nConnection: close\r\n\r\n")
            tls.sendall(resp.encode("latin1"))
            try:
                tls.close()
            except Exception:
                pass
        except Exception as exc:  # noqa: BLE001
            ACTIVE["errors"].append(repr(exc))


class ThreadingServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def bump(c, name, cond):
    c[name] = c.get(name, 0) + (1 if cond else 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dll", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--tfm", default="")
    ap.add_argument("--iterations", type=int, default=5)
    ap.add_argument("--out", required=True)
    ap.add_argument("--dotnet", default="dotnet")
    args = ap.parse_args()

    from playwright.sync_api import sync_playwright

    dll = Path(args.dll).resolve()
    work = Path(args.work).resolve()
    out = Path(args.out).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    root = work / "root"

    cert = work / "proxy-cert.pem"
    key = work / "proxy-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1",
                    "-subj", "/CN=api.twitter.com",
                    "-addext", "subjectAltName=DNS:api.twitter.com,DNS:api.x.com"],
                   check=True, capture_output=True)
    ACTIVE["cert"] = str(cert)
    ACTIVE["key"] = str(key)

    proxy_port = free_port()
    proxy = ThreadingServer(("127.0.0.1", proxy_port), ProxyHandler)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()

    port = free_port()
    log = work / "server-browser.log"
    proc = start_server(dll, root, port, log, args.dotnet, harden="admit", instance="browser")
    result = {
        "tfm": args.tfm,
        "iterations_per_arm": args.iterations,
        "arms": {},
        "mode": "headless Chrome, local CONNECT proxy serves api.twitter.com/api.x.com authorize redirect; no real service contacted",
    }
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                channel="chrome", headless=True,
                args=["--ignore-certificate-errors", "--disable-background-networking",
                      "--disable-component-update", "--no-first-run"],
                proxy={"server": f"http://127.0.0.1:{proxy_port}",
                       "bypass": "127.0.0.1,localhost"})
            result["browser_version"] = browser.version
            for arm in ARMS:
                counts = defaultdict(int)
                samples = []
                uid = "999999" if arm in ("r1_allow", "b_cookie_validate_allow") else "424242"
                ACTIVE["arm"] = arm
                ACTIVE["port"] = port
                for i in range(args.iterations):
                    ctx = browser.new_context()
                    page = ctx.new_page()
                    resp = page.goto(f"http://127.0.0.1:{port}/login/{arm}",
                                     wait_until="domcontentloaded", timeout=60000)
                    bump(counts, "login_goto_ok", resp is not None)
                    after_admin_url = page.url
                    bump(counts, "final_url_admin", after_admin_url.endswith("/admin"))
                    body = page.content()
                    bump(counts, "admin_landing_text", "ADMIN_LANDING" in body)
                    cookies = ctx.cookies()
                    lab = next((c for c in cookies if c.get("name") == "LabAuth"), None)
                    bump(counts, "labauth_cookie_present", lab is not None)
                    bump(counts, "labauth_cookie_httponly", bool(lab and lab.get("httpOnly")))
                    bump(counts, "labauth_cookie_secure", bool(lab and lab.get("secure")))
                    bump(counts, "labauth_cookie_samesite", bool(lab and lab.get("sameSite")))

                    r_me = page.goto(f"http://127.0.0.1:{port}/app/me", wait_until="domcontentloaded")
                    b_me = r_me.text() if r_me is not None else ""
                    bump(counts, "app_me_200", r_me is not None and r_me.status == 200)
                    bump(counts, "app_me_json_authenticated", '"authenticated":true' in b_me)
                    bump(counts, "app_me_userid_expected", uid in b_me)

                    r_sec = page.goto(f"http://127.0.0.1:{port}/admin/secret", wait_until="domcontentloaded")
                    bump(counts, "admin_secret_200", r_sec is not None and r_sec.status == 200)
                    bump(counts, "admin_secret_text", r_sec is not None and
                          f"ADMIN_SECRET_TWITTER_FAIL_IGNORED|lab_{uid}|{uid}" in r_sec.text())

                    def js_get(u):
                        return page.evaluate("""async (u) => {
                            const r = await fetch(u, { credentials: 'include' });
                            return { status: r.status, text: await r.text() };
                        }""", u)

                    h = js_get(f"http://127.0.0.1:{port}/hardened/admin")
                    bump(counts, "hardened_403", h.get("status") == 403)
                    bump(counts, "hardened_200", h.get("status") == 200)
                    role = js_get(f"http://127.0.0.1:{port}/role/admin")
                    bump(counts, "role_403", role.get("status") == 403)
                    bump(counts, "role_200", role.get("status") == 200)
                    idp = js_get(f"http://127.0.0.1:{port}/idpolicy/admin")
                    bump(counts, "idpolicy_403", idp.get("status") == 403)
                    bump(counts, "idpolicy_200", idp.get("status") == 200)

                    # Same-origin JavaScript fetch with the browser's cookie jar.
                    js = page.evaluate("""async () => {
                        const r = await fetch('/app/tickets/T-1001/note', {
                          method: 'POST', credentials: 'include',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({ note: 'browser fetch synthetic note' })
                        });
                        return { status: r.status, text: await r.text() };
                    }""")
                    bump(counts, "js_fetch_note_201", js.get("status") == 201)
                    js2 = page.evaluate("""async () => {
                        const r = await fetch('/app/tickets', { credentials: 'include' });
                        const t = await r.text();
                        return { status: r.status, hasT1001: t.includes('T-1001'),
                                 hasTenantB: t.includes('tenant-b') };
                    }""")
                    bump(counts, "js_fetch_tickets_200", js2.get("status") == 200)
                    bump(counts, "js_fetch_cross_tenant", bool(js2.get("hasTenantB")))

                    if i == 0:
                        samples.append({
                            "final_url": after_admin_url,
                            "cookie": {k: lab.get(k) for k in ("name", "httpOnly", "secure", "sameSite", "domain", "path")} if lab else None,
                            "app_me_excerpt": b_me[:600],
                            "admin_secret_excerpt": (r_sec.text()[:200] if r_sec is not None else ""),
                            "js_fetch_note": js,
                        })
                    ctx.close()
                result["arms"][arm] = {"counts": dict(counts), "samples": samples}
            browser.close()
        result["proxy_hosts_seen"] = sorted(set(ACTIVE["hosts"]))
        result["proxy_errors"] = ACTIVE["errors"]
        result["state_audit"] = {
            "notes": len(json.loads((root / "state" / "notes.json").read_text())),
            "apikeys": len(json.loads((root / "state" / "apikeys.json").read_text())),
            "tickets": [t.get("id") for t in json.loads((root / "state" / "tickets.json").read_text())],
        }
    finally:
        stop_server(proc)
        proxy.shutdown()
        proxy.server_close()
        result["server_log_tail"] = Path(log).read_text(errors="replace")[-1500:]

    out.write_text(json.dumps(result, indent=1))
    print(json.dumps({"tfm": args.tfm, "browser": result.get("browser_version"),
                      "arms": ARMS, "iterations": args.iterations,
                      "proxy_hosts_seen": result.get("proxy_hosts_seen"),
                      "proxy_errors": result.get("proxy_errors"), "out": str(out)}, indent=1))


if __name__ == "__main__":
    main()
