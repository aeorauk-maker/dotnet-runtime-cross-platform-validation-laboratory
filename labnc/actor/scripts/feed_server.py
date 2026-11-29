#!/usr/bin/env python3
"""Lab NuGet v3 (service index + flat container) origin over TLS or plain HTTP.

Records every request and whether it carried the configured Basic credential.
Lab only: inert credential, synthetic package, loopback listener.
"""
import argparse
import base64
import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER = "lab-victim"
PASSWORD = "lab-secret-031"


def log(path, record):
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    with open(path, "a") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "lab-feed/1.0"
    logpath = "/tmp/feed.jsonl"
    nupkg_path = ""
    nupkg_name = "contoso.build.helper.1.0.0.nupkg"
    package_id = "contoso.build.helper"
    version = "1.0.0"
    require_auth = True

    def log_message(self, fmt, *args):
        pass

    def _record(self, status, nbytes, note=""):
        auth = self.headers.get("Authorization", "")
        rec = {
            "event": "http",
            "method": self.command,
            "path": self.path.split("?")[0],
            "host": self.headers.get("Host", ""),
            "user_agent": self.headers.get("User-Agent", ""),
            "authorization_present": bool(auth),
            "authorization_sha256": __import__("hashlib").sha256(auth.encode()).hexdigest() if auth else None,
            "status": status,
            "response_bytes": nbytes,
            "note": note,
        }
        log(self.logpath, rec)

    def _send(self, status, body=b"", ctype="application/json", extra=None, note=""):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True
        self._record(status, len(body), note)

    def _authorized(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(auth[6:]).decode("utf-8", "replace")
        except Exception:
            return False
        return raw == f"{USER}:{PASSWORD}"

    def do_GET(self):
        if self.require_auth and not self._authorized():
            self._send(401, b"", extra={"WWW-Authenticate": 'Basic realm="lab-feed"'}, note="credential required")
            return

        path = self.path.split("?")[0]
        base = f"{self.server.scheme}://{self.headers.get('Host', 'svc-b.lab.test')}"
        if path == "/v3/index.json":
            body = json.dumps({
                "version": "3.0.0",
                "resources": [
                    {"@id": base + "/v3/flat/", "@type": "PackageBaseAddress/3.0.0"},
                ],
            }).encode()
            self._send(200, body, note="service index")
        elif path == f"/v3/flat/{self.package_id}/index.json":
            self._send(200, json.dumps({"versions": [self.version]}).encode(), note="version list")
        elif path == f"/v3/flat/{self.package_id}/{self.version}/{self.nupkg_name}":
            with open(self.nupkg_path, "rb") as f:
                body = f.read()
            self._send(200, body, ctype="application/octet-stream", note="package delivered")
        else:
            self._send(404, b"{}", note="unknown path")


class Server(ThreadingHTTPServer):
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--log", required=True)
    ap.add_argument("--nupkg", required=True)
    ap.add_argument("--nupkg-name", default=None)
    ap.add_argument("--package-id", default="contoso.build.helper")
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--scheme", default=None)
    a = ap.parse_args()

    Handler.logpath = a.log
    Handler.nupkg_path = a.nupkg
    Handler.package_id = a.package_id.lower()
    Handler.version = a.version
    Handler.nupkg_name = a.nupkg_name or f"{a.package_id.lower()}.{a.version}.nupkg"

    httpd = Server(("127.0.0.1", a.port), Handler)
    httpd.scheme = a.scheme or ("http" if a.plain else "https")
    if not a.plain:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=a.cert, keyfile=a.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        orig = httpd.get_request

        def get_request():
            try:
                return orig()
            except Exception as e:
                log(a.log, {"event": "tls_handshake_failed", "error": f"{type(e).__name__}: {e}"})
                raise

        httpd.get_request = get_request

    log(a.log, {"event": "listening", "port": a.port, "plain": bool(a.plain)})
    httpd.serve_forever()


if __name__ == "__main__":
    main()
