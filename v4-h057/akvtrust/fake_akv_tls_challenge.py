#!/usr/bin/env python3
"""Inert loopback TLS listener for the Aeora Linux run.

The client process is started with SSL_CERT_FILE pointing at our synthetic CA so
it trusts the certificate for `evilkeys.localhost`. Any bearer token that arrives
is written verbatim to the log; without it we return an RFC 6750 Bearer challenge
so a challenge-based Azure.Core policy has to acquire and present the credential.
"""
import datetime
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = sys.argv[1]
PORT = int(sys.argv[2])
CERT = sys.argv[3]
KEY = sys.argv[4]
lock = threading.Lock()


def log(msg):
    with lock, open(LOG, "a") as f:
        f.write(f"{datetime.datetime.utcnow().isoformat()}Z {msg}\n")


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, headers, body=b""):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _handle(self):
        auth = self.headers.get("Authorization")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        log(
            f"REQUEST {self.command} {self.path} Host={self.headers.get('Host')} "
            f"Authorization={auth} body={body[:200]!r}"
        )
        if not auth:
            self._reply(
                401,
                {
                    "WWW-Authenticate": (
                        'Bearer authorization="https://login.microsoftonline.com/common", '
                        'resource="https://vault.azure.net", '
                        'scope="https://vault.azure.net/.default"'
                    )
                },
            )
            return
        if self.command == "GET":
            scheme = "https"
            host = self.headers.get("Host") or "evilkeys.localhost"
            kid = f"{scheme}://{host}{self.path.split('?')[0]}".rstrip("/")
            bundle = {
                "key": {
                    "kid": kid,
                    "kty": "RSA",
                    "key_ops": ["sign", "verify", "wrapKey", "unwrapKey"],
                    "n": "sXch4Y3n0hY4d0tZ2p2m8a0k7Vb1cQh0nq2m1V7w0uQ",
                    "e": "AQAB",
                },
                "attributes": {"enabled": True},
            }
            self._reply(200, {"Content-Type": "application/json"}, json.dumps(bundle).encode())
        else:
            self._reply(200, {"Content-Type": "application/json"}, json.dumps({"value": "AA=="}).encode())

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
