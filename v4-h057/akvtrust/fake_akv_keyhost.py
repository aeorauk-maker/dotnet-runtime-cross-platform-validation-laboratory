#!/usr/bin/env python3
"""Inert loopback TLS host that answers the served provider's unauthenticated key
GET with a 200 key bundle, then records any POST body. Used to observe whether
the client transmits key material before/without authentication."""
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
    protocol_version = "HTTP/1.1"

    def _reply(self, status, headers, body=b""):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_body(self):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = []
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    continue
                size = int(line.split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(chunks)
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _handle(self):
        auth = self.headers.get("Authorization")
        headers_copy = {k: v for k, v in self.headers.items()}
        body = self._read_body()
        log(
            f"REQUEST {self.command} {self.path} Host={self.headers.get('Host')} "
            f"Authorization={auth} Content-Type={self.headers.get('Content-Type')} "
            f"Transfer-Encoding={self.headers.get('Transfer-Encoding')} "
            f"body_len={len(body)} body={body[:4000]!r} headers={headers_copy}"
        )
        if self.command == "GET":
            host = self.headers.get("Host") or "evilkeys.localhost"
            kid = f"https://{host}{self.path.split('?')[0]}".rstrip("/")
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
            self._reply(200, {"Content-Type": "application/json"},
                        json.dumps({"value": "AA=="}).encode())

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
