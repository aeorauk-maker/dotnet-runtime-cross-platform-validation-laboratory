#!/usr/bin/env python3
"""Inert loopback TLS listener. Records the TLS SNI name the served client tries
to reach (the client rejects our synthetic self-signed certificate, so no bearer
token can be delivered; the SNI + GetToken call are the observations)."""
import datetime
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8899
CERT = sys.argv[3]
KEY = sys.argv[4]

lock = threading.Lock()


def log(msg):
    with lock, open(LOG, "a") as f:
        f.write(f"{datetime.datetime.utcnow().isoformat()}Z {msg}\n")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        log(f"HTTP GET {self.path} Host={self.headers.get('Host')} Authorization={self.headers.get('Authorization')}")
        data = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        log(f"HTTP POST {self.path} Host={self.headers.get('Host')} Authorization={self.headers.get('Authorization')} body={body[:200]!r}")
        data = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def handle_error(self, request, client_address):
        pass


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)

    def on_sni(sslsock, server_name, initial_ctx):
        log(f"TLS_CLIENTHELLO_SNI={server_name}")
        return None

    ctx.set_servername_callback(on_sni)
    srv = DualStackServer(("::", PORT), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
