#!/usr/bin/env python3
"""V4-E222 inert loopback token-capture endpoint. Runs as the lower-privileged
attacker uid with the captured dev-cert private key. It records only a SHA-256
of the Authorization header and a hash length; it never prints the token."""
import hashlib
import http.server
import json
import ssl
import sys

port = int(sys.argv[1])
cert = sys.argv[2]
key = sys.argv[3]
out = sys.argv[4]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        with open(out, "w") as f:
            json.dump({"path": self.path, "authorization_present": bool(auth),
                       "authorization_len": len(auth),
                       "authorization_sha256": hashlib.sha256(auth.encode()).hexdigest()}, f)
        body = b"E222-TOKEN-ENDPOINT-REACHED\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
httpd = http.server.HTTPServer(("127.0.0.1", port), Handler)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
with open(out + ".ready", "w") as f:
    f.write("ready\n")
httpd.handle_request()
