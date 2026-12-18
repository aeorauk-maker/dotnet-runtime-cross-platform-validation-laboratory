#!/usr/bin/env python3
"""Inert victim-side client: reads a bearer token from a victim-only file and
sends it over a TLS connection that trusts the dev certificate. The token is
never passed on the command line or printed."""
import socket
import ssl
import sys

port = int(sys.argv[1])
cafile = sys.argv[2]
tokfile = sys.argv[3]
with open(tokfile) as f:
    auth = "Bearer " + f.read().strip()
ctx = ssl.create_default_context(cafile=cafile)
try:
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    with ctx.wrap_socket(sock, server_hostname="localhost") as s:
        req = (
            "GET /e314-token HTTP/1.1\r\n"
            f"Host: localhost:{port}\r\n"
            f"Authorization: {auth}\r\n"
            "Connection: close\r\n\r\n"
        )
        s.sendall(req.encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    text = data.decode("utf-8", "replace")
    status = text.splitlines()[0] if text else ""
    print(f"CLIENT|tls_ok=yes|status={status}|endpoint_reached={('E314-TOKEN-ENDPOINT-REACHED' in text)}")
except Exception as e:
    print(f"CLIENT|tls_ok=no|error={type(e).__name__}:{e}")
    sys.exit(1)
