#!/usr/bin/env python3
"""Inert local protected API for the V4-E314 replay rung. It authenticates the
Authorization header against a SHA-256 value stored in a victim-only file.
The plaintext token is never present in this process's arguments or files."""
import hashlib
import http.server
import json
import sys

port = int(sys.argv[1])
hashfile = sys.argv[2]
logfile = sys.argv[3]
with open(hashfile) as f:
    expected = f.read().strip()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        got = hashlib.sha256(auth.encode()).hexdigest()
        ok = got == expected
        status = 200 if ok else 401
        body = b"E314-PROTECTED-DATA-OK\n" if ok else b"E314-DENIED\n"
        with open(logfile, "a") as f:
            f.write(
                json.dumps(
                    {
                        "path": self.path,
                        "status": status,
                        "authorization_present": bool(auth),
                        "authorization_sha256": got,
                    }
                )
                + "\n"
            )
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()
