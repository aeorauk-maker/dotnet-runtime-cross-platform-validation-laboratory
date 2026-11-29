#!/usr/bin/env python3
"""Lab loopback listener that records one or more POSTed JSON reports.

Writes each received body to <out> (and <out>.n.json for later requests), then keeps
serving until the caller kills it. Lab only.
"""
import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    out = "/tmp/exfil.json"
    count = 0

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        Handler.count += 1
        n = Handler.count
        path = Handler.out if n == 1 else f"{Handler.out}.{n}.json"
        with open(path, "wb") as f:
            f.write(body)
        with open(Handler.out + ".log", "a") as f:
            f.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "n": n, "path": self.path, "bytes": len(body), "saved": path,
            }) + "\n")
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    Handler.out = a.out
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
