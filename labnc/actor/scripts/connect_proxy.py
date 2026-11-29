#!/usr/bin/env python3
"""Lab byte-forwarding HTTP CONNECT proxy: forwards CONNECT host:port to 127.0.0.1:port.

No DNS or hosts-file change and no TLS termination; the proxy makes no validation
decision. Lab only.
"""
import argparse
import json
import select
import socket
import socketserver
import time

LOG = None


def log(rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    with open(LOG, "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        data = b""
        self.request.settimeout(15)
        try:
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
        except Exception as e:
            log({"event": "read_error", "error": str(e)})
            return

        try:
            lines = data.split(b"\r\n")
            method, target, _ = lines[0].decode(errors="replace").split(" ", 2)
        except Exception:
            log({"event": "bad_request", "raw": data[:200].decode(errors="replace")})
            return

        log({"event": "request", "method": method, "target": target})
        if method != "CONNECT":
            self.request.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return

        _, _, port = target.rpartition(":")
        upstream = socket.create_connection(("127.0.0.1", int(port)), timeout=15)
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        log({"event": "tunnel_open", "target": target, "upstream_port": int(port)})

        try:
            while True:
                r, _, _ = select.select([self.request, upstream], [], [], 60)
                if not r:
                    break
                for s in r:
                    b = s.recv(65536)
                    if not b:
                        return
                    (upstream if s is self.request else self.request).sendall(b)
        except Exception as e:
            log({"event": "tunnel_error", "target": target, "error": str(e)})
        finally:
            upstream.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    LOG = a.log
    log({"event": "proxy_listening", "port": a.port})
    Server(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
