#!/usr/bin/env python3
"""Inert loopback WSDL server for the H19 r10 UNC-import probe.

Serves two WSDLs on 127.0.0.1:
  /remote-unc.wsdl       - has xsd:import schemaLocation="file://127.0.0.1/H19SHARE/h19-unc.xsd"
  /remote-noimport.wsdl  - self-contained negative control (no import)
No external network traffic.
"""
import argparse
import http.server
import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
FILES = {
    "/remote-unc.wsdl": "remote-unc.wsdl",
    "/remote-noimport.wsdl": "remote-noimport.wsdl",
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        print("WSDL_GET %s" % path, flush=True)
        name = FILES.get(path)
        if not name:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(os.path.join(BASE, name), "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


UNC_HOST = "127.0.0.1"


class HandlerWithUncHost(Handler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        print("WSDL_GET %s" % path, flush=True)
        name = FILES.get(path)
        if not name:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(os.path.join(BASE, name), "rb") as f:
            body = f.read()
        if name == "remote-unc.wsdl":
            body = body.replace(b"file://127.0.0.1/", ("file://%s/" % UNC_HOST).encode("ascii"))
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    global UNC_HOST
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18580)
    ap.add_argument("--unc-host", default="127.0.0.1")
    args = ap.parse_args()
    UNC_HOST = args.unc_host
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), HandlerWithUncHost)
    print("WSDL_READY port=%d unc_host=%s" % (args.port, UNC_HOST), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
