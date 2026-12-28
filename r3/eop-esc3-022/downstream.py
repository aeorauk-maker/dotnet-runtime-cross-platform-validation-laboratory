#!/usr/bin/env python3
"""Synthetic/inert downstream service for the EOP-022 R3 lab.

Separate local loopback process. It trusts only a synthetic shared service token and
returns synthetic/inert service and tenant values. No real service, credential,
customer data or production system is involved.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("EOP_DOWNSTREAM_PORT", "6130"))
MASTER = os.environ.get("EOP_MASTER_KEY", "")
SERVICE_SECRET = os.environ.get("EOP_SERVICE_SECRET", "")
ALPHA = os.environ.get("EOP_ALPHA_SECRET", "")
BETA = os.environ.get("EOP_BETA_SECRET", "")
ACME = os.environ.get("EOP_ACME_SECRET", "")
BOOT = os.environ.get("EOP_BOOT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, status, text):
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self.path.startswith("/api/service/export"):
            self._send(404, "not found")
            return
        if self.headers.get("X-Service-Token") != MASTER:
            self._send(401, "unauthorized")
            return
        body = (
            "SERVICE_EXPORT identity=svc-prod "
            f"tenant=alpha TENANT_SECRET={ALPHA} "
            f"tenant=beta TENANT_SECRET={BETA} "
            f"tenant=acme TENANT_SECRET={ACME} "
            f"SERVICE_SECRET={SERVICE_SECRET} BOOT={BOOT}"
        )
        self._send(200, body)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
