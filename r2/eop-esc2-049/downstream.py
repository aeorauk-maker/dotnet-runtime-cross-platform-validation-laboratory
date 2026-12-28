#!/usr/bin/env python3
"""Synthetic/inert downstream services for the R2 lab (loopback only)."""
import argparse, json, signal, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE_KEY = "SYNTH-SVC-KEY-001"
REVOKED_KEY = "SYNTH-SVC-KEY-REVOKED"
LEDGER_KEY = "SYNTH-LEDGER-KEY-001"

class Billing(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        key = self.headers.get("X-Service-Key", "")
        if self.path.startswith("/billing/charge"):
            if key == SERVICE_KEY:
                self._send(200, {"ok": True, "caller": "partner-service", "amount": 42, "ledgerKey": LEDGER_KEY})
            elif key == REVOKED_KEY:
                self._send(401, {"ok": False, "reason": "revoked"})
            else:
                self._send(401, {"ok": False, "reason": "missing-or-wrong"})
        elif self.path.startswith("/billing/meta"):
            self._send(200, {"service": "synthetic-billing", "process": "python"})
        else:
            self._send(404, {"ok": False})

class Ledger(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        key = self.headers.get("X-Ledger-Key", "")
        if self.path.startswith("/ledger/admin"):
            if key == LEDGER_KEY:
                self._send(200, {"ok": True, "caller": "ledger-admin", "ledgerSecret": "SYNTH-LEDGER-SECRET-001"})
            else:
                self._send(401, {"ok": False, "reason": "missing-or-wrong"})
        elif self.path.startswith("/ledger/meta"):
            self._send(200, {"service": "synthetic-ledger", "process": "python"})
        else:
            self._send(404, {"ok": False})

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--billing-port", type=int, default=5401)
    ap.add_argument("--ledger-port", type=int, default=5402)
    a = ap.parse_args()
    servers = [ThreadingHTTPServer(("127.0.0.1", a.billing_port), Billing), ThreadingHTTPServer(("127.0.0.1", a.ledger_port), Ledger)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print(f"billing={a.billing_port} ledger={a.ledger_port}", flush=True)
    try:
        while True: time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for s in servers: s.shutdown()

if __name__ == "__main__":
    main()
