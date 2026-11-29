#!/usr/bin/env python3
"""Lab NuGet v3 origin with optional package-push endpoint.

Two roles:
  --mode rogue     restore-only source that demands Basic auth (challenge -> credential),
                   used by the hijacked identity;
  --mode internal  restore source plus a PackagePublish/2.0.0 endpoint that requires
                   X-NuGet-ApiKey, used as the trusted internal feed.

Serves every *.nupkg found in --packages (name convention <id>.<version>.nupkg) and, in
internal mode, appends packages received by push. Logs every request as JSONL, including
credential/API-key hashes (never values). Lab only: inert content.
"""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import ssl
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER = "lab-victim"
PASSWORD = "lab-secret-031"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest() if s else None


def log(path, rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    with open(path, "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "lab-feed-chain/1.0"
    logpath = "/tmp/feed.jsonl"
    packages_dir = ""
    mode = "internal"
    api_key = ""
    require_basic = False
    scheme = "https"

    def log_message(self, fmt, *args):
        pass

    # ---------------- helpers ----------------
    def _record(self, status, nbytes, note=""):
        auth = self.headers.get("Authorization", "")
        key = self.headers.get("X-NuGet-ApiKey", "")
        log(self.logpath, {
            "event": "http",
            "role": self.mode,
            "method": self.command,
            "path": self.path.split("?")[0],
            "host": self.headers.get("Host", ""),
            "authorization_present": bool(auth),
            "authorization_sha256": sha(auth),
            "api_key_present": bool(key),
            "api_key_sha256": sha(key),
            "status": status,
            "response_bytes": nbytes,
            "note": note,
        })

    def _send(self, status, body=b"", ctype="application/json", extra=None, note=""):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True
        self._record(status, len(body), note)

    def _authorized_basic(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(auth[6:]).decode("utf-8", "replace")
        except Exception:
            return False
        return raw == f"{USER}:{PASSWORD}"

    def _inventory(self):
        inv = {}
        try:
            names = os.listdir(self.packages_dir)
        except FileNotFoundError:
            names = []
        for name in names:
            if not name.lower().endswith(".nupkg"):
                continue
            m = re.match(r"^(.+?)\.(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-+]+)?)\.nupkg$", name, re.I)
            if not m:
                continue
            pid, ver = m.group(1).lower(), m.group(2)
            inv.setdefault(pid, {})[ver] = os.path.join(self.packages_dir, name)
        return inv

    # ---------------- GET ----------------
    def do_GET(self):
        if self.require_basic and not self._authorized_basic():
            self._send(401, b"", extra={"WWW-Authenticate": 'Basic realm="lab-feed-chain"'}, note="basic required")
            return

        path = self.path.split("?")[0]
        base = f"{self.scheme}://{self.headers.get('Host', 'svc-b.lab.test')}"
        inv = self._inventory()

        if path == "/v3/index.json":
            resources = [{"@id": base + "/v3/flat/", "@type": "PackageBaseAddress/3.0.0"}]
            if self.mode == "internal":
                resources.append({"@id": base + "/api/v2/package", "@type": "PackagePublish/2.0.0"})
            self._send(200, json.dumps({"version": "3.0.0", "resources": resources}).encode(),
                       note="service index")
            return

        m = re.match(r"^/v3/flat/([^/]+)/index\.json$", path)
        if m:
            pid = m.group(1).lower()
            versions = sorted(inv.get(pid, {}).keys())
            if not versions:
                self._send(404, b"{}", note="package not found")
                return
            self._send(200, json.dumps({"versions": versions}).encode(), note="version list")
            return

        m = re.match(r"^/v3/flat/([^/]+)/([^/]+)/([^/]+)$", path)
        if m:
            pid, ver, _fname = m.group(1).lower(), m.group(2), m.group(3)
            p = inv.get(pid, {}).get(ver)
            if not p or not os.path.exists(p):
                self._send(404, b"{}", note="nupkg not found")
                return
            with open(p, "rb") as f:
                body = f.read()
            rec = hashlib.sha256(body).hexdigest()
            self._send(200, body, ctype="application/octet-stream",
                       note=f"nupkg delivered sha256={rec}")
            return

        self._send(404, b"{}", note="unknown path")

    # ---------------- PUT (push) ----------------
    def do_PUT(self):
        path = self.path.split("?")[0].rstrip("/") or "/"
        if self.mode != "internal" or path != "/api/v2/package":
            self._send(404, b"{}", note="push not supported here")
            return

        if self.headers.get("Expect", "").lower() == "100-continue":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            self.wfile.flush()

        key = self.headers.get("X-NuGet-ApiKey", "")
        if not self.api_key or key != self.api_key:
            self._send(401, b"", note="push rejected: missing or wrong api key")
            return

        if (self.headers.get("Transfer-Encoding", "") or "").lower() == "chunked":
            body = self._read_chunked()
        else:
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length else b""
        ctype = self.headers.get("Content-Type", "")
        nupkg = self._extract_nupkg(body, ctype)
        if nupkg is None:
            self._send(400, b"", note=f"push body not a package len={len(body)} te={self.headers.get('Transfer-Encoding')} cl={self.headers.get('Content-Length')} ct={ctype[:60]}")
            return
            return
        try:
            with zipfile.ZipFile(io.BytesIO(nupkg)) as z:
                nuspec = next(n for n in z.namelist() if n.lower().endswith(".nuspec"))
                spec = z.read(nuspec).decode("utf-8", "replace")
            pid = re.search(r"<id>([^<]+)</id>", spec, re.I).group(1).strip().lower()
            ver = re.search(r"<version>([^<]+)</version>", spec, re.I).group(1).strip()
        except Exception as e:
            self._send(400, b"", note=f"push unparseable: {type(e).__name__}")
            return

        dest = os.path.join(self.packages_dir, f"{pid}.{ver}.nupkg")
        if os.path.exists(dest):
            self._send(409, b"", note=f"duplicate {pid} {ver}")
            return
        with open(dest, "wb") as f:
            f.write(nupkg)
        rec = hashlib.sha256(nupkg).hexdigest()
        self._send(201, b"", note=f"push accepted {pid} {ver} bytes={len(nupkg)} sha256={rec}")

    def _read_chunked(self):
        out = b""
        while True:
            line = self.rfile.readline(65536).strip()
            try:
                size = int(line.split(b";")[0], 16)
            except Exception:
                return out
            if size == 0:
                self.rfile.readline(65536)
                return out
            out += self.rfile.read(size)
            self.rfile.read(2)

    @staticmethod
    def _extract_nupkg(body, ctype):
        if "multipart/form-data" in (ctype or "").lower():
            m = re.search(r'boundary="?([^";]+)"?', ctype, re.I)
            head_end = body.find(b"\r\n\r\n")
            if head_end < 0:
                return None
            payload = body[head_end + 4:]
            if m:
                boundary = ("--" + m.group(1)).encode()
                end = payload.rfind(b"\r\n" + boundary)
                if end > 0:
                    payload = payload[:end]
            return payload or None
        return body or None


class Server(ThreadingHTTPServer):
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--plain", action="store_true")
    ap.add_argument("--log", required=True)
    ap.add_argument("--packages", required=True)
    ap.add_argument("--mode", choices=["rogue", "internal"], required=True)
    ap.add_argument("--api-key", default="")
    ap.add_argument("--basic-auth", action="store_true")
    a = ap.parse_args()

    os.makedirs(a.packages, exist_ok=True)
    Handler.logpath = a.log
    Handler.packages_dir = a.packages
    Handler.mode = a.mode
    Handler.api_key = a.api_key
    Handler.require_basic = a.basic_auth
    Handler.scheme = "http" if a.plain else "https"

    httpd = Server(("127.0.0.1", a.port), Handler)
    if not a.plain:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=a.cert, keyfile=a.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        orig = httpd.get_request

        def get_request():
            try:
                return orig()
            except Exception as e:
                log(a.log, {"event": "tls_handshake_failed", "role": a.mode,
                            "error": f"{type(e).__name__}: {e}"})
                raise

        httpd.get_request = get_request

    log(a.log, {"event": "listening", "role": a.mode, "port": a.port,
                "packages": a.packages, "plain": bool(a.plain)})
    httpd.serve_forever()


if __name__ == "__main__":
    main()
