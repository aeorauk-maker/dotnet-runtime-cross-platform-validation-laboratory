#!/usr/bin/env python3
"""Synthetic local NuGet V3 feed / credential-capture endpoint for C06.

Modes:
  capture - always 401 Basic challenge; logs any Authorization presented.
  feed    - requires the expected synthetic Basic credentials; serves a tiny
            valid V3 PackageBaseAddress feed containing Probe.Pkg 1.0.0.
Only loopback is used. No real feed, credential, or external target.
"""
import argparse
import base64
import datetime
import hashlib
import http.server
import json
import os
import socketserver
import ssl
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))


class State:
    mode = "capture"
    log_path = None
    expected_user = None
    expected_pass = None
    port = None
    pkg_path = None


def _log(entry):
    with open(State.log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def _basic_credentials(value):
    if not value or not value.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(value.split(" ", 1)[1].strip()).decode("utf-8")
    except Exception:
        return None
    if ":" not in raw:
        return None
    return raw.split(":", 1)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body=b"", content_type="application/octet-stream", extra=None, head=False):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="C06Synthetic"')
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head and body:
            self.wfile.write(body)

    def _handle(self, head=False):
        auth = self.headers.get("Authorization")
        username = password = None
        parsed_auth = _basic_credentials(auth)
        if parsed_auth:
            username, password = parsed_auth
        password_bytes = (password or "").encode("utf-8")
        entry = {
            "ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "method": "HEAD" if head else self.command,
            "path": urllib.parse.urlparse(self.path).path,
            "auth_present": auth is not None,
            "auth_scheme": (auth.split(" ", 1)[0] if auth else None),
            "username": username,
            "password_length": len(password) if password is not None else None,
            "password_sha256": hashlib.sha256(password_bytes).hexdigest() if password is not None else None,
            "password_synthetic": password,
            "expected_match": bool(
                State.mode == "feed"
                and username == State.expected_user
                and password == State.expected_pass
            ),
        }
        _log(entry)

        authorized = True
        if State.mode == "capture":
            authorized = False
        elif parsed_auth is None or username != State.expected_user or password != State.expected_pass:
            authorized = False

        if not authorized:
            self._send(401, b"", "text/plain", head=head)
            return

        path = urllib.parse.urlparse(self.path).path
        base = f"https://127.0.0.1:{State.port}"
        if path in ("/v3/index.json", "/v3/index.json/"):
            doc = {
                "version": "3.0.0",
                "resources": [
                    {
                        "@id": base + "/flat/",
                        "@type": "PackageBaseAddress/3.0.0",
                        "comment": "synthetic local PackageBaseAddress",
                    }
                ],
            }
            body = json.dumps(doc).encode("utf-8")
            self._send(200, body, "application/json", head=head)
            return

        if path == "/flat/probe.pkg/index.json":
            body = json.dumps({"versions": ["1.0.0"]}).encode("utf-8")
            self._send(200, body, "application/json", head=head)
            return

        if path in (
            "/flat/probe.pkg/1.0.0/probe.pkg.1.0.0.nupkg",
            "/flat/probe.pkg/1.0.0/probe.pkg.1.0.0.nupkg/",
        ):
            with open(State.pkg_path, "rb") as fh:
                body = fh.read()
            self._send(200, body, "application/octet-stream", head=head)
            return

        if path == "/flat/probe.pkg/1.0.0/probe.pkg.nuspec":
            nuspec = (
                '<?xml version="1.0"?>'
                '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                '<metadata><id>Probe.Pkg</id><version>1.0.0</version>'
                '<authors>synthetic</authors><description>synthetic inert probe</description>'
                '</metadata></package>'
            ).encode("utf-8")
            self._send(200, nuspec, "application/xml", head=head)
            return

        self._send(404, b"not found", "text/plain", head=head)

    def do_GET(self):
        self._handle(head=False)

    def do_HEAD(self):
        self._handle(head=True)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--mode", choices=["capture", "feed"], default="capture")
    parser.add_argument("--expected-user", default=None)
    parser.add_argument("--expected-pass", default=None)
    parser.add_argument("--pkg", default=os.path.join(HERE, "feed", "Probe.Pkg.1.0.0.nupkg"))
    args = parser.parse_args()

    State.mode = args.mode
    State.log_path = os.path.abspath(args.log)
    State.expected_user = args.expected_user
    State.expected_pass = args.expected_pass
    State.port = args.port
    State.pkg_path = os.path.abspath(args.pkg)

    if not os.path.exists(State.log_path):
        open(State.log_path, "a", encoding="utf-8").close()

    httpd = Server(("127.0.0.1", args.port), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
