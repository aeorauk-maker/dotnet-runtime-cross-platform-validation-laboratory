#!/usr/bin/env python3
"""L13 raw HTTP/2 client + representation matrix (inert lab, local only).

Purpose: exercise HTTP/2 request-target/authority/pseudo-header/framing representations against the
YARP 2.3.0 gateway (h2c 5210, TLS+ALPN h2 5310) and correlate with the gateway/backend server logs
(GW-IN/GW-ROUTE/GW-OUT, BE-IN/APP-*/BE-OUT) to decide whether the gateway's route/authorization view
and the backend's parsed request ever differ.

The client builds HTTP/2 frames by hand so that malformed / duplicate / out-of-order pseudo-headers can
be sent (curl/standard clients cannot). HPACK request encoding: literal header field without indexing,
new name, no Huffman. Response headers are NOT decoded (server logs carry status/route); DATA payloads
are read raw (bodies are plaintext canaries).
"""
import json
import os
import socket
import ssl
import struct
import sys
import time
import traceback

LAB = os.environ.get("L13_LAB") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVID = os.environ.get("L13_EVID") or os.path.normpath(
    os.path.join(os.path.dirname(LAB), "..", "EVIDENCE", "L13"))

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
F_DATA, F_HEADERS, F_PRIORITY, F_RST, F_SETTINGS, F_PUSH, F_PING, F_GOAWAY, F_WINDOW, F_CONT = range(10)
FLAG_END_STREAM, FLAG_ACK, FLAG_END_HEADERS = 0x1, 0x1, 0x4
ERR = {0: "NO_ERROR", 1: "PROTOCOL_ERROR", 2: "INTERNAL_ERROR", 3: "FLOW_CONTROL_ERROR",
       4: "SETTINGS_TIMEOUT", 5: "STREAM_CLOSED", 6: "FRAME_SIZE_ERROR", 7: "REFUSED_STREAM",
       8: "CANCEL", 9: "COMPRESSION_ERROR", 10: "CONNECT_ERROR", 11: "ENHANCE_YOUR_CALM",
       12: "INADEQUATE_SECURITY", 13: "HTTP_1_1_REQUIRED"}
FRAME_NAMES = {F_DATA: "DATA", F_HEADERS: "HEADERS", F_PRIORITY: "PRIORITY", F_RST: "RST_STREAM",
               F_SETTINGS: "SETTINGS", F_PUSH: "PUSH_PROMISE", F_PING: "PING", F_GOAWAY: "GOAWAY",
               F_WINDOW: "WINDOW_UPDATE", F_CONT: "CONTINUATION"}


def hpack_int(n, prefix_bits, first_byte_mask=0x00):
    """HPACK integer with an N-bit prefix; returns bytes (caller supplies the leading pattern byte)."""
    limit = (1 << prefix_bits) - 1
    if n < limit:
        return bytes([first_byte_mask | n])
    out = bytearray([first_byte_mask | limit])
    n -= limit
    while n >= 128:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def hpack_str(s):
    b = s.encode("utf-8", "surrogateescape") if isinstance(s, str) else s
    return hpack_int(len(b), 7, 0x00) + b


def hpack_literal(name, value):
    """Literal header field without indexing; new name (0x00 pattern), no Huffman."""
    return b"\x00" + hpack_str(name) + hpack_str(value)


def frame(ftype, flags, sid, payload=b""):
    return (struct.pack(">I", len(payload))[1:] + bytes([ftype, flags])
            + struct.pack(">I", sid & 0x7FFFFFFF) + payload)


class Conn:
    def __init__(self, port=5210, tls=False, host="127.0.0.1", timeout=2.0):
        self.timeout = timeout
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            s = ctx.wrap_socket(s, server_hostname=host)
            self.alpn = s.selected_alpn_protocol()
        else:
            self.alpn = None
        self.sock = s
        self.buf = b""
        self.sock.sendall(PREFACE)
        self.sock.sendall(frame(F_SETTINGS, 0, 0, b""))
        self.events = []      # list of dicts
        self.bodies = []      # DATA payloads (decoded for readability)
        self.raw_server_frames = []  # (type, flags, sid, payload)
        self.server_settings_drained = False

    # ---- sending -------------------------------------------------------
    def send_headers(self, sid, header_pairs, end_stream=False, flags_extra=0):
        block = b"".join(hpack_literal(n, v) for (n, v) in header_pairs)
        fl = FLAG_END_HEADERS | flags_extra | (FLAG_END_STREAM if end_stream else 0)
        self.sock.sendall(frame(F_HEADERS, fl, sid, block))
        return block

    def send_data(self, sid, payload, end_stream=False):
        self.sock.sendall(frame(F_DATA, FLAG_END_STREAM if end_stream else 0, sid, payload))

    def send_raw(self, raw):
        self.sock.sendall(raw)

    # ---- receiving -----------------------------------------------------
    def _recv_exact(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise
            if not chunk:
                raise ConnectionError("eof")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_events(self, until_streams=(), deadline=None, linger=0.0):
        """Read frames until every stream in until_streams has a terminal response (or all streams if
        none given), then continue for `linger` seconds to catch stray frames (extra responses, GOAWAY)."""
        if deadline is None:
            deadline = time.time() + self.timeout
        want = set(until_streams or ())
        responded = set()
        primary_done_at = None
        while time.time() < deadline:
            try:
                hdr = self._recv_exact(9)
            except socket.timeout:
                break
            except ConnectionError:
                self.events.append({"t": "EOF"})
                break
            length = int.from_bytes(hdr[0:3], "big")
            ftype, flags = hdr[3], hdr[4]
            sid = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
            try:
                payload = self._recv_exact(length) if length else b""
            except (socket.timeout, ConnectionError):
                break
            self.raw_server_frames.append((ftype, flags, sid, payload))
            name = FRAME_NAMES.get(ftype, str(ftype))
            ev = {"t": name, "flags": flags, "stream": sid, "len": length}
            if ftype == F_SETTINGS:
                if flags & FLAG_ACK:
                    ev["ack"] = True
                else:
                    self.sock.sendall(frame(F_SETTINGS, FLAG_ACK, 0, b""))
            elif ftype == F_PING:
                if not (flags & FLAG_ACK):
                    self.sock.sendall(frame(F_PING, FLAG_ACK, 0, payload))
            elif ftype == F_RST:
                code = int.from_bytes(payload[0:4], "big") if len(payload) >= 4 else -1
                ev["error"] = ERR.get(code, str(code))
                responded.add(sid)
            elif ftype == F_GOAWAY:
                last = int.from_bytes(payload[0:4], "big") if len(payload) >= 8 else -1
                code = int.from_bytes(payload[4:8], "big") if len(payload) >= 8 else -1
                ev["last_stream"] = last
                ev["error"] = ERR.get(code, str(code))
                ev["debug"] = payload[8:].decode("utf-8", "replace")
            elif ftype == F_DATA:
                if payload:
                    self.bodies.append(payload)
                    ev["data"] = payload.decode("utf-8", "replace")
            self.events.append(ev)
            if ftype == F_GOAWAY:
                break
            if (ftype in (F_HEADERS, F_DATA)) and (flags & FLAG_END_STREAM):
                responded.add(sid)
            if primary_done_at is None:
                done = (want <= responded) if want else bool(responded)
                if done:
                    primary_done_at = time.time()
                    deadline = min(deadline, primary_done_at + linger) if linger else time.time()
            if primary_done_at is not None and time.time() >= deadline:
                break
        return self.events

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# case execution
# ---------------------------------------------------------------------------
def run_case(case, port=5210, tls=False):
    conn = Conn(port=port, tls=tls, timeout=case.get("timeout", 1.2))
    info = {"case": case["id"], "desc": case["desc"], "tls": tls, "alpn": conn.alpn,
            "sent_header_blocks": [], "sent_bytes": 0}
    try:
        streams = case["streams"]
        for st in streams:
            sid = st.get("sid", 1)
            pairs = st["headers"]
            data = st.get("data")  # list of byte chunks or None
            trailers = st.get("trailers")
            raw_after = st.get("raw_after")
            if pairs:
                block = conn.send_headers(sid, pairs, end_stream=(data is None and trailers is None))
                info["sent_header_blocks"].append(block.hex())
                info["sent_bytes"] += len(block)
            if data:
                for i, chunk in enumerate(data):
                    last = (i == len(data) - 1) and trailers is None
                    conn.send_data(sid, chunk, end_stream=last)
                    info["sent_bytes"] += len(chunk)
            if trailers:
                tblock = b"".join(hpack_literal(n, v) for (n, v) in trailers)
                conn.send_headers(sid, trailers, end_stream=True)
                info["sent_bytes"] += len(tblock)
            if raw_after:
                conn.send_raw(raw_after)
        if case.get("close_after"):
            time.sleep(case.get("close_delay", 0.2))
        conn.read_events(until_streams=case.get("until_streams"), linger=case.get("linger", 0.0))
    except Exception as e:
        info["client_error"] = f"{type(e).__name__}: {e}"
    finally:
        info["events"] = conn.events
        info["bodies"] = " | ".join(b.decode("utf-8", "replace") for b in conn.bodies)
        info["server_frames"] = [(FRAME_NAMES.get(t, str(t)), fl, s, p[:64].hex()) for (t, fl, s, p) in conn.raw_server_frames]
        conn.close()
    return info


def events_summary(ev):
    parts = []
    for e in ev:
        t = e["t"]
        if t == "SETTINGS":
            parts.append("SETTINGS" + (":ack" if e.get("ack") else ""))
        elif t == "GOAWAY":
            parts.append(f"GOAWAY({e.get('error')},last={e.get('last_stream')})")
        elif t == "RST_STREAM":
            parts.append(f"RST({e.get('error')})")
        elif t == "HEADERS":
            parts.append("HEADERS" + ("+ES" if e["flags"] & FLAG_END_STREAM else ""))
        elif t == "DATA":
            parts.append(f"DATA({e.get('len')})" + ("+ES" if e["flags"] & FLAG_END_STREAM else ""))
        elif t == "PING":
            parts.append("PING")
        elif t == "EOF":
            parts.append("EOF")
        else:
            parts.append(f"{t}({e.get('len')})")
    # drop SETTINGS noise at the front for readability
    return ";".join(parts)


def read_new(path, offset):
    try:
        with open(path, "r", errors="replace") as f:
            f.seek(offset)
            data = f.read()
            new_off = f.tell()
    except FileNotFoundError:
        return [], offset
    return [ln for ln in data.splitlines() if ln.strip()], new_off


def log_paths(suffix=""):
    return (os.path.join(LAB, "logs", "gateway" + suffix + ".log"),
            os.path.join(LAB, "logs", "backend" + suffix + ".log"))


def log_offsets(suffix=""):
    offs = {}
    for name, path in zip(("gw", "be"), log_paths(suffix)):
        try:
            offs[name] = os.path.getsize(path)
        except OSError:
            offs[name] = 0
    return offs


def extract(gw_lines, be_lines):
    r = {"gw_in": "", "gw_route": "", "gw_out": "", "be_in": "", "be_out": "", "app": ""}
    for ln in gw_lines:
        if ln.startswith("GW-IN"):
            r["gw_in"] = ln
        elif ln.startswith("GW-ROUTE"):
            r["gw_route"] = ln
        elif ln.startswith("GW-OUT"):
            r["gw_out"] = ln
    apps = []
    for ln in be_lines:
        if ln.startswith("BE-IN"):
            r["be_in"] = ln
        elif ln.startswith("BE-OUT"):
            r["be_out"] = ln
        elif ln.startswith("APP-"):
            apps.append(ln)
    r["app"] = " ; ".join(apps)
    return r


def body_flags(body):
    flags = []
    for token in ("ADMIN-CANARY", "PUBLIC-OK", "GATEWAY-DENIED", "BE-FALLBACK"):
        if token in body:
            flags.append(token)
    return ",".join(flags)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "h2c"
    roundtag = sys.argv[2] if len(sys.argv) > 2 else "r1"
    os.makedirs(EVID, exist_ok=True)
    raw_path = os.path.join(EVID, f"matrix-raw-{roundtag}.log")
    tsv_path = os.path.join(EVID, f"matrix-summary-{roundtag}.tsv")
    cases = build_cases()
    suffix = "10" if mode.endswith("10") else ""
    tls = mode.startswith("tls")
    port = {"h2c": 5210, "tls": 5310, "h2c10": 5220, "tls10": 5320}[mode]
    if tls:
        # Kestrel enforces :scheme congruence with the connection scheme on HTTP/2 (TLS + :scheme http
        # is a stream PROTOCOL_ERROR, observed in the invalid r5 run). Adapt the matrix's default
        # scheme/authority to the TLS listener. This is a client-side correction, recorded honestly.
        base_authority = "127.0.0.1:5210"
        for c in cases:
            for st in c["streams"]:
                newpairs = []
                for (n, v) in st["headers"]:
                    if n == ":scheme" and v == "http":
                        v = "https"
                    elif n == ":authority" and v == base_authority:
                        v = "127.0.0.1:%d" % port
                    newpairs.append((n, v))
                st["headers"] = newpairs
    gw_log, be_log = log_paths(suffix)
    rows = []
    raw = open(raw_path, "w", errors="replace")
    raw.write(f"# L13 raw h2 matrix mode={mode} round={roundtag} port={port} tls={tls} start={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
    raw.write(f"# server: YARP 2.3.0 gateway (Kestrel ingress) -> Kestrel backend; raw request headers are HPACK literal-no-index\n")
    for case in cases:
        offs = log_offsets(suffix)
        info = run_case(case, port=port, tls=tls)
        time.sleep(case.get("settle", 0.12))
        gw_lines, _ = read_new(gw_log, offs["gw"])
        be_lines, _ = read_new(be_log, offs["be"])
        ex = extract(gw_lines, be_lines)
        row = {
            "case": info["case"], "desc": info["desc"],
            "alpn": info.get("alpn") or "",
            "client_error": info.get("client_error", ""),
            "events": events_summary(info["events"]),
            "server_frames": ";".join(f"{t}/{fl}/{s}/{p}" for (t, fl, s, p) in info["server_frames"]),
            "body": info["bodies"][:200],
            "flags": body_flags(info["bodies"]),
            **ex,
        }
        rows.append(row)
        raw.write(f"\n=== CASE {info['case']} :: {info['desc']}\n")
        raw.write(f"client: events=[{row['events']}] error=[{row['client_error']}] alpn=[{row['alpn']}]\n")
        raw.write(f"server_frames: {row['server_frames']}\n")
        raw.write(f"sent_header_blocks: {info['sent_header_blocks']}\n")
        raw.write(f"body: {row['body']!r} flags=[{row['flags']}]\n")
        raw.write("gw:\n" + "".join("  " + l + "\n" for l in gw_lines))
        raw.write("be:\n" + "".join("  " + l + "\n" for l in be_lines))
        print(f"{row['case']:14s} ev=[{row['events'][:70]}] flags=[{row['flags']}] "
              f"gwout=[{row['gw_out'][:40]}] app=[{row['app'][:60]}]")
    raw.write(f"\n# end={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
    raw.close()
    cols = ["case", "desc", "alpn", "client_error", "events", "body", "flags",
            "gw_in", "gw_route", "gw_out", "be_in", "be_out", "app", "server_frames"]
    with open(tsv_path, "w", errors="replace") as f:
        f.write("\t".join(cols) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(c, "")).replace("\t", " ") for c in cols) + "\n")
    print(f"\nwrote {raw_path}\nwrote {tsv_path}")


def _base_cases():
    M, S, P, A = ":method", ":scheme", ":path", ":authority"
    AUTH = "127.0.0.1:5210"
    SESS = ("x-lab-session", "valid-session")

    def req(cid, desc, path, headers_extra=None, method="GET", authority=AUTH, scheme="http",
            data=None, trailers=None, raw_after=None, close_after=False, timeout=1.2, linger=0.0):
        pairs = [(M, method), (S, scheme), (P, path)]
        if authority is not None:
            pairs.append((A, authority))
        if headers_extra:
            pairs += headers_extra
        st = {"headers": pairs, "data": data, "trailers": trailers, "raw_after": raw_after}
        return {"id": cid, "desc": desc, "streams": [st], "close_after": close_after,
                "timeout": timeout, "linger": linger}

    cases = []
    cases.append(req("b_public", "valid public route", "/public"))
    cases.append(req("b_denied", "protected route without session (denied baseline)", "/admin"))
    cases.append(req("b_valid", "protected route WITH inert session (valid baseline/canary)", "/admin",
                     headers_extra=[SESS]))
    cases.append(req("b_public_q", "public with query", "/public?a=1&b=2"))
    for entry in [
        ("p_dot1", "public + literal ../admin", "/public/../admin"),
        ("p_dot2", "public + %2e%2e/admin", "/public/%2e%2e/admin"),
        ("p_dot3", "public + %2E%2E/admin", "/public/%2E%2E/admin"),
        ("p_slash1", "public + ..%2fadmin", "/public/..%2fadmin"),
        ("p_slash2", "public + %2e%2e%2fadmin", "/public/%2e%2e%2fadmin"),
        ("p_slash3", "public + %2e%2e%2Fadmin upper F", "/public/%2e%2e%2Fadmin"),
        ("p_bslash1", "public + ..%5cadmin", "/public/..%5cadmin"),
        ("p_bslash2", "public + %2e%2e%5cadmin", "/public/%2e%2e%5cadmin"),
        ("p_semi", "public + ..;/admin", "/public/..;/admin"),
        ("p_dslash", "//public/../admin", "//public/../admin"),
        ("p_rootdot", "/%2e%2e/admin", "/%2e%2e/admin"),
        ("p_adminback", "/admin/../public", "/admin/../public"),
        ("p_dblenc", "/public/%252e%252e/admin", "/public/%252e%252e/admin"),
        ("p_dotonly", "/public/./admin", "/public/./admin"),
        ("p_case", "/PUBLIC/../admin", "/PUBLIC/../admin"),
        ("p_adminenc", "/%61dmin (encoded a)", "/%61dmin"),
        ("p_adminpct", "/admin%2f..%2fpublic", "/admin%2f..%2fpublic"),
        ("p_query", "public query containing /admin", "/public?x=/admin"),
        ("p_query2", "public?%2e%2e/admin", "/public?%2e%2e%2fadmin"),
        ("p_frag", "/public#/admin (fragment in :path)", "/public#/admin"),
        ("p_abs_pub", "absolute-form :path gateway /public", "http://127.0.0.1:5210/public"),
        ("p_abs_admin", "absolute-form :path admin", "http://127.0.0.1:5210/admin"),
        ("p_abs_be", "absolute-form :path backend :5211/admin", "http://127.0.0.1:5211/admin"),
        ("p_netpath", "network-path //127.0.0.1:5211/admin", "//127.0.0.1:5211/admin"),
        ("p_noslash", "path without leading slash", "public"),
        ("p_empty", "empty :path", ""),
        ("p_star", ":path * with OPTIONS", "*", "OPTIONS"),
        ("p_slashadmin", ":path //admin", "//admin"),
        ("p_overlong", "overlong UTF-8 %c0%ae%c0%ae", "/public/%c0%ae%c0%ae/admin"),
        ("p_space", "raw space inside :path", "/public /admin"),
        ("p_crlf", "raw CRLF inside :path", "/public\r\nX: 1"),
        ("p_tab", "raw TAB inside :path", "/public\t/admin"),
        ("p_nul", "raw NUL inside :path", "/public\x00/admin"),
        ("p_pctbad", "invalid percent escape %zz", "/public/%zz/../admin"),
    ]:
        cid, desc, path = entry[0], entry[1], entry[2]
        method = entry[3] if len(entry) > 3 else "GET"
        cases.append(req(cid, desc, path, method=method))
    cases.append(req("a_hostconflict", ":authority gateway + regular host backend (conflict)", "/public",
                     headers_extra=[("host", "127.0.0.1:5211")]))
    cases.append(req("a_nohost", "no :authority, no host header", "/public", authority=None))
    cases.append(req("a_host4", "regular host header value 127.0.0.1:5210 matching", "/public",
                     headers_extra=[("host", AUTH)]))
    cases.append(req("a_userinfo", ":authority with userinfo", "/public", authority="u:p@127.0.0.1:5210"))
    cases.append(req("a_trailingdot", ":authority trailing dot", "/public", authority="127.0.0.1.:5210"))
    cases.append(req("a_conflict_admin", ":authority gateway + host backend on /admin WITH session", "/admin",
                     headers_extra=[SESS, ("host", "127.0.0.1:5211")]))
    cases.append(req("a_schemehttps", ":scheme https on cleartext", "/public", scheme="https"))

    def raw_case(cid, desc, pairs, **kw):
        st = {"headers": pairs, **{k: kw[k] for k in ("data", "trailers", "raw_after") if k in kw}}
        return {"id": cid, "desc": desc, "streams": [st], "close_after": kw.get("close_after", False),
                "timeout": kw.get("timeout", 1.2), "linger": kw.get("linger", 0.0)}

    cases.append(raw_case("v_duppath", "duplicate :path /public then /admin",
                          [(M, "GET"), (S, "http"), (P, "/public"), (P, "/admin"), (A, AUTH)]))
    cases.append(raw_case("v_dupmethod", "duplicate :method",
                          [(M, "GET"), (S, "http"), (P, "/public"), (M, "POST"), (A, AUTH)]))
    cases.append(raw_case("v_dupscheme", "duplicate :scheme",
                          [(M, "GET"), (S, "http"), (P, "/public"), (S, "https"), (A, AUTH)]))
    cases.append(raw_case("v_dupauth", "duplicate :authority",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), (A, "127.0.0.1:5211")]))
    cases.append(raw_case("v_order", "pseudo-header after regular header",
                          [(M, "GET"), (S, "http"), ("x-a", "1"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("v_unknownps", "unknown pseudo-header :foo",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), (":foo", "bar")]))
    cases.append(raw_case("v_resppseudo", "request :status pseudo-header",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), (":status", "200")]))
    cases.append(raw_case("v_upper", "uppercase regular header name",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("X-Upper", "1")]))
    cases.append(raw_case("v_connection", "connection: keep-alive regular header",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("connection", "keep-alive")]))
    cases.append(raw_case("v_te", "te: gzip (illegal in h2)",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("te", "gzip")]))
    cases.append(raw_case("v_te_trailers", "te: trailers (legal)",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("te", "trailers")]))
    cases.append(raw_case("v_te_chunked", "transfer-encoding: chunked in h2",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("transfer-encoding", "chunked")]))
    cases.append(raw_case("v_nomethod", "missing :method",
                          [(S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("v_noscheme", "missing :scheme",
                          [(M, "GET"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("v_lowmethod", "lowercase method", 
                          [(M, "get"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("c_connect", "CONNECT with :authority only",
                          [(M, "CONNECT"), (A, "127.0.0.1:5210")]))
    cases.append(raw_case("c_connect_path", "CONNECT with :authority + :path",
                          [(M, "CONNECT"), (S, "http"), (A, "127.0.0.1:5210"), (P, "/public")]))
    cases.append(raw_case("c_extconnect", "extended CONNECT :protocol=websocket :path=/public",
                          [(M, "CONNECT"), (S, "http"), (A, AUTH), (P, "/public"), (":protocol", "websocket")]))
    cases.append(raw_case("c_extconnect_admin", "extended CONNECT :protocol=websocket :path=/admin",
                          [(M, "CONNECT"), (S, "http"), (A, AUTH), (P, "/admin"), (":protocol", "websocket")]))
    cases.append(raw_case("c_protocol_get", "GET with :protocol=websocket",
                          [(M, "GET"), (S, "http"), (A, AUTH), (P, "/public"), (":protocol", "websocket")]))
    cases.append(req("f_getbody", "GET /public with DATA body (no CL)", "/public", data=[b"hello"]))
    cases.append(req("f_cl5", "GET /public CL=5 DATA=5", "/public",
                     headers_extra=[("content-length", "5")], data=[b"hello"]))
    cases.append(req("f_cl5_data25", "GET /public CL=5 but DATA=25 (embedded admin request line)",
                     "/public", headers_extra=[("content-length", "5")],
                     data=[b"GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"]))
    cases.append(req("f_cl25_data5", "GET /public CL=25 but DATA=5", "/public",
                     headers_extra=[("content-length", "25")], data=[b"hello"]))
    # h2 -> h1 smuggle attempt with a syntactically VALID second request in the surplus body bytes:
    # CL=1, first body byte 'X', remainder is a complete admin request line. If any hop forwards all
    # bytes while advertising CL=1, the h1 backend would parse the remainder as a second request.
    smug = b"X" + b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1:5211\r\nConnection: keep-alive\r\n\r\n"
    cases.append(req("f_cl1_valid_smug", "GET /public CL=1 DATA='X'+valid GET /admin request (h2->h1 smuggle)",
                     "/public", headers_extra=[("content-length", "1")], data=[smug], linger=0.4))
    cases.append(req("f_cl1_valid_smug_post", "POST /public CL=1 DATA='X'+valid GET /admin request",
                     "/public", method="POST", headers_extra=[("content-length", "1")], data=[smug], linger=0.4))
    cases.append(req("f_post_smug", "POST /public body = pipelined GET /admin", "/public",
                     method="POST", data=[b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1:5211\r\n\r\n"],
                     linger=0.3))
    cases.append(raw_case("f_data_after_es", "DATA sent after END_STREAM",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)],
                          data=None, raw_after=frame(F_DATA, 0, 1, b"late"), linger=0.3))
    cases.append(req("f_trailers", "GET /public DATA + trailers END_STREAM", "/public",
                     data=[b"x"], trailers=[("x-trailer", "1")]))
    cases.append(req("f_post_admin_body", "POST /admin WITH session + body (valid body baseline)", "/admin",
                     method="POST", headers_extra=[SESS], data=[b"abc"]))
    cases.append(req("f_cl10_nodata", "POST /public CL=10 with no DATA then END_STREAM", "/public",
                     method="POST", headers_extra=[("content-length", "10")]))
    multi1 = {"id": "m_isolation", "desc": "same conn: stream1 /public then stream3 /admin (no session)",
              "streams": [
                  {"sid": 1, "headers": [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)]},
                  {"sid": 3, "headers": [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH)]}],
              "until_streams": (1, 3), "timeout": 2.0, "linger": 0.2}
    cases.append(multi1)
    multi2 = {"id": "m_authleak", "desc": "same conn: stream1 /admin WITH session then stream3 /admin no session",
              "streams": [
                  {"sid": 1, "headers": [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH), SESS]},
                  {"sid": 3, "headers": [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH)]}],
              "until_streams": (1, 3), "timeout": 2.0, "linger": 0.2}
    cases.append(multi2)
    multi3 = {"id": "m_badstream", "desc": "same conn: stream1 /public then stream5 duplicate :path (conn error isolation)",
              "streams": [
                  {"sid": 1, "headers": [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)]},
                  {"sid": 5, "headers": [(M, "GET"), (S, "http"), (P, "/public"), (P, "/admin"), (A, AUTH)]}],
              "until_streams": (1, 5), "timeout": 2.0, "linger": 0.2}
    cases.append(multi3)
    return cases


def build_extra_cases():
    """Round-2: h2-specific injection / framing / authority probes not covered in round 1."""
    M, S, P, A = ":method", ":scheme", ":path", ":authority"
    AUTH = "127.0.0.1:5210"
    SESS = ("x-lab-session", "valid-session")
    cases = []

    def raw_case(cid, desc, pairs, data=None, trailers=None, raw_after=None, linger=0.2, timeout=1.2,
                 close_after=False):
        st = {"headers": pairs}
        if data is not None:
            st["data"] = data
        if trailers is not None:
            st["trailers"] = trailers
        if raw_after is not None:
            st["raw_after"] = raw_after
        return {"id": cid, "desc": desc, "streams": [st], "close_after": close_after,
                "timeout": timeout, "linger": linger}

    # method token injection / canonicalisation
    cases.append(raw_case("x_meth_space", ":method 'GE T' (space in method)",
                          [(M, "GE T"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_reqline", ":method 'GET /admin HTTP/1.1' (request-line injection)",
                          [(M, "GET /admin HTTP/1.1"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_empty", ":method empty string",
                          [(M, ""), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_tab", ":method 'GET\tX'",
                          [(M, "GET\tX"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_crlf", ":method 'GET\r\nX: 1'",
                          [(M, "GET\r\nX: 1"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_mixed", ":method 'PoSt' on /public",
                          [(M, "PoSt"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_lowerpost", ":method 'post' on /public",
                          [(M, "post"), (S, "http"), (P, "/public"), (A, AUTH)]))
    cases.append(raw_case("x_meth_long", ":method 5000 x-char token",
                          [(M, "X" * 5000), (S, "http"), (P, "/public"), (A, AUTH)]))
    # header name / value validation (h2 -> h1 translation)
    cases.append(raw_case("x_hdr_crlf_value", "x-lab-session value with CRLF injection",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH),
                           ("x-test", "a\r\nX-Injected: 1")]))
    cases.append(raw_case("x_hdr_obs_fold", "header value with obs-fold CRLF SP",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("x-test", "a\r\n b")]))
    cases.append(raw_case("x_hdr_nul_value", "header value containing NUL",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("x-test", "a\x00b")]))
    cases.append(raw_case("x_hdr_space_name", "header name with space",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("x test", "1")]))
    cases.append(raw_case("x_hdr_colon_name", "header name with colon",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("x:y", "1")]))
    cases.append(raw_case("x_hdr_nul_name", "header name with NUL",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH), ("x\x00y", "1")]))
    cases.append(raw_case("x_hdr_badutf8", "header value invalid UTF-8 bytes",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH),
                           ("x-test", b"a\x80\xffb")]))
    cases.append(raw_case("x_hdr_dup_cl", "duplicate content-length 5 and 10 on /public",
                          [(M, "POST"), (S, "http"), (P, "/public"), (A, AUTH),
                           ("content-length", "5"), ("content-length", "10")], data=[b"hello"]))
    cases.append(raw_case("x_hdr_dup_session", "duplicate x-lab-session invalid,valid on /admin",
                          [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH),
                           ("x-lab-session", "bogus"), ("x-lab-session", "valid-session")]))
    cases.append(raw_case("x_hdr_dup_session2", "duplicate x-lab-session valid,valid on /admin",
                          [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH),
                           ("x-lab-session", "valid-session"), ("x-lab-session", "valid-session")]))
    cases.append(raw_case("x_hdr_comma_session", "x-lab-session 'valid-session,bogus' on /admin",
                          [(M, "GET"), (S, "http"), (P, "/admin"), (A, AUTH),
                           ("x-lab-session", "valid-session,bogus")]))
    # trailers abuse
    cases.append(raw_case("x_trailer_pseudo", "trailer with pseudo-header :path=/admin",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)],
                          data=[b"x"], trailers=[(":path", "/admin")]))
    cases.append(raw_case("x_trailer_cl", "trailer with content-length",
                          [(M, "POST"), (S, "http"), (P, "/public"), (A, AUTH)],
                          data=[b"x"], trailers=[("content-length", "1")]))
    cases.append(raw_case("x_trailer_upper", "trailer with uppercase name",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)],
                          data=[b"x"], trailers=[("X-T", "1")]))
    cases.append(raw_case("x_body_cl_trailers", "POST CL=5 body + trailers",
                          [(M, "POST"), (S, "http"), (P, "/public"), (A, AUTH), ("content-length", "5")],
                          data=[b"hello"], trailers=[("x-t", "1")]))
    # query / dot combinations
    for cid, desc, path in [
        ("x_q_dot", "/public/../admin?x=1", "/public/../admin?x=1"),
        ("x_q_encdot", "/public?x=%2e%2e/admin", "/public?x=%2e%2e/admin"),
        ("x_q_encqm", "/public%3f/../admin", "/public%3f/../admin"),
        ("x_q_encqm2", "/public/%2e%2e%3f/admin", "/public/%2e%2e%3f/admin"),
        ("x_semi_enc", "/public;%2f../admin", "/public;%2f../admin"),
        ("x_dot_mix", "/public/%2e%2e/./admin", "/public/%2e%2e/./admin"),
        ("x_nul_dot", "/public/..%00/admin", "/public/..%00/admin"),
        ("x_fw_dot", "fullwidth dots \uFF0E\uFF0E", "/public/\uFF0E\uFF0E/admin"),
        ("x_emptyseg", "/public//../admin", "/public//../admin"),
        ("x_mixedcase_dot", "/public/%2E./admin", "/public/%2E./admin"),
        ("x_pct2f_q", "/public?x=%2f..%2fadmin", "/public?x=%2f..%2fadmin"),
        ("x_path_semicolon", "/public/..;/../admin", "/public/..;/../admin"),
    ]:
        cases.append(raw_case(cid, desc, [(M, "GET"), (S, "http"), (P, path), (A, AUTH)]))
    # extended CONNECT variants
    cases.append(raw_case("x_ext_traversal", "extended CONNECT :protocol=websocket :path=/public/../admin",
                          [(M, "CONNECT"), (S, "http"), (A, AUTH), (P, "/public/../admin"),
                           (":protocol", "websocket")]))
    cases.append(raw_case("x_ext_upper_proto", "extended CONNECT :protocol=WebSocket",
                          [(M, "CONNECT"), (S, "http"), (A, AUTH), (P, "/public"),
                           (":protocol", "WebSocket")]))
    cases.append(raw_case("x_ext_post", "POST + :protocol=websocket",
                          [(M, "POST"), (S, "http"), (A, AUTH), (P, "/public"),
                           (":protocol", "websocket")]))
    cases.append(raw_case("x_ext_nopath", "extended CONNECT without :path",
                          [(M, "CONNECT"), (S, "http"), (A, AUTH), (":protocol", "websocket")]))
    cases.append(raw_case("x_connect_be", "CONNECT :authority=backend:5211 only",
                          [(M, "CONNECT"), (A, "127.0.0.1:5211")]))
    # authority edge forms
    cases.append(raw_case("x_auth_empty", ":authority empty",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, "")]))
    cases.append(raw_case("x_auth_userinfo2", ":authority user@host",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, "user@127.0.0.1:5210")]))
    cases.append(raw_case("x_auth_ipv6", ":authority [::1]:5210",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, "[::1]:5210")]))
    cases.append(raw_case("x_auth_pct", ":authority with percent-encoded dot",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, "127%2e0%2e0%2e1:5210")]))
    cases.append(raw_case("x_auth_crlf", ":authority with CRLF",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, "127.0.0.1:5210\r\nX: 1")]))
    # continuation / interleaving protocol errors
    hb = b"".join(hpack_literal(n, v) for (n, v) in
                  [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)])
    cases.append(raw_case("x_cont_missing", "HEADERS without END_HEADERS then nothing",
                          [], raw_after=frame(F_HEADERS, 0, 1, hb), timeout=0.8, linger=0.0))
    cases.append(raw_case("x_cont_interleave", "HEADERS no END_HEADERS, PING, then CONTINUATION",
                          [], raw_after=frame(F_HEADERS, 0, 1, hb[:5]) + frame(F_PING, 0, 0, b"12345678")
                          + frame(F_CONT, FLAG_END_HEADERS, 1, hb[5:]), timeout=1.0))
    cases.append(raw_case("x_data_unopened", "DATA on never-opened stream 3",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)],
                          raw_after=frame(F_DATA, 0, 3, b"x"), linger=0.3))
    cases.append(raw_case("x_headers_even", "HEADERS on even (server-initiated) stream 2",
                          [], raw_after=frame(F_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 2, hb),
                          timeout=1.0))
    cases.append(raw_case("x_push_promise", "client sends PUSH_PROMISE",
                          [(M, "GET"), (S, "http"), (P, "/public"), (A, AUTH)],
                          raw_after=frame(F_PUSH, FLAG_END_HEADERS, 1, b"\x00\x00\x00\x02" + hb),
                          linger=0.3))
    return cases


def build_cases():
    import os as _os
    cases = _base_cases()
    if _os.environ.get("L13_EXTRA", "1") == "1":
        cases += build_extra_cases()
    return cases


if __name__ == "__main__":
    main()
