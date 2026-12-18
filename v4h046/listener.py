#!/usr/bin/env python3
"""Inert TCP listener that records accepted connections and the first bytes.

Used only to observe whether the served diagnostic tool attempts an outbound SMB
connection to the attacker-chosen UNC host. No credentials are collected or
forwarded and no real host is contacted (loopback only).
"""
import datetime
import socket
import sys
import time
import traceback

port = int(sys.argv[1]) if len(sys.argv) > 1 else 445
log = sys.argv[2] if len(sys.argv) > 2 else "listener.log"
seconds = int(sys.argv[3]) if len(sys.argv) > 3 else 240

f = open(log, "a", buffering=1)
f.write("START port=%d utc=%s\n" % (port, datetime.datetime.utcnow().isoformat()))
f.flush()

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    s.settimeout(2)
except Exception as e:
    f.write("BIND_ERR port=%d err=%r\n%s\n" % (port, e, traceback.format_exc()))
    f.write("DONE port=%d utc=%s\n" % (port, datetime.datetime.utcnow().isoformat()))
    f.close()
    raise SystemExit(0)

f.write("LISTENING port=%d utc=%s\n" % (port, datetime.datetime.utcnow().isoformat()))
f.flush()
end = time.time() + seconds
while time.time() < end:
    try:
        c, a = s.accept()
    except socket.timeout:
        continue
    except OSError as e:
        f.write("ACCEPT_ERR port=%d err=%r\n" % (port, e))
        break
    data = b""
    try:
        c.settimeout(1.5)
        data = c.recv(256)
    except Exception:
        pass
    f.write(
        "ACCEPT port=%d remote=%s:%s utc=%s bytes=%d hex=%s\n"
        % (port, a[0], a[1], datetime.datetime.utcnow().isoformat(), len(data), data.hex())
    )
    f.flush()
    try:
        c.close()
    except Exception:
        pass
f.write("DONE port=%d utc=%s\n" % (port, datetime.datetime.utcnow().isoformat()))
f.close()
