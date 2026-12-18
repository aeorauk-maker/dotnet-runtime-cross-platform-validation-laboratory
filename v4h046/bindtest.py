#!/usr/bin/env python3
"""Try binding port 445 on several addresses and report the result."""
import socket

for host in ["0.0.0.0", "127.0.0.1", "127.0.0.2", "::1", "::"]:
    for reuse in (False, True):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        s = socket.socket(family, socket.SOCK_STREAM)
        if reuse:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, 445))
            print("BIND_OK host=%s reuse=%s" % (host, reuse))
        except Exception as e:
            print("BIND_ERR host=%s reuse=%s err=%r" % (host, reuse, e))
        finally:
            s.close()
