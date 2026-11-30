import socket, sys
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(path)
except Exception as e:
    print(f"CONNECT_FAIL {type(e).__name__} {e}")
    sys.exit(0)
print("CONNECT_OK")
try:
    s.sendall(b"GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        b = s.recv(4096)
        if not b:
            break
        data += b
    print("RESPONSE=" + data[:300].decode(errors="replace").replace("\r", " ").replace("\n", " "))
except Exception as e:
    print(f"IO_FAIL {type(e).__name__} {e}")
