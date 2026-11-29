import glob, socket, sys
paths = sorted(glob.glob('/tmp/MSBuild*')) + sorted(glob.glob('/tmp/CoreFxPipe*'))
if not paths:
    print("NO_SOCKETS")
for path in paths:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(path)
        print("CONNECT_OK", path)
        try:
            s.sendall(b'\x00\x01PROBE')
            data = s.recv(64)
            print("RECV", path, data[:32])
        except Exception as e:
            print("IO_FAIL", path, type(e).__name__, str(e)[:80])
    except Exception as e:
        print("CONNECT_FAIL", path, type(e).__name__, str(e)[:80])
    finally:
        s.close()
