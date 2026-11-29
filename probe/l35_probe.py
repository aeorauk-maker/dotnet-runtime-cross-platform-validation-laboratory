import socket, sys, re, json
ports = []
for line in open('/tmp/l35-ss.txt', errors='ignore'):
    m = re.search(r'(127\.0\.0\.1|0\.0\.0\.0|\[::1\]|\[::\]):(\d+)\s', line)
    if m:
        ports.append(int(m.group(2)))
ports = sorted(set(ports))
print("CANDIDATE_PORTS", ports)
for p in ports:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(('127.0.0.1', p))
        print(f"CONNECT_OK {p}")
        try:
            s.settimeout(1.5)
            data = s.recv(128)
            print(f"BANNER {p} len={len(data)} hex={data[:64].hex()}")
        except Exception as e:
            print(f"BANNER_TIMEOUT {p} {type(e).__name__}")
        try:
            s.sendall(b'{"MessageType":0,"Version":1}\n')
            s.settimeout(1.5)
            data2 = s.recv(128)
            print(f"AFTER_SEND {p} len={len(data2)} hex={data2[:64].hex()}")
        except Exception as e:
            print(f"AFTER_SEND_ERR {p} {type(e).__name__} {str(e)[:60]}")
    except Exception as e:
        print(f"CONNECT_FAIL {p} {type(e).__name__} {str(e)[:60]}")
    finally:
        s.close()
