import os, socket, struct, sys, time, threading

start = int(sys.argv[1]); count = int(sys.argv[2]); dur = float(sys.argv[3])
END = -0x2A2A2A2A
log = open('/tmp/r34-fakenode.log', 'a')
lock = threading.Lock()

def logline(s):
    with lock:
        log.write(s + "\n"); log.flush()

def read_int(conn):
    buf = b''
    while len(buf) < 4:
        try:
            c = conn.recv(4 - len(buf))
        except Exception:
            return None
        if not c:
            return None
        buf += c
    return struct.unpack('>i', buf)[0]

def handler(conn, path):
    conn.settimeout(20)
    ints = []
    try:
        while True:
            v = read_int(conn)
            if v is None:
                logline(f"CLOSED_DURING_HANDSHAKE {path} ints={ints}"); return
            ints.append(v)
            if v == END:
                break
        logline(f"HANDSHAKE {path} ints={ints}")
        # reply with end-of-handshake terminator (big endian)
        conn.sendall(struct.pack('>i', END))
        logline(f"REPLIED_EOS {path}")
        data = b''
        end = time.time() + 8
        while time.time() < end and len(data) < 65536:
            try:
                c = conn.recv(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            if not c:
                break
            data += c
        logline(f"DATA {path} len={len(data)} hex={data[:512].hex()} ascii={''.join(chr(b) if 32 <= b < 127 else '.' for b in data[:512])}")
    except Exception as e:
        logline(f"ERR {path} {type(e).__name__} {str(e)[:80]}")
    finally:
        try: conn.close()
        except Exception: pass

socks = {}
for pid in range(start, start + count):
    path = f"/tmp/MSBuild{pid}"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path); os.chmod(path, 0o666); s.listen(8); s.setblocking(False)
        socks[path] = s
    except OSError:
        pass
logline(f"LISTENING {len(socks)} range={start}..{start+count-1}")
end = time.time() + dur
while time.time() < end:
    for path, s in socks.items():
        try:
            c, _ = s.accept()
            try:
                creds = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                pid, uid, gid = struct.unpack('3i', creds)
            except Exception:
                pid = uid = gid = -1
            logline(f"ACCEPT {path} peer_pid={pid} peer_uid={uid}")
            threading.Thread(target=handler, args=(c, path), daemon=True).start()
        except BlockingIOError:
            pass
        except Exception:
            pass
    time.sleep(0.001)
logline("DONE")
