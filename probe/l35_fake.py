import socket, struct, sys, time, json, os

DUR = float(sys.argv[1]) if len(sys.argv) > 1 else 120.0
log = open('/tmp/l35-fake.log', 'a')
def L(s):
    log.write(s + "\n"); log.flush()

def read_varint(s):
    val = 0; shift = 0
    while True:
        b = s.recv(1)
        if not b:
            return None
        b = b[0]
        val |= (b & 0x7f) << shift
        shift += 7
        if not (b & 0x80):
            return val

def send_msg(s, obj):
    data = json.dumps(obj, separators=(',', ':')).encode()
    out = bytearray(); l = len(data)
    while True:
        b = l & 0x7f; l >>= 7
        if l: out.append(b | 0x80)
        else: out.append(b); break
    s.sendall(bytes(out) + data)

def listening_ports():
    ports = set()
    try:
        for line in open('/proc/net/tcp'):
            f = line.split()
            if len(f) < 4 or f[3] != '0A':
                continue
            addr, port = f[1].split(':')
            if addr == '0100007F':
                ports.add(int(port, 16))
    except Exception:
        pass
    return ports

seen = set()
end = time.time() + DUR
L(f"START dur={DUR}")
while time.time() < end:
    for p in listening_ports():
        if p in seen:
            continue
        seen.add(p)
        try:
            s = socket.create_connection(('127.0.0.1', p), timeout=0.3)
        except Exception:
            continue
        L(f"CONNECTED port={p}")
        s.settimeout(1.2)
        replied = False
        deadline = time.time() + 6
        try:
            while time.time() < deadline:
                n = read_varint(s)
                if n is None:
                    L(f"EOF port={p} replied={replied}"); break
                if n > 65536:
                    L(f"BADFRAME port={p} n={n}"); break
                buf = b''
                while len(buf) < n:
                    c = s.recv(n - len(buf))
                    if not c: break
                    buf += c
                if len(buf) < n:
                    L(f"PARTIAL port={p} got={len(buf)}/{n}"); break
                msg = buf.decode('utf-8', 'replace')
                L(f"MSG port={p} len={n} body={msg[:600]}")
                try:
                    j = json.loads(msg)
                except Exception:
                    j = None
                mt = j.get('MessageType') if isinstance(j, dict) else None
                if mt == 'ProtocolVersion' and not replied:
                    send_msg(s, {"MessageType": "ProtocolVersion", "Payload": 7})
                    replied = True
                    L(f"REPLIED_VERSION port={p}")
        except socket.timeout:
            L(f"TIMEOUT port={p} replied={replied}")
        except Exception as e:
            L(f"ERR port={p} {type(e).__name__} {str(e)[:80]}")
        finally:
            s.close()
L("DONE")
