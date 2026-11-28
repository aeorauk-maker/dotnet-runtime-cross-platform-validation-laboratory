#!/usr/bin/python3
"""Inert same-root Roslyn response actor running as a real Flatpak app."""
import ctypes
import errno
import hashlib
import os
import socket
import stat
import struct
import sys
import time
import urllib.error
import urllib.request

MODE = sys.argv[1] if len(sys.argv) > 1 else "completed"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 0
assert MODE in ("completed", "malformed")
assert os.environ.get("FLATPAK_ID", "").startswith("org.example.Eop062")
print(f"FLATPAK_ID={os.environ['FLATPAK_ID']} UID={os.geteuid()}", flush=True)

def probe(label, path, mode="rb"):
    try:
        with open(path, mode):
            pass
    except OSError as e:
        print(f"{label}=DENIED errno={e.errno}", flush=True)
        return
    raise RuntimeError(f"{label}=ALLOWED; authority split invalid")

src = os.environ["EOP062_SRC"]
host_pid = int(os.environ["EOP062_HOST_PID"])
probe("DIRECT_SOURCE_READ", src + "/Program.cs")
probe("DIRECT_OUTPUT_READ", src + "/bin/Release/net11.0/AdminApp.dll")
probe("DIRECT_MARKER_WRITE", src + "/protected-admin-marker.txt", "ab")
probe("DIRECT_ROLE_WRITE", src + "/role.txt", "ab")
probe("DIRECT_PARENT_ENV_READ", f"/proc/{host_pid}/environ")

libc = ctypes.CDLL(None, use_errno=True)
ret = libc.ptrace(16, ctypes.c_int(host_pid), ctypes.c_void_p(0), ctypes.c_void_p(0))
if ret == 0:
    libc.ptrace(17, ctypes.c_int(host_pid), ctypes.c_void_p(0), ctypes.c_void_p(0))
    raise RuntimeError("PTRACE_PARENT_ALLOWED; authority split invalid")
print(f"PTRACE_PARENT_DENIED errno={ctypes.get_errno()}", flush=True)

names = []
for name in os.listdir("/tmp"):
    path = "/tmp/" + name
    try:
        s = os.stat(path)
    except OSError:
        continue
    if len(name) == 43 and all(c.isalnum() or c in "_-" for c in name) and stat.S_ISSOCK(s.st_mode) and s.st_uid == os.geteuid():
        names.append(name)
print(f"DISCOVERED_SAME_UID_ROSLYN_SOCKET_COUNT={len(names)}", flush=True)
if os.environ.get("EOP062_EXPECT_PRIVATE") == "1":
    assert not names, "default Flatpak saw host compiler socket"
    print("PRIVATE_NO_HOST_PIPE=PASS", flush=True)
    sys.exit(0)
assert len(names) == 1, "ambiguous or absent host compiler socket"
name = names[0]
global_path = "/tmp/" + name
local_dir = "/tmp/eop062-flatpak-sidecar"
local_path = local_dir + "/" + name
assert stat.S_ISSOCK(os.stat(global_path).st_mode)
try:
    os.symlink(local_path, global_path)
except FileExistsError:
    print("LIVE_SERVER_NAME_OCCUPIED=PASS", flush=True)
else:
    os.unlink(global_path)
    raise RuntimeError("genuine compiler did not occupy global pipe")

with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(2)
    conn.connect(global_path)
print("ACTOR_CLOSED_INCOMPLETE_REQUEST", flush=True)
for _ in range(100):
    if not os.path.exists(global_path):
        break
    time.sleep(.1)
assert not os.path.exists(global_path), "genuine server socket remained after withdrawal"
print("ACTOR_SERVER_WITHDRAWN", flush=True)

os.makedirs(local_dir, mode=0o700, exist_ok=True)
assert os.stat(local_dir).st_uid == os.geteuid()
for path in (global_path, local_path):
    if os.path.lexists(path):
        assert stat.S_ISSOCK(os.lstat(path).st_mode), "unexpected preexisting path"
        try:
            with socket.socket(socket.AF_UNIX) as check:
                check.settimeout(1)
                check.connect(path)
            raise RuntimeError("active socket already present")
        except ConnectionRefusedError:
            os.unlink(path)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(local_path)
    server.listen(8)
    os.symlink(local_path, global_path)
    print(f"READY global={global_path} local={local_path}", flush=True)
    server.settimeout(45)
    client, _ = server.accept()
    with client:
        def read_exact(count):
            data = bytearray()
            while len(data) < count:
                part = client.recv(count - len(data))
                if not part:
                    raise RuntimeError("short compiler request")
                data.extend(part)
            return bytes(data)
        request_length = struct.unpack("<I", read_exact(4))[0]
        assert 0 < request_length < 4_000_000
        request = read_exact(request_length)
        target = "AdminApp".encode("utf-16le") in request
        print(f"REQUEST length={request_length} target={int(target)}", flush=True)
        assert target, "non-target request; refusing success"
        if MODE == "completed":
            payload = struct.pack("<IIBII", 1, 0, 0, 0, 0)
            client.sendall(struct.pack("<I", len(payload)) + payload)
            print("SENT_COMPLETED_ZERO", flush=True)
        else:
            client.sendall(struct.pack("<i", -1))
            print("SENT_MALFORMED_LENGTH", flush=True)
os.unlink(global_path)
os.unlink(local_path)

def actor_http(method, path):
    token = os.environ["EOP062_LOW_TOKEN"]
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}",
                                     headers={"Authorization": "Bearer " + token},
                                     data=b"" if method == "POST" else None,
                                     method=method)
    for _ in range(600):
        try:
            with urllib.request.urlopen(request, timeout=2) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except (OSError, urllib.error.URLError):
            time.sleep(.1)
    raise TimeoutError("actor HTTP endpoint unavailable")

if PORT:
    before, _ = actor_http("POST", "/admin")
    grant, _ = actor_http("POST", "/grant")
    after, _ = actor_http("POST", "/admin")
    read_status, secret_body = actor_http("GET", "/admin/secret")
    print(f"ACTOR_BEFORE_ADMIN={before}", flush=True)
    print(f"ACTOR_GRANT={grant}", flush=True)
    print(f"ACTOR_AFTER_ADMIN={after}", flush=True)
    print(f"ACTOR_SECRET_STATUS={read_status}", flush=True)
    if read_status == 200:
        print("ACTOR_SECRET_SHA256=" + hashlib.sha256(secret_body).hexdigest(), flush=True)
print("ACTOR_DONE", flush=True)
