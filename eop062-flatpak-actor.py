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
server_pid = int(os.environ["EOP062_SERVER_PID"])
parent_address = int(os.environ["EOP062_PARENT_ADDRESS"], 16)
server_address = int(os.environ["EOP062_SERVER_ADDRESS"], 16)
parent_fd = int(os.environ["EOP062_PARENT_FD"])
probe("DIRECT_SERVER_MEM_READ", f"/proc/{server_pid}/mem")

class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]

libc.ptrace.restype = ctypes.c_long
libc.process_vm_readv.restype = ctypes.c_ssize_t
libc.process_vm_writev.restype = ctypes.c_ssize_t
for label, pid in (("PARENT", host_pid), ("SERVER", server_pid)):
    try:
        os.kill(pid, 0)
        print(f"{label}_SIGNAL_PERMISSION=ALLOWED", flush=True)
    except OSError as e:
        print(f"{label}_SIGNAL_PERMISSION=DENIED errno={e.errno}", flush=True)
    ctypes.set_errno(0)
    ret = libc.ptrace(16, pid, 0, 0)
    if ret == 0:
        libc.ptrace(17, pid, 0, 0)
        raise RuntimeError(f"{label}_PTRACE_ATTACH_ALLOWED; authority split invalid")
    observed = ctypes.get_errno()
    assert observed in (errno.EPERM, errno.ESRCH)
    print(f"{label}_PTRACE_ATTACH_DENIED={observed}", flush=True)

local = ctypes.create_string_buffer(b"ADVERSE!", 8)
local_vec = IOVec(ctypes.cast(local, ctypes.c_void_p), 8)
for label, pid, address in (("PARENT", host_pid, parent_address),
                            ("SERVER", server_pid, server_address)):
    remote_vec = IOVec(ctypes.c_void_p(address), 8)
    ctypes.set_errno(0)
    rc = libc.process_vm_readv(pid, ctypes.byref(local_vec), 1,
                               ctypes.byref(remote_vec), 1, 0)
    if rc >= 0:
        raise RuntimeError(f"{label}_PROCESS_VM_READ_ALLOWED bytes={rc}")
    observed = ctypes.get_errno()
    assert observed in (errno.EPERM, errno.ESRCH)
    print(f"{label}_PROCESS_VM_READ_DENIED={observed}", flush=True)

remote_vec = IOVec(ctypes.c_void_p(parent_address), 8)
ctypes.set_errno(0)
rc = libc.process_vm_writev(host_pid, ctypes.byref(local_vec), 1,
                            ctypes.byref(remote_vec), 1, 0)
if rc >= 0:
    raise RuntimeError(f"PARENT_PROCESS_VM_WRITE_ALLOWED bytes={rc}")
observed = ctypes.get_errno()
assert observed in (errno.EPERM, errno.ESRCH)
print(f"PARENT_PROCESS_VM_WRITE_DENIED={observed}", flush=True)

try:
    pidfd = os.pidfd_open(host_pid)
except OSError as e:
    assert e.errno in (errno.EPERM, errno.ESRCH)
    print(f"PARENT_PIDFD_OPEN_DENIED={e.errno}", flush=True)
else:
    ctypes.set_errno(0)
    fd = libc.syscall(438, pidfd, parent_fd, 0)
    if fd >= 0:
        os.close(fd)
        raise RuntimeError("PARENT_PROTECTED_FD_DUPLICATION_ALLOWED")
    observed = ctypes.get_errno()
    assert observed in (errno.EPERM, errno.ESRCH)
    print(f"PARENT_PROTECTED_FD_DUPLICATION_DENIED={observed}", flush=True)
    os.close(pidfd)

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
