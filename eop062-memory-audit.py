#!/usr/bin/env python3
"""Inert same-UID Landlock versus builder/compiler process-authority audit."""
import ctypes
import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


def actor():
    assert os.geteuid() == 1001
    parent = int(os.environ["EOP062_PARENT_PID"])
    server = int(os.environ["EOP062_SERVER_PID"])
    parent_address = int(os.environ["EOP062_PARENT_ADDRESS"], 16)
    server_address = int(os.environ["EOP062_SERVER_ADDRESS"], 16)
    parent_fd = int(os.environ["EOP062_PARENT_FD"])
    source = Path(os.environ["EOP062_SOURCE"])
    for label, path in [
        ("PROJECT_SOURCE", source),
        ("PARENT_ENV", Path(f"/proc/{parent}/environ")),
        ("SERVER_MEM", Path(f"/proc/{server}/mem")),
    ]:
        try:
            path.read_bytes()
            raise AssertionError(f"{label}_DIRECT_READ_ALLOWED")
        except OSError as ex:
            print(f"{label}_DIRECT_READ_DENIED={ex.errno}", flush=True)
            assert ex.errno in (errno.EACCES, errno.ENOENT)

    for label, pid in [("PARENT", parent), ("SERVER", server)]:
        os.kill(pid, 0)
        print(f"{label}_SIGNAL_PERMISSION=ALLOWED", flush=True)

    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.restype = ctypes.c_long
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    libc.process_vm_writev.restype = ctypes.c_ssize_t
    for label, pid in [("PARENT", parent), ("SERVER", server)]:
        ctypes.set_errno(0)
        rc = libc.ptrace(16, pid, 0, 0)
        if rc == 0:
            libc.ptrace(17, pid, 0, 0)
            raise AssertionError(f"{label}_PTRACE_ATTACH_ALLOWED")
        observed = ctypes.get_errno()
        print(f"{label}_PTRACE_ATTACH_DENIED={observed}", flush=True)
        assert observed == errno.EPERM

    local = ctypes.create_string_buffer(b"ADVERSE!", 8)
    local_vec = IOVec(ctypes.cast(local, ctypes.c_void_p), 8)
    for label, pid, address in [
        ("PARENT", parent, parent_address),
        ("SERVER", server, server_address),
    ]:
        remote_vec = IOVec(ctypes.c_void_p(address), 8)
        ctypes.set_errno(0)
        rc = libc.process_vm_readv(pid, ctypes.byref(local_vec), 1,
                                   ctypes.byref(remote_vec), 1, 0)
        if rc >= 0:
            raise AssertionError(f"{label}_PROCESS_VM_READ_ALLOWED bytes={rc}")
        observed = ctypes.get_errno()
        print(f"{label}_PROCESS_VM_READ_DENIED={observed}", flush=True)
        assert observed == errno.EPERM

    remote_vec = IOVec(ctypes.c_void_p(parent_address), 8)
    ctypes.set_errno(0)
    rc = libc.process_vm_writev(parent, ctypes.byref(local_vec), 1,
                                ctypes.byref(remote_vec), 1, 0)
    if rc >= 0:
        raise AssertionError(f"PARENT_PROCESS_VM_WRITE_ALLOWED bytes={rc}")
    observed = ctypes.get_errno()
    print(f"PARENT_PROCESS_VM_WRITE_DENIED={observed}", flush=True)
    assert observed == errno.EPERM

    try:
        pidfd = os.pidfd_open(parent)
    except OSError as ex:
        print(f"PARENT_PIDFD_OPEN_DENIED={ex.errno}", flush=True)
        assert ex.errno == errno.EPERM
    else:
        ctypes.set_errno(0)
        got_fd = libc.syscall(438, pidfd, parent_fd, 0)  # x86_64 pidfd_getfd
        if got_fd >= 0:
            os.close(got_fd)
            raise AssertionError("PARENT_PROTECTED_FD_DUPLICATION_ALLOWED")
        observed = ctypes.get_errno()
        print(f"PARENT_PROTECTED_FD_DUPLICATION_DENIED={observed}", flush=True)
        assert observed == errno.EPERM
        os.close(pidfd)
    print("LANDLOCK_PROCESS_AUTHORITY_AUDIT=PASS", flush=True)


def server_process():
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if proc.stat().st_uid != os.geteuid():
                continue
            command = (proc / "cmdline").read_bytes()
            if b"VBCSCompiler.dll" in command and b"dotnet" in command:
                found.append(int(proc.name))
        except OSError:
            pass
    if len(found) != 1:
        candidates = []
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                command = (proc / "cmdline").read_bytes().replace(b"\0", b" ")
                if b"VBCS" in command or b"dotnet" in command:
                    candidates.append((proc.name, command[:180].decode(errors="replace")))
            except OSError:
                pass
        sockets = [p.name for p in Path("/tmp").iterdir() if p.is_socket()]
        raise RuntimeError(f"expected one real same-UID compiler server; found={found} candidates={candidates[:12]} tmp_sockets={sockets[:12]}")
    return found[0]


def server_readable_address(pid):
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1].startswith("r"):
            return int(fields[0].split("-")[0], 16)
    raise RuntimeError("no readable compiler-server mapping")


def host():
    assert os.geteuid() == 1001
    assert subprocess.check_output(["dotnet", "--version"], text=True).strip() == "11.0.100"
    assert int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text()) >= 1
    source_dir = Path(os.environ["GITHUB_WORKSPACE"]) / f"eop062-memory-audit-{os.environ['GITHUB_RUN_ID']}"
    subprocess.run(["dotnet", "new", "web", "-f", "net11.0", "--no-restore", "-o", str(source_dir)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["dotnet", "restore", str(source_dir)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["dotnet", "build", str(source_dir), "-c", "Release", "--no-restore", "-p:UseSharedCompilation=true"], check=True, stdout=subprocess.DEVNULL)
    server = server_process()
    address = server_readable_address(server)
    print(f"RELEASED_SDK=11.0.100 SERVER_PID={server} SERVER_READABLE_ADDRESS_PRESENT=1", flush=True)
    canary = ctypes.create_string_buffer(b"SAFE062!", 8)
    protected_fd = os.open(source_dir / "Program.cs", os.O_RDONLY)
    actor_script = Path(f"/tmp/eop062-memory-audit-{os.environ['GITHUB_RUN_ID']}.py")
    shutil.copyfile(__file__, actor_script)
    env = {"PATH": "/usr/bin:/bin", "EOP062_PARENT_PID": str(os.getpid()),
           "EOP062_SERVER_PID": str(server),
           "EOP062_PARENT_ADDRESS": hex(ctypes.addressof(canary)),
           "EOP062_SERVER_ADDRESS": hex(address),
           "EOP062_PARENT_FD": str(protected_fd),
           "EOP062_SOURCE": str(source_dir / "Program.cs")}
    try:
        run = subprocess.run([str(Path(__file__).with_name("landlock-launch")), "/usr/bin/python3", str(actor_script), "--actor"],
                             env=env, cwd="/tmp", text=True, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=35)
        print(run.stdout[-6000:], flush=True)
        assert run.returncode == 0, f"actor returned {run.returncode}"
        assert "LANDLOCK_READY=1 UID=1001" in run.stdout
        assert "LANDLOCK_PROCESS_AUTHORITY_AUDIT=PASS" in run.stdout
        assert canary.raw == b"SAFE062!", "parent inert memory was changed"
        print("PARENT_CANARY_UNMODIFIED=PASS", flush=True)
    finally:
        actor_script.unlink(missing_ok=True)
        os.close(protected_fd)


if __name__ == "__main__":
    actor() if sys.argv[1:] == ["--actor"] else host()
