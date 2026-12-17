#!/usr/bin/env python3
"""Run 'su root -c id -u' as an unprivileged user under a pty.

If PAM prompts for a password, a deliberately wrong synthetic password is sent.
The script prints the resulting exit status and command output. It makes no real
credential or external connection; run only in an ephemeral container.
"""
import os
import pty
import select
import sys
import time

ATTACKER = "e21attacker"
SU = "/usr/bin/su"

def run_su(password: str):
    cmd = ["runuser", "-u", ATTACKER, "--", SU, "root", "-c", "id -u"]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)

    output = b""
    prompts_seen = 0
    deadline = time.time() + 20.0
    status = None
    while time.time() < deadline:
        readable, _, _ = select.select([fd], [], [], 0.2)
        if readable:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                output += chunk
                prompts_now = output.count(b"Password:") + output.count(b"password:")
                if prompts_now > prompts_seen and prompts_seen < 3:
                    os.write(fd, (password + "\n").encode())
                    prompts_seen = prompts_now
        try:
            waited_pid, raw_status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            break
        if waited_pid:
            status = raw_status
            # Drain remaining output.
            while True:
                readable, _, _ = select.select([fd], [], [], 0.1)
                if not readable:
                    break
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                output += chunk
            break

    if status is None:
        try:
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
        except ProcessLookupError:
            pass
        rc = None
    else:
        rc = os.waitstatus_to_exitcode(status)

    print(f"SU_RC={rc}")
    print(f"SU_PROMPTED={'YES' if prompts_seen > 0 else 'NO'}")
    print(f"SU_PASSWORD_PROMPTS={prompts_seen}")
    print("SU_OUTPUT_BEGIN")
    print(output.decode("utf-8", errors="replace"))
    print("SU_OUTPUT_END")
    return rc, output.decode("utf-8", errors="replace"), prompts_seen > 0

if __name__ == "__main__":
    password = sys.argv[1] if len(sys.argv) > 1 else "E21-synthetic-wrong"
    rc, out, prompted = run_su(password)
    # Success is exit 0 and the uid 0 printed by the child command.
    lines = [line.strip() for line in out.replace("\r", "\n").splitlines()]
    print(f"SU_UID0={'YES' if rc == 0 and '0' in lines else 'NO'}")
    raise SystemExit(0)
