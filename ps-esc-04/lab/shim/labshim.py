"""Stand-in for ssh: speaks for the hostile test server over standard input and output. Never opens a connection."""
import os, runpy, subprocess, sys, threading
def stock():
    """a stock PowerShell as the server, started the way an SSH subsystem starts it"""
    p = subprocess.Popen([os.environ["LAB_SERVER"], "-sshs", "-NoLogo", "-NoProfile", "-ConfigurationFile", os.environ["LAB_PSSC"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    def down():
        while True:
            d = p.stdout.read(65536)
            if not d: break
            sys.stdout.buffer.write(d); sys.stdout.buffer.flush()
        os._exit(0)
    threading.Thread(target=down, daemon=True).start()
    try:
        for line in sys.stdin.buffer: p.stdin.write(line)
        p.stdin.close(); p.wait(10)
    except Exception: pass
    finally: p.kill()
def main():
    if os.environ.get("LAB_PLAN") == "stock": return stock()
    d = os.environ["LAB_DIR"]; sys.path.insert(0, d)
    sys.argv = ["psrv.py", os.path.join(d, os.environ["LAB_PLAN"])]
    runpy.run_path(os.path.join(d, "psrv.py"), run_name="__main__")
