#!/usr/bin/env python3
"""V4-E314 inert local-lab helper. Runs as the lower-privileged local account.

All files are synthetic lab markers. The script never prints private-key bytes
or the captured password; it prints sizes, SHA-256 digests, and match booleans.
"""
import hashlib
import json
import os
import pwd
import select
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

PREFIX = "E314-ATK"
OPENSSL = os.environ.get("E314_OPENSSL", "openssl")


def log(msg):
    print(f"{PREFIX}|{msg}", flush=True)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def cmd_mkdir(path, mode):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, int(mode, 8))
    log(f"MKDIR|path={path}|mode={mode}")


def cmd_symlink(link, target):
    try:
        os.unlink(link)
    except FileNotFoundError:
        pass
    os.symlink(target, link)
    log(f"SYMLINK|link={link}|target={target}")


def make_marker(path, marker, mode="0666"):
    with open(path, "w") as f:
        f.write(marker)
    os.chmod(path, int(mode, 8))


def cmd_make_pair(destdir, targetdir, base):
    os.makedirs(destdir, exist_ok=True)
    os.makedirs(targetdir, exist_ok=True)
    tp = os.path.join(targetdir, f"target-{base}.pem")
    tk = os.path.join(targetdir, f"target-{base}.key")
    make_marker(tp, f"E314-MARKER-PEM-{base}")
    make_marker(tk, f"E314-MARKER-KEY-{base}")
    lp = os.path.join(destdir, f"{base}.pem")
    lk = os.path.join(destdir, f"{base}.key")
    for link, target in ((lp, tp), (lk, tk)):
        try:
            os.unlink(link)
        except FileNotFoundError:
            pass
        os.symlink(target, link)
    log(
        f"MAKE_PAIR|destdir={destdir}|targetdir={targetdir}|base={base}|"
        f"pem_target={tp}|key_target={tk}"
    )


def cmd_make_regular(dirpath, base):
    os.makedirs(dirpath, exist_ok=True)
    for ext in ("pem", "key"):
        p = os.path.join(dirpath, f"{base}.{ext}")
        make_marker(p, f"E314-MARKER-REGULAR-{base}-{ext}")
    log(f"MAKE_REGULAR|dir={dirpath}|base={base}")


def cmd_make_fifo(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    os.mkfifo(path)
    os.chmod(path, 0o666)
    st = os.stat(path)
    log(
        f"MAKE_FIFO|path={path}|mode={oct(st.st_mode & 0o777)}|"
        f"uid={st.st_uid}|is_fifo={os.path.exists(path)}"
    )


def cmd_read_probe(path):
    try:
        st = os.stat(path)
        h = hashlib.sha256()
        total = 0
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                total += len(chunk)
                h.update(chunk)
        log(
            f"READ_OK|path={path}|size={total}|mode={oct(st.st_mode & 0o777)}|"
            f"owner_uid={st.st_uid}|sha256={h.hexdigest()}"
        )
    except PermissionError:
        log(f"READ_DENIED|path={path}|reason=permission")
    except Exception as e:
        log(f"READ_ERROR|path={path}|error={type(e).__name__}:{e}")


def cmd_check_pem(cert, key, label):
    try:
        cert_fp = run([OPENSSL, "x509", "-in", cert, "-noout", "-fingerprint", "-sha256", "-subject"])
        cert_pub = run([OPENSSL, "x509", "-in", cert, "-pubkey", "-noout"])
        key_pub = run([OPENSSL, "pkey", "-in", key, "-pubout"])
        cert_size = os.path.getsize(cert)
        key_size = os.path.getsize(key)
        cmatch = cert_pub.stdout.strip() == key_pub.stdout.strip()
        with open(key, "rb") as f:
            head = f.read(64)
        log(
            f"CHECK_PEM|label={label}|cert={cert}|key={key}|cert_size={cert_size}|key_size={key_size}|"
            f"key_starts_private={b'PRIVATE KEY' in head}|pubkey_match={cmatch}|"
            f"cert_fingerprint={(cert_fp.stdout.strip().replace(os.linesep,'|'))}|"
            f"cert_pub_sha256={sha256_bytes(cert_pub.stdout.encode())}|"
            f"key_pub_sha256={sha256_bytes(key_pub.stdout.encode())}"
        )
    except Exception as e:
        log(f"CHECK_PEM_ERROR|label={label}|error={type(e).__name__}:{e}")


def extract_pfx(pfx, password, outdir):
    os.makedirs(outdir, exist_ok=True)
    cert_out = os.path.join(outdir, "cert.pem")
    key_out = os.path.join(outdir, "key.pem")
    r1 = run([OPENSSL, "pkcs12", "-in", pfx, "-passin", f"pass:{password}", "-clcerts", "-nokeys", "-out", cert_out])
    r2 = run([OPENSSL, "pkcs12", "-in", pfx, "-passin", f"pass:{password}", "-nocerts", "-nodes", "-out", key_out])
    if r1.returncode != 0 or r2.returncode != 0:
        return None, None, r1, r2
    os.chmod(key_out, 0o600)
    return cert_out, key_out, r1, r2


def cmd_check_pfx(pfx, pwfile, label, outdir):
    try:
        with open(pwfile, "r") as f:
            password = f.read().rstrip("\n")
        cert_out, key_out, r1, r2 = extract_pfx(pfx, password, outdir)
        if cert_out is None:
            log(f"CHECK_PFX|label={label}|pfx={pfx}|decrypt=no|rc_cert={r1.returncode}|rc_key={r2.returncode}")
            return
        cert_pub = run([OPENSSL, "x509", "-in", cert_out, "-pubkey", "-noout"])
        key_pub = run([OPENSSL, "pkey", "-in", key_out, "-pubout"])
        cfp = run([OPENSSL, "x509", "-in", cert_out, "-noout", "-fingerprint", "-sha256"])
        match = cert_pub.stdout.strip() == key_pub.stdout.strip()
        log(
            f"CHECK_PFX|label={label}|pfx={pfx}|pfx_size={os.path.getsize(pfx)}|decrypt=yes|"
            f"key_size={os.path.getsize(key_out)}|pubkey_match={match}|"
            f"cert_fingerprint={(cfp.stdout.strip().replace(os.linesep,'|'))}|"
            f"cert_path={cert_out}|key_path={key_out}"
        )
    except Exception as e:
        log(f"CHECK_PFX_ERROR|label={label}|error={type(e).__name__}:{e}")


def parse_password(args):
    for i, a in enumerate(args):
        if a in ("-p", "--password") and i + 1 < len(args):
            return args[i + 1]
    return None


def scan_for_victim(user, expected_path, timeout):
    uid = pwd.getpwnam(user).pw_uid
    deadline = time.time() + timeout
    while time.time() < deadline:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            pid = int(name)
            try:
                with open(f"/proc/{pid}/status", "r") as f:
                    status = f.read()
            except OSError:
                continue
            uid_line = next((l for l in status.splitlines() if l.startswith("Uid:")), "")
            parts = uid_line.split()
            if len(parts) < 2 or int(parts[1]) != uid:
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            if b"dev-certs" not in raw or expected_path.encode() not in raw:
                continue
            args = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
            pw = parse_password(args)
            state = "?"
            try:
                with open(f"/proc/{pid}/stat", "r") as f:
                    state = f.read().split(") ", 1)[1].split(" ", 1)[0]
            except Exception:
                pass
            return pid, uid, args, pw, state
        time.sleep(0.02)
    return None


def cmd_fifo_wait(fifo, outpfx, outpw, user, expected_path, timeout):
    timeout = float(timeout)
    found = scan_for_victim(user, expected_path, timeout)
    if found is None:
        log(f"FIFO_SCAN|found=no|user={user}|expected={expected_path}")
        sys.exit(2)
    pid, uid, args, password, state = found
    if password is None:
        log(f"FIFO_SCAN|found=yes|pid={pid}|uid={uid}|password_found=no|state={state}")
        sys.exit(3)
    with open(outpw, "w") as f:
        f.write(password + "\n")
    os.chmod(outpw, 0o600)
    cmdline_hash = sha256_bytes(b"\0".join(x.encode() for x in args))
    log(
        f"FIFO_SCAN|found=yes|pid={pid}|uid={uid}|state={state}|argc={len(args)}|"
        f"password_len={len(password)}|password_sha256={sha256_bytes(password.encode())}|"
        f"cmdline_sha256={cmdline_hash}"
    )
    # Keep the read end open so the victim's blocking O_WRONLY open unblocks.
    result = {}

    def reader():
        try:
            with open(fifo, "rb", buffering=0) as f:
                data = b""
                deadline = time.time() + 20
                while time.time() < deadline:
                    chunk = f.read(65536)
                    if chunk:
                        data += chunk
                        continue
                    if data:
                        break
                    # A FIFO with no writer returns EOF. Keep the read end open:
                    # the victim's CopyFile may open/close it O_RDWR (zero bytes)
                    # before File.WriteAllBytes opens it O_WRONLY and blocks.
                    time.sleep(0.01)
                result["data"] = data
        except Exception as e:
            result["error"] = f"{type(e).__name__}:{e}"

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    t.join(timeout=25)
    if t.is_alive():
        log(f"FIFO_READ|label=fifo|status=timeout|fifo={fifo}")
        os._exit(4)
    if "error" in result:
        log(f"FIFO_READ|label=fifo|status=error|error={result['error']}")
        sys.exit(5)
    data = result.get("data", b"")
    with open(outpfx, "wb") as f:
        f.write(data)
    os.chmod(outpfx, 0o600)
    log(f"FIFO_READ|label=fifo|status=ok|bytes={len(data)}|sha256={sha256_bytes(data)}|path={outpfx}")


def cmd_replay_token(port, authfile, outfile):
    try:
        with open(authfile, "r") as f:
            auth = f.read().strip()
        results = {}
        for label, header in (("replay", auth), ("no_token", None)):
            url = f"http://127.0.0.1:{port}/e314-protected"
            headers = {"Authorization": header} if header else {}
            req = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    body = resp.read().decode("utf-8", "replace")
                    status = resp.status
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")
                status = e.code
            results[label] = {"status": status, "protected_marker": "E314-PROTECTED-DATA-OK" in body}
        with open(outfile, "w") as f:
            json.dump(results, f)
        log(
            f"REPLAY|replay_status={results['replay']['status']}|"
            f"protected_marker={results['replay']['protected_marker']}|"
            f"no_token_status={results['no_token']['status']}"
        )
    except Exception as e:
        log(f"REPLAY_ERROR|error={type(e).__name__}:{e}")


def main():
    if len(sys.argv) < 2:
        log("FATAL|no action")
        return 2
    action = sys.argv[1]
    a = sys.argv[2:]
    if action == "mkdir":
        cmd_mkdir(a[0], a[1])
    elif action == "symlink":
        cmd_symlink(a[0], a[1])
    elif action == "make-pair":
        cmd_make_pair(a[0], a[1], a[2])
    elif action == "make-regular":
        cmd_make_regular(a[0], a[1])
    elif action == "make-fifo":
        cmd_make_fifo(a[0])
    elif action == "read-probe":
        cmd_read_probe(a[0])
    elif action == "check-pem":
        cmd_check_pem(a[0], a[1], a[2])
    elif action == "check-pfx":
        cmd_check_pfx(a[0], a[1], a[2], a[3])
    elif action == "fifo-wait":
        cmd_fifo_wait(a[0], a[1], a[2], a[3], a[4], a[5])
    elif action == "replay-token":
        cmd_replay_token(a[0], a[1], a[2])
    else:
        log(f"FATAL|unknown action={action}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
