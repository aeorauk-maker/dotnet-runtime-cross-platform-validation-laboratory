#!/usr/bin/env python3
"""run_counts2.py - fresh server per line, count the effect on the server side.

F-0120, 2026-12-26.  Application-default GC (no DOTNET_gcServer override).
One change from run_counts.py: the HTTP client reuses a
kept-alive connection instead of making one TCP connection per request.  The
first run exhausted the Windows client's ephemeral ports (WinError 10048) and
produced a few HTTP drops on macOS while the server process was still alive.
The attack and control arms use exactly the same client.

For every (run, i, arm): start a fresh server on a free loopback port, wait for
/mode, post one note, read /newest once and remember the answer, then upload
40 KB bodies of one repeated 8-byte value in blocks of 200, checking /newest
after each block.  A line is counted as dead only when the server process has
exited; a changed answer or a client-side error is reported separately and the
body is preserved.
"""
import argparse, http.client, json, os, socket, struct, subprocess, sys, time

VALUE = 0x0000414243444500
BODY = struct.pack('<Q', VALUE) * 5000


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Client:
    def __init__(self, port):
        self.port = port
        self.c = None

    def close(self):
        if self.c is not None:
            try:
                self.c.close()
            except Exception:
                pass
            self.c = None

    def call(self, method, path, data=None, ctype='application/json', timeout=30):
        # One retry on a stale keep-alive connection, then report the failure.
        last = None
        for attempt in range(2):
            try:
                if self.c is None:
                    self.c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=timeout)
                self.c.request(method, path, body=data,
                               headers={'Content-Type': ctype} if data else {})
                r = self.c.getresponse()
                body = r.read()
                status = r.status
                return status, body
            except Exception as e:
                last = e
                self.close()
                time.sleep(0.2)
        raise last


def run_one(arm, exe, run, idx, max_uploads, run_timeout, ready_timeout, logdir):
    port = free_port()
    env = dict(os.environ, ASPNETCORE_URLS='http://127.0.0.1:%d' % port)
    out = open(os.path.join(logdir, '%s-r%d-i%d.out' % (arm, run, idx)), 'wb')
    p = subprocess.Popen([exe], env=env, stdout=out, stderr=subprocess.STDOUT)
    started = time.time()
    mode = '?'
    client = Client(port)
    try:
        for _ in range(int(ready_timeout * 10)):
            if p.poll() is not None:
                return dict(arm=arm, run=run, i=idx, phase='startup', result='EXITED_BEFORE_READY',
                            exit=p.returncode, uploads=0, mode='?')
            try:
                st, b = client.call('GET', '/mode', timeout=2)
                mode = b.decode(errors='replace').strip()
                break
            except Exception:
                time.sleep(0.1)
        else:
            return dict(arm=arm, run=run, i=idx, phase='startup', result='TIMEOUT_READY', exit=None,
                        uploads=0, mode='?')

        note = {'user': 'alice-r%d-i%d' % (run, idx), 'text': 'hello-%d-%d-%d' % (run, idx, os.getpid())}
        client.call('POST', '/notes', json.dumps(note).encode())
        first = client.call('GET', '/newest')[1]
        first_ok = json.loads(first) == note

        uploads = 0
        result = 'UPLOADS_NOT_DONE'
        detail = ''
        while uploads < max_uploads:
            try:
                for _ in range(min(200, max_uploads - uploads)):
                    client.call('POST', '/upload', BODY, 'application/octet-stream')
                    uploads += 1
                got = client.call('GET', '/newest')[1]
            except Exception as e:
                result = 'HTTP_GONE_%s' % type(e).__name__
                detail = repr(e)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    result = 'HTTP_GONE_BUT_PROCESS_ALIVE'
                break
            if got != first:
                result = 'CHANGED'
                # Keep enough of the answer, both as text and hex, to see whether
                # it is an empty JSON object, an error page, or another user's data.
                detail = 'first=%r got=%r' % (first[:160], got[:160])
                break
            if time.time() - started > run_timeout:
                result = 'TIMEOUT'
                break
        if not result.startswith('HTTP_GONE'):
            try:
                rc = p.wait(timeout=3)
                if result == 'UPLOADS_NOT_DONE':
                    result = 'EXITED_CLEAN_AFTER_MAX' if rc == 0 else 'EXITED_NONZERO_AFTER_MAX'
                exit_code = rc
            except subprocess.TimeoutExpired:
                exit_code = None
        else:
            exit_code = p.poll()
        return dict(arm=arm, run=run, i=idx, phase='run', result=result, exit=exit_code,
                    uploads=uploads, mode=mode, first_ok=first_ok, detail=detail)
    finally:
        client.close()
        if p.poll() is None:
            p.kill()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        out.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--runs', type=int, default=2)
    ap.add_argument('--n', type=int, default=25)
    ap.add_argument('--max-uploads', type=int, default=1600)
    ap.add_argument('--run-timeout', type=int, default=180)
    ap.add_argument('--ready-timeout', type=int, default=60)
    ap.add_argument('--logdir', default='logs')
    ap.add_argument('--arm', action='append', required=True, help='name=path-to-executable')
    args = ap.parse_args()
    arms = []
    for a in args.arm:
        name, path = a.split('=', 1)
        arms.append((name, path))
    os.makedirs(args.logdir, exist_ok=True)
    records = []
    for run in range(1, args.runs + 1):
        for i in range(1, args.n + 1):
            for name, path in arms:
                r = run_one(name, path, run, i, args.max_uploads, args.run_timeout,
                            args.ready_timeout, args.logdir)
                records.append(r)
                print(json.dumps(r, sort_keys=True), flush=True)
    summary = {}
    for r in records:
        if r['phase'] != 'run':
            key = (r['arm'], 'startup')
            s = summary.setdefault(key, {})
            s[r['result']] = s.get(r['result'], 0) + 1
            continue
        if r['result'].startswith('HTTP_GONE') and (r['exit'] not in (None, 0)):
            what = 'dead'
        elif r['result'].startswith('CHANGED'):
            what = 'changed'
        elif r['result'] in ('UPLOADS_NOT_DONE', 'EXITED_CLEAN_AFTER_MAX') and r['exit'] is None:
            what = 'alive_uploaded_max'
        elif r['result'] == 'UPLOADS_NOT_DONE':
            what = 'exited_cleanly'
        else:
            what = r['result']
        key = (r['arm'], r['run'])
        s = summary.setdefault(key, {})
        s[what] = s.get(what, 0) + 1
        s['total'] = s.get('total', 0) + 1
    print('SUMMARY ' + json.dumps({'|'.join(str(x) for x in k): v
                                    for k, v in summary.items()}, sort_keys=True))


if __name__ == '__main__':
    main()
