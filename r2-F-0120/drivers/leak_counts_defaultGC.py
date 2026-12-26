#!/usr/bin/env python3
"""leak_counts.py - can the free'd Note's fields return another user's data?

F-0120, 2026-12-26.  Fresh server per line, application-default GC (the web
SDK defaults ServerGarbageCollection=true; no DOTNET_gcServer override); an anonymous client only ever
calls /newest.  A separate "victim" connection posts private notes to
/private; /private returns only "stored" and no endpoint hands these back.
Every victim text carries a per-server random marker.  A response to /newest
that contains the marker is therefore cross-request data exposure caused by
the use-after-free.

Counts are on the server side: process exit, response body.  N servers per
arm per run.  The ctl arms build the same write from a method instead of a
constructor (one factor).
"""
import argparse, http.client, json, os, socket, subprocess, sys, time

BATCH = 25


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def connect(port, timeout=30):
    for _ in range(600):
        try:
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
            c.connect()
            return c
        except OSError:
            time.sleep(0.1)
    return None


def run_one(arm, exe, run, idx, max_posts, pad, run_timeout, logdir):
    port = free_port()
    env = dict(os.environ, ASPNETCORE_URLS='http://127.0.0.1:%d' % port)
    out = open(os.path.join(logdir, '%s-r%d-i%d.out' % (arm, run, idx)), 'wb')
    p = subprocess.Popen([exe], env=env, stdout=out, stderr=subprocess.STDOUT)
    started = time.time()
    mode = '?'
    marker = 'SECRET-' + os.urandom(8).hex() + '-MARK'
    mbytes = marker.encode()
    try:
        # readiness on its own connection
        rdy = connect(port)
        if rdy is None:
            return dict(arm=arm, run=run, i=idx, phase='startup', result='TIMEOUT_READY', exit=None,
                        posts=0, mode='?')
        rdy.request('GET', '/mode')
        mode = rdy.getresponse().read().decode(errors='replace').strip()
        rdy.close()

        v = connect(port)
        a = connect(port)
        if v is None or a is None:
            return dict(arm=arm, run=run, i=idx, phase='startup', result='NO_CONNECTION', exit=None,
                        posts=0, mode=mode)

        note = {'user': 'alice-r%d-i%d' % (run, idx), 'text': 'hello-%d-%d-%d' % (run, idx, os.getpid())}
        v.request('POST', '/notes', json.dumps(note).encode(), {'Content-Type': 'application/json'})
        v.getresponse().read()

        def attacker_newest():
            a.request('GET', '/newest')
            r = a.getresponse()
            return r.status, r.read()

        first = attacker_newest()[1]
        first_ok = False
        try:
            first_ok = json.loads(first) == note
        except Exception:
            pass

        posts = 0
        odd = 0
        odd_examples = []
        result = 'NO_LEAK_ALIVE'
        detail = ''
        try:
            while posts < max_posts and time.time() - started < run_timeout:
                batch = min(BATCH, max_posts - posts)
                payload = bytearray()
                for j in range(batch):
                    k = posts + j + 1
                    obj = {'user': 'user%d' % (k % 60),
                           'text': '%s of user%d no %d %s' % (marker, k % 60, k, 'x' * pad)}
                    js = json.dumps(obj).encode()
                    payload += (b'POST /private HTTP/1.1\r\nHost: x\r\n'
                                b'Content-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(js)) + js
                v.sock.sendall(payload)
                got = b''
                while got.count(b'stored') < batch:
                    d = v.sock.recv(65536)
                    if not d:
                        raise OSError('victim connection closed')
                    got += d
                posts += batch
                st, body = attacker_newest()
                if mbytes in body:
                    result = 'LEAK'
                    detail = 'status=%d body=%r' % (st, body[:240])
                    break
                if body != first:
                    odd += 1
                    if len(odd_examples) < 4:
                        odd_examples.append('status=%d body=%r' % (st, body[:120]))
        except Exception as e:
            detail = '%s: %s' % (type(e).__name__, e)
            result = 'HTTP_ERROR'
        # tell a server crash from a client-only failure; a leak stays a leak
        rc = None
        try:
            rc = p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            rc = None
        if result == 'LEAK':
            pass
        elif rc is not None:
            result = 'DEAD' if rc != 0 else 'EXITED_ZERO'
        elif result == 'HTTP_ERROR':
            result = 'HTTP_ERROR_ALIVE'
        return dict(arm=arm, run=run, i=idx, phase='run', result=result, exit=rc,
                    posts=posts, odd=odd, odd_examples=odd_examples, mode=mode, first_ok=first_ok,
                    marker_prefix=marker[:15], detail=detail)
    finally:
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
    ap.add_argument('--max-posts', type=int, default=20000)
    ap.add_argument('--pad', type=int, default=0)
    ap.add_argument('--run-timeout', type=int, default=300)
    ap.add_argument('--logdir', default='leaklogs')
    ap.add_argument('--arm', action='append', required=True)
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
                r = run_one(name, path, run, i, args.max_posts, args.pad, args.run_timeout, args.logdir)
                records.append(r)
                print(json.dumps(r, sort_keys=True), flush=True)
    summary = {}
    for r in records:
        key = '%s|run%d|pad%d' % (r['arm'], r['run'], args.pad)
        s = summary.setdefault(key, {})
        s[r['result']] = s.get(r['result'], 0) + 1
        s['total'] = s.get('total', 0) + 1
        s['odd_servers'] = s.get('odd_servers', 0) + (1 if r.get('odd', 0) > 0 else 0)
    print('SUMMARY ' + json.dumps(summary, sort_keys=True))


if __name__ == '__main__':
    main()
