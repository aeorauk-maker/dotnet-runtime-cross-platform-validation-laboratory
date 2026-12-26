#!/usr/bin/env python3
"""drive_fixed.py <port> <rounds> <uploads_per_round> [value_hex]

Attacks an already-running copy of the test server on 127.0.0.1:<port>.
Prints header lines so the launcher can show the first /newest answer, then
uploads 40 KB bodies made of one repeated 8-byte value, polls /newest after
each round, and reports SERVER GONE or the final comparison.
"""
import http.client, json, socket, struct, sys, time

port = int(sys.argv[1]); rounds = int(sys.argv[2]); per_round = int(sys.argv[3])
value = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x0000414243444500
body = struct.pack('<Q', value) * 5000

def call(method, path, data=None, ctype='application/json', timeout=30):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    c.request(method, path, body=data, headers={'Content-Type': ctype} if data else {})
    r = c.getresponse(); d = r.read(); c.close(); return r.status, d

# wait for readiness
for _ in range(600):
    try:
        m = call('GET', '/mode', timeout=5)
        break
    except OSError:
        time.sleep(0.1)
else:
    print('NO SERVER'); sys.exit(2)

print('mode=' + m[1].decode(errors='replace').strip(), flush=True)
note = {'user': 'alice', 'text': 'hello from alice'}
call('POST', '/notes', json.dumps(note).encode())
good = call('GET', '/newest')[1]
print('first=' + good.decode(errors='replace')[:120], flush=True)
uploads = 0
result = 'same'
try:
    for r in range(1, rounds + 1):
        for _ in range(per_round):
            call('POST', '/upload', body, 'application/octet-stream'); uploads += 1
        got = call('GET', '/newest')[1]
        if got != good:
            result = 'CHANGED ' + repr(got[:120]); break
except Exception as e:
    result = 'SERVER GONE ' + type(e).__name__
print('uploads=%d result=%s' % (uploads, result), flush=True)
