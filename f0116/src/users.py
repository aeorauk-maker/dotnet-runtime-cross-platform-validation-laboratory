# N ordinary users of the gateway, HTTP/1.1 keep-alive. Each: log in, read the own page K times, log in again (what a short-lived token makes a client do). Counts what each user got.
import asyncio,os,re,time,json,collections,random
E=os.environ.get; SECS=float(E('SECS','60')); PORT=int(E('PORT','9000')); N=int(E('USERS','60')); K=int(E('K','4')); PAUSE=float(E('PAUSE','.05')); t0=time.time(); st=collections.Counter(); bad=[]; conns=collections.Counter()
async def ask(c,me,req):
    if c[0] is None: c[0]=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',PORT),5)
    r,w=c[0]; w.write(req); h=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),10); s=int(h[9:12]); l=re.search(rb'content-length: (\d+)',h.lower())
    if l: b=await asyncio.wait_for(r.readexactly(int(l.group(1))),10)
    else:
        b=b''
        while (n:=int(await asyncio.wait_for(r.readline(),10),16)): b+=await asyncio.wait_for(r.readexactly(n),10); await r.readline()
        await r.readline()
    x=re.search(rb'x-conn: (\S+)',h.lower()); x and conns.update([x.group(1).decode()])
    if b'connection: close' in h.lower(): w.close(); c[0]=None
    return s,b
async def user(i):
    me='admin' if i==0 else f'user{i}'; c=[None]; tok=None; await asyncio.sleep(random.random())
    while time.time()-t0<SECS:
        try:
            if tok is None:
                q=b'{"user":"%s","password":"pw-%s"}'%(me.encode(),me.encode()); s,b=await ask(c,me,b'POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n'%len(q)+q); st[f'login {s}']+=1
                if s==200:
                    m=re.search(rb'"accessToken":"([\w-]+)"',b)
                    if m: tok=m.group(1); left=K
                    else: st['DAMAGED 200']+=1; bad.append((round(time.time()-t0,1),me,'login',b[:120].decode('latin1')))
            else:
                s,b=await ask(c,me,b'GET /me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer '+tok+b'\r\n\r\n'); st[f'page {s}']+=1
                if s==200:
                    m=re.search(rb'"user":"([^"]+)"',b)
                    if not m or m.group(1).decode()!=me or not b.endswith(b'"}'): st['DAMAGED 200']+=1; bad.append((round(time.time()-t0,1),me,'page',b[:160].decode('latin1')))
                if s==401: tok=None
                left-=1
                if left<=0: tok=None
        except Exception as e:
            st[type(e).__name__]+=1
            if c[0]: c[0][1].close(); c[0]=None
            await asyncio.sleep(.2)
        await asyncio.sleep(PAUSE)
async def main(): await asyncio.gather(*[user(i) for i in range(N)])
asyncio.run(main()); print('USERS',json.dumps(dict(st)),json.dumps(bad[:5]),'CONNS',json.dumps(conns.most_common(12)))
