# for replay.py: 4 users ask /me, one attacker asks /catalogue; how often do foreign bytes reach the attacker?
import asyncio,sys,re,collections,time
PORT=9000; st=collections.Counter(); N=int(sys.argv[1])
async def get(path,u,to=3):
    r,w=await asyncio.open_connection('127.0.0.1',PORT); w.write(f'GET {path} HTTP/1.1\r\nHost: x\r\nx-user: {u}\r\nConnection: close\r\n\r\n'.encode()); d=b''
    try:
        while (x:=await asyncio.wait_for(r.read(1<<18),to)): d+=x
    except Exception as e: d+=b''
    w.close(); return d
async def one(i):
    v=[asyncio.create_task(get('/me',f'u{i}-{j}')) for j in range(6)]; d=await get('/catalogue?take=900','att'); await asyncio.gather(*v); t=re.findall(rb'TOK-(u[\d-]+)',d); st['attacker got foreign bytes' if t or b'tokenType' in d else 'attacker nothing %s len=%d'%(d[9:12].decode(),len(d))]+=1; st['tokens']+=len(t)
async def main():
    for i in range(N): await one(i)
asyncio.run(main()); print(dict(st))
