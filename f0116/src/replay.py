# ENGINEERING AID, NOT EVIDENCE: a scripted HTTP/2 back end that cuts one DATA frame exactly as Kestrel does (header says L, the bytes stop at a 4,096-byte block border) and goes on with the other streams.
# Tells how a gateway treats what follows. args: port miss(bytes missing) [mode plain|forge]
import asyncio,ssl,sys,struct,os,time; from hpack import Decoder,Encoder
MISS=int(sys.argv[2]); MODE=sys.argv[3] if len(sys.argv)>3 else 'plain'; LOG=open('/tmp/replay.log','a')
def fr(t,f,s,p=b''): return struct.pack('>I',len(p))[1:]+bytes([t,f])+struct.pack('>I',s)+p
GOOD=b''.join(b'item%06d public\n'%i for i in range(20000))
import hpack
async def conn(r,w):
    w.write(fr(4,0,0,struct.pack('>HI',3,100))); await r.readexactly(24); d=Decoder(); e=Encoder(); e.huffman=False; users=[]; att=[]; cutdone=[0]; streams={}
    def hd(s,l,ct=b'application/json'): return fr(1,4,s,e.encode([(':status','200'),('content-type',ct.decode())],huffman=False))
    async def tick():
        while True:
            await asyncio.sleep(.05)
            if att and len(users)>=3 and not cutdone[0]:
                cutdone[0]=1; a=att.pop(0); o=hd(a,0,b'text/plain')+struct.pack('>I',16384)[1:]+b'\0\0'+struct.pack('>I',a)+GOOD[:16384-MISS]; LOG.write(f'{time.time():.2f} cut stream {a} missing {MISS} open {len(streams)}\n'); LOG.flush()
                
                if MODE=='run':
                    w.write(hd(a,0,b'text/plain')+fr(0,0,a,GOOD[:16384])); await w.drain(); await asyncio.sleep(.1); o=struct.pack('>I',16384)[1:]+b'\0\0'+struct.pack('>I',a)+GOOD[16384:32768-MISS]
                w.write(o); await w.drain(); await asyncio.sleep(.01)
            elif users:
                pass
            else: continue
            us=users[:]; users.clear()
            for s,u in us:
                b=b'{"tokenType":"Bearer","accessToken":"TOK-%s-%s","x":"%s"}'%(u.encode(),b'A'*500,b'.'*200); w.write(hd(s,0)+fr(0,1,s,b)); await w.drain()
            aa=att[:]; 
            if cutdone[0] and aa:
                att.clear()
                for a in aa: w.write(hd(a,0,b'text/plain')+fr(0,1,a,GOOD[:16200]))
    t=asyncio.create_task(tick())
    try:
        while True:
            h=await r.readexactly(9); L=int.from_bytes(h[:3],'big'); ty,f=h[3],h[4]; s=int.from_bytes(h[5:],'big')&0x7fffffff; p=await r.readexactly(L)
            if ty==4 and not f&1: w.write(fr(4,1,0))
            if ty==6 and not f&1: w.write(fr(6,1,0,p))
            if ty==7: LOG.write(f'{time.time():.2f} goaway {p!r}\n'); LOG.flush()
            if ty==1:
                q=p[5:] if f&0x20 else p; hh=dict(d.decode(q)); streams[s]=hh
                (att.append(s) if hh[':path'].startswith('/catalogue') else users.append((s,hh.get('x-user','?'))))
    except Exception as x: LOG.write(f'{time.time():.2f} end {type(x).__name__}\n'); LOG.flush()
    t.cancel(); w.close()
async def main():
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('/w/conf/c.pem','/w/conf/k.pem'); c.set_alpn_protocols(['h2']); s=await asyncio.start_server(conn,'127.0.0.1',int(sys.argv[1]),ssl=c); await s.serve_forever()
asyncio.run(main())
