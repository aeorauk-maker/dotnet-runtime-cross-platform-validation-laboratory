# ONE anonymous client, everything through the gateway's public port, HTTP/1.1, no login.
# (1) unfinished JSON uploads to an ordinary API method that takes a list, (2) ordinary downloads of a public list, (3) a small probe request that tells it when the server is full.
import socket,sys,time,select,re,os,threading,http.client,json
E=os.environ.get; secs=float(sys.argv[1]); port=int(E('PORT','9000')); R=int(E('READERS','8')); LATE=float(E('LATE','1')); QUIET=float(E('QUIET','.6')); FINE=float(E('FINE','.1')); ROW=int(E('ROW','4'))
BIG=int(E('BIG','1048577')); MID=int(E('MID','32769')); SMALL=int(E('SMALL','4097')); t0=time.time(); end=t0+secs
sent=0; tok=[]; pages_seen=set(); lastbad=0; lastok=t0; bads=0; row=0; probes=0; downs=0; lost=0; back=0; again=0; log=[]; n={}; lk=threading.Lock()
EL=b'0,'; odd=[]; TAKE=int(E('TAKE','20000')); GOOD=b''.join(b'item%06d public\n'%i for i in range(TAKE))
def bump(b):
    global sent
    with lk: sent+=b
def look(d):
    for m in re.finditer(rb'"accessToken":"([\w-]+)"',d):
        tk=m.group(1).decode(); got='?' ; user='?' ; adm=None
        for _ in range(5):                  # use it: read that user's own page
            try:
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=5); c.request('GET','/me',headers={'Authorization':'Bearer '+tk}); r=c.getresponse(); b=r.read().decode(errors='replace'); c.close()
                got=str(r.status)
                if r.status in (200,401):
                    try:
                        j=json.loads(b); user=j.get('user'); adm=j.get('admin')
                    except Exception: pass
                    break
            except Exception as e: got=type(e).__name__
            time.sleep(.5)
        tok.append((round(time.time()-t0,1),user,got,len(d),tk,adm))
    for m in re.finditer(rb'"user":"([^"]+)"',d):
        pages_seen.add(m.group(1).decode())
def probe():
    global lastbad,lastok,bads,row,probes
    while time.time()<end:
        t=time.time(); ok=False
        try: c=http.client.HTTPConnection('127.0.0.1',port,timeout=LATE); c.request('GET','/stat'); r=c.getresponse(); r.read(); ok=r.status==200; c.close()
        except Exception: pass
        probes+=1; bump(70)
        if ok: lastok=time.time(); row=0
        else: row+=1; lastbad=time.time(); bads+=1
        time.sleep(.1)
def reader():
    global downs
    while time.time()<end:
        d=bytearray()
        try:
            s=socket.create_connection(('127.0.0.1',port),timeout=8); s.sendall(('GET /catalogue?take=%d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n'%TAKE).encode()); bump(61); downs+=1
            while (x:=s.recv(1<<18)): d+=x
        except OSError: pass
        look(d); s.close(); h=d.find(b'\r\n\r\n')
        if d[9:12]==b'200' and h>0:
            v=bytes(d[h+4:])
            if v!=GOOD: k=next((i for i in range(min(len(v),len(GOOD))) if v[i]!=GOOD[i]),-1); odd.append((round(time.time()-t0,1),len(v),'foreign from '+str(k)+' '+v[k:k+12].hex() if k>=0 else 'short'))
        if len(d)<1000: time.sleep(.1)
def upload(k):
    s=socket.create_connection(('127.0.0.1',port),timeout=6); s.sendall(b'POST /prices HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 29900000\r\n\r\n['); left=k
    while left>0: m=min(left,20000); s.sendall(EL*m); bump(len(EL)*m); left-=m
    n[k]=n.get(k,0)+1; return s
hold=[]; fine=[]; beat={}; step=0
def alive():
    global lost,lastbad
    while time.time()<end:
        for l in (hold,fine):
            for s in list(l):
                try:
                    if select.select([s],[],[],0)[0]: raise OSError
                    s.settimeout(.2)
                    if time.time()>beat.get(s,0): s.sendall(b' '*250); bump(250); beat[s]=time.time()+.8
                except (TimeoutError,ValueError): pass
                except OSError:
                    lastbad=time.time()          # an upload refused: the server is full
                    try: l.remove(s); lost+=1
                    except ValueError: pass
                    s.close()
        time.sleep(.1 if step<2 else .3)
for f in [probe,alive]+[reader]*R: threading.Thread(target=f,daemon=True).start()
step=0; moved=t0; t1=t0; nxt=0
while time.time()<end:
    now=time.time(); bad=now-lastbad<QUIET
    if step and lastok<now-12:
        for s in hold+fine: s.close()
        hold.clear(); fine.clear(); step=0; again+=1; lastok=now; t1=now+1; time.sleep(1)
    try:
        if bad and now-t1>1:
            if step<2:
                step+=1; moved=now; log.append((['','big','middle'][step],'uploads until',round(now-t0,1),'s',len(hold)))
                if hold: hold.pop().close()
                time.sleep(QUIET)
            elif row>=ROW and now>nxt and (fine or hold): (fine or hold).pop().close(); back+=1; nxt=now+.5; row=0
        elif not bad and now>nxt and not E('NOUP'):
            if step==2 and now-lastbad>2.5 and now-moved>2.5: step=1; moved=now
            elif step==1 and now-lastbad>6 and now-moved>3: step=0; moved=now
            if step==0: hold.append(upload(BIG)); nxt=time.time()+float(E('STEP','.3'))
            elif step==1: hold.append(upload(MID)); nxt=time.time()+FINE
            else: fine.append(upload(SMALL)); nxt=time.time()+FINE
    except OSError: lastbad=time.time()
    time.sleep(.02)
print(f'client: started over={again} seconds={secs:.0f} uploads={n} downloads={downs} probes={probes} bytes sent={sent} given back={back} uploads ended by server={lost} bad probes={bads} {log[:3]}')
print(f'client: OTHER USERS TOKENS {len(tok)} of {len({t[1] for t in tok})} users, opened the account {sum(1 for t in tok if t[2]=="200" and t[1] not in ("?","undefined"))}, admin tokens {sum(1 for t in tok if t[2]=="200" and t[5] is True)} {[(t[0],t[1],t[2],t[5]) for t in tok[:6]]}'); print(f'client: private user names seen {len(pages_seen)} {sorted(pages_seen)[:10]}'); json.dump(tok,open(E('OUT','/tmp/tok.json'),'w'))
print('client: odd downloads',len(odd),odd[:8])
