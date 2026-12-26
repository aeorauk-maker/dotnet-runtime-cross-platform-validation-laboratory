import sys,re,json
for l in open('/tmp/claude-0/s/665660807311/scratchpad/KESTREL-RUNTIME-PACK/work/esc-0116/logs/all.log'):
    if not re.match(sys.argv[1],l): continue
    h,_,r=l.partition(' | '); m=re.search(r'ATK (\{.*?\}) \| USERS (\{.*?\}) ',l); n=re.search(r'cuts=(\d+) ev63=(\d+) guard=(\d+)',l); rs=re.search(r'restarts=(\d+)',l)
    if not m: print(h[:90],'NO DATA'); continue
    a=json.loads(m.group(1)); u=json.loads(m.group(2)); s=a['st']; ok=sum(v for k,v in u.items() if k.endswith(' 200')); bad=sum(v for k,v in u.items() if not k.endswith(' 200'))
    print(h[:100],'| restarts',rs.group(1),'cuts',n.group(1),'ev63',n.group(2),'guard',n.group(3),'| sent',a['sent'],'dl ok',s.get('downloads ok',0),'foreign',s.get('answers with foreign bytes',0),'tokens',s.get('tokens',0),'opened',s.get('tokens that opened the account',0),'pages',s.get('private pages',0),'refused',s.get('creep refused'),'| users ok',ok,'bad',bad,u.get('DAMAGED 200',0), a.get('odd',[])[:1])
