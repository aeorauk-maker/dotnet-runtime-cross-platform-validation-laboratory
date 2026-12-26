import sys,re,json,collections,glob,os
files=sys.argv[1:]
rows=[]
for f in files:
    label=os.path.basename(f)[:-4] if f.endswith('.txt') else os.path.basename(f)
    s=open(f).read()
    # summary line
    m=re.search(r'restarts=(\d+) kernelkill=(\w+) cuts=(\d+) ev63=(\d+) guard=(\d+) \| ATK (\{.*\}) \| USERS (\{.*?\}) (\[.*?\])? CONNS',s,re.S)
    if not m:
        # maybe line missing ATK
        mm=re.search(r'cuts=(\d+) ev63=(\d+) guard=(\d+)',s)
        rows.append(dict(label=label,cuts=int(mm.group(1)) if mm else None,ev63=int(mm.group(2)) if mm else None,guard=int(mm.group(3)) if mm else None,atk=None,users=None,bad=[],restarts=None,raw=s[:200])); continue
    atk=json.loads(m.group(6)); users=json.loads(m.group(7)); bad=json.loads(m.group(8)) if m.group(8) else []
    # find stat version line
    ver=re.search(r'(\d+\.\d+\.\d+) heap=',s)
    rows.append(dict(label=label,restarts=int(m.group(1)),kernelkill=m.group(2),cuts=int(m.group(3)),ev63=int(m.group(4)),guard=int(m.group(5)),atk=atk,users=users,bad=bad,ver=ver.group(1) if ver else None))
# group by version from label
def vkey(r):
    if r.get('atk') is None and not r.get('ver'): return '?'
    return '11' if (r['label'].startswith('A11') or (r.get('ver','').startswith('11'))) else '10'
for r in rows: r['v']=vkey(r)
for v in sorted({r['v'] for r in rows}):
    rr=[r for r in rows if r['v']==v]
    print('=== VERSION',v,'rounds',len(rr))
    def cnt(pred): return sum(1 for r in rr if r['atk'] and pred(r))
    st=lambda r: r['atk']['st'] if r['atk'] else {}
    print('cuts>0',sum(1 for r in rr if (r['cuts'] or 0)>0),'ev63>0',sum(1 for r in rr if (r['ev63'] or 0)>0),
          'foreign',cnt(lambda r: st(r).get('answers with foreign bytes',0)>0),
          'pages',cnt(lambda r: st(r).get('private pages',0)>0),
          'tokens',cnt(lambda r: st(r).get('tokens',0)>0),
          'opened',cnt(lambda r: st(r).get('tokens that opened the account',0)>0))
    print('sum tokens',sum(st(r).get('tokens',0) for r in rr),'sum opened',sum(st(r).get('tokens that opened the account',0) for r in rr),'sum pages',sum(st(r).get('private pages',0) for r in rr))
    print('restart rounds',sum(1 for r in rr if (r['restarts'] or 0)>0),'sum restarts',sum((r['restarts'] or 0) for r in rr),
          'users page200',sum((r['users'] or {}).get('page 200',0) for r in rr),'damaged200',sum(len(r['bad']) for r in rr))
    print('sent sum/median',sum(st(r).get('sent',0) for r in rr), sorted(st(r).get('sent',0) for r in rr)[len(rr)//2])
    for r in rr:
        k=st(r)
        print(f" {r['label']} cuts={r['cuts']} ev63={r['ev63']} restarts={r['restarts']} foreign={k.get('answers with foreign bytes',0)} pages={k.get('private pages',0)} tokens={k.get('tokens',0)} opened={k.get('tokens that opened the account',0)} sent={k.get('sent',0)} page200={(r['users'] or {}).get('page 200',0)} damaged={len(r['bad'])}")
