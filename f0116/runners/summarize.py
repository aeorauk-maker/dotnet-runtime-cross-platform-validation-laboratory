import re,json,glob,os,collections,statistics
def load(f):
    s=open(f).read()
    m=re.search(r'restarts=(\d+) kernelkill=(\w+) cuts=(\d+) ev63=(\d+) guard=(\d+) \| ATK (\{.*\}) \| USERS (\{.*?\}) (\[.*?\])? CONNS',s,re.S)
    if not m: return None
    return dict(label=os.path.basename(f)[:-4],restarts=int(m.group(1)),cuts=int(m.group(3)),ev63=int(m.group(4)),guard=int(m.group(5)),atk=json.loads(m.group(6)),users=json.loads(m.group(7)),bad=json.loads(m.group(8)) if m.group(8) else [])
def summarize(prefix,title):
    fs=sorted(glob.glob('/tmp/f0116-run/results/'+prefix+'-*.txt')); rows=[r for r in (load(f) for f in fs) if r]
    s=lambda r:r['atk']['st']
    n=len(rows)
    def c(p): return sum(1 for r in rows if p(r))
    out=dict(title=title,n=n,
      cuts_rounds=sum(1 for r in rows if r['cuts']>0), cuts_total=sum(r['cuts'] for r in rows),
      ev63_rounds=sum(1 for r in rows if r['ev63']>0), ev63_total=sum(r['ev63'] for r in rows),
      foreign_rounds=sum(1 for r in rows if s(r).get('answers with foreign bytes',0)>0),
      page_rounds=sum(1 for r in rows if s(r).get('private pages',0)>0),
      token_rounds=sum(1 for r in rows if s(r).get('tokens',0)>0),
      opened_rounds=sum(1 for r in rows if s(r).get('tokens that opened the account',0)>0),
      tokens_sum=sum(s(r).get('tokens',0) for r in rows),
      opened_sum=sum(s(r).get('tokens that opened the account',0) for r in rows),
      pages_sum=sum(s(r).get('private pages',0) for r in rows),
      restart_rounds=sum(1 for r in rows if r['restarts']>0), restarts_sum=sum(r['restarts'] for r in rows),
      sent_median=statistics.median([r['atk']['sent'] for r in rows]) if rows else 0,
      sent_min=min([r['atk']['sent'] for r in rows],default=0), sent_max=max([r['atk']['sent'] for r in rows],default=0),
      victim_page200=sum(r['users'].get('page 200',0) for r in rows),
      victim_damaged=sum(len(r['bad']) for r in rows),
      victim_counts=collections.Counter({k:sum(r['users'].get(k,0) for r in rows) for k in ['login 200','page 200','page 503','login 503','page 500','login 500','page 502','login 502','TimeoutError','page 401']}),
    )
    return out,rows
for prefix,title in [('A11','attack 11.0.1'),('A10','attack 10.0.16'),('G11','guard 11.0.1'),('G10','guard 10.0.16'),('NP11','no-pressure 11.0.1'),('NP10','no-pressure 10.0.16'),('CH11','chain-enabled 11.0.1'),('CH10','chain-enabled 10.0.16')]:
    out,rows=summarize(prefix,title)
    print(json.dumps(out))
