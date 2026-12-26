import re,json,glob,os,collections,sys
W=os.environ.get('W','work')
rows=[]; events=[]
def parse_common(s):
    m=re.search(r'restarts=(\d+) kernelkill=(\w+) cuts=(\d+) ev63=(\d+)',s)
    d=dict(restarts=int(m.group(1)) if m else None,kernelkill=m.group(2) if m else None,cuts=int(m.group(3)) if m else None,ev63=int(m.group(4)) if m else None)
    m=re.search(r'(\d+\.\d+\.\d+) heap=',s); d['ver']=m.group(1) if m else None
    return d
for f in sorted(glob.glob(W+'/results/*.txt')):
    label=os.path.basename(f)[:-4]; s=open(f,errors='replace').read()
    row=dict(label=label,raw=s[:500]); row.update(parse_common(s))
    m=re.search(r'`?ATK (\{.*\}) \| USERS (\{.*?\}) (\[.*?\])? CONNS',s,re.S)
    if m:
        try:
            atk=json.loads(m.group(1)); users=json.loads(m.group(2)); bad=json.loads(m.group(4)) if m.group(4) else []
            st=atk.get('st',{})
            row.update(foreign=st.get('answers with foreign bytes',0),pages=st.get('private pages',0),tokens=st.get('tokens',0),
                       opened=st.get('tokens that opened the account',0),sent=st.get('sent',0),damaged=len(bad),
                       page200=users.get('page 200',0),login200=users.get('login 200',0),users_counts=users,kind='attack' if label[:1] in 'AB' else 'control')
        except Exception as e: row['parse_error']=str(e)
    else:
        # gateway-only summary line
        m2=re.search(r'client: OTHER USERS TOKENS (\d+) of (\d+) users, opened the account (\d+), admin tokens (\d+)',s)
        if m2:
            row.update(kind='gwonly',tokens=int(m2.group(1)),opened=int(m2.group(3)),admin=int(m2.group(4)))
        m3=re.search(r'`?USERS (\{.*?\}) (\[.*?\])? CONNS',s,re.S)
        if m3:
            try:
                u=json.loads(m3.group(1)); row.update(page200=u.get('page 200',0),login200=u.get('login 200',0),damaged=len(json.loads(m3.group(2))) if m3.group(2) else 0)
            except Exception: pass
        m4=re.search(r'private user names seen (\d+)',s)
        if m4: row['pages']=int(m4.group(1))
        row.setdefault('kind','gwonly' if m2 else 'unknown')
    # token file
    tf=W+'/logs/'+label+'/tok.json'
    if os.path.exists(tf):
        try:
            t=json.load(open(tf));
            if isinstance(t,list): row['tok_entries']=len(t); row['tok_admin_entries']=sum(1 for x in t if (len(x)>5 and x[5] is True))
        except Exception: pass
    rows.append(row)
for r in rows:
    print('\t'.join(str(x) for x in [r.get('label'),r.get('ver'),r.get('cuts'),r.get('ev63'),r.get('restarts'),r.get('foreign'),r.get('pages'),r.get('tokens'),r.get('opened'),r.get('admin'),r.get('page200'),r.get('damaged'),r.get('sent'),r.get('kind'),r.get('tok_entries'),r.get('tok_admin_entries')]))
open(W+'/results/summary.json','w').write(json.dumps(rows,indent=1,default=str))
print('WROTE',W+'/results/summary.json','rows',len(rows),file=sys.stderr)
