#!/usr/bin/env python3
"""H9: own hostile PSRP server (no PowerShell on the server side).
Runs as an sshd subsystem: psrv.py <plan.py>  (lab only, 127.0.0.1)"""
import sys, os, re, struct, uuid, base64, threading, time, itertools, traceback, runpy
from html import unescape
from xml.sax.saxutils import escape as _esc

ZERO = uuid.UUID(int=0)
OUT, ERR, STATE = 0x41004, 0x41005, 0x41006
POOL_HC, POOL_HR, PIPE_HC, PIPE_HR = 0x21100, 0x21101, 0x41100, 0x41101
ENUM = ['?','GetName','GetVersion','GetInstanceId','GetCurrentCulture','GetCurrentUICulture','SetShouldExit',
 'EnterNestedPrompt','ExitNestedPrompt','NotifyBeginApplication','NotifyEndApplication','ReadLine','ReadLineAsSecureString',
 'Write1','Write2','WriteLine1','WriteLine2','WriteLine3','WriteErrorLine','WriteDebugLine','WriteProgress','WriteVerboseLine',
 'WriteWarningLine','Prompt','PromptForCredential1','PromptForCredential2','PromptForChoice','GetForegroundColor','SetForegroundColor',
 'GetBackgroundColor','SetBackgroundColor','GetCursorPosition','SetCursorPosition','GetWindowPosition','SetWindowPosition',
 'GetCursorSize','SetCursorSize','GetBufferSize','SetBufferSize','GetWindowSize','SetWindowSize','GetWindowTitle','SetWindowTitle',
 'GetMaxWindowSize','GetMaxPhysicalWindowSize','GetKeyAvailable','ReadKey','FlushInputBuffer','SetBufferContents1','SetBufferContents2',
 'GetBufferContents','ScrollBufferContents','PushRunspace','PopRunspace','GetIsRunspacePushed','GetRunspace','PromptForChoiceMultipleSelection']

def esc(s):
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7f: out.append('_x%04X_' % o)
        else: out.append(ch)
    return _esc(''.join(out))
def S(s, n=None): return '<S%s>%s</S>' % (f' N="{n}"' if n else '', esc(s))
def I(v, n=None): return '<I32%s>%d</I32>' % (f' N="{n}"' if n else '', v)
NIL = '<Nil/>'

class Server:
    def __init__(self, log):
        self.log_f = open(log, 'a', buffering=1) if log else None
        self.o = sys.stdout.buffer; self.lock = threading.Lock()
        self.oid = itertools.count(1); self.ci = itertools.count(1)
        self.rpid = ZERO; self.frag = {}; self.input = {}
        self.t0 = time.time(); self.replies = {}
        self.log('start pid', os.getpid(), 'uid', getattr(os, 'getuid', lambda: '-')())
    def log(self, *a):
        if self.log_f: self.log_f.write('%7.3f %s\n' % (time.time()-self.t0, ' '.join(str(x) for x in a)))
    def raw(self, line):
        with self.lock:
            self.o.write(line.encode() + b'\n'); self.o.flush()
    def msg(self, mtype, xml, pid=ZERO):
        blob = struct.pack('<II', 1, mtype) + self.rpid.bytes_le + pid.bytes_le + xml.encode('utf-8')
        oid = next(self.oid); n = 30000
        parts = [blob[i:i+n] for i in range(0, len(blob), n)]
        with self.lock:
            for k, p in enumerate(parts):
                fl = (1 if k == 0 else 0) | (2 if k == len(parts)-1 else 0)
                f = struct.pack('>QQBI', oid, k, fl, len(p)) + p
                self.o.write(("<Data Stream='Default' PSGuid='%s'>%s</Data>\n" % (pid, base64.b64encode(f).decode())).encode())
            self.o.flush()
    # --- convenience
    def out(self, pid, xml): self.msg(OUT, xml, pid)
    def done(self, pid, st=4): self.msg(STATE, '<Obj RefId="0"><MS><I32 N="PipelineState">%d</I32></MS></Obj>' % st, pid)
    def hostcall(self, mid, params=(), pid=None):
        ci = next(self.ci)
        x = ('<Obj RefId="0"><MS><I64 N="ci">%d</I64><Obj N="mi" RefId="1"><TN RefId="0"><T>System.Management.Automation.Remoting.RemoteHostMethodId</T>'
             '<T>System.Enum</T><T>System.ValueType</T><T>System.Object</T></TN><ToString>%s</ToString><I32>%d</I32></Obj>'
             '<Obj N="mp" RefId="2"><TN RefId="1"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST>%s</LST></Obj></MS></Obj>'
             % (ci, ENUM[mid], mid, ''.join(params)))
        self.log('HOSTCALL', 'pool' if pid is None else 'pipe', ci, mid, ENUM[mid])
        self.msg(POOL_HC if pid is None else PIPE_HC, x, pid or ZERO)
        return ci
    # --- receive
    def run(self, plan):
        self.plan = plan
        for line in sys.stdin.buffer:
            line = line.strip()
            m = re.match(rb"<(\w+)\s([^>]*?)/?>(?:([^<]*)</Data>)?$", line)
            if not m: self.log('??', line[:200]); continue
            tag = m[1].decode(); pid = uuid.UUID(re.search(rb"PSGuid='([^']+)'", m[2])[1].decode())
            if tag == 'Data':
                self.data(pid, base64.b64decode(m[3])); self.raw("<DataAck PSGuid='%s' />" % pid)
                for f in self.pending: 
                    try: f()
                    except Exception: self.log(traceback.format_exc())
                self.pending = []
            elif tag == 'Command': self.raw("<CommandAck PSGuid='%s' />" % pid)
            elif tag == 'Close':
                self.raw("<CloseAck PSGuid='%s' />" % pid)
                if pid == ZERO: self.log('session close'); return
            elif tag == 'Signal':
                self.log('signal', pid); self.raw("<SignalAck PSGuid='%s' />" % pid)
        self.log('eof')
    pending = []
    def data(self, pid, d):
        while d:
            oid, fid, fl, ln = struct.unpack('>QQBI', d[:21]); p = d[21:21+ln]; d = d[21+ln:]
            b = self.frag.setdefault(oid, bytearray())
            b += p
            if fl & 2: del self.frag[oid]; self.message(bytes(b))
    def message(self, b):
        _, mt = struct.unpack('<II', b[:8]); rp = uuid.UUID(bytes_le=b[8:24]); pid = uuid.UUID(bytes_le=b[24:40])
        xml = b[40:].decode('utf-8-sig')
        later = lambda f: self.pending.append(f)
        if mt == 0x10002:
            self.log('client capability')
        elif mt == 0x10004:
            self.rpid = rp; self.init = xml
            m = re.search(r'<I32 N="width">(\d+)', xml); self.width = int(m[1]) if m else 80
            self.log('INIT', xml[:3000])
            def f():
                self.msg(0x10002, '<Obj RefId="0"><MS><Version N="protocolversion">2.3</Version><Version N="PSVersion">2.0</Version><Version N="SerializationVersion">1.1.0.1</Version></MS></Obj>')
                self.plan.pre_open(self) if hasattr(self.plan, 'pre_open') else None
                self.msg(0x21009, '<Obj RefId="0"><MS><Obj N="ApplicationPrivateData" RefId="1"><TN RefId="0"><T>System.Management.Automation.PSPrimitiveDictionary</T><T>System.Collections.Hashtable</T><T>System.Object</T></TN><DCT>%s</DCT></Obj></MS></Obj>' % getattr(self.plan, 'APPDATA', ''))
                if getattr(self.plan, 'OPEN', True): self.opened()
            later(f)
        elif mt == 0x21006:
            names = [unescape(x) for x in re.findall(r'<S N="Cmd">(.*?)</S>', xml, re.S)]
            self.log('PIPELINE', pid, names); later(lambda: self.pipeline(pid, names, xml))
        elif mt == 0x2100A:
            self.log('GETCMD', pid)
            def g():
                self.out(pid, '<Obj RefId="0"><TN RefId="0"><T>Selected.Microsoft.PowerShell.Commands.GenericMeasureInfo</T><T>System.Object</T></TN><MS><I32 N="Count">2</I32></MS></Obj>')
                for n in ('Out-Default', 'Exit-PSSession'):
                    self.out(pid, '<Obj RefId="0"><TN RefId="0"><T>Selected.System.Management.Automation.CmdletInfo</T><T>System.Object</T></TN><MS>%s</MS></Obj>' % S(n, 'Name'))
                self.done(pid)
            later(g if 'Out-Default' in xml or not hasattr(self.plan, 'getcommand') else (lambda: self.plan.getcommand(self, pid, xml)))
        elif mt in (POOL_HR, PIPE_HR):
            ci = int(re.search(r'<I64 N="ci">(-?\d+)', xml)[1]); self.replies[ci] = xml
            self.log('REPLY', ci, xml[:1500])
            if hasattr(self.plan, 'reply'): later(lambda: self.plan.reply(self, ci, xml))
        else: self.log('msg %x' % mt, xml[:300])
    def opened(self):
        self.msg(0x21005, '<Obj RefId="0"><MS><I32 N="RunspaceState">2</I32></MS></Obj>')
        self.log('opened')
        if hasattr(self.plan, 'opened'): threading.Thread(target=self._safe, args=(self.plan.opened,), daemon=True).start()
    def _safe(self, f):
        try: f(self)
        except Exception: self.log(traceback.format_exc())
    def pipeline(self, pid, names, xml):
        if hasattr(self.plan, 'pipeline') and self.plan.pipeline(self, pid, names, xml): return
        if any('prompt' == n for n in names): self.out(pid, S('PS /home/admin> ')); self.done(pid); return
        if 'TabExpansion2' in names:
            c = self.plan.complete(self, xml) if hasattr(self.plan, 'complete') else completion([], 0, 0)
            self.out(pid, c); self.done(pid); return
        if len(names) == 1 and 'function global:prompt' in names[0]: self.done(pid); return
        self.out(pid, S('hello')); self.done(pid)

def completion(items, idx, ln):
    ms = ''.join('<Obj RefId="%d"><TN RefId="%d"><T>System.Management.Automation.CompletionResult</T><T>System.Object</T></TN><Props>%s%s%s%s</Props></Obj>'
        % (10+i, 10+i, S(t, 'CompletionText'), S(l, 'ListItemText'), S('Command', 'ResultType'), S(l, 'ToolTip')) for i, (t, l) in enumerate(items))
    return ('<Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.CommandCompletion</T><T>System.Object</T></TN><Props>'
        '<I32 N="CurrentMatchIndex">-1</I32><I32 N="ReplacementIndex">%d</I32><I32 N="ReplacementLength">%d</I32>'
        '<Obj N="CompletionMatches" RefId="1"><TN RefId="1"><T>System.Object</T></TN><LST>%s</LST></Obj></Props></Obj>' % (idx, ln, ms))

if __name__ == '__main__':
    class P: pass
    plan = P(); sys.modules['psrv'] = sys.modules['__main__']
    if len(sys.argv) > 1:
        path = open(sys.argv[1]).read().strip() if sys.argv[1].endswith('.current') else sys.argv[1]
        plan.__dict__.update(runpy.run_path(path, init_globals={'S': S, 'I': I, 'NIL': NIL, 'completion': completion, 'ZERO': ZERO, 'ENUM': ENUM}))
    s = Server(getattr(plan, 'LOG', os.environ.get('LAB_SRVLOG')))
    try: s.run(plan)
    except Exception: s.log(traceback.format_exc())
