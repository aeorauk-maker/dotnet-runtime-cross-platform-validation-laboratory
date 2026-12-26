"""mk.py <folder> <C compiler> : <folder>/Mix_il.dll (a C# assembly with a public class Base) -> <folder>/Mix.dll, native code plus that metadata."""
import os, struct, subprocess, sys
B, CC = sys.argv[1], sys.argv[2]; H = os.path.dirname(os.path.abspath(__file__)); j = lambda n: os.path.join(B, n)
def pe(d):
    o = struct.unpack_from('<I', d, 0x3c)[0]; n = struct.unpack_from('<H', d, o + 6)[0]; size = struct.unpack_from('<H', d, o + 20)[0]; opt = o + 24
    dd = opt + (112 if struct.unpack_from('<H', d, opt)[0] == 0x20b else 96)
    secs = [struct.unpack_from('<IIII', d, opt + size + 40 * i + 8) for i in range(n)]
    return dd, lambda r: next(p + r - v for vs, v, rs, p in secs if v <= r < v + max(vs, rs))
d = open(j('Mix_il.dll'), 'rb').read(); dd, off = pe(d); c = off(struct.unpack_from('<I', d, dd + 14 * 8)[0]); mr, ml = struct.unpack_from('<II', d, c + 8); m = d[off(mr):off(mr) + ml]
open(j('meta.h'), 'w').write('#define META_LEN %d\n#define META {%s}\n' % (ml, ','.join(map(str, m))))
subprocess.check_call([CC, '-shared', '-O1', '-s', '-I', B, '-I', H, '-o', j('Mix.dll'), os.path.join(H, 'mix.c'), '-ladvapi32', '-luser32'])
d = bytearray(open(j('Mix.dll'), 'rb').read()); dd, off = pe(d)
e = off(struct.unpack_from('<I', d, dd)[0]); nn = struct.unpack_from('<I', d, e + 24)[0]; af, an, ao = struct.unpack_from('<III', d, e + 28); ex = {}
for i in range(nn):
    s = off(struct.unpack_from('<I', d, off(an) + 4 * i)[0]); name = d[s:d.index(0, s)].decode()
    ex[name] = struct.unpack_from('<I', d, off(af) + 4 * struct.unpack_from('<H', d, off(ao) + 2 * i)[0])[0]
struct.pack_into('<I', d, off(ex['labcor']) + 8, ex['labmeta']); struct.pack_into('<II', d, dd + 14 * 8, ex['labcor'], 72)
open(j('Mix.dll'), 'wb').write(d); print('Mix.dll', len(d), 'bytes')
