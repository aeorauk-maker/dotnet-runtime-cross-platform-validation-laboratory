import zipfile, os, stat, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
OUTSIDE = '/tmp/l37-outside-dir'
def add(z, name, data=b'x', mode=None):
    zi = zipfile.ZipInfo(name)
    zi.date_time = (2026,1,1,0,0,0)
    if mode is not None:
        zi.external_attr = (mode | stat.S_IFREG) << 16
    z.writestr(zi, data)
def addsym(z, name, target):
    zi = zipfile.ZipInfo(name)
    zi.date_time = (2026,1,1,0,0,0)
    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
    z.writestr(zi, target)
cases = {}
with zipfile.ZipFile(os.path.join(out,'v1-traversal.zip'),'w') as z: add(z,'../escape1.txt')
with zipfile.ZipFile(os.path.join(out,'v2-absolute.zip'),'w') as z: add(z,'/tmp/escape2.txt')
with zipfile.ZipFile(os.path.join(out,'v3-backslash.zip'),'w') as z: add(z,'..\\escape3.txt')
with zipfile.ZipFile(os.path.join(out,'v4-nested.zip'),'w') as z: add(z,'a/../../escape4.txt')
with zipfile.ZipFile(os.path.join(out,'v5-symlink-write.zip'),'w') as z:
    addsym(z,'link', OUTSIDE)
    add(z,'link/escaped5.txt')
with zipfile.ZipFile(os.path.join(out,'v6-symlink-inside.zip'),'w') as z:
    addsym(z,'rel','sub')
    add(z,'rel/inside6.txt')
with zipfile.ZipFile(os.path.join(out,'v7-dup.zip'),'w') as z:
    add(z,'dup.txt', b'one'); add(z,'dup.txt', b'two')
with zipfile.ZipFile(os.path.join(out,'v8-control.zip'),'w') as z:
    add(z,'ok/control.txt'); add(z,'top.txt')
print('made', sorted(os.listdir(out)))
