import zipfile
with zipfile.ZipFile('/tmp/l37/symlinkdest.zip','w') as z:
    z.writestr('sub/pwned.txt', b'PWNED-BY-ROOT-EXTRACTION')
    z.writestr('normal.txt', b'ok')
print("made symlinkdest.zip")
