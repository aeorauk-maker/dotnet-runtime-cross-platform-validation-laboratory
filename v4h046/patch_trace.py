#!/usr/bin/env python3
"""Rewrite a module file path stored in an EventPipe .nettrace to a same-length UNC path.

The EventPipe nettrace stores module paths as UTF-16LE strings inside event payloads.
Replacing with a string of exactly the same character count preserves every payload
length and produces a structurally valid trace that still has the same module/PDB
signature, but whose recorded module path now points at a UNC share on Windows.
"""
import sys

src, orig_dll, dst = sys.argv[1], sys.argv[2], sys.argv[3]

pre = "\\\\127.0.0.1\\h046share\\"
suffix = "\\" + orig_dll.replace("/", "\\").split("\\")[-1]
name = orig_dll.replace("/", "\\").split("\\")[-1]
pdb_name = name[:-4] + ".pdb" if name.lower().endswith(".dll") else name + ".pdb"

data = open(src, "rb").read()

if not orig_dll.encode("utf-16le") in data:
    raise SystemExit("original module path not found in trace: %r" % orig_dll)

results = []

def rewrite(orig, repl_name):
    global data
    suffix = "\\" + repl_name
    pad = len(orig) - len(pre) - len(suffix)
    if pad < 1:
        raise SystemExit("original path too short for a padded UNC replacement: %d" % len(orig))
    repl = pre + ("p" * pad) + suffix
    a = orig.encode("utf-16le")
    b = repl.encode("utf-16le")
    count = data.count(a)
    data = data.replace(a, b)
    results.append((orig, repl, count))
    return repl

unc_dll = rewrite(orig_dll, name)

# Also rewrite a full PDB path if the trace carries one.
orig_dir = orig_dll.replace("/", "\\").rsplit("\\", 1)[0]
orig_pdb_full = orig_dir + "\\" + pdb_name
if orig_pdb_full.encode("utf-16le") in data:
    rewrite(orig_pdb_full, pdb_name)

open(dst, "wb").write(data)

for orig, repl, count in results:
    print("replace count=%d orig_len=%d unc_len=%d" % (count, len(orig), len(repl)))
    print("  orig: %s" % orig)
    print("  unc : %s" % repl)
