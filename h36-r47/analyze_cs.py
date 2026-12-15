#!/usr/bin/env python3
# H36 R47: extract method-presence markers and bounded method-body slices from `ilspycmd` C# decompilation.
import re
import sys

path, label = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
print(f"R47_CS {label} lines={len(lines)}")


def count(pat):
    return sum(1 for line in lines if re.search(pat, line))


print(
    "R47_CS_MARK %s loop100=%d size200mb=%d entrysize_valuelen=%d completedtask=%d set_size=%d"
    % (
        label,
        count(r"for \(int i = 0; i < 100; i\+\+\)"),
        count(r"SizeLimit = 209715200L|SizeLimit = 200 \* 1024 \* 1024;"),
        count(r"\.Size = value\.Length;"),
        count(r"return Task\.CompletedTask;"),
        count(r"\.Size = "),
    )
)


def idx(pat, start=0):
    rx = re.compile(pat)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i
    return -1


def excerpt(title, pat, n, back=0):
    i = idx(pat)
    if i < 0:
        print(f"R47_CS_EXCERPT {label} {title} NOT_FOUND")
        return
    s = max(0, i - back)
    print(f"--- R47_CS_EXCERPT {label} {title} BEGIN line={i + 1} ---")
    print("\n".join(lines[s:s + n]))
    print(f"--- R47_CS_EXCERPT {label} {title} END ---")


excerpt("UpdateCacheSizeExceedsCapacity", r"private bool UpdateCacheSizeExceedsCapacity\(", 58)
excerpt("MemoryDistributedCacheOptions", r"class MemoryDistributedCacheOptions", 12)
excerpt("MemoryDistributedCache.SetAsync", r"public Task SetAsync\(string key, byte\[\] value", 12)
excerpt("MemoryDistributedCache.Set", r"public void Set\(string key, byte\[\] value", 16)
