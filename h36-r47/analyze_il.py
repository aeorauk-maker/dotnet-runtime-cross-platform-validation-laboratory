#!/usr/bin/env python3
# H36 R47: extract method-presence markers and bounded method-body slices from `ilspycmd -il` output.
import re
import sys

path, label = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
print(f"R47_IL {label} lines={len(lines)}")


def count(pat):
    return sum(1 for line in lines if re.search(pat, line))


print(
    "R47_IL_MARK %s loop100=%d ldc200mb=%d compareexchange=%d completedtask=%d set_size=%d set_sizelimit=%d set_expired=%d"
    % (
        label,
        count(r"ldc\.i4\.s 100|ldc\.i4 100"),
        count(r"ldc\.i4 209715200"),
        count(r"Interlocked::CompareExchange"),
        count(r"Task::get_CompletedTask"),
        count(r"ICacheEntry::set_Size\b"),
        count(r"set_SizeLimit"),
        count(r"set_Expired"),
    )
)


def idx(pat, start=0):
    rx = re.compile(pat)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i
    return -1


def excerpt(title, start_pat, n, back=0, after=None):
    i = idx(start_pat)
    if i < 0:
        print(f"R47_IL_EXCERPT {label} {title} NOT_FOUND")
        return
    if after is not None:
        i = idx(after, i)
        if i < 0:
            print(f"R47_IL_EXCERPT {label} {title} NOT_FOUND_AFTER")
            return
    s = max(0, i - back)
    e = min(len(lines), i + n)
    print(f"--- R47_IL_EXCERPT {label} {title} BEGIN line={i + 1} ---")
    print("\n".join(lines[s:e]))
    print(f"--- R47_IL_EXCERPT {label} {title} END ---")


excerpt("UpdateCacheSizeExceedsCapacity", r"^\s+instance bool UpdateCacheSizeExceedsCapacity \(", 100)
excerpt(
    "MemoryDistributedCacheOptions.ctor",
    r"\.class public auto ansi beforefieldinit Microsoft\.Extensions\.Caching\.Memory\.MemoryDistributedCacheOptions",
    26,
    back=2,
    after=r"instance void \.ctor \(\) cil managed",
)
excerpt("MemoryDistributedCache.SetAsync", r"^\s+instance class \[System\.Runtime\]System\.Threading\.Tasks\.Task SetAsync \(", 36)
excerpt("MemoryDistributedCache.Set", r"^\s+instance void Set \($", 72)
