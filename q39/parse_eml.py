#!/usr/bin/env python3
"""Read-only parser observation for E42-Q39 pickup .eml files.

No network, no message submission. It only reads the .eml files produced by the
inert runner probe and prints how CPython's email parser sees them.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import hashlib
import pathlib
import sys


def dump_headers_of_interest(raw: bytes) -> None:
    text = raw.decode("utf-8", "surrogateescape")
    lines = text.split("\r\n")
    print("  physical_header_prefix_begin")
    for line in lines[:18]:
        print("    " + repr(line))
    print("  physical_header_prefix_end")


def summarize(path: pathlib.Path) -> None:
    raw = path.read_bytes()
    print(f"===== PARSER_ARM={path.parent.name} FILE={path.name} =====")
    print(f"  sha256={hashlib.sha256(raw).hexdigest()} len={len(raw)} nul={raw.count(0)}")
    dump_headers_of_interest(raw)

    msg = email.message_from_bytes(raw, policy=email.policy.default)
    names = list(msg.keys())
    interesting = [n for n in names if n.lower() in {"from", "bcc", "to", "subject", "x-receiver"}]
    print(f"  header_names_interesting={interesting}")
    odd = [n for n in names if (":" in n) or (n != n.strip())]
    print(f"  header_names_colon_or_wsp={odd}")

    for field in ("From", "Bcc", "X-Receiver", "To", "Subject"):
        values = msg.get_all(field)
        if values is None:
            print(f"  {field}=<absent>")
            continue
        for index, value in enumerate(values):
            v = str(value)
            print(f"  {field}[{index}]={v!r}")
            if field in {"From", "Bcc"}:
                print(f"  {field}[{index}].parseaddr={email.utils.parseaddr(v)!r}")

    from_values = msg.get_all("From") or []
    if from_values:
        first = email.utils.parseaddr(str(from_values[0]))
        print(f"  python_first_from_parseaddr={first!r}")
    receiver_values = msg.get_all("X-Receiver") or []
    print(f"  python_xreceiver_count={len(receiver_values)}")
    print(f"  python_xreceiver_observer={any('observer@' in str(v).lower() for v in receiver_values)}")
    print(f"  raw_contains_observer={'observer@' in raw.decode('utf-8', 'replace').lower()}")
    print(f"  raw_contains_continuation_observer={b'\r\n\t' in raw and b'observer@' in raw}")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: parse_eml.py <root-dir>", file=sys.stderr)
        return 2

    root = pathlib.Path(sys.argv[1])
    files = sorted(root.rglob("*.eml"))
    print(f"PARSER_ROOT={root}")
    print(f"PARSER_FILES={len(files)}")
    print(f"PARSER_PYTHON_EMAIL_POLICY={email.policy.default}")
    for file in files:
        summarize(file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
