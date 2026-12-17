#!/usr/bin/env python3
"""Scan a pktmon-generated pcapng for NTLMSSP messages and print REDACTED metadata.

The raw NTLMv2 response is never printed or written to disk: only field
metadata, structure flags and SHA-256 digests are emitted.

Usage: python ntlm_from_pcapng.py capture.pcapng [out.json]
"""
import hashlib
import json
import struct
import sys

SIG = b"NTLMSSP\x00"


def _field(data, base, rel):
    ln, mx, off = struct.unpack_from("<HHI", data, base + rel)
    return ln, mx, off


def parse_type3(data, off):
    fields = [_field(data, off, 12 + i * 8) for i in range(6)]
    flags = struct.unpack_from("<I", data, off + 60)[0]
    lm_f, nt_f, dom_f, user_f, ws_f, key_f = fields

    def get(f):
        ln, mx, o = f
        return data[off + o:off + o + ln]

    nt = get(nt_f)
    lm = get(lm_f)
    domain = get(dom_f).decode("utf-16le", "replace")
    user = get(user_f).decode("utf-16le", "replace")
    workstation = get(ws_f).decode("utf-16le", "replace")
    key = get(key_f)
    end = max([off + o + ln for (ln, mx, o) in fields] + [off + 64])
    total = end - off
    looks_v2 = bool(len(nt) >= 40 and nt[16:24] == b"\x01\x01\x00\x00\x00\x00\x00\x00")
    return {
        "user": user,
        "domain": domain,
        "workstation": workstation,
        "nt_response_len": len(nt),
        "lm_response_len": len(lm),
        "session_key_len": len(key),
        "ntlmv2_resp_type": ("0x%02x/0x%02x" % (nt[16], nt[17])) if len(nt) >= 18 else None,
        "looks_like_ntlmv2": looks_v2,
        "flags": "0x%08x" % flags,
        "extended_session_security": bool(flags & 0x00080000),
        "ntlm_flag": bool(flags & 0x00000200),
        "sign_flag": bool(flags & 0x00000010),
        "key_exchange_flag": bool(flags & 0x40000000),
        "nt_response_sha256": hashlib.sha256(nt).hexdigest(),
        "lm_response_sha256": hashlib.sha256(lm).hexdigest(),
        "ntproof_sha256": hashlib.sha256(nt[:16]).hexdigest(),
        "type3_len": total,
        "type3_sha256": hashlib.sha256(data[off:off + total]).hexdigest(),
    }


def scan(data):
    type1 = 0
    type2 = 0
    challenges = []
    records = []
    seen = set()
    i = 0
    while True:
        i = data.find(SIG, i)
        if i < 0:
            break
        mtype = struct.unpack_from("<I", data, i + 8)[0] if i + 12 <= len(data) else -1
        if mtype == 1:
            type1 += 1
        elif mtype == 2:
            type2 += 1
            if i + 32 <= len(data):
                ch = data[i + 24:i + 32]
                h = "0x" + ch.hex()
                if h not in challenges:
                    challenges.append(h)
        elif mtype == 3:
            try:
                rec = parse_type3(data, i)
            except Exception as e:  # noqa: BLE001
                rec = {"error": str(e), "offset": i}
            key = rec.get("type3_sha256") or ("err:" + str(i))
            if key not in seen:
                seen.add(key)
                records.append(rec)
        i += 8
    return {
        "type1_count": type1,
        "type2_count": type2,
        "type2_challenges": challenges,
        "type3_count": len(records),
        "type3": records,
    }


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "usage: ntlm_from_pcapng.py <capture.pcapng>"}))
        return 2
    with open(sys.argv[1], "rb") as f:
        data = f.read()
    result = scan(data)
    result["capture_bytes"] = len(data)
    text = json.dumps(result, indent=2, sort_keys=True)
    if len(sys.argv) >= 3:
        with open(sys.argv[2], "w", encoding="utf-8") as f:
            f.write(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
