#!/usr/bin/env python3
"""Inert loopback SMB2 lab server for the H19 r10 UNC-import probe.

Uses impacket's SimpleSMBServer to emulate an attacker SMB share and captures the
NTLMv2 challenge response that the Windows SMB redirector sends when
File.Exists()/FileInfo.Open() touch a UNC path.

The raw NetNTLMv2 response is never printed or written to disk. A redacted
record is appended to the capture JSON: user, domain, challenge, response
length, NTProofStr/hash digests and NTLMv2 structure flags.
"""
import argparse
import hashlib
import json
import logging
import os
import re
import threading

from impacket import smbserver

CAPTURE = os.environ.get("H19_SMB_CAPTURE")
HASH_RE = re.compile(
    r"^(?P<user>[^:]+)::(?P<domain>[^:]*):(?P<challenge>[0-9a-fA-F]+):"
    r"(?P<ntproof>[0-9a-fA-F]+):(?P<blob>[0-9a-fA-F]*)$"
)
LOCK = threading.Lock()
RECORDS = []


def record_hash(msg):
    m = HASH_RE.match(msg)
    if not m:
        return None
    ntproof = m.group("ntproof")
    blob = m.group("blob")
    nt = bytes.fromhex(ntproof + blob)
    lm = b""
    rec = {
        "user": m.group("user"),
        "domain": m.group("domain"),
        "challenge": m.group("challenge").lower(),
        "nt_response_len": len(nt),
        "ntproof_len": len(bytes.fromhex(ntproof)),
        "lm_response_len": len(lm),
        "ntlmv2_resp_type": ("0x%02x/0x%02x" % (nt[16], nt[17])) if len(nt) >= 18 else None,
        "looks_like_ntlmv2": bool(len(nt) >= 40 and nt[16:24] == b"\x01\x01\x00\x00\x00\x00\x00\x00"),
        "nt_response_sha256": hashlib.sha256(nt).hexdigest(),
        "ntproof_sha256": hashlib.sha256(bytes.fromhex(ntproof)).hexdigest(),
        "full_hash_sha256": hashlib.sha256(msg.encode("utf-8")).hexdigest(),
    }
    with LOCK:
        RECORDS.append(rec)
        if CAPTURE:
            tmp = CAPTURE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(RECORDS, f, indent=2)
            os.replace(tmp, CAPTURE)
    return rec


ORIG_LOG = smbserver.SMBSERVER.log


def patched_log(self, msg, level=logging.INFO, connData=None):
    if isinstance(msg, str) and "::" in msg:
        rec = record_hash(msg)
        if rec is not None:
            summary = (
                "NETNTLMv2_CAPTURED user=%s domain=%s challenge=%s nt_response_len=%d "
                "ntproof_sha256=%s nt_response_sha256=%s looks_like_ntlmv2=%s"
                % (
                    rec["user"],
                    rec["domain"] or "(empty)",
                    rec["challenge"],
                    rec["nt_response_len"],
                    rec["ntproof_sha256"],
                    rec["nt_response_sha256"],
                    rec["looks_like_ntlmv2"],
                )
            )
            return ORIG_LOG(self, summary, level, None)
    return ORIG_LOG(self, msg, level, connData)


smbserver.SMBSERVER.log = patched_log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--share-path", required=True)
    ap.add_argument("--port", type=int, default=445)
    args = ap.parse_args()

    challenge = os.urandom(8).hex()
    # Bind IPv4 loopback explicitly: the lab host's IPv6 445 listener may remain
    # after LanmanServer is stopped, while 127.0.0.1:445 is free.
    server = smbserver.SimpleSMBServer(listenAddress="127.0.0.1", listenPort=args.port)
    server.addShare("H19SHARE", args.share_path, "H19 inert lab", readOnly="yes")
    server.setSMB2Support(True)
    server.setSMBChallenge(challenge)
    server.setNTLMSupport(True)
    server.setKerberosSupport(False)
    print("SMB_READY share=H19SHARE port=%d challenge=%s" % (args.port, challenge), flush=True)
    server.start()


if __name__ == "__main__":
    main()
