#!/usr/bin/env python3
"""Inert SMB2 capture server for the E53 Q57 UNC stylesheet probe.

Uses impacket's SimpleSMBServer. Only lengths and SHA-256 digests of the NTLM
challenge response are written; raw identity, challenge response and hash
material are never printed or stored.
"""

import argparse
import hashlib
import json
import logging
import os
import re
import threading

from impacket import smbserver

CAPTURE = os.environ.get("Q57_SMB_CAPTURE")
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
    rec = {
        "user_len": len(m.group("user")),
        "user_sha256": hashlib.sha256(m.group("user").encode("utf-8")).hexdigest(),
        "domain_len": len(m.group("domain")),
        "domain_sha256": hashlib.sha256(m.group("domain").encode("utf-8")).hexdigest(),
        "challenge": m.group("challenge").lower(),
        "nt_response_len": len(nt),
        "ntproof_len": len(bytes.fromhex(ntproof)),
        "ntlmv2_resp_type": ("0x%02x/0x%02x" % (nt[16], nt[17])) if len(nt) >= 18 else None,
        "looks_like_ntlmv2": bool(
            len(nt) >= 40 and nt[16:24] == b"\x01\x01\x00\x00\x00\x00\x00\x00"),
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
            print(
                "Q57_NETNTLMV2_CAPTURED user_len=%d domain_len=%d challenge=%s "
                "nt_response_len=%d ntproof_len=%d ntlmv2_resp_type=%s "
                "ntproof_sha256=%s nt_response_sha256=%s looks_like_ntlmv2=%s"
                % (
                    rec["user_len"],
                    rec["domain_len"],
                    rec["challenge"],
                    rec["nt_response_len"],
                    rec["ntproof_len"],
                    rec["ntlmv2_resp_type"],
                    rec["ntproof_sha256"],
                    rec["nt_response_sha256"],
                    rec["looks_like_ntlmv2"],
                ),
                flush=True,
            )
            return ORIG_LOG(self, "Q57_NETNTLMV2_CAPTURED", level, None)
    print("Q57_SMB_LOG level=%s text_chars=%d" % (logging.getLevelName(level), len(str(msg))), flush=True)
    return None


smbserver.SMBSERVER.log = patched_log


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--share-path", required=True)
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=445)
    args = ap.parse_args()

    challenge = os.urandom(8).hex()
    server = smbserver.SimpleSMBServer(listenAddress=args.listen, listenPort=args.port)
    server.addShare("E53SHARE", args.share_path, "E53 inert synthetic lab", readOnly="yes")
    server.setSMB2Support(True)
    server.setSMBChallenge(challenge)
    server.setNTLMSupport(True)
    server.setKerberosSupport(False)
    print("Q57_SMB_READY share=E53SHARE port=%d challenge=%s" % (args.port, challenge), flush=True)
    server.start()


if __name__ == "__main__":
    main()
