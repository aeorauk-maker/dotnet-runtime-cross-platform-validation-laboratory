#!/usr/bin/env python3
"""Prepare an inert root-owned synthetic deployment for the EOP-029 R3 root arm.

All values are random synthetic strings. No real service, credential, customer
data or production system is involved.
"""
import json
import os
import secrets
import subprocess

ROOT = "/opt/eop029-root"
exp = {
    "alpha_secret": "SYNTH-R3-ALPHA-" + secrets.token_hex(8),
    "zeta_secret": "SYNTH-R3-ZETA-" + secrets.token_hex(8),
    "service_master": "SYNTH-R3-SERVICE-MASTER-" + secrets.token_hex(8),
    "service_export": "SYNTH-R3-SERVICE-EXPORT-" + secrets.token_hex(8),
    "owner_secret": "SYNTH-R3-OWNER-" + secrets.token_hex(8),
    "root_only_secret": "SYNTH-R3-ROOT-ONLY-" + secrets.token_hex(8),
    "workload_token": "SYNTH-R3-WORKLOAD-" + secrets.token_hex(12),
    "cloud_role": "SYNTH-R3-CLOUD-ROLE-" + secrets.token_hex(10),
    "cloud_secret": "SYNTH-R3-CLOUD-SECRET-" + secrets.token_hex(10),
}


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


for d in ("zeta", "alpha", "service", "system", "root-only", "proofs", "harness",
          "ssh", "site", "cloud"):
    os.makedirs(os.path.join(ROOT, d), exist_ok=True)
write(os.path.join(ROOT, "alpha", "secret.txt"), exp["alpha_secret"] + "\n")
write(os.path.join(ROOT, "zeta", "ok.txt"), exp["zeta_secret"] + "\n")
write(os.path.join(ROOT, "service", "master.key"), exp["service_master"] + "\n")
write(os.path.join(ROOT, "service", "export-secret.txt"), exp["service_export"] + "\n")
write(os.path.join(ROOT, "service", "keys.txt"),
      "key-user-zeta|zeta|user\nkey-user-alpha|alpha|user\n")
write(os.path.join(ROOT, "system", "owner-secret.txt"), exp["owner_secret"] + "\n", 0o600)
write(os.path.join(ROOT, "root-only", "alpha-root-secret.txt"),
      exp["root_only_secret"] + "\n", 0o600)
os.chmod(os.path.join(ROOT, "root-only"), 0o700)
write(os.path.join(ROOT, "harness", "expected.json"), json.dumps(exp, indent=1) + "\n", 0o644)

# OpenSSH consumer: empty root-owned authorized_keys, dedicated synthetic host key.
write(os.path.join(ROOT, "ssh", "authorized_keys"), "", 0o600)
write(os.path.join(ROOT, "ssh", "sshd_config"),
      "Port 2222\n"
      "ListenAddress 127.0.0.1\n"
      "HostKey /opt/eop029-root/ssh/host_ed25519\n"
      "PidFile /run/sshd-eop029.pid\n"
      "AuthorizedKeysFile /opt/eop029-root/ssh/authorized_keys\n"
      "PermitRootLogin yes\n"
      "PasswordAuthentication no\n"
      "KbdInteractiveAuthentication no\n"
      "PubkeyAuthentication yes\n"
      "UsePAM no\n"
      "StrictModes no\n"
      "PerSourcePenalties no\n"
      "LogLevel VERBOSE\n", 0o600)
hostkey = os.path.join(ROOT, "ssh", "host_ed25519")
if not os.path.exists(hostkey):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostkey], check=True)
    os.chmod(hostkey, 0o600)

# Python startup-configuration sink target.
write(os.path.join(ROOT, "site", "sitecustomize.py"), "# benign sitecustomize for control\n")

# Synthetic workload-identity document (a local lab mock STS/control plane
# validates it; no real cloud, credential, metadata endpoint or service).
write(os.path.join(ROOT, "cloud", "workload-identity.json"),
      json.dumps({"audience": "synthetic-cloud", "subject_token": exp["workload_token"]}) + "\n",
      0o600)

# A local user with no sudo rights, used to show a root-written sudoers drop-in
# being consumed by the real sudo binary.
chk = subprocess.run(["id", "-u", "eopvictim"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if chk.returncode != 0:
    subprocess.run(["useradd", "-m", "-s", "/bin/bash", "eopvictim"], check=True)

print("prepared", ROOT)
for rel in ("root-only", "root-only/alpha-root-secret.txt", "system/owner-secret.txt",
            "harness/expected.json", "ssh/authorized_keys", "cloud/workload-identity.json"):
    p = os.path.join(ROOT, rel)
    st = os.stat(p)
    print(f"stat {p} uid={st.st_uid} mode={oct(st.st_mode & 0o777)}")
