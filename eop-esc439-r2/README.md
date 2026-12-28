# EOP-439 R2 synthetic/inert escalation lab

Owner-only. This directory is an inert, synthetic laboratory for the R2 escalation of
EOP-439 (`System.DirectoryServices.DirectoryEntry` LDAP path embedded-NUL truncation).
It is not an exploit package and does not target any real service, credential, customer
data or production system. Nothing here is filed, disclosed or submitted.

## What the lab models

R1 floor is preserved: a real local standard user (`eop439u2`, member of `Users`, not an
Administrator) calls a real SCM `LocalSystem` service that hosts a permissive LDAP-broker
app. The broker accepts a caller-supplied LDAP host, authorizes it with a managed string
check, constructs `LDAP://{host}:{port}/CN=Users,DC=corp,DC=example`, and binds with a
synthetic directory service credential using stock `DirectoryEntry` -> `ADsOpenObject`
(`StringMarshalling.Utf16`). The attack host `127.0.0.1:14439\u0000tenant.corp.example`
passes the managed check; ADSI consumes only the prefix and connects to the attacker
listener, sending the synthetic simple-bind DN/password (108-byte bind request).

R2 adds, per runtime (.NET 11.0.1 and 10.0.16):

* **Guard-shape breadth** (capture-only): the same NUL host captures the simple bind
  under `EndsWith`, `Contains`, `Regex` and trailing-label ("labels") allowlist shapes,
  with plain / wrong-suffix / approved-prefix controls denied.
* **Default Secure authentication path**: stock `new DirectoryEntry(path, "corp\\svc-ldap",
  password)` (the default `AuthenticationTypes.Secure`, no explicit `AuthenticationTypes`)
  goes through a fake rootDSE response and GSS-SPNEGO NTLM SASL. A low-privilege listener
  captures the service account's NTLMv2 `AUTHENTICATE` message and **relays** it to the
  synthetic directory, which verifies NTLMv2 and grants the service principal's directory
  access; the relayed session reads the protected per-run tenant secret.
* **Machine-identity path**: stock `new DirectoryEntry(path)` (no directory password at
  all) sends the LocalSystem machine account's NTLMv2 `AUTHENTICATE`; capture-only.
* **Synthetic persistent directory with nested-group ACLs**: the captured simple-bind
  credential is used against a separate synthetic LDAP directory that persists its state
  to disk. The directory models nested groups: `CN=PrivilegedAdmins` contains the service
  account and the `CN=DomainAdmins` group. The service account can read the tenant secret
  and has delegated `userPassword` reset authority over a protected directory
  administrator (`CN=eop439admin`), but cannot read the admin-only secret. Using the
  captured credential the caller resets that administrator's password over LDAPS, binds as
  it, reads the admin-only secret, creates an attacker-chosen-password principal and adds
  it to `CN=DomainAdmins`. The backdoor then reads the admin-only secret and, through the
  nested group, the tenant secret. The directory process is stopped and restarted from its
  on-disk state; the service credential, the attacker-set administrator password and the
  backdoor principal still work and still read the secrets after restart.
* **Fixed-bits check**: the low-privilege client reflects over the loaded
  `System.DirectoryServices` assembly, prints the file version/hash, scans the IL of
  `DirectoryEntry.Path` setter and `Bind` for `IndexOf`/`Contains`/NUL checks, and prints
  the `ADsOpenObject` interop attributes (UTF-16 marshalling). The source-level fixed-bits
  check (main and release branches) is recorded in the report.

## Layout

* `Eop439R2/` — multi-target console app (`service`, `directory`, `client` modes).
* `run-windows.ps1` — creates the synthetic account, services, configs, lab-local
  self-signed LDAPS cert, hosts entry and directory; runs both runtimes; verifies exact
  per-run secret hashes and the directory log; cleans up.
* `.github/workflows/eop-esc439-r2.yml` — one `windows-2025` job triggered by a push to
  the lab branch.

No real Microsoft service, credential, customer data or production system is used.
