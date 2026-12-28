# EOP-439 R1 synthetic/inert escalation lab

Owner-only. This directory is an inert, synthetic laboratory for the R1 escalation of
EOP-439 (`System.DirectoryServices.DirectoryEntry` LDAP path embedded-NUL truncation).
It is not an exploit package and does not target any real service, credential, customer
data or production system. Nothing here is filed, disclosed or submitted.

## What the lab models

A real local standard user (`eop439user`, member of `Users`, not an Administrator)
calls a real SCM `LocalSystem` service that hosts a permissive LDAP-broker app. The
broker accepts a caller-supplied LDAP host and authorizes it with only
`host.EndsWith(".corp.example", StringComparison.Ordinal)` over the full managed
string. It then constructs

    LDAP://{host}:14439/CN=Users,DC=corp,DC=example

and binds with a synthetic directory service credential using
`new DirectoryEntry(path, user, pass, AuthenticationTypes.None)` -> `Bind` ->
`UnsafeNativeMethods.ADsOpenObject` -> `Interop.Activeds.ADsOpenObject`
(`StringMarshalling.Utf16`). The stock defect is unchanged from the R0 parent:
ADSI consumes only the NUL-terminated prefix.

The attack host is `127.0.0.1:14439\u0000tenant.corp.example`. It passes the managed
suffix check. ADSI connects to `127.0.0.1:14439` and sends the synthetic service
username/password in the LDAP simple-bind request. A legitimate listener at
`127.0.0.2:14439` (via a temporary hosts entry, restored verbatim) models the allowed
directory and receives the allowed control.

The low-privilege caller hosts both loopback listeners. It parses and captures the
simple-bind DN/password from the attacker listener bytes. It never receives the
service password in its configuration: the broker and directory configurations are
ACL-protected to `SYSTEM` + `Administrators` only, and the client reports a denied
read of both.

## Synthetic directory

A separate in-memory LDAP server (stock `System.DirectoryServices.Protocols` client
code in the low-privilege process) stores a per-run synthetic secret. It enforces:

* simple bind with the service DN/password succeeds; anonymous binds succeed but are
  unprivileged; wrong passwords fail with LDAP 49;
* only the service DN may add entries or modify group membership (anonymous writes
  fail with LDAP 50);
* the protected `secret` attribute is readable only by the service DN or by a member
  of `CN=PrivilegedAdmins,OU=Groups,DC=corp,DC=example`; anonymous/caller searches
  fail with LDAP 50.

The low-privilege caller uses the **captured** service credential to:

1. bind and read the protected per-run secret (hash compared by the runner);
2. add a new directory principal with an attacker-chosen password;
3. add that principal to the privileged group;
4. bind as the new principal and read the protected secret;
5. after the broker service is stopped, reuse the captured service credential and the
   attacker-created principal to read the secret again.

This is a synthetic directory used to measure downstream directory access only. It is
not Active Directory and no real directory, credential or production system is used.

## Arms and controls (20 rounds per runtime)

Runtimes: official .NET 11.0.1 (SDK 11.0.101) and 10.0.16 (SDK 10.0.405) on the
owner-approved aeora `windows-2025` GitHub-hosted runner.

* allowed control: `tenant.corp.example` reaches only the legitimate listener;
* attack: `127.0.0.1:14439\u0000tenant.corp.example` reaches only the attacker listener
  and the client captures the synthetic service DN/password;
* plain `127.0.0.1:14439`, wrong suffix `127.0.0.1:14439\u0000other.example`, and
  allowed-prefix/unapproved-suffix `tenant.corp.example\u0000attacker` are denied by
  the broker without any connection;
* with the broker configured to a fixed NUL-rejecting validator, the attack is denied
  and the allowed control still reaches the legitimate listener;
* direct anonymous search, wrong-password bind, anonymous group modification, and
  reads of the protected configurations are denied.

## Layout

* `Eop439/` — multi-target console app (`service`, `directory`, `client` modes).
* `run-windows.ps1` — creates the synthetic account, services, configurations, hosts
  entry, listeners and synthetic directory; runs both runtimes; verifies the exact
  per-run secret hash and the directory log; cleans up.
* `.github/workflows/eop-esc439-r1.yml` (in the repository root) — one
  `windows-2025` job triggered by a push to the lab branch.

No real Microsoft service, credential, customer data or production system is used.
