# Measured results — reserved cookie-prefix probe

All data is synthetic and loopback-only. Both supported trains run the same 32-check probe.

## Runs

| | Run of record | Unchanged repeat |
|---|---|---|
| Actions run | **50679562605** | **50681401626** |
| Event | push | workflow_dispatch |
| Branch | `v5-e023-r1-20261220T2058Z` | `v5-e023-r1-20261220T2058Z` |
| Commit | `e14bbe5d7d94dac45255948fd66aed703954e120` | `e14bbe5d7d94dac45255948fd66aed703954e120` |
| Conclusion | success | success |
| Created UTC | 2026-12-20T21:02:59Z | 2026-12-20T21:19:52Z |
| Completed UTC | 2026-12-20T21:03:27Z | 2026-12-20T21:20:28Z |
| Jobs | `156381805115` (10.0.405), `156381805439` (11.0.101) | `156387605785` (11.0.101), `156387606044` (10.0.405) |
| Checks | 32/32 PASS per job; 0 FAIL | 32/32 PASS per job; 0 FAIL |
| Log SHA-256 | `f01081c0ff5ddf61f5a62c50fce688079da353d8a8f3ca56164394cb9387f7eb` | `ac0409c40bd13f9ec5f109ebfc964cf85871c50c9d20a1980ac610e8e2094dc0` |

Probe source: `probes/v5-e023/Program.cs` SHA-256
`289d4c7cb8a3065b196f9672def4d54507ceddac13e165c5bbe2016d07c133f6`.
Workflow: `.github/workflows/v5-e023-r1.yml` SHA-256
`45c9b9856b0799a613350c92e5f2bf46a5f5da0935ed75a0922fd46943d6c6eb`.

## Served bits

| Train | SDK | Runtime | OS | `System.Net.Primitives.dll` SHA-256 |
|---|---|---|---|---|
| .NET 11 | 11.0.101 | 11.0.1 | Ubuntu 26.04.1 x64 | `cf86c8d245c49affad30d69519de1bb1131beb3f0f105b7cb5789b219eb17eaf` |
| .NET 10 | 10.0.405 | 10.0.16 | Ubuntu 26.04.1 x64 | `f9094cd3c7736b4304bb369e815ef5409f5ab099e131ee4493f49e24b3d56ec2` |

## Check list (32 per job, both trains)

```
ARM_HOST_DOMAIN_CROSS_HOST
CTRL_HOSTONLY_NOT_CROSS_HOST
CTRL_PLAIN_DOMAIN_CROSS_HOST
ARM_SHADOW_HEADER_ORDER
CTRL_FRESH_JAR_DENY
CTRL_MISMATCHED_DOMAIN_REJECT
ARM_HOST_MISSING_SECURE_ACCEPTED
ARM_HOST_MISSING_PATH_ACCEPTED
ARM_HOST_BAD_PATH_ACCEPTED
ARM_HOST_UPPERCASE_ACCEPTED
ARM_SECURE_MISSING_SECURE_ACCEPTED
CTRL_SECURE_PREFIX_VALID_ACCEPTED
FIX_RULE_REJECTS_HOST_DOMAIN
FIX_RULE_REJECTS_HOST_UPPERCASE
FIX_RULE_REJECTS_SECURE_NO_SECURE
FIX_RULE_ACCEPTS_HOST_VALID
FIX_RULE_ACCEPTS_SECURE_DOMAIN
FIXED_JAR_DENIES_CROSS_HOST
FIXED_JAR_ALLOWS_VALID_HOSTONLY
E2E_ATTACKER_SID_PRESENT
E2E_SESSION_VICTIM_START
E2E_SESSION_SHADOWED_TO_ATTACKER
E2E_SESSION_VICTIM_WRITE_READ_BY_ATTACKER
CTRL_SESSION_UNCHANGED
E2E_DEFAULT_HANDLER_JAR_SHADOWED
FIXED_CLIENT_SESSION_NOT_FIXED
E2E_ATTACKER_AUTH_TICKET_PRESENT
CTRL_AUTH_VICTIM_IDENTITY
E2E_AUTH_SHADOWED_TO_ATTACKER
E2E_AUTH_VICTIM_WRITE_READ_BY_ATTACKER
CTRL_AUTH_CONTROL_IDENTITY
FIXED_CLIENT_AUTH_NOT_SHADOWED
```

## Selected client output (run 50679562605)

```
CHECK PASS ARM_HOST_DOMAIN_CROSS_HOST :: jar=__Host-sid=ATTACKER@domain:example.com;path:/;secure:True; header_to_b=[__Host-sid=ATTACKER]
CHECK PASS CTRL_HOSTONLY_NOT_CROSS_HOST :: header_to_b=[] header_to_a=[__Host-sid=GOOD]
CHECK PASS ARM_SHADOW_HEADER_ORDER :: header_to_a=[__Host-sid=GOOD; __Host-sid=ATTACKER]
CHECK PASS E2E_SESSION_SHADOWED_TO_ATTACKER :: after=[session-get=ATTACKER-BASE]
CHECK PASS E2E_SESSION_VICTIM_WRITE_READ_BY_ATTACKER :: write=[session-set=VICTIM-WRITE-SESSION] attacker-read=[session-get=VICTIM-WRITE-SESSION]
CHECK PASS E2E_DEFAULT_HANDLER_JAR_SHADOWED :: default-handler=[session-get=ATTACKER-DEFAULT]
CHECK PASS FIXED_CLIENT_SESSION_NOT_FIXED :: fixed-client=[session-get=FIXED-VICTIM] skipped=1
CHECK PASS E2E_AUTH_SHADOWED_TO_ATTACKER :: whoami=[auth-whoami=attacker]
CHECK PASS E2E_AUTH_VICTIM_WRITE_READ_BY_ATTACKER :: submit=[auth-submit-ok] attacker-dump=[auth-dump user=attacker values=VICTIM-WRITE-AUTH]
CHECK PASS FIXED_CLIENT_AUTH_NOT_SHADOWED :: fixed-client=[auth-whoami=fixed] skipped=1
FINAL checks=32 failures=0
```

## Server-side observations (run 50679562605, .NET 11.0.1 job)

The stock server logged the duplicate cookie headers and the selected identity. Header values
are shortened here (the full synthetic values are in the public run log):

```
REQ GET host=a.example.com:5443 path=/session-get cookie=[__Host-session=VICTIM...; __Host-session=ATTACKER...]
REQ GET host=a.example.com:5443 path=/auth-whoami cookie=[__Host-auth=VICTIM...; __Host-auth=ATTACKER...]
SERVER-AUTH host=a.example.com:5443 header=[__Host-auth=VICTIM...; __Host-auth=ATTACKER...] name=[attacker]
SERVER-AUTH submit user=[attacker] value=[VICTIM-WRITE-AUTH]
SERVER-AUTH dump user=[attacker] values=[VICTIM-WRITE-AUTH]
SERVER-AUTH host=a.example.com:5443 header=[__Host-auth=FIXED...] name=[fixed]
```

This is the second, independent observation: the client-side cookie jars show both cookies
and the returned body shows the attacker's session; the server's parsed identity and store
show the same substitution.

## Harness-only details

- `a.example.com` / `b.example.com` are mapped to `127.0.0.1` by the runner's hosts file.
- Kestrel uses a generated self-signed certificate; the client test accepts it through
  `ServerCertificateCustomValidationCallback`. Production TLS trust is unchanged.
- The server cookie names are deliberately configured as `__Host-session` and `__Host-auth`
  with `SecurePolicy.Always` to exercise the feature under test.
- The repair control is a client-side prefix filter in front of `CookieContainer`; it is not
  a product build. The product patch is `cookie-container-prefixes.patch`.
