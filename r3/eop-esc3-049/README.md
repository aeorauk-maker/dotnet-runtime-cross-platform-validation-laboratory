# EOP-049 R3 synthetic/inert escalation lab

Owner-only, synthetic/inert lab for the ASP.NET Core Request Delegate Generator (RDG)
endpoint-filter status-handling finding (EOP-049 / EOP-L029; R2 report EOP-261; final R3 report
in the owner ledger, lane EOP-L138).

Everything here is synthetic: `SYNTH-*` tenants, users (`*.example.test`), secrets, service keys,
Data Protection keys, cookies and tokens. All listeners are loopback. No real Microsoft service,
credential, customer data or production system is used, and nothing is filed or disclosed.

- `src/Chain` — stock ASP.NET Core Identity + EF Core SQLite + cookie auth + Data Protection.
  Denied minimal-API endpoint filters set 401/403 and call `next`. Contains the modeled admin
  export/account/role/record/file/job/syswrite surface, a Data Protection key-ring read, a stock
  Identity password-reset-token issuance hub, and a legitimate `/reset-password` flow.
- `src/Forger` — attacker-side helper that builds a stock Identity cookie from a stolen synthetic
  Data Protection key ring (used only after the denied handler exports that ring).
- `src/Aot` — minimal app published with `PublishAot=true` (RDG default, no explicit
  `EnableRequestDelegateGenerator` property).
- `src/Vault` — separate stock `JwtBearer` service with a synthetic HS256 key.
- `downstream.py` — synthetic billing -> ledger two-hop services with synthetic keys.
- `chain_harness.py`, `aot_harness.py` — loopback harnesses. The Linux arm runs the app under
  sudo as uid 0 and, with `--root-consumers`, has a separate non-sudo local user consume an
  attacker-written `/etc/sudoers.d` file through real `sudo`, a real `cron` daemon, and real
  `sshd` consuming `/root/.ssh/authorized_keys`.
- `.github/workflows/eop-esc3-049-r3.yml` — owner-approved aeora runner dispatch.
