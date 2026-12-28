# EOP-416 R2 synthetic inert lab

Owner-only escalation evidence for EOP-416 (System.Security.Principal.Windows.SecurityIdentifier
embedded-NUL truncation). Runs on an ephemeral GitHub-hosted `windows-2025` runner only.

- `run-windows.ps1` creates two throwaway Users-only local accounts
  (`eop416r2user`, `eop416r2other`), synthetic canary files in `C:\eop416r2`, a synthetic
  `HKLM\SOFTWARE\EOP416R2` value, real LocalSystem SCM broker services, a synthetic target
  service, and a synthetic attacker-writable payload directory.
- `Eop416R2` is the modeled permissive stock-pattern broker and the low-privilege client.
- `EopPayload` is the attacker-chosen payload executed by the broker as SYSTEM (scheduled task
  and installed auto-start LocalSystem service). It only writes synthetic markers and `whoami`
  output.
- Everything created is removed in the runner's `finally` block. Nothing here touches a real
  Microsoft service, credential, customer data or production system.
