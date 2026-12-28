# EOP-416 R3 synthetic inert lab

Owner-only escalation evidence for EOP-416 (System.Security.Principal.Windows.SecurityIdentifier
embedded-NUL truncation). Runs on an ephemeral GitHub-hosted `windows-2025` runner only.

- `run-windows.ps1` creates four throwaway Users-only local accounts
  (`eop416r3user`, `eop416r3other`, `eop416r3priv11`, `eop416r3priv10`), synthetic canary
  files in `C:\eop416r3`, a synthetic `HKLM\SOFTWARE\EOP416R3` value, real LocalSystem SCM
  broker services, a synthetic target service and a synthetic attacker-writable payload
  directory. R3 adds an environment/reboot-mechanism feasibility probe.
- `Eop416R3` is the modeled permissive stock-pattern broker and the low-privilege clients.
  Guards exercised: exact denylist + suffix (`combined`), `denylist`, `suffix`, a
  machine-domain ordinary-account guard (`domainrid`: the SID string must start with
  `S-1-5-21-<machine>-` and the last string RID must be >= 1000), and the NUL-rejecting /
  canonical-value controls (`fixed`, `domainfixed`, `canonical`, `canonicalform`,
  `domaincanonical`). The broker can also grant LSA user rights
  (SeBackup/SeRestore/SeTakeOwnership/SeDebug/SeImpersonate/SeAssignPrimaryToken/SeIncreaseQuota)
  to the real impersonated caller SID.
- `EopPayload` is the attacker-chosen payload executed as SYSTEM (scheduled task, installed
  auto-start LocalSystem service, and the SYSTEM token spawned by the privilege arm). It only
  writes synthetic markers, its identity/privileges, and the synthetic canary values it can
  read; it writes one synthetic file under the lab admin-only directory.
- Everything created is removed in the runner's `finally` block. Nothing here touches a real
  Microsoft service, credential, customer data or production system.
