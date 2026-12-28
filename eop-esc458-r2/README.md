# EOP-458 R2 inert lab

Owner-only synthetic/inert escalation lab for `System.Environment.SetEnvironmentVariable`
embedded-NUL variable-NAME truncation. No real service, credential, customer data or
production system is used. Never filed, never contacted MSRC, never disclosed.

- `run-windows.ps1` — stock ASP.NET Core/Kestrel broker installed as a real LocalSystem SCM
  service, exact-denylist guard (most permissive realistic), R1 suffix guard, real low-priv
  caller, R2 hook with new local administrator, independent LocalSystem service and SYSTEM child.
- `run-linux.sh` — root Unix-socket broker + non-root caller for the current main daily .NET 12
  bits and shipped 11.0.1 (roll-forward for the daily runtime).
- `run-linux-vm.sh` — local disposable Ubuntu VM phases for a REAL VM stop/start reboot test.
- `fixedbits.sh` — main/tag source check.
