# EOP-416 R1 — synthetic/inert lab

Owner-only hold. Synthetic values only (canary tokens, a throwaway local account,
synthetic SCM services) on an ephemeral GitHub-hosted `windows-2025` runner.
No real service, credential, customer data or production system is touched.
Nothing is filed, disclosed or merged.

The lab models a permissive stock-pattern .NET SID-authorization broker: an
authenticated low-privilege caller supplies a SID string, the broker applies a
common least-privilege guard (exact denylist of BuiltinAdministrators/LocalSystem
plus a member-RID suffix allowlist), then constructs
`System.Security.Principal.Windows.SecurityIdentifier` and uses the resolved SID
for role mapping, Windows ACL evaluation, ACL writes, registry/service access and
an administrator-only promotion. A fixed guard that rejects embedded U+0000 is
run as the control.

Run: `run-windows.ps1` (invoked by the workflow on branch
`eop-esc416-r1-20261228`). Results are written under `out/` and uploaded as an
ephemeral artifact. Cleanup removes the account, services, scheduled tasks,
registry value/key and lab directory.
