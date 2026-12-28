# EOP-011 R1 — synthetic/inert owner-only lab

Stock `System.Net.IPNetwork.Contains` address-family selection, .NET 10.0.16,
invoked from a modeled permissive ASP.NET Core app. All tenants, users, keys,
credentials, files and the provider service are synthetic. Nothing here touches
a real Microsoft service, credential, customer data or production system.

- `Eop011Lab/`: ASP.NET Core app (`net10.0` affected, `net11.0` fixed) using
  stock ASP.NET Core Identity cookie auth, EF Core SQLite, stock
  `ForwardedHeadersOptions.KnownIPNetworks`, and a modeled internal control
  plane gated only by a configured network allowlist (`10.0.0.0/8`,
  `172.16.0.0/12`, `fc00::/7`, `::1/128`). Modeled owner-only ops surfaces:
  create-owner, mint Owner API key, vault/export and a diagnostics command
  runner. The diagnostics runner is a modeled owner-only capability, not a
  separate vulnerability.
- `probe.py`: 25-round deterministic driver with controls, restart persistence,
  and a separate synthetic provider service that validates the stolen service
  credential.
- Workflow: `.github/workflows/eop-011-r1.yml` (branch dispatch only).

Local `--mode sim` uses a lab-only peer simulation header before the stock
ForwardedHeaders middleware. The GitHub `--mode real` arm disables that
simulation and uses real dual-stack TCP sockets with synthetic source aliases
`1.2.3.4`, `203.0.113.7`, `10.0.0.5` on `lo`. Peer aliases and the synthetic
root-only marker are removed by the workflow's cleanup step.
