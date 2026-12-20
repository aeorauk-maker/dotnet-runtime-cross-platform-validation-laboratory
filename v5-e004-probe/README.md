# V5 E004 — inert request-method / host-request-policy verification

This directory is a loopback-only, synthetic verification harness for the interaction
between ASP.NET Core's stock `UseHttpMethodOverride()` middleware and two IIS
server-side request restrictions:

- IIS URL Authorization with a verb-scoped deny rule;
- IIS Request Filtering with a denied verb.

No real host, credential, customer data, external service, or production system is used.
All requests target `127.0.0.1`; the only side effect is a local marker file containing
an inert string.

## What the harness does

`run.ps1` runs on a `windows-2025` GitHub-hosted runner and:

1. Installs IIS URL Authorization and HTTP logging, and the ASP.NET Core 11.0.1 Hosting
   Bundle.
2. Publishes one ASP.NET Core app for both .NET 11.0.1 and .NET 10.0.16.
3. Creates five sites:

| Site | Host request policy | App pipeline |
|---|---|---|
| `e004b11` | URL Authorization: deny anonymous `DELETE` (default allow-all retained) | `UseHttpMethodOverride()` before explicit `UseRouting()` |
| `e004b10` | same, on .NET 10.0.16 | same |
| `e004a11` | URL Authorization: deny all users `DELETE,PUT,PATCH` | same |
| `e004r11` | Request Filtering: `DELETE` denied | same |
| `e004x11` | URL Authorization: deny anonymous `DELETE` | `UseRouting()` **before** `UseHttpMethodOverride()` (control) |

4. Issues the same loopback requests to each site: `GET /health`, direct `DELETE`,
   plain `POST`, and `POST` with `X-Http-Method-Override: DELETE` (twice).
5. Also exercises a stock MVC controller `[HttpDelete("items/{id}")]` on the first site.
6. Captures the application marker, the HTTP response, and the IIS W3C access log.
7. Tears down sites, application pools and directories.

## Measured result (run 50681781551, commit 3d77129)

https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50681781551

On both .NET 11.0.1 and .NET 10.0.16:

- direct `DELETE /items/1` -> **401** (IIS W3C `401 2`), marker absent;
- plain `POST /items/1` -> **405**, marker absent;
- `POST /items/1` with `X-Http-Method-Override: DELETE` -> **200**, marker shows
  `effective_method=DELETE user=anonymous`, while the IIS W3C log records the raw method
  as `POST` with status 200; the repeat request executes again;
- the MVC `[HttpDelete]` route shows the same differential;
- the all-users verb-deny site and the Request Filtering verb-deny site (`404 6` on raw
  `DELETE`) show the same rewrite result;
- the after-routing control returns **405** for `POST` + override and writes no marker.

The application must explicitly call `UseHttpMethodOverride()`. The host must have a
verb-scoped restriction configured. There is no stock/default template that enables the
middleware; the app opt-in and the host policy are prerequisites.

## Proposed hardening

The XML documentation for `UseHttpMethodOverride` mentions the antiforgery method
limitation but does not say that host-side request restrictions run before the managed
pipeline and therefore see the original method. A documentation hardening proposal is in
`PROPOSED-FIX.md`. It does not change runtime behavior; it makes the trust boundary
explicit for developers who rely on IIS verb-scoped rules.

## Safety and reproducibility

The workflow is dispatch- or branch-push-only, loops back to the runner, and uses only
synthetic identifiers. It requests no secrets and has `permissions: contents: read`.
