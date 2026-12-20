# v5-e008-r1 — inert request-authority probe

Synthetic, loopback-only verification of request-authority handling in the ASP.NET Core
request pipeline on the served .NET 11.0.1 and .NET 10.0.16 bits. This is a validation and
negative-result artifact, not a security report.

## Test application

- Target frameworks: `net11.0` (SDK 11.0.101) and `net10.0` (SDK 10.0.405).
- Stock `WebApplication.CreateBuilder` minimal hosting with `AllowedHosts=allowed.example`.
- Stock `AddDefaultIdentity<IdentityUser>()` and the stock Identity UI
  `/Identity/Account/ForgotPassword` page, backed by SQLite and a synthetic confirmed user.
- `ForwardedHeadersOptions.ForwardedHeaders = ForwardedHeaders.XForwardedHost` with the
  default empty `ForwardedHeadersOptions.AllowedHosts` in the split and order arms.
- Loopback peer (`127.0.0.1`), which is in the default trusted-proxy range.
- Test arms control: explicit `app.UseForwardedHeaders(); app.UseRouting();` for the split arm;
  `ForwardedHeadersOptions.AllowedHosts = ["allowed.example"]` for the repair arm;
  an additional `app.UseHostFiltering()` after forwarding for the order arm;
  no explicit forwarded-header configuration for the plain and auto arms;
  and no explicit `UseRouting()` for the norouting arm.

## Measured arms (run 50680714805; both trains identical)

| Arm | Result |
|---|---|
| Raw `Host: alt.example`, no forwarded header | 400 from host filtering (both trains) |
| Split: `Host: allowed.example` + `X-Forwarded-Host: alt.example` | Request.Host and `Headers.Host` become `alt.example`; endpoint admitted |
| Split: `RequireHost("admin.example")` + `X-Forwarded-Host: admin.example` | 200, endpoint marker ran (explicit routing after forwarding) |
| Split: `RequireHost("admin.example")`, no forwarded host | 404 |
| Split: stock ForgotPassword link, no forwarded host | `http://allowed.example/Identity/Account/ResetPassword?...` |
| Split: stock ForgotPassword link + `X-Forwarded-Host: alt.example` | `http://alt.example/Identity/Account/ResetPassword?...` |
| Reset token from the alt-host email link | Accepted by stock `/Identity/Account/ResetPassword`; 302 confirmation; synthetic password changed |
| Repair: `ForwardedHeadersOptions.AllowedHosts=["allowed.example"]` + `X-Forwarded-Host: alt.example` | Forwarded host ignored; RequireHost 404; link host `allowed.example` |
| Order: second `UseHostFiltering()` after `UseForwardedHeaders` + `X-Forwarded-Host: alt.example` | 400 |
| Auto: `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true` + `X-Forwarded-Host: alt.example` | Forwarded host ignored (auto setup enables only For and Proto); RequireHost 404; link host `allowed.example` |
| Plain: no forwarded-header opt-in + `X-Forwarded-Host: alt.example` | Forwarded host ignored; RequireHost 404; link host `allowed.example` |
| Norouting: no explicit `UseRouting()` + `X-Forwarded-Host: admin.example` | RequireHost policy matched before forwarding (404); handler still observed the rewritten host for an X-Forwarded-Host request |

Negative and positive controls: raw `Host: alt.example` is rejected (400); a request with an
allowed host and no forwarded header succeeds (200); repair and order arms deny or ignore the
forwarded host while legitimate requests continue to succeed. Independent observation: the
same results on .NET 11.0.1 and .NET 10.0.16.

## Why this is a documented configuration boundary

- Kestrel security guidance describes Host Filtering as critical at the edge and
  **optional defense-in-depth behind a reverse proxy**, and assigns `X-Forwarded-Host`
  restriction to `ForwardedHeadersOptions.AllowedHosts`.
- The served `ForwardedHeadersOptions.AllowedHosts` documentation states that the default
  empty list allows all hosts and that failing to restrict it may allow spoofed links.
- `ForwardedHeadersOptions.ForwardedHeaders` defaults to `ForwardedHeaders.None`; the
  framework's automatic `ASPNETCORE_FORWARDEDHEADERS_ENABLED=true` path sets only
  `X-Forwarded-For | X-Forwarded-Proto`, not `X-Forwarded-Host`.
- The forwarded-headers documentation requires that the middleware run before middleware
  that depends on scheme, host, or client IP.
- `RequireHost` API remarks state that APIs depending on the Host header are vulnerable to
  client spoofing and recommend TLS host-name and local-port verification.

The measured differential therefore works only after an application explicitly opts into
`ForwardedHeaders.XForwardedHost` and leaves `ForwardedHeadersOptions.AllowedHosts` empty,
with a trusted proxy path for the header. That is the documented configuration boundary
(the same boundary described by `ForwardedHeadersOptions.AllowedHosts` and by the
behind-a-proxy Host Filtering guidance).

## Result

No product defect is established. The split is real when the documented unsafe forwarded-host
configuration is chosen, and the documented control (`ForwardedHeadersOptions.AllowedHosts`,
or applying host filtering to the effective host) closes it while legitimate requests work.
No upstream product PR is proposed; this PR records the inert verification and the
documented-boundary determination.

## Safety

Loopback only (`127.0.0.1`), reserved `.example` host names, a synthetic Identity user, and
in-process markers. No external target, real credential, customer data, or product change.
