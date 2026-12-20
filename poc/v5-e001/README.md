# V5-E001 entry #3 — inert Fetch-Metadata CSRF / CORS policy-resolution verification

**Status: inert verification of documented behavior — negative result, not a vulnerability report.**

This harness re-runs the policy-resolution differential between the automatic Fetch-Metadata CSRF middleware
and the CORS middleware on served .NET 11.0.1. It is a reproducible record of the configuration where the two
readers resolve different policies, plus the controls and the application-side repair.

## Configuration (all synthetic)

- .NET SDK 11.0.101 / `Microsoft.AspNetCore.App` 11.0.1 on `ubuntu-latest` (Ubuntu 26.04.1 LTS).
- Default CORS policy: `WithOrigins("https://default-trusted.example:4443", "http://spa.example.com:5100").AllowCredentials()`.
- Named CORS policy `Strict`: `WithOrigins("https://strict-trusted.example:4443").AllowCredentials()`.
- `app.UseCors("Strict")` applies the named policy globally.
- A stock cookie-authenticated minimal API form endpoint (`/mutate`) with no CORS metadata; the framework
  infers `AntiforgeryMetadata.RequiresValidation` for `[FromForm]`.
- A parity endpoint (`/mutate-meta`) with `.RequireCors("Strict")`.
- Stock cookie authentication with its default cookie attributes (`SameSite=Lax`, `HttpOnly`). The synthetic
  victim is `alice`; state is an in-memory recovery email.

## Measured results

Run: https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50681239212
(commit `803da09bfbcb1e765a8c3a4b3300756aaa151dc2`), job success, 2026-12-20T21:18:34Z–21:19:21Z.

| Arm | Request | Result |
|---|---|---|
| `D_CROSS_PLAIN` | POST `/mutate`, `Origin: https://default-trusted.example:4443`, `Sec-Fetch-Site: cross-site`, victim cookie | **200**, `HANDLER_RAN user=alice`, no `Access-Control-Allow-Origin`; state changed |
| `D_CROSS_META` | same origin/header on `/mutate-meta` (`.RequireCors("Strict")`) | **400**, handler did not run |
| `S_CROSS_PLAIN` | Origin `https://strict-trusted.example:4443` on `/mutate` | **400**, `Access-Control-Allow-Origin: https://strict-trusted.example:4443`, handler did not run |
| `S_CROSS_META` | Strict origin on `/mutate-meta` | **200**, handler ran, ACAO present |
| `EVIL_CROSS_PLAIN` | Origin `https://evil.example` on `/mutate` | **400**, no ACAO |
| `D_SAMESITE_PLAIN` | Default-policy origin, `Sec-Fetch-Site: same-site`, victim cookie | **200**, handler ran |
| `D_NOSEC_PLAIN` | Default-policy origin, no `Sec-Fetch-Site`, victim cookie | **200**, handler ran (trusted-Origin branch) |
| `SAME_ORIGIN` | no `Origin`, `Sec-Fetch-Site: same-origin`, victim cookie | **200**, handler ran |
| `NO_COOKIE` | default-policy origin, cross-site, no cookie | **302** auth challenge, handler did not run |
| Browser trusted | Chrome 159.0.8154.58, `/auth` sets the stock `SameSite=Lax` cookie; page at `http://spa.example.com:5100` posts to `http://app.example.com:5087/mutate` | **200**, handler ran as `alice`; state became `browser-samesite@example.invalid`; server log shows the same-site request and no ACAO |
| Browser untrusted | same browser/cookie, page at `http://other.example.com:5101` | **400**, no handler, state remained `(none)` |

The browser run confirmed the stock `SameSite=Lax` cookie is carried from a same-site attacker origin and that
the protected handler executes. Chrome omitted `Sec-Fetch-Site` for the non-trustworthy HTTP origin in this run,
so the browser request was accepted through the trusted-Origin CORS-policy branch; the same-site Lax-cookie
carriage is the new observation, and the header matrix supplies the `Sec-Fetch-Site` variants.

## Why this is documented behavior (negative result)

- The .NET 11 automatic CSRF documentation's resolution order says: no CORS metadata on the endpoint → the
  **default policy** registered with `AddDefaultPolicy` is the CSRF trust source. That is exactly what the
  guard does. The app explicitly declared the default-policy origin with `.AllowCredentials()`.
- The public feature PRs are design records, not security fixes: dotnet/aspnetcore#66585 (automatic
  Fetch-Metadata CSRF) and dotnet/aspnetcore#69345 (`.AllowCredentials()` is the CSRF trust signal); the
  companion docs PR is dotnet/AspNetCore.Docs#37660.
- The applied global named CORS policy changes the CORS response headers; it does not remove the default
  policy's documented CSRF trust. The reverse arm (a Strict origin denied by CSRF while CORS grants it) is a
  functional false-deny when only a named policy is configured.
- The summary sentence in the CSRF documentation that says the guard resolves the policy "the same way the
  CORS middleware does" is inaccurate for a middleware-level named policy. A documentation clarification is
  proposed separately; this PR records the verified behavior, not a product vulnerability.

## Repair / application-side controls

1. Attach the intended policy to the protected endpoint with `.RequireCors("Strict")` (or `[EnableCors("Strict")]`):
   the default-policy origin is denied and the Strict origin continues to work.
2. Align the default CORS policy with the global named policy so both readers resolve the same origins.
3. Keep the default policy no broader than the credential-trusted origins intended for CSRF trust.

## Safety and bounds

Synthetic/inert only: loopback listeners, `.example`/`.invalid` names, an in-memory email field, and the
test-runner account. No real target, credential, customer data, external host, production system, filing or
security-team contact. This is an evidence/reproducer contribution, not an unfixed vulnerability claim.
