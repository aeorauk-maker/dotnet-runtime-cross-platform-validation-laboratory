# EOP-512 R1 synthetic lab (inert, loopback only)

Stock ASP.NET Core app using `Microsoft.AspNetCore.Authentication.Twitter` 11.0.1
(`net11.0`) or 10.0.16 (`net10.0`). One process hosts ten Twitter schemes. All OAuth
backchannel traffic is answered in-process by a fake `HttpMessageHandler`; no real
Twitter endpoint, credential, account, customer data or production system is used.
The challenge redirect to `api.twitter.com` is never followed. Synthetic state only.

`driver.py` performs a stock challenge, replays the provider callback with the state
cookie, then uses the resulting session against the app's `[Authorize]` endpoints:
`/app/me`, `/admin/secret`, `/app/tickets`, a persistent note write, a refund mutation,
three synthetic tickets seeded across two tenants, a durable admin API key and an
independent claim-policy endpoint (`/hardened/admin`). It then restarts the same
Kestrel process with the same DataProtection key ring and state directory and reuses
every captured cookie and minted API key.

Arms:
- `r0_allowlist_fail` / `r0_allowlist_allow`: R0 allowlist-only admin-portal model
  (admit only provider id 999999).
- `r1_fail_string`, `r1_fail_exception`, `r1_no_result`: R1 most-permissive model
  (any provider account admitted except the explicitly denied id 424242); event
  denial set via ResultContext.Fail(string), Fail(Exception), NoResult().
- `r1_throw`: event throws AuthenticationFailureException (fail-closed control).
- `r1_throw_handled`: throw plus OnRemoteFailure redirect (in-event mitigation control).
- `r1_null_principal`, `r1_unauth_principal`: event clears the principal instead of
  calling Fail (principal-based controls).
- `r1_allow`: allowed provider account (positive control).
