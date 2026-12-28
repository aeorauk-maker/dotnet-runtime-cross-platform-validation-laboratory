# EOP-512 R3 synthetic lab (inert, loopback only)

Stock ASP.NET Core app using `Microsoft.AspNetCore.Authentication.Twitter` 11.0.1
(`net11.0`) or 10.0.16 (`net10.0`). One process hosts the R2 arms plus the R3 arms.
All OAuth backchannel traffic is answered in-process by a fake `HttpMessageHandler`;
no real Twitter endpoint, credential, account, customer data or production system is
used. The challenge redirect to `api.twitter.com` is never followed by the Python
driver. Synthetic state only.

This is the R3 escalation built on the R2 floor (`eop-lab/l291-twitter-r2`). R1/R2
arms are retained and re-run. R3 adds:

- **Canonical default configuration**: the stock `AddTwitter()` scheme named
  `Twitter`, default `CallbackPath` `/signin-twitter`, default
  `RetrieveUserDetails=false`, default ClaimActions, with only the stock
  `Events.OnCreatingTicket` admission decision calling `Fail(string)`.
- **Latest-bits Result variants**: `ctx.NoResult()` and `ctx.Fail(Exception)` at
  11.0.1/10.0.16 (in addition to the R1/R2 `Fail(string)` arms).
- **Claims-before-deny bound**: two arms where the app maps the provider account to
  its staff/admin principal (`admitted=true`, role `Support`, `validated=true`) and
  then evaluates its admission rule and calls `Fail(string)`. The claim policy
  `/hardened/admin`, role policy `/role/admin` and (for the ValidatedCookie arm)
  `/bound/validate` return 200: principal-based policies do not help if the
  privileged claims are assigned before the deny decision. The independent
  provider-id policy `/idpolicy/admin` (`urn:twitter:userid == 999999`, a claim the
  handler itself sets) still returns 403.
- **Real-browser flow** (`browser_driver.py`): headless Chrome via Playwright. Chrome
  follows the challenge to `https://api.twitter.com/oauth/authenticate?...` through a
  local CONNECT proxy that serves a self-signed `api.twitter.com`/`api.x.com`
  certificate and an immediate 302 back to the loopback callback. The browser itself
  follows the callback, stores the HttpOnly LabAuth cookie, loads `/admin`,
  `/app/me`, `/admin/secret`, and performs same-origin JavaScript `fetch()` calls
  (`POST /app/tickets/T-1001/note` -> 201, `GET /app/tickets`). No real service is
  contacted; the proxy logs any attempt to other hosts and answers 502 locally.
- **Stronger downstream on pre-existing data**: the denied session deletes seeded
  synthetic tenant tickets T-1003 (tenant-a); the allowed control deletes T-1002
  (tenant-b). Both are pre-existing seeded rows, not self-created tickets; state
  audit proves they are gone and T-1001 remains.
- **Durable local-administrator credentials**: the portal models two seeded local
  admin accounts (`root`, `support-lead`) with synthetic initial passwords and a
  staff user-management surface. The denied session resets `root`'s password; the
  allowed session resets `support-lead`'s. Old passwords stop working, new ones
  authenticate. In addition every denied sign-in arm may create (and immediately
  authenticate) its own local admin account. These are app staff capabilities, not
  stock framework behavior, and are labeled as such.
- **DataProtection key-ring rotation**: hardened instance C shares the state but
  starts with a fresh DataProtection key ring. All old LabAuth/LabValidated cookies
  are rejected (401), while the minted API keys, created local admin logins and the
  taken-over `root`/`support-lead` passwords still authenticate (200). This removes
  the R2 "persisted DataProtection keys" condition for the durable credentials while
  showing that key rotation does invalidate the cookie sessions.
- **Independent provider-id policy**: `/idpolicy/admin` requires the handler-set
  `urn:twitter:userid` claim to be `999999`; it returns 403 for every denied arm
  (including the claims-before-deny arms) and 200 for the allowed account. This is
  the reliable app-side alternative to relying on the event Result.

`driver.py` performs the stock challenge, replays the provider callback with the
state cookie, then uses the resulting session against the app's endpoints. It never
contacts a real Twitter endpoint. Twenty iterations per arm per environment.

Arms (22): `r1_fail_string`, `r1_allow`, `r1_throw`,
`p_retrieve_fail_string`, `p_retrieve_throw`, `t_throw_generic`,
`t_fail_then_throw`, `t_throw_rf_no_handle`, `t_throw_rf_handled_status`,
`t_fail_then_throw_handled`, `c_denied_query`, `c_wrong_token`,
`c_missing_verifier`, `b_cookie_validate`, `b_cookie_validate_allow`,
`b_fail_clear_principal`, `r3_noresult`, `r3_fail_exception`,
`r3_durable_admin`, `cb_claims_before_deny`, `cb_claims_before_deny_v`,
`default_twitter`.

Fixed-bits check (run locally, not in the workflow): the latest published package on
every train — 8.0.34, 9.0.23, 10.0.16, 11.0.1 — is disassembled with `ilspycmd`.
`TwitterHandler.<CreateTicketAsync>d__9` calls `TwitterEvents::CreatingTicket`, then
`TaskAwaiter.GetResult()`, then `ResultContext.get_Principal`, `get_Properties` and
`newobj AuthenticationTicket`; there is no `ResultContext.get_Result` reference in
any of the four assemblies (grep count 0; `CreatingTicket` count 1).
