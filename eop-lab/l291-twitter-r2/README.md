# EOP-512 R2 synthetic lab (inert, loopback only)

Stock ASP.NET Core app using `Microsoft.AspNetCore.Authentication.Twitter` 11.0.1
(`net11.0`) or 10.0.16 (`net10.0`). One process hosts sixteen Twitter schemes. All
OAuth backchannel traffic is answered in-process by a fake `HttpMessageHandler`; no
real Twitter endpoint, credential, account, customer data or production system is
used. The challenge redirect to `api.twitter.com` is never followed. Synthetic state
only.

This is the R2 escalation built on the R1 floor (`eop-lab/l271-twitter-r1`). The R1
model is reproduced (`r1_fail_string`, `r1_allow`, `r1_throw`). R2 adds:

- **Other handler path**: `OnCreatingTicket` after the optional
  `RetrieveUserDetails=true` second backchannel call (`verify_credentials.json`);
  the handler maps the synthetic email with its default ClaimActions before the
  event. A `RetrieveUserDetails=true` throw control is included.
- **Throw / OnRemoteFailure path**: generic `InvalidOperationException`, `Fail` then
  throw, throw with an `OnRemoteFailure` handler that sets a status but does not call
  `HandleResponse` (still fails closed), and throw with `OnRemoteFailure` setting 403 +
  `HandleResponse()` (fails closed cleanly). `Fail` then throw + handled is also run.
- **Pre-event failure controls**: provider `denied`, unmatched `oauth_token`, missing
  `oauth_verifier`; these fail before `CreatingTicket` and bound the defect to the
  event Result.
- **Most permissive stock app**: any provider account other than synthetic deny-list
  id 424242 is admitted; any signed-in user is support staff. Signed-in staff can
  read multi-tenant synthetic tickets, write a note, perform a refund, create and
  irreversibly DELETE synthetic tenant tickets, mint a durable admin API key, and
  use that key to export, mint another durable key (key chaining) and delete a
  synthetic ticket.
- **Independent bounds**: claim policy `admitted=true` (`/hardened/admin`), role policy
  `Support` (`/role/admin`), a second `ValidatedCookie` scheme whose
  `OnValidatePrincipal` independently rejects any principal lacking `validated=true`
  (`/bound/validate`), throwing, and `Fail` + clearing the principal.
- **Remediation lag + multi-instance**: the same app restarts with `LAB_HARDEN=throw`
  (the event throws for every denied account, i.e. the modeled fail-closed fix). New
  denied sign-ins fail; every previously captured cookie (20 per sign-in arm) and
  every minted admin key (40 per sign-in arm) still works. A second independently
  started hardened instance sharing the persisted DataProtection key ring and state
  accepts the same cookies and keys.

`driver.py` performs the stock challenge, replays the provider callback with the
state cookie, then uses the resulting session against the app's endpoints. It never
contacts a real Twitter endpoint. Twenty iterations per arm per environment.

Arms:
- `r1_fail_string`, `r1_allow`, `r1_throw`: R1 reproduction (Fail(string) ignored;
  allowed provider id 999999 signs in; throw fails closed).
- `p_retrieve_fail_string`, `p_retrieve_throw`: `RetrieveUserDetails=true` path.
- `t_throw_generic`, `t_fail_then_throw`, `t_throw_rf_no_handle`,
  `t_throw_rf_handled_status`, `t_fail_then_throw_handled`: extended Throw path.
- `c_denied_query`, `c_wrong_token`, `c_missing_verifier`: pre-event failure controls.
- `b_cookie_validate`, `b_cookie_validate_allow`: cookie-validation bound (deny/allow).
- `b_fail_clear_principal`: `Fail` then clear principal (workaround bound).

Fixed-bits check (run locally, not in the workflow): the latest published package on
every train — 8.0.34, 9.0.23, 10.0.16, 11.0.1 — was disassembled with `ilspycmd`.
`TwitterHandler.<CreateTicketAsync>d__9` calls `TwitterEvents::CreatingTicket`, then
`TaskAwaiter.GetResult()`, then `ResultContext.get_Principal`, `get_Properties` and
`newobj AuthenticationTicket`; there is no `ResultContext.get_Result` reference in
any of the four assemblies (grep count 0; `CreatingTicket` count 1).
