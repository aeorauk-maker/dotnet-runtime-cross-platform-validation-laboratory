# `CookieContainer` does not enforce reserved cookie-name prefixes

## Summary

`System.Net.CookieContainer` accepts `__Host-` and `__Secure-` cookies that violate the
RFC 6265bis user-agent reserved-prefix rules. A response from a sibling host can set
`__Host-session=ATTACKER; Domain=example.com; Path=/; Secure`. A client that shares one
`CookieContainer` across hosts stores that cookie for `example.com` and replays it to
`a.example.com` next to the legitimate host-only cookie. Stock ASP.NET Core servers
(`SessionMiddleware` and cookie authentication, when the application has configured the
cookie name with the `__Host-` prefix) use last-wins cookie lookup, so the sibling chooses
the session value / authenticated identity used by the client.

This is a security-feature bypass of the `__Host-` host-only guarantee. It is not a claim
of victim account takeover, code execution, or disclosure of the victim's pre-existing
cookie.

## Affected bits

- **Source:** `dotnet/runtime`, `src/libraries/System.Net.Primitives/src/System/Net/Cookie.cs`,
  `Cookie.VerifyAndSetDefaults`.
  - v11.0.1 commit `ee358105ac01d75539f3b08a5afd8230664af4ff`
  - v10.0.16 commit `e90aefe1c96f1632dd6892fb72fc179ef60d64a6`
  - `Cookie.VerifyAndSetDefaults` validates name syntax, value, Domain, Path, Secure, Port and
    Expires, but never checks the reserved cookie-name prefixes. The string `__Host`/`__Secure`
    does not appear anywhere in the System.Net.Primitives / System.Net.Http source at these
    commits or at runtime `origin/main` (`e5b08ac13dd7eb3331d60c3d603547980f4ab67d`).
- **Served bits (measured):**
  - .NET 11.0.1, `System.Net.Primitives.dll` SHA-256
    `cf86c8d245c49affad30d69519de1bb1131beb3f0f105b7cb5789b219eb17eaf`
  - .NET 10.0.16, `System.Net.Primitives.dll` SHA-256
    `f9094cd3c7736b4304bb369e815ef5409f5ab099e131ee4493f49e24b3d56ec2`
  - Ubuntu 26.04.1 x64; SDK 11.0.101 and 10.0.405.
- **Consumer:** stock ASP.NET Core 11.0.1 / 10.0.16 `SessionMiddleware` and cookie
  authentication. `CookieHeaderParserShared.TryParseValues` stores duplicate names with
  last-wins; both middleware components read through `Request.Cookies`.

## Measured behavior

Both .NET trains behave the same. The run is **50679562605** (workflow
`.github/workflows/v5-e023-r1.yml`, branch `v5-e023-r1-20261220T2058Z`, commit
`e14bbe5d7d94dac45255948fd66aed703954e120`); repeat run **50681401626** on the same commit
also succeeded. Each job executes **32 checks, 32 PASS / 0 FAIL**; 64 checks total across
the two runs.

### Cookie acceptance / emission

With an `https://a.example.com/` response URI:

| Input | Observed |
|---|---|
| `__Host-sid=ATTACKER; Domain=example.com; Path=/; Secure` | Accepted for domain `example.com`; emitted to `b.example.com` as `__Host-sid=ATTACKER` |
| `__Host-sid=GOOD; Path=/; Secure` (host-only control) | Accepted; **not** emitted to `b.example.com` |
| `plain=SIBLING; Domain=example.com; Path=/; Secure` (control) | Accepted and emitted to `b.example.com` |
| Host-only `__Host-sid=GOOD` + domain `__Host-sid=ATTACKER` | Header to `a.example.com`: `__Host-sid=GOOD; __Host-sid=ATTACKER` |

Additional prefix-rule violations accepted by the served bits:

- `__Host-` without `Secure`
- `__Host-` without an explicit `Path=/`
- `__Host-` with `Path=/app`
- case-insensitive reserved prefix (`__HOST-`) with `Domain`
- `__Secure-` without `Secure`

### End-to-end with stock consumers

The probe builds a loopback HTTPS server with stock ASP.NET Core `SessionMiddleware`
(cookie name `__Host-session`, `SecurePolicy.Always`) and stock cookie authentication
(cookie name `__Host-auth`, `SecurePolicy.Always`). The client is stock
`HttpClientHandler` / `CookieContainer` with a self-signed loopback certificate and
`a.example.com`/`b.example.com` mapped to loopback.

1. **Session:** Attacker obtains a legitimate session value (`ATTACKER-BASE`) from
   `a.example.com`. The victim client has its own legitimate host-only `__Host-session`
   (`VICTIM-START`). The sibling `b.example.com` returns
   `__Host-session=<attacker value>; Domain=example.com; Path=/; Secure; HttpOnly`. On the
   next request to `a.example.com`, the victim client sends both cookies and the stock server
   returns the attacker's session (`session-get=ATTACKER-BASE`). The victim's subsequent
   session write (`VICTIM-WRITE-SESSION`) is then read by the attacker's own client.
2. **Cookie authentication:** Attacker logs in and receives a valid `__Host-auth` ticket for
   the attacker account. The sibling injects that ticket with `Domain=example.com`. The
   victim client's next `a.example.com` request is authenticated as `attacker`; its protected
   submission is stored under the attacker account and read back by the attacker's client.
3. **Default handler jar:** A plain `HttpClientHandler` with **no explicit `CookieContainer`**
   (its internally created jar) shows the same session shadowing. No custom jar or cookie
   configuration is needed on the client; a single client handler is used for both hosts.

### Controls

- Conforming host-only `__Host-` is not sent cross-host; a fresh jar for the sibling has no
  cookie.
- A mismatched `Domain=other.com` is rejected by `SetCookies`.
- Without the sibling response, the victim session/identity is unchanged.
- A control cookie-authenticated user stays that user before and after an unrelated sibling
  request.
- A **repair control** that enforces the prefix rule before handing `Set-Cookie` to
  `CookieContainer` rejects both injected cookies (the fake fixed client logs the skipped
  header) while legitimate session and login cookies continue to work. A jar-level
  predicate control rejects the malformed cookies and accepts the conforming `__Host-` and
  `__Secure-` cookies.
- The stock `HttpClientHandler` code path already ignores a rejected `Set-Cookie`:
  `CookieHelper.ProcessReceivedCookies` catches `CookieException` and continues. Direct
  `CookieContainer.SetCookies` callers see the existing invalid-cookie exception behavior.

## Why this is a product issue

RFC 6265bis §4.1.3.2 defines the `__Secure-` and `__Host-` prefixes, and §5.4 user-agent
steps 20-21 require a user agent to ignore cookies that violate them. A `__Host-` cookie is
specifically defined to be host-only, Secure and scoped to `Path=/`; that is the security
feature that makes it useful for session cookies. Chromium's cookie implementation applies
the same case-insensitive checks, including the requirement that the `Path` attribute be
present and equal `/`.

The ASP.NET Core 5.0 breaking change "Security: Cookie name encoding removed" documents
cookie prefixes as a security feature and notes that prefix spoofing is a security concern,
while saying prefixes are not used by default. That is a server-side name-encoding fix; it
does not change the client `CookieContainer` acceptance path. CookieContainer is the cookie
store used by the default `HttpClientHandler`, so an application that calls sibling hosts
with one handler and uses `__Host-`-prefixed cookie names is relying on a guarantee that the
jar does not enforce.

## Candidate fix

`cookie-container-prefixes.patch` in this directory adds the missing checks at the end of
`Cookie.VerifyAndSetDefaults`, after domain/path defaults are resolved:

- a cookie whose name begins with a case-insensitive match for `__Secure-` is rejected unless
  `Secure` is true;
- a cookie whose name begins with a case-insensitive match for `__Host-` is rejected unless
  `Secure` is true, no `Domain` attribute is present, and the explicit `Path` attribute is
  `/`;
- the normal `CookieException` path is used, so `HttpClientHandler` ignores the invalid
  `Set-Cookie` while direct `SetCookies` callers keep the existing error behavior.

The patch also adds invalid cases to `SetCookiesInvalidData` and a valid-prefix success
theory in `CookieContainerTest.cs`. It applies cleanly to v10.0.16, v11.0.1 and runtime
`origin/main`. The behavior was verified with the emulated prefix rule in this probe; the
product patch itself was not compiled against the runtime in this environment and is offered
as a candidate for review.

## Prerequisites and limits

- The client must share one `CookieContainer` across sibling hosts (this is the default
  behavior of a single `HttpClientHandler` used for multiple hosts; a per-host jar or a
  single-origin client is unaffected).
- The receiving application must use a `__Host-`-prefixed cookie name for its session or
  authentication state. Prefixes are not used by default in ASP.NET Core or its templates;
  the finding is the failure of the guarantee those prefixes are meant to provide.
- The attacker must control a sibling host under the same parent domain that the shared
  client requests. A response from that host carries the Domain-scoped cookie.
- The attacker's injected session/ticket value is legitimate: it is a value the victim host
  issued to the attacker. This is session fixation / identity shadowing, not token forgery.
- Not measured or claimed: victim account takeover, disclosure of the victim's pre-existing
  cookie, privilege escalation, code execution, persistence or denial of service.
- The probe uses loopback addresses, `.example.com` names, a generated self-signed
  certificate and a certificate-validation callback; those are test-harness details.
  Production TLS trust is unchanged.

## References

- RFC 6265bis, §4.1.3.2 (cookie name prefixes) and §5.4 steps 20-21 (user-agent prefix
  checks): https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis
- dotnet/runtime issue 40328 ("RFC 6265 for Cookies - remaining issues"; the tracker body
  does not include the cookie-name prefix rules).
- dotnet/runtime issue 132742 (Public Suffix List support; a separate domain-scope policy).
- dotnet/runtime issue 18597 (dotted cookie names; a different rule).
- ASP.NET Core 5.0 breaking change: "Security: Cookie name encoding removed".
- Go `net/http/cookiejar` issue 82623: the same RFC 6265bis prefix rules are missing in
  another cookie implementation (different product; not a .NET fix).
- Chromium `net/cookies/cookie_util.cc` prefix validation (case-insensitive `__Host-` /
  `__Secure-` checks, explicit `Path=/`).
- No .NET `System.Net.Primitives` advisory in OSV or the GitHub Advisory Database; NVD
  keyword searches return only other cookie libraries/products.

All probes are synthetic and inert: loopback only, `.example.com` hostnames, generated
certificates, no real host, credential or user data.
