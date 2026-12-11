# H36 G1 - inert list-header parse-cost matrix

Sanitized, inert probe. No external network, no secrets, no customer data, loopback only.

## What it does

Builds once per supported train (`net10.0` -> Microsoft.AspNetCore.App 10.0.16,
`net11.0` -> 11.0.1 from the official `builds.dotnet.microsoft.com` install script),
then measures, in one process:

1. **Library arms** - the header list parsers called directly:
   `EntityTagHeaderValue.TryParseList`, `CacheControlHeaderValue.TryParseList`,
   `MediaTypeHeaderValue.TryParseList`, `StringWithQualityHeaderValue.TryParseList`,
   `CookieHeaderValue.TryParseList`, using a single header value of a fixed size and
   one value shape per arm. Reports elapsed ms, allocated bytes and the parsed count.
2. **HTTP arms** - the same parsers reached through shipped consumers on a loopback
   Kestrel app: the ProblemDetails writer (`Accept`), the routing content-negotiation
   policy (`Accept`), static files (`If-None-Match`), response compression
   (`Accept-Encoding`) and request localization (`Accept-Language`). Header values are
   bounded below Kestrel's default 32 KiB total-header cap; each arm records the status code.

## Shapes

* `QuotePathology(n)` = one DQUOTE + n/2 escaped-quote pairs + a trailing lone backslash:
  a quoted string that never closes, so every scan that starts at an inner DQUOTE runs to
  end of value.
* `no-store=a,` / `max-age=abc,` repeated: a Cache-Control list whose directive validator
  rejects the value after the whole list has been parsed.
* long token + `;q=zz`, long type token + `/`, long cookie pairs.

## Run

`dotnet run -c Release -f net10.0` (and `-f net11.0`) in `poc/h36-g1`.
Output is one `ARM id=... bytes=... ms=... alloc=... count=... status=...` line per arm
and `PROBE_DONE` at the end. The workflow asserts the positive control (the ETag list
parse is quadratic on 10.0.16 and flat on 11.0.1) before printing the matrix.
