# H16 r11 — inert cookie PathBase escaping probe (two shipped trains)

Question: on the **shipped** runtime, does a cookie whose `Path` is derived from `Request.PathBase`
keep a raw `;` (attribute injection) or is it escaped to `%3B`?

Arms per prefix: `/signin` (cookie-auth ticket), `/af` (antiforgery), `/mvc-tempdata` (MVC TempData),
`/corr` (remote-auth correlation), `/oidc` (OIDC nonce + correlation), `/raw` (writer layer control),
and on net11 only `/set` (Components TempData control). Prefixes: `(none)`, `/app`, `/a;b`,
`/a;domain=.example.com`.

Inert by construction: loopback Kestrel only; every remote endpoint is `https://issuer.invalid` and
redirects are not followed, so there is no egress. No file IO of its own, no secrets, no customer data.
Output lines are `ASM|`, `ECHO|` and `ARM|…|SETCOOKIE=<raw wire line>`.
