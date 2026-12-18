# V4-E304 inert JSON Patch lab

Synthetic, loopback-only laboratory for the ASP.NET Core legacy Newtonsoft JSON Patch
delegate. All values are inert (synthetic names, local HMAC key, synthetic secrets).
No real target, credential, customer data or external network endpoint is used.

Modes:
- `--mode=global`: stock `AddControllers().AddNewtonsoftJson()`.
- `--mode=hybrid`: the documented `NewtonsoftJsonPatchInputFormatter` insertion while
  `System.Text.Json` remains the app's normal input/output formatter.

The lab compares Newtonsoft-annotated, dual-annotated, STJ-annotated, and
STJ-`WhenReading` server-owned models. The self-test drives the app's own loopback Kestrel
endpoint with `HttpClient` and prints the request/response matrix, the two contracts
(Newtonsoft and System.Text.Json), loaded assembly SHA-256 values and PASS/FAIL lines.
