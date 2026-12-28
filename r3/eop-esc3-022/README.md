# EOP-022 R3 synthetic/inert lab

Owner-only, publicly-hosted runner lab for an already owner-held finding (parent EOP-022,
prior R2 report EOP-232). Synthetic values only; loopback only; no real Microsoft service,
credential, customer data or production system.

The app is a stock ASP.NET Core 11.0.1 / 10.0.16 minimal API with default
`AddResponseCaching()/UseResponseCaching()`, `AddResponseCompression()/UseResponseCompression()`,
cookie authentication and role authorization. The owner response sets `Cache-Control: public`
and the exact RFC-correct `Vary: *`; stock ResponseCompression appends `Accept-Encoding`,
turning the guard into the bypass shape. All owner features (tenant export, service key,
key store, maintenance console, file write) and downstream trust are modeled application
preconditions, not stock framework primitives.

`driver.py` runs the chain and records exact pass/fail counts. It is the only entry point used
by the workflow. Evidence JSON and logs are uploaded as workflow artifacts. The workflow,
branch and artifacts are deleted after the evidence is downloaded.
