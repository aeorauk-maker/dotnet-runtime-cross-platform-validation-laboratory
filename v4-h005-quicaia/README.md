# V4-H005 inert QUIC server client-cert AIA download lab

Synthetic, loopback-only lab. No real target, no real credentials, no customer data, no production system, no MSRC contact, no paid-case text.

Question: on served .NET 11.0.1 (and 10.0.16), does server-side client-certificate validation in the QUIC path perform an AIA (caIssuers) download to a URL chosen by the client, while the same .NET 11.0.1 SslStream server path sets `X509ChainPolicy.DisableCertificateDownloads = true`?

The program creates a synthetic root -> intermediate -> client-leaf PKI where the leaf's AIA points at an in-process loopback HTTP sink. It runs (a) direct X509Chain builds with the policy flag false/true, (b) a loopback SslStream server with ClientCertificateRequired and the default chain policy, and (c) a loopback QuicListener server with the default chain policy. The sink logs every request; the validation callback records `DisableCertificateDownloads` and chain elements.

Run: `dotnet run -c Release -f net11.0 -- both` and `-f net10.0 -- both`.
