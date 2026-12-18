# V4-E222 inert lab

Cell-local synthetic lab for the `dotnet dev-certs --export-path` link/race
decision. It runs only on a disposable public runner. It creates a synthetic
ASP.NET Core dev certificate in an isolated victim home and exercises:

- cross-filesystem pre-planted `.pem`/`.key` symlinks;
- same-filesystem pre-planted symlinks (control);
- same-filesystem `File.Move` -> `File.WriteAllBytes` race;
- sticky-directory negative control;
- default-format PFX with a password and `/proc` password observation;
- TLS server/client impersonation using the captured private key.

No real target, real credential, customer data, paid-case text, MSRC contact,
filing or publication is involved. Private-key material is never printed.
