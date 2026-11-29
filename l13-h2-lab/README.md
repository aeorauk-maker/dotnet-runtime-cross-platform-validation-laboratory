# Inert HTTP/2 request-matrix lab

Loopback-only .NET lab used for controlled parity checks between an HTTP/2 reverse-proxy
gateway and a local HTTP backend. Two dummy ASP.NET Core apps (gateway on :5210 with a stock
YARP 2.3.0 in-memory configuration, backend on :5211), plus a raw HTTP/2 client matrix
(`client/matrix.py`) that sends synthetic request representations and correlates the gateway
and backend views from their stdout logs.

No credentials, no customer data, no external services: everything binds 127.0.0.1 and the
canaries are inert strings. The workflow records toolchain/binary hashes and uploads the raw
matrix output as an artifact.
