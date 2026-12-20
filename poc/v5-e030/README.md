# V5-E030 — WCF `UnixDomainSocketBinding` Transport + default credential on Unix silently downgrades to the no-op Posix identity upgrade

Inert verification harness for HUNT-BACKLOG entry #38.

## Result (positive)

On Linux, `System.ServiceModel.UnixDomainSocket` **10.1.0** (source `dotnet/wcf@e71f92be6ced0fbfe8b2a157813b23e4024df0e4`) resolves

```csharp
new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport)
```

with the default `ClientCredentialType.Default` and default `ProtectionLevel.EncryptAndSign` to the binding element stack

```
UnixPosixIdentityBindingElement, UnixDomainSocketTransportBindingElement
```

instead of `SslStreamSecurityBindingElement`. `UnixPosixIdentityBindingElement` reports request/response `ProtectionLevel.None` through `ISecurityCapabilities`, performs no stream upgrade (`InitiateUpgradeAsync` returns the stream unchanged), and never verifies the endpoint identity.

`UnixDomainSocketSecurity.CreateTransportSecurity()` rejects the explicit `(Transport, PosixIdentity)` pair, but the default credential value is accepted and then maps to that same no-op Posix upgrade on Unix (see `UnixDomainSocketTransportSecurity.CreateTransportProtectionAndAuthentication()`). The configured `Transport` mode therefore does not provide TLS, message confidentiality/integrity, or server identity verification.

A second local UID that binds the client's configured UDS path receives the SOAP request in plaintext and the client accepts its forged reply. This holds even when the client supplies an explicit `DnsEndpointIdentity`.

## Measured runs

| Run | Workflow | Environment | Result |
|---|---|---|---|
| [50678453939](https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50678453939) | `v5-e030-r4-e2e.yml` | Ubuntu 26.04, SDK 10.0.405, package 10.1.0 | Decisive two-UID test + controls + strace |
| [50678939370](https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50678939370) | `v5-e030-r5-second-train-and-fix-sim.yml` | Ubuntu 26.04, SDK 10.0.405 and 11.0.101 | Second train + repair-predicate simulation |
| [50680349347](https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50680349347) | `v5-e030-r6-posix-server-attacker.yml` | Ubuntu 26.04, SDK 10.0.405 | Attacker server using documented `TransportCredentialOnly`+`PosixIdentity` configuration |
| [50673765938](https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50673765938) | `v5-h091-r3.yml` (source seat) | both trains | Binding-element mapping table |

### Key result lines (run 50678453939)

```
A|MODE=Transport|CRED=Default|PROT=EncryptAndSign|EPID=null
A|CAPS=req=None;resp=None;serverAuth=True;clientAuth=True;win=True
A|OPENED
A|REPLY=ATTACKER-FORGED:V5E030-SENTINEL-A
```

Client A is `Transport` + default credential; the endpoint is a plaintext server owned by uid `nobody` at the client's target UDS path. `strace` of client A shows the sentinel in the UDS send syscall:

```
sendto(83<UNIX-STREAM:[17383->20661]>, "...V5E030-SENTINEL-A...", 189, 0, NULL, 0) = 189
recvmsg(83<UNIX-STREAM:...>, { ... "ATTACKER-FORGED:V5E030-SENTINEL-A" ... }, 0) = 185
```

The attacker's server log records `RECEIVED_ARG=V5E030-SENTINEL-A`.

### Controls

- **Negative / TLS control:** B (`Transport` + `None`) produces `ELEMS=SslStreamSecurityBindingElement,UnixDomainSocketTransportBindingElement` and `CAPS=req=EncryptAndSign;resp=EncryptAndSign`; against the same plaintext endpoint it fails with `MessageSecurityException: The server rejected the upgrade request.`
- **Certificate path:** C (`Transport` + `Certificate`) selects `SslStreamSecurityBindingElement` (mutual TLS) and fails for lack of a client certificate.
- **Explicit `SecurityMode.None`:** F cannot establish a session with a Posix-identity server, showing A is performing the `application/unixposix` upgrade rather than `None`.
- **Explicit identity:** G supplies `DnsEndpointIdentity("expected.invalid")`; the attacker is still accepted.
- **Legitimate path:** E (`TransportCredentialOnly` + `PosixIdentity`) works against a legitimate Posix-identity server; a stock CoreWCF 1.8.1 server configured `Transport` + default also starts and interoperates in plaintext.
- **Second train:** .NET SDK 11.0.101 gives the same `A`/`B` results.
- **Repair simulation:** a wrapper applying the proposed guard (`Transport` + effective Unix Posix → `NotSupportedException`) rejects `Transport`+default, while `Transport`+`None` still builds `SslStreamSecurityBindingElement` and `TransportCredentialOnly`+`PosixIdentity` still works.

## Proposed fix

`fix/v5-e030-dotnet-wcf-fix.patch` (applies to `dotnet/wcf@e71f92be6ced`):

- In `UnixDomainSocketSecurity.CreateTransportSecurity()`, resolve the effective credential for the platform before pair validation. On non-Windows, `ClientCredentialType.Default` is effectively `PosixIdentity` and has no transport protection, so reject it under `SecurityMode.Transport` just like the explicit `PosixIdentity` value. `Transport` + `None` and `Transport` + `Certificate` remain supported.
- Adds unit tests for the Unix rejection and for the two TLS credential types.

The same mapping exists in the CoreWCF server-side `UnixDomainSocketSecurity` (CoreWCF 1.8.1; `Transport` + default starts with `UnixPosixIdentityBindingElement`). That is a companion product fix site and is noted here, not patched by this PR.

## Mitigation until fixed

- Do not rely on `ClientCredentialType.Default` with `SecurityMode.Transport` on Unix. Set `ClientCredentialType.Certificate` (mutual TLS) or `None` (server-authenticated TLS) explicitly.
- If no transport protection is intended, use `SecurityMode.TransportCredentialOnly` with `ClientCredentialType.PosixIdentity` explicitly.
- Place the UDS socket in a directory not writable by other local users and bind it before clients connect (for example through socket activation), so a second UID cannot pre-bind the configured path.

## Upstream status and disclosure

An upstream `dotnet/wcf` PR was not opened: this account has read-only permission on `dotnet/wcf`, and the repository's `SECURITY.md` asks that security issues be reported privately rather than opened as public issues. The campaign does not contact the vendor's security response team directly. This public validation-lab PR records the inert reproduction, evidence, and exact PR-ready patch/title/body for the affected project.

## Limits

- Linux/Unix branch only. Windows maps `Default` to `WindowsStreamSecurityBindingElement`.
- The attack requires a second local UID able to bind the configured UDS path (or win a start-up race before the legitimate service binds). The plaintext/forgery effect was measured with a second UID (`nobody`) in a shared directory.
- No code execution, privilege escalation, or credential/token capture beyond application SOAP payload is claimed.
- No in-box first-party application using `UnixDomainSocketBinding` was found in the reviewed .NET source pack; the WCF client with its default credential and the stock CoreWCF server are the tested stock components.

## Safety

Synthetic/inert only: loopback UDS sockets in `/tmp`, a sentinel string, and the test-runner and `nobody` accounts. No real target, credential, customer data, external network endpoint, or privileged action.
