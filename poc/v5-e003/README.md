# V5-E003 — inert SignedCms ANY-eContent wrapper probe (negative result)

**Cell:** V5-E003 (backlog entry #8; source seat V5-H049)
**Outcome:** negative / folded — the failing decision is the same one described by the public CVE-2026-121726 record for ANOTHER CMS implementation, and no first-party .NET consumer was found that acts on the unauthenticated wrapper.

## What this probes

On served .NET 11.0.1 (SDK 11.0.101) and .NET 10.0.16 (SDK 10.0.405) on Ubuntu, the harness builds ephemeral self-signed CMS objects with a non-`id-data` eContentType (the RFC 3161 TSTInfo OID). It exercises:

- the legacy PKCS#7-compat ANY-typed eContent path (digest over the value octets, `ContentInfo.Content` holding the tagged encoding);
- the modern OCTET STRING wrapper path;
- tag-only mutations, id-data controls, value-mutation controls, and the appended-trailing-bytes shape from CVE-2026-121726.

All keys and certificates are ephemeral. There is no network target, credential, or real data.

## Measured

Aeora run **50680172766**, Ubuntu x64, both trains. Results were identical on .NET 11.0.1 (`System.Security.Cryptography.Pkcs` assembly 11.0.0.0, SHA-256 `2AED79C6F0B261E628DEEB062CFECCF43289629B39161038455AAF87CB859D8F`) and .NET 10.0.16 (assembly 10.0.0.0, SHA-256 `010FF5B39A1538D1D195F1F839FC67926FEBC93E4CEBE3B1FF8D42F1CBF89F65`).

| Arm | Observed on both trains |
|---|---|
| `LEGACY_BASE` (valid TSTInfo, tag `30`) | `CheckSignature` OK; `ContentInfo.Content` tag `30`; in-box TSTInfo parser TRUE |
| `LEGACY_TAG_SET` (outer tag `30` to `31`) | `CheckSignature` OK; `ContentInfo.Content` tag `31`; TSTInfo parser FALSE |
| `LEGACY_TAG_PRIMITIVE` (outer tag `30` to `10`) | `CheckSignature` OK; `ContentInfo.Content` tag `10`; TSTInfo parser FALSE |
| `LEGACY_VALUE_MUTATION` | `CheckSignature` throws `CryptographicException` |
| `DATA_BASE` (`id-data`) | `CheckSignature` OK |
| `DATA_TAG_FLIP` (`id-data` OCTET STRING tag change) | `Decode` throws `CryptographicException` |
| `DATA_VALUE_MUTATION` | `CheckSignature` throws `CryptographicException` |
| `MODERN_TST_BASE` | `CheckSignature` OK; parser TRUE |
| `MODERN_TST_TAG_SEQUENCE` (OCTET STRING to SEQUENCE) | `CheckSignature` OK; `ContentInfo.Content` is the re-tagged wrapper; parser FALSE |
| `MODERN_TST_TAG_SET` (OCTET STRING to SET) | `CheckSignature` OK; `ContentInfo.Content` tag `31`; parser FALSE |
| `MODERN_TST_APPEND_TRAILING` (extra bytes after the ANY element) | `Decode` throws `CryptographicException` |
| `MODERN_TST_TRAILING_INSIDE` (retagged length covers trailing bytes) | `CheckSignature` throws `CryptographicException` |

## Interpretation

- RFC 5652 section 5.4 computes the digest over the content octets of the eContent element; the tag and length are deliberately outside the digest. For legacy PKCS#7 ANY-typed eContent, .NET exposes that full tagged encoding through `SignedCms.ContentInfo.Content` while hashing only its value octets.
- Public record **CVE-2026-121726** (wolfSSL PKCS7, published 2026-12-19) describes the same failing decision for legacy PKCS#7 ANY-typed eContent: hashing only the first ASN.1 element's value while returning the whole eContent region as verified content. The wolfSSL fix rejects trailing bytes after that single element. .NET already rejects that appended-trailing-bytes form at `Decode`; only the tag/length bytes remain outside the digest, and a tag/length change cannot add new content bytes.
- No first-party consumer found acts on the altered tag: the in-box `Rfc3161TimestampTokenInfo.TryDecode` requires a DER SEQUENCE and returns FALSE for every altered wrapper; NuGet timestamp verification uses that same in-box parser; NuGet primary signatures are `id-data` and the `id-data` path rejects the tag change at `Decode`; SQL Client reads only the `SignedCms` certificate collection.
- Therefore no protected effect was measured. This is a negative-result/fold record, not a vulnerability report. There is no upstream product PR; the public CVE already names the same failing decision in another implementation, and the remaining tag/length field is standard behavior with no stock consumer.

## Files

- `.github/workflows/v5-h049-e003.yml` — the Aeora probe and its controls.
- `poc/v5-e003/Program.cs` — the C# harness embedded in the workflow.

## Safety

Synthetic/inert only: ephemeral RSA key and self-signed certificate, in-memory ASN.1 values, and a marker nonce. No real target, credential, customer data, external host, or privileged action.
