# v5-h057-r3 — ZIP extraction containment probe (inert)

An inert, synthetic two-identity probe of `ZipArchive.ExtractToDirectory` destination containment when the destination contains a pre-existing entry-level directory link.

- Workflow: `.github/workflows/v5-h057-r3-probe.yml`
- Measured Aeora run: 50679462177 (workflow run in this repository)
- Trains: .NET 11.0.1 / SDK 11.0.101 and .NET 10.0.16 / SDK 10.0.405; Linux x64; `fs.protected_symlinks=1`
- All content is synthetic markers under `/tmp`; no real target, credential, or customer data.

## Arms

| Arm | Destination (owner/mode) | Pre-existing path | API call | Measured result |
|---|---|---|---|---|
| 1 | root 1777 sticky | `escape -> outside` | `ExtractToDirectory(dest, false)` | Denied by kernel `fs.protected_symlinks`; outside marker absent |
| 1b | root 1777 sticky | attacker-owned `escape/` + `escape/jump -> outside` | `ExtractToDirectory(dest, false)` | Outside marker created, root-owned, mode 644 |
| 2 | root 0777 non-sticky | `escape -> outside` | `ExtractToDirectory(dest, false)` | Outside marker created, root-owned, mode 644 |
| 3 | attacker-owned 0755 | `escape -> outside` | `ExtractToDirectory(dest, false)` | Outside marker created, root-owned, mode 644 |
| 4 | root 0755 | real directory `escape/` | `ExtractToDirectory(dest, false)` | Extracted inside; benign marker present |
| 5 | root 0755 | none | `../escape-guard/payload.txt` entry | `IOException`; guard rejects lexical escape |
| 6 | root 1777 sticky | attacker-owned `escape/` + `escape/jump -> outside`; root-owned outside file | `ExtractToDirectory(dest, true)` | Outside file replaced with new marker, root-owned, mode 600 |
| 6b | root 1777 sticky | attacker-owned `escape/` + `escape/jump -> outside` | default `ExtractToDirectory(dest)` | Outside marker created, root-owned, mode 644 |
| 7 | root 0755 | none | ZIP entry with Unix symlink mode | Extracted as a regular file, not a symlink |
| 8 | root 0777 non-sticky | `escape -> outside` | wrapper rejects link components | Denied; outside marker absent |
| 8b | root 1777 sticky | attacker-owned `escape/` + `escape/jump -> outside` | wrapper rejects link components | Denied; outside marker absent |
| positive repair control | root 0755 | real directory `escape/` | wrapper rejects link components | Extracted inside; benign marker present |
| 9 (non-default) | root 1777 sticky | `escape -> outside` | `fs.protected_symlinks=0` then `ExtractToDirectory(dest, false)` | Outside marker created; confirms kernel policy is what blocks arm 1 |

Both trains produced the same results. The wrapper checks each intermediate path component with `LinkTarget` before extraction; it is a control, not a claim about a shipped fix.

## What the probe shows

- The in-box containment check is lexical: a legal in-root entry whose intermediate directory is a pre-existing link is accepted, and the root-owned file lands outside the destination.
- On default Linux, a direct link in a root-owned sticky 1777 directory is blocked by kernel `fs.protected_symlinks`; an attacker-writable directory plus a link inside it bypasses that policy and still works against a root-owned 1777 destination.
- ZIP entries with Unix symlink mode are extracted as regular files. A pre-existing link is therefore required; the archive alone does not create one.
- `overwriteFiles:false`, the default overload, and `overwriteFiles:true` all follow the link when the path components resolve.

## Documented bounds

The current .NET API documentation for these APIs states that the convenience extraction methods must not be used to extract untrusted archives, that their path validation is a best-effort attempt rather than a containment guarantee, and that extraction assumes a real destination directory you control. The .NET ZIP/TAR best-practices documentation describes pre-existing junctions/symbolic links redirecting writes and recommends a fresh, application-controlled destination for untrusted archives.

A public maintainer review on the related in-box Tar extraction hardening (dotnet/runtime#129281) states that the guard is only intended for a link introduced by the archive and that "No specific defenses are intended for the case where a symlink already exists in the destination folder, as the destination folder is assumed trustworthy." The public ZipFile/TarFile documentation discussion (dotnet/runtime#120966) records the same expectation for existing symlinks as expected and predictable filesystem behavior. The probe confirms a pre-existing-link behavior and therefore records a documented, by-design result rather than a vulnerability.
