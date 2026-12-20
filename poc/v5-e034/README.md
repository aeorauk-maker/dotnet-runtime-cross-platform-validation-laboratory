# V5-E034 — TarFile.ExtractToDirectory pre-existing-symlink verification

**Status: inert verification / negative result. This is not a vulnerability report.**

This directory accompanies the public Aeora verification branch for V5-E034.
It re-runs the decisive differential for the reported
`System.Formats.Tar.TarFile.ExtractToDirectory` behavior and adds the controls
that decide whether the behavior is a product defect.

## What the harness does

Each run creates its own temporary directory, writes an inert tar entry
`link/escape.txt` with content `TAR_MARKER`, and extracts it:

| Mode | Setup | API | Observed on .NET 11.0.1 and 10.0.16 |
|---|---|---|---|
| `preexisting_default_bool` | pre-existing `dest/link -> outside` | `ExtractToDirectory(..., overwriteFiles: false)` | `outside_escape=True`; expected |
| `preexisting_default_options` (.NET 11 only) | pre-existing `dest/link -> outside` | `ExtractToDirectory(..., new TarExtractOptions())` | `outside_escape=True`; expected |
| `preexisting_overwrite_true` | pre-existing `dest/link -> outside` | `ExtractToDirectory(..., overwriteFiles: true)` | `outside_escape=True`; expected |
| `preexisting_ustar_default` | pre-existing `dest/link -> outside`, Ustar format | `ExtractToDirectory(..., overwriteFiles: false)` | `outside_escape=True`; expected |
| `fresh_no_symlink` | fresh destination, no symlink | `ExtractToDirectory(..., overwriteFiles: false)` | `outside_escape=False`, `inside_path_exists=True` |
| `archive_symlink_guard` | archive introduces `link -> outside`, then `link/escape.txt` | `ExtractToDirectory(..., overwriteFiles: false)` | `IOException`; `outside_escape=False` |

The `archive_symlink_guard` control is the path CVE-2026-45491 fixed and is
rejected on both tested trains. The pre-existing-symlink modes are the
documented behavior, not a defect.

## Public documentation

- API remarks: pre-existing junctions/symlinks in the destination path are
  followed; the method must not be used to extract untrusted archives:
  https://learn.microsoft.com/en-us/dotnet/api/system.formats.tar.tarfile.extracttodirectory
- Best practices (last updated 2026-12-08): path validation is best-effort; a
  pre-existing junction or symbolic link in the destination directory can
  redirect writes; don't use `ExtractToDirectory` for untrusted input:
  https://learn.microsoft.com/en-us/dotnet/standard/io/zip-tar-best-practices
- Source scope comment: the protection applies only to links introduced by the
  archive; pre-existing symlinks are not defended.
- Public PR https://github.com/dotnet/runtime/pull/129281 (merged
  2026-07-03): maintainers state no defenses are intended for a symlink that
  already exists in the destination folder.
- Public advisory https://github.com/dotnet/runtime/issues/129184
  (CVE-2026-45491): archive-introduced symlink path; patched in supported
  releases.

## Why no product fix is proposed

The behavior is explicitly documented and deliberately scoped by the .NET
maintainers. Blocking pre-existing destination links would be a breaking
change (the public docs and PR review say so), and there is no first-party
stock consumer in the reviewed source pack that extracts untrusted archives
with this convenience API. The reported effect is therefore the documented
trust boundary — a prior-write prerequisite in the destination — not a
vulnerability.

The public validation-harness PR records the verification result. An upstream
product security PR is not attempted: the dotnet/runtime security policy
requires private MSRC reporting for security issues, and this campaign
explicitly prohibits MSRC contact.

## Safety

Synthetic and inert: only temporary directories, a `TAR_MARKER` string, and
the test runner account. No real target, credential, customer data, external
host, or privileged action is used.
