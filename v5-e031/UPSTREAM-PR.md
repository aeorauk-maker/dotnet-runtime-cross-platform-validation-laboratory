# Upstream PR-ready materials

Repository policy blocks opening public security PRs against the affected upstream repositories: both `dotnet/runtime` and `dotnet/SqlClient` publish a `SECURITY.md` that directs security findings to private security reporting and asks contributors not to use public issues/PRs for security reports. This wave does not make private security contact. The exact upstream-ready materials are therefore delivered here.

## 1. Microsoft.Data.SqlClient (measured consumer)

**Proposed title:** Fix `|DataDirectory|` confinement to require a directory-separator boundary

**Base:** `main` at `70592ccfa0fae904807eb91f54f7d15af7383e78` (Microsoft.Data.SqlClient 8.0.0)

**Patch:** `fix/sqlclient.patch` (applies with `git apply`)

**Body:**

```
`SqlConnectionOptions.ExpandDataDirectory` validates the expanded
`AttachDbFilename` with `Path.GetFullPath(fullPath).StartsWith(rootFolderPath,
StringComparison.Ordinal)`. Because the comparison has no directory-separator
boundary, a `..` path that resolves to a sibling directory whose name begins
with the data-directory name passes. For example, with DataDirectory
`C:\work\data` (no trailing separator), the value
`|DataDirectory|\..\data-evil\db.mdf` resolves to
`C:\work\data-evil\db.mdf`, which starts with `C:\work\data` and is accepted.
The stock LocalDB attach path then opens the sibling database file outside the
data directory.

Require a directory-separator boundary in the comparison. Add a Windows
regression test for both trailing- and non-trailing-separator roots.

Measured on .NET 11.0.1 / SqlClient 8.0.0 / Windows Server 2025: the guard
accepts the prefix-sibling value while the non-prefix sibling, the two-level
escape, and the trailing-separator-root form all reject; the in-root form
still opens. No code execution is claimed. The full measured evidence and
reproducer are in the public validation branch V5-E031.
```

## 2. dotnet/runtime (System.Data.Odbc and System.Data.OleDb)

**Proposed title:** Fix `|DataDirectory|` confinement in System.Data.Odbc/OleDb to require a directory-separator boundary

**Base:** `main` at `e5b08ac13dd` (v11.0.1 source at `ee358105ac01d75539f3b08a5afd8230664af4ff`)

**Patch:** `fix/runtime-odbc-oledb.patch` (applies with `git apply`)

**Body:**

```
`DbConnectionOptions.ExpandDataDirectory` in System.Data.Odbc and
System.Data.OleDb uses `ADP.GetFullPath(fullPath).StartsWith(rootFolderPath,
StringComparison.Ordinal)`. A sibling directory whose name begins with the
data-directory name passes. Add a directory-separator boundary so a `..`
escape to `C:\work\data-evil` from root `C:\work\data` is rejected while the
in-root form and benign paths are unchanged. Add `using System.IO;` for
`Path` in both files.

Measured at the connection-string layer on Windows Server 2025, .NET 11.0.1:
hostile sibling accepted; non-prefix sibling, two-level escape, and
trailing-separator root rejected; in-root accepted for both providers.
```

## Blocker

- Upstream repository security policy (`SECURITY.md`) forbids public security PRs/issues and requires private security reporting; this wave is explicitly barred from private security contact.
- The available GitHub identity has no write access to the upstream repositories; a fork-based PR would still be a public upstream security disclosure and is blocked by the policy above.
- Therefore no upstream PR URL exists; the patches, branches, titles and bodies above are the exact PR-ready fallback. The public artifact PR in this repository records the same materials.
