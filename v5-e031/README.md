# V5-E031 — `|DataDirectory|` connection-string confinement guard accepts a prefix-sibling escape

**Classification:** security-feature bypass / path-confinement escape (CWE-22-like).
**Evidence class:** measured on served bits (GitHub Actions `windows-2025`), plus source inspection.
**Scope:** synthetic/inert tests only. No real target, credential, customer data or production system was used.

## Affected code

The `|DataDirectory|` connection-string macro expands a relative database path against the configured data directory. Three product-owned implementations perform a string-prefix containment check:

- `dotnet/runtime` `ee358105ac01d75539f3b08a5afd8230664af4ff` (v11.0.1)
  - `src/libraries/System.Data.Odbc/src/Common/System/Data/Common/DbConnectionOptions.cs#L303-L311`
  - `src/libraries/System.Data.OleDb/src/DbConnectionOptions.cs#L377-L385`
- `dotnet/SqlClient` `70592ccfa0fae904807eb91f54f7d15af7383e78` (Microsoft.Data.SqlClient 8.0.0)
  - `src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/SqlConnectionOptions.cs#L1690-L1700`

All three compute a normalised full path and then accept it when it merely starts with the root string:

```csharp
// runtime ODBC / OleDb
if (!ADP.GetFullPath(fullPath).StartsWith(rootFolderPath, StringComparison.Ordinal))
    throw ADP.InvalidConnectionOptionValue(keyword);

// Microsoft.Data.SqlClient
if (!Path.GetFullPath(fullPath).StartsWith(rootFolderPath, StringComparison.Ordinal))
    throw ADP.InvalidConnectionOptionValue(keyword);
```

The guard does not require a directory-separator boundary. A sibling directory whose name starts with the data-directory name therefore passes.

## Repro (measured)

`DataDirectory` is set to `D:\a\_temp\v5e031c\data` (no trailing separator). A sibling database file exists at `D:\a\_temp\v5e031c\data-evil\tenantb.mdf`.

```
AttachDbFilename=|DataDirectory|\..\data-evil\tenantb.mdf
```

`Path.GetFullPath` produces `D:\a\_temp\v5e031c\data-evil\tenantb.mdf`. `StartsWith("D:\a\_temp\v5e031c\data")` is **true**, so the guard accepts. The stock `SqlConnection` / LocalDB path then attaches the sibling database file outside the configured data directory.

### Measured results (run 50680060023, .NET 11.0.1, Microsoft.Data.SqlClient 8.0.0, System.Data.Odbc/OleDb 11.0.1)

```
ATTACH G2_GUARD_OUTSIDE dataDir=<D:\a\_temp\v5e031c\data> attach=<|DataDirectory|\..\data-evil\tenantb.mdf> dbname=<v5e031b> RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data\..\data-evil\tenantb.mdf> count=<1>
ATTACH G2_GUARD_OUTSIDE WRITE_RESULT count=2
ATTACH N3_GUARD_NONPREFIX ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH R4_GUARD_TRAILING_SEP dataDir=<D:\a\_temp\v5e031c\data\> ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH B5_GUARD_INROOT ... RESULT=OPENED db=<v5e031ok> marker=<INROOT-MARKER> physical=<D:\a\_temp\v5e031c\data\ok.mdf> count=<1>
ATTACH D6_GUARD_DEFAULT_UNSET dataDir=<<null>> ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH A7_APP_DERIVED ... RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data\..\data-evil\tenantb.mdf> count=<2>
ATTACH F8_GUARD_FORWARD_SLASH ... attach=<|DataDirectory|/../data-evil/tenantb.mdf> RESULT=OPENED ... count=<2>
ATTACH T9_GUARD_TWO_LEVEL ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH U10_GUARD_NO_INITIAL_CATALOG dataDir=<...> attach=<...> dbname=<<auto>> RESULT=THREW SqlException Number=15350 ...
FIX_SIM hostile_under_rootboundary=False inroot_under_rootboundary=True nonprefix_under_rootboundary=False
CLEANUP_FILES=DONE
```

The same guard acceptance was also measured for `System.Data.Odbc` and `System.Data.OleDb` connection-string construction in runs `50678997488` and `50679295871` (`GUARD_HOSTILE_SIBLING ... ACCEPTED`, non-prefix sibling and trailing-separator root `THREW`, in-root `ACCEPTED`).

Additional variants: `|DataDirectory|/../...` also opens the sibling file (run `50679295871` and `50680060023`). Paths that use `.. ` (dot-dot-space), `.. .`, or `...` still pass the guard's string comparison, but SQL Server rejects the attach with error 1832; they are not exploitable through the measured consumer (run `50680901887`).

## Prerequisites (measured; not removed)

1. The application must place an attacker-influenced relative file name after `|DataDirectory|` in `AttachDbFilename` (for example, a per-tenant LocalDB database name). The library reconstructs a connection string that the application supplies.
2. The application must set `DataDirectory` to a value that does not end with a directory separator. The unset default (`AppDomain.BaseDirectory`, which ends with a separator) is denied by the guard (`D6_GUARD_DEFAULT_UNSET`).
3. The connection string must include an explicit database name (`Initial Catalog` or `Database`). Without it, the auto-named attach fails with SQL Server error 15350 for paths containing `..` (`U10_GUARD_NO_INITIAL_CATALOG`).
4. A valid database file must exist in a sibling directory whose path begins with the DataDirectory string (or be plantable there). The test created one with `CREATE DATABASE`.
5. The LocalDB/SQL process must be able to read that file (same user in the measured setup).

## Impact and limits

- Protected effect measured: the product-owned `|DataDirectory|` path-confinement guard accepts a `..` escape to a prefix sibling, and the stock `Microsoft.Data.SqlClient`/LocalDB consumer opens and can read and write a database outside the configured data directory.
- Where an application stores tenant databases in prefix-sharing sibling directories (for example `data` and `data-tenantB`), an attacker who controls the relative database-name suffix can attach another tenant's database. The test simulates this with a sibling LocalDB database containing an inert marker.
- No code execution is claimed. The measured effect requires the application-level suffix control and configuration listed above.
- The unset-default `DataDirectory` (base directory ending in a separator) is not affected. The trailing-separator form is a behavioral repair control (`R4_GUARD_TRAILING_SEP` throws).

## Proposed fix

Require a directory-separator boundary when comparing the normalised path with the root folder:

```csharp
string rootFolderPathWithSeparator = Path.EndsInDirectorySeparator(rootFolderPath)
    ? rootFolderPath
    : rootFolderPath + Path.DirectorySeparatorChar;
if (!Path.GetFullPath(fullPath).StartsWith(rootFolderPathWithSeparator, StringComparison.Ordinal))
{
    throw ADP.InvalidConnectionOptionValue(keyword);
}
```

The same change applies to the ODBC and OleDb copies (with `using System.IO;`). A regression test is included for `Microsoft.Data.SqlClient`:

- `fix/sqlclient.patch`
- `fix/runtime-odbc-oledb.patch`

The simulated repair against the three measured paths is `FIX_SIM hostile_under_rootboundary=False inroot_under_rootboundary=True nonprefix_under_rootboundary=False` (run `50680060023`).

## Prior-root check (2026-12-20)

- Known-root list: 323 records, SHA-256 `00004d778aa1211807930aa856dcf20ce212848de2b74b80fad465c36d3a4daa`; no `DataDirectory` / `AttachDbFilename` / `ExpandDataDirectory` match.
- Public search: GitHub issues/PRs in the affected projects found only the feature history (`SqlClient` #16 and #284); current advisories did not match.
- Guard unchanged on `origin/main`, `origin/release/11.0`, `origin/release/10.0`, `v11.0.1`, `v10.0.16`, and SqlClient `main` / `v8.0.0` at the time of testing.
- The nearest prior path-escape cases are archive-extraction, SDK symlink and connection-string-unrelated path checks; the split is the guard site (`ExpandDataDirectory`), input (connection-string value after the `|DataDirectory|` macro), consumer (LocalDB attach / ODBC / OleDb) and effect (outside data-directory database attach).

## Reproducer

`repro/v5-e031-path3.yml` is the exact workflow for run `50680060023`. It is inert: it runs in the runner temp directory, creates throwaway LocalDB databases, prints counts, and deletes them at the end.

## Public PR status

The affected upstream repositories' `SECURITY.md` policies require security reports to be handled privately and instruct contributors not to open public security issues/PRs; no private security contact is part of this wave. The upstream-ready patches, title and body are in `UPSTREAM-PR.md`; this public branch is the published artifact.
