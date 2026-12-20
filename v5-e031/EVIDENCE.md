# V5-E031 evidence index

All runs are public workflow runs of the `dotnet-runtime-cross-platform-validation-laboratory` repository on GitHub Actions `windows-2025`, with .NET 11.0.101 installed (`Environment.Version` 11.0.1).

| Run | Purpose | Key result | Log SHA-256 |
|---:|---|---|---|
| 50678997488 | First localdb probe; guard acceptance across SqlClient/Odbc/OleDb | SQL/ODBC/OleDb hostile siblings `ACCEPTED`; non-prefix sibling and trailing-separator root `THREW` | `c0fbfa56428764ea7aa22c278217a3c217c9888090661628917a2204a80887e8` |
| 50679295871 | Diagnostic: explicit database name and literal-path controls | literal absolute path opens; `|DataDirectory|` hostile with `Initial Catalog` opens; without `Initial Catalog` fails 15350; forward-slash form opens | `a5b9f2b13d1c2c01d3d5ad632878507344cb27ce4d1e1d78e633372bd0deff8a` |
| 50680060023 | Final: guard arms + LocalDB attach + write proof + repair simulation | `G2_GUARD_OUTSIDE` opens sibling DB and writes row; all negative/repair controls deny; in-root opens | `2b284628f406852f15b80e8301c096eb38398b69041224ccc4ad1c182fa1bbf6` |
| 50680901887 | Normalisation variants | `.. `, `.. .`, `...` pass the string comparison but SQL Server rejects the attach with error 1832 | `a7512fad4f7a79129af3a923d0d581d1f8219e6ff96bcfa418b9c7458b3ddf47` |

## Canonical result lines (run 50680060023)

Environment:

```
DOTNET=11.0.1
SQLCLIENT_ASSEMBLY=8.0.0.0
ODBC_ASSEMBLY=11.0.0.1
OLEDB_ASSEMBLY=11.0.0.1
LOCALDB=OPEN
```

Guard acceptance (three provider families; same-hostile/non-prefix differential):

```
SQL GUARD_HOSTILE_SIBLING dataDir=<D:\a\_temp\v5e031c\data> attach=<|DataDirectory|\..\data-evil\d1.mdf> RESULT=ACCEPTED
SQL GUARD_NEG_NONPREFIX dataDir=<D:\a\_temp\v5e031c\data> attach=<|DataDirectory|\..\other\d2.mdf> RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
SQL GUARD_REPAIR_TRAILING_SEP dataDir=<D:\a\_temp\v5e031c\data\> attach=<|DataDirectory|\..\data-evil\d3.mdf> RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
SQL GUARD_BENIGN_IN_ROOT dataDir=<D:\a\_temp\v5e031c\data> attach=<|DataDirectory|\d4.mdf> RESULT=ACCEPTED
SQL GUARD_TWO_LEVEL ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
SQL GUARD_DEFAULT_UNSET ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ODBC GUARD_HOSTILE_SIBLING dataDir=<...> ds=<|DataDirectory|\..\data-evil\e1.dsn> RESULT=ACCEPTED
ODBC GUARD_NEG_NONPREFIX ... RESULT=THREW ArgumentException: Invalid value for key 'datasource'.
ODBC GUARD_REPAIR_TRAILING_SEP ... RESULT=THREW ArgumentException: Invalid value for key 'datasource'.
ODBC GUARD_BENIGN_IN_ROOT ... RESULT=ACCEPTED
OLEDB GUARD_HOSTILE_SIBLING ... RESULT=ACCEPTED
OLEDB GUARD_NEG_NONPREFIX ... RESULT=THREW ArgumentException: Invalid value for key 'data source'.
OLEDB GUARD_REPAIR_TRAILING_SEP ... RESULT=THREW ArgumentException: Invalid value for key 'data source'.
OLEDB GUARD_BENIGN_IN_ROOT ... RESULT=ACCEPTED
```

LocalDB outside-file attach and write proof:

```
ATTACH L1_LITERAL_ABS dataDir=<D:\a\_temp\v5e031c\data> attach=<D:\a\_temp\v5e031c\data-evil\tenantb.mdf> dbname=<v5e031b> RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data-evil\tenantb.mdf> count=<1>
ATTACH G2_GUARD_OUTSIDE dataDir=<D:\a\_temp\v5e031c\data> attach=<|DataDirectory|\..\data-evil\tenantb.mdf> dbname=<v5e031b> RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data\..\data-evil\tenantb.mdf> count=<1>
ATTACH G2_GUARD_OUTSIDE WRITE_RESULT count=2
ATTACH N3_GUARD_NONPREFIX ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH R4_GUARD_TRAILING_SEP dataDir=<D:\a\_temp\v5e031c\data\> ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH B5_GUARD_INROOT dataDir=<...> attach=<|DataDirectory|\ok.mdf> dbname=<v5e031ok> RESULT=OPENED db=<v5e031ok> marker=<INROOT-MARKER> physical=<D:\a\_temp\v5e031c\data\ok.mdf> count=<1>
ATTACH D6_GUARD_DEFAULT_UNSET dataDir=<<null>> ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH A7_APP_DERIVED dataDir=<...> attach=<|DataDirectory|\..\data-evil\tenantb.mdf> dbname=<v5e031b> RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data\..\data-evil\tenantb.mdf> count=<2>
ATTACH F8_GUARD_FORWARD_SLASH dataDir=<...> attach=<|DataDirectory|/../data-evil/tenantb.mdf> dbname=<v5e031b> RESULT=OPENED db=<v5e031b> marker=<OUTSIDE-TENANTB-MARKER> physical=<D:\a\_temp\v5e031c\data\../data-evil/tenantb.mdf> count=<2>
ATTACH T9_GUARD_TWO_LEVEL ... RESULT=THREW ArgumentException: Invalid value for key 'AttachDbFilename'.
ATTACH U10_GUARD_NO_INITIAL_CATALOG dataDir=<...> attach=<|DataDirectory|\..\data-evil\tenantb.mdf> dbname=<<auto>> RESULT=THREW SqlException Number=15350 State=1 Class=14 Message=An attempt to attach an auto-named database for file D:\a\_temp\v5e031c\data\..\data-evil\tenantb.mdf failed. A database with the same name exists, or specified file cannot be opened, or it is located on UNC share.
EVIL_HASH_BEFORE=F01AB9B28929EE980B22C61BE6419A4D791CD18812AFD825F1AA790DC30C98D2
EVIL_HASH_AFTER=E06AA52E1080B5C2CD391614F15A115F06E9665810DBCBEDB8AF6FFA0FBC16D3
EVIL_HASH_CHANGED=True
FIX_SIM hostile_under_rootboundary=False inroot_under_rootboundary=True nonprefix_under_rootboundary=False
CLEANUP_FILES=DONE
```

## Normalisation variants (run 50680901887)

```
MANAGED S2_SPACE_AFTER_DOTDOT suffix=<.. \data-evil\tenantb.mdf> full=<D:\a\_temp\v5e031d\data\.. \data-evil\tenantb.mdf> startsRoot=<True> startsFixedRoot=<True>
ATTACH S2_SPACE_AFTER_DOTDOT ... RESULT=THREW SqlException Number=1832 State=1 Class=14 Message=Cannot attach the file 'D:\a\_temp\v5e031d\data\.. \data-evil\tenantb.mdf' as database 'v5e031b'.
MANAGED S3_SPACE_DOT_AFTER_DOTDOT suffix=<.. .\data-evil\tenantb.mdf> ... startsRoot=<True> startsFixedRoot=<True>
ATTACH S3_SPACE_DOT_AFTER_DOTDOT ... RESULT=THREW SqlException Number=1832 ...
MANAGED D4_THREE_DOTS suffix=<...\data-evil\tenantb.mdf> ... startsRoot=<True> startsFixedRoot=<True>
ATTACH D4_THREE_DOTS ... RESULT=THREW SqlException Number=1832 ...
```

## Artifacts

- `repro/v5-e031-path3.yml` — exact canonical workflow (SHA-256 `74e0f4625849efb097e9790e170fc8393202480b960fceb1095964f86d7e5dc9`; branch `v5-e031-path3-20261220T2115Z` at commit `d7d6be9`).
- `fix/sqlclient.patch` — guard fix plus Windows regression test.
- `fix/runtime-odbc-oledb.patch` — the two runtime copies.

No source file in either upstream repository was modified by these synthetic runs; both patches apply cleanly with `git apply --check` against the tested commits.
