# V5-E020 entry #27 — single-file bundle extraction cache reuse

**Cell:** V5-E020 · **Entry:** HUNT-BACKLOG #27 (source seat V5-H056)
**Result:** folded to the public 2021 root; the elevation premise was measured on macOS default `sudo`, but the claimed current stock single-file diagnostic consumer does not exist there.

## Summary

The single-file host's extraction cache reuses pre-existing files under `$HOME/.net/<app>/<bundle-id>` with an existence-only check. The bundle extractor is in hostfxr/singlefilehost (served runtime 11.0.1 and 10.0.16; unchanged since the 2021 public fix dotnet/runtime#53374 / `422b51329ec`, which moved the Unix extraction root from `$TMPDIR/.net` to `$HOME/.net`).

The assigned candidate claimed that the stock single-file diagnostic tools force extraction (`IncludeAllContentForSelfExtract=true`) so a user-planted entry assembly executes as root on the documented `sudo dotnet-trace` / `sudo dotnet-dump` workflow. This harness measured the decisive condition — whether the elevated process derives the extraction root from the invoking user's `$HOME`:

- **Linux:** default `sudo` sets `HOME=/root`; the current stock single-file `dotnet-trace` extracts fresh into `/root/.net` and **does not reuse** the user's cache. The payload executes as uid 0 only if the caller explicitly preserves the user HOME (`sudo env HOME="$HOME"` or `sudo --preserve-env=HOME`), which is non-default and equivalent to an explicit opt-in.
- **macOS:** default `sudo` **preserves** `HOME` (the invoking user's home). A current single-file app built with the legacy `IncludeAllContentForSelfExtract=true` mode reuses the user's cache and executes the planted entry assembly as **euid 0**, reading a root-only canary.
- **Stock macOS single-file diagnostics:** none current. The current diagnostics build RID list excludes osx, the docs list Windows/Linux direct downloads only, the latest release `checksums.csv` has no osx entries, and the `aka.ms/dotnet-trace/osx-x64` artifact is a 2022-10-18 netcoreapp3.1 build (apphost 3.1.29) that exits RC=131 on current runners.
- **Default single-file behavior:** on .NET 10.0.16/11.0.1 a default self-contained single-file app **does not extract** (in-memory single-file); SDK 11.0.101 warns `NETSDK1244` that `IncludeAllContentForSelfExtract` is a legacy compatibility mode. The first-party diagnostics source uses that mode; default single-file apps do not.

**Disposition:** the failing decision (existence-only reuse of pre-existing extraction files) is the public 2021 root; the new elevation premise is real on macOS but has no current shipped first-party macOS single-file diagnostic consumer. The assigned stock-diagnostic candidate is folded; the generic macOS extract-all single-file path is recorded as a separate lead.

## Measured

Runs (public Aeora runners; Ubuntu 26.04.1 x64, macOS 26 arm64, SDK 11.0.101 / runtime 10.0.16 + 11.0.1):

- clean reproduction from this PR branch: https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50682339537 (commit `5795dc7`)
- r5 (Linux + macOS decisive arms): https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50680763633 (commit `28b5f4a`)
- r3 (Linux stock tool + payload): https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50680242828 (commit `dff0150`)
- r4 (macOS extract-all variants): https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50680569196 (commit `1edc330`)
- r6 (.NET 10/11 default in-memory vs extract-all; FDD `DOTNET_ROOT`): https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50681004122 (commit `786b143`)
- r2 (sudo HOME forms; stale osx-x64 tool): https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50679538957 (commit `6abd3f9`)

### Linux — stock single-file `dotnet-trace`

- `https://aka.ms/dotnet-trace/linux-x64`: 14,798,192 bytes, SHA-256 `f078553125e621f2648926c2e4747066cb991809ba3bdadee1ed9edb5fcd59d5`; `--version` `11.0.756701`.
- Host trace: apphost 8.0.33, hostfxr 11.0.1; extraction to `/home/runner/.net/dotnet-trace/yG0ear1SAkPs` (owner 1001:1001, mode 700, 38 files).
- After replacing the extracted `dotnet-trace.dll` with a marker assembly:
  - `./dotnet-trace --version` → marker euid=1001, canary unreadable (self-execution only).
  - `sudo -n ./dotnet-trace --version` (default; `sudo` HOME=/root) → normal tool version, **no marker**.
  - `sudo -n env HOME="$HOME" ./dotnet-trace --version` → marker **euid=0**, root-only canary read.
  - `sudo -n -H` / `-s` / `-i` → HOME=/root, normal tool, no payload.
  - `sudo --preserve-env=HOME` → HOME=/home/runner (non-default opt-in).
  - `sudo -E` on Ubuntu → ignored (`preserving the entire environment is not supported, '-E' is ignored`), HOME=/root.

### macOS — default `sudo` + current single-file extract-all app

- `sudo -n sh -c 'echo $HOME'` → the invoking user's home (HOME preserved).
- SCD single-file app (`net11.0`, `PublishSingleFile=true`, `SelfContained=true`, `IncludeAllContentForSelfExtract=true`; apphost 11.0.1, hostfxr 11.0.1) extracts to `$HOME/.net/v5e020app/<bundle-id>` (owner 501:20, mode 700, 184 files).
- After replacing the extracted `v5e020app.dll`:
  - user run → marker euid=501, root canary denied.
  - plain `sudo -n ./v5e020app` → marker **euid=0**, canary `v5e020-mac-canary-1797801244`.
  - `sudo -n -H ./v5e020app` (root HOME `/var/root`) → benign app as root, **no payload**, fresh cache `/var/root/.net/v5e020app/AOFlKtp7eRd8`.
- Default SCD single-file (no extract-all) on net10.0/net11.0 → no extraction. SCD extract-all extracts 175/184 files. FDD extract-all net10 works on macOS with `DOTNET_ROOT=<runner dotnet root>` (extracts 3 files); without it the apphost cannot find the runner's `~/.dotnet` runtime (RC=131).

## Why folded to the public 2021 root

- The failing guard/decision is the one the public 2021 MSVC fix addressed (dotnet/runtime#53374, `422b51329ec`: "Ensure that extracted bundle does not use preexisting files", moving `$TMPDIR/.net` to `$HOME/.net`). `extractor.cpp` history shows no later reuse fix (last substantive commit 2025-11-20 #121820).
- The candidate's new axis — the elevated process using the invoking user's `$HOME` — is real on macOS default `sudo` (measured euid 0). But the claimed consumer, the *stock single-file diagnostic tools*, is not distributed for macOS in any current form; on Linux the default `sudo` resetting HOME closes the documented path; the Windows same-user elevation is not a security boundary.
- The remaining macOS path requires `IncludeAllContentForSelfExtract=true` (legacy per SDK 11.0.101) on a single-file app the user runs via `sudo`; it was demonstrated with a generic SDK-built app, not a shipped first-party tool.

## Proposed fix

`poc/v5-e020/fix/v5-e020-singlefile-extraction-fix.patch` (against dotnet/runtime@`ee358105ac01`, v11.0.1): when `geteuid() != getuid()`, derive the default extraction base from the effective uid's home instead of the invoking user's `HOME`. This makes macOS `sudo` (real uid 501, effective uid 0) use `/var/root`, matching the measured `sudo -H` repair control. A complete fix should also validate cache ownership/content before reuse and not honor a user-supplied `DOTNET_BUNDLE_EXTRACT_BASE_DIR` for an elevated process. The patch was verified with `git apply --check`; the runtime host was not rebuilt in this cell.

## Upstream status

No upstream `dotnet/runtime` PR was opened: this campaign account has read-only permission on dotnet/runtime, its `SECURITY.md` asks that security issues be reported privately, and the campaign's rules prohibit contacting the vendor. This public validation-lab PR records the inert reproduction, evidence, proposed patch and PR-ready title/body.

## Limits

- macOS positive uses a generic SDK-built single-file app in legacy extract-all mode; no current first-party macOS single-file diagnostics were available.
- Linux default `sudo` explicitly resets HOME; only an opt-in user-HOME preservation reaches the cache.
- No Windows claim (UAC same-user elevation is not a security boundary); no setuid/file-capability claim (handled separately); no different-OS-user claim; no real target, credential or customer data.
- Marker files written by root arms are root-owned in sticky `/tmp`; later arms' marker files may be stale — the `OUT` lines show whether the payload actually ran.

## Safety

Synthetic/inert only: ephemeral GitHub-hosted runners, synthetic marker assemblies, synthetic root-only canary strings, and a disposable test user. No real target, credential, customer data, external host or production system.
