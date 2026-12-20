# V5-E022 — `dotnet project convert --delete-source` out-of-tree deletion

Synthetic/inert validation only. No real target, credential, customer data, or production system was used.

## Summary

On served .NET SDK **11.0.101** and **10.0.405** (linux-x64), a file-based app whose `#:include` directives resolve to files outside the app's source directory causes `dotnet project convert --delete-source` to delete those files as the invoking identity. The interactive flow reaches the same deletion when the default (first) prompt choice is accepted.

The converter intentionally copies out-of-tree included files into the new project (the source comments in `FindIncludedItemsAsync` document this), but the deletion loop has no containment check. The prompt shows only:

```text
Delete all source files after conversion?
> Yes - delete all source files
  No - keep all source files
```

It does not list the paths and defaults to `Yes`.

## Measured synthetic arms (run 50680477724)

- Root-owned sentinels (`0600`) in a root-owned `0700` directory outside an app owned by a second uid: both absolute and `../` includes were deleted when `convert --delete-source` was run as root.
- The attacker uid could neither traverse nor delete those sentinels directly.
- Directory symlink inside the app pointing outside: the outside target was deleted via the symlinked path.
- Glob include outside the tree: all matching files were deleted.
- Custom `FileBasedProgramsItemMapping` property: a non-default `.secret` extension was included and deleted.
- Default interactive mode with no `--delete-source` and no `--interactive` (PTY): the deletion prompt appeared, Enter selected `Yes`, and the outside sentinel was deleted; the prompt did not display the outside path before the choice.
- Controls: no-delete non-TTY default preserved the sentinel; `--dry-run --delete-source` preserved it and listed it; a non-included file survived; in the simulated fixed-control helper, in-tree deletion still worked while out-of-tree and symlink-escape deletions were denied.

Run: https://github.com/aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory/actions/runs/50680477724

## Proposed fix

`project-convert-containment.patch` is a PR-ready patch against `dotnet/sdk` `main` (`8cb73f9103d817fba5ef6473dd199226310ea9c9`). It confines `DeleteFile` to the app's source directory and resolves directory symbolic links while checking containment. Tests are included.

The upstream `dotnet/sdk` PR is not opened because `dotnet/sdk/SECURITY.md` requires reporting security issues privately to MSRC, and the cell's owner directive prohibits MSRC contact. The same account's CLA status is not the blocker.
