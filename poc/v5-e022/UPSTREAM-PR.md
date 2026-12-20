# Upstream PR materials (`dotnet/sdk`)

**Status:** not opened — `dotnet/sdk/SECURITY.md` requires security issues to be reported privately; the patch and PR text are included for review.

**Base:** `dotnet/sdk` `main` at `8cb73f9103d817fba5ef6473dd199226310ea9c9`.

**Branch:** `fix/convert-delete-source-containment` (local commit `9b836627c9f214b01f20c8940bf9a0b861f3c69a`).

**Title:** Harden `dotnet project convert --delete-source` to stay within the app source directory

**Body:**

`dotnet project convert --delete-source` (and the default interactive prompt on a TTY) deletes every item returned by `FindIncludedItemsAsync`, including files named by attacker-controlled `#:include`/`#:ref` directives that resolve outside the app source directory (`../outside/File.cs` or an absolute path). The converter deliberately supports copying out-of-tree files, but the deletion loop has no containment check.

A file-based app can therefore cause a user running `convert` with `--delete-source` (or accepting the default interactive prompt, whose first choice is `Yes - delete all source files`) to delete files outside the app directory as the invoking identity. This affects SDK 11.0.101 and 10.0.405.

The patch skips deletion for paths whose resolved location is outside the app source directory; resolves directory symbolic links while checking containment; and fails closed if resolution fails. Out-of-tree includes are still copied, and the entry point and in-tree source files are still deleted. Two tests are added for relative out-of-tree includes and symlinked-directory escapes.
