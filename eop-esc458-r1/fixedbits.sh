#!/usr/bin/env bash
# Fixed-bits / shipped-bits source check for EOP-458 R1 (inert, public sources only).
set -uo pipefail
OUT="${1:-fixedbits-out}"
mkdir -p "$OUT/src"
REPORT="$OUT/fixedbits.txt"
: > "$REPORT"
say() { echo "$@" | tee -a "$REPORT"; }

say "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "=== installed toolchain ==="
say "dotnet_sdks: $(dotnet --list-sdks 2>/dev/null | tr '\n' ';' )"
say "dotnet_runtimes: $(dotnet --list-runtimes 2>/dev/null | grep Microsoft.NETCore.App | tr '\n' ';' )"

CORE=src/libraries/System.Private.CoreLib/src/System
refs="main v11.0.1 v10.0.16 v9.0.23 v8.0.30"

for ref in $refs; do
    say ""
    say "=== ref=$ref ==="
    sha=$(git ls-remote https://github.com/dotnet/runtime "refs/heads/$ref" 2>/dev/null | awk '{print $1}' | head -1)
    if [ -z "$sha" ]; then sha=$(git ls-remote https://github.com/dotnet/runtime "refs/tags/$ref^{}" 2>/dev/null | awk '{print $1}' | head -1); fi
    if [ -z "$sha" ]; then sha=$(git ls-remote https://github.com/dotnet/runtime "refs/tags/$ref" 2>/dev/null | awk '{print $1}' | head -1); fi
    say "commit=$sha"
    for f in Environment.cs Environment.Variables.Windows.cs Environment.Variables.Unix.cs Environment.Variables.Native.cs; do
        code=$(curl -s -o "$OUT/src/$ref-$f" -w '%{http_code}' "https://raw.githubusercontent.com/dotnet/runtime/$ref/$CORE/$f")
        say "source $f http=$code bytes=$(wc -c < "$OUT/src/$ref-$f" 2>/dev/null | tr -d ' ')"
    done
    envf="$OUT/src/$ref-Environment.cs"
    if [ -s "$envf" ]; then
        say "validate_variable_block:"
        awk '/private static void ValidateVariable/,/^        }/' "$envf" | head -20 | tee -a "$REPORT"
        if awk '/private static void ValidateVariable/,/^        }/' "$envf" | grep -q "Contains('\\\\0')"; then
            say "EMBEDDED_NUL_CHECK=True"
        else
            say "EMBEDDED_NUL_CHECK=False"
        fi
    fi
    winf="$OUT/src/$ref-Environment.Variables.Windows.cs"
    if [ -s "$winf" ]; then
        say "windows_core_has_nul_check=$(grep -c "Contains('\\\\0')\|IndexOf('\\\\0')" "$winf")"
    fi
    unixf="$OUT/src/$ref-Environment.Variables.Unix.cs"
    if [ -s "$unixf" ]; then
        say "unix_trim_first_zero_mentions=$(grep -c 'TrimStringOnFirstZero' "$unixf")"
        grep -n 'TrimStringOnFirstZero' "$unixf" | head -8 | tee -a "$REPORT"
    fi
    natf="$OUT/src/$ref-Environment.Variables.Native.cs"
    if [ -s "$natf" ]; then
        say "native_unix_trim_mentions=$(grep -c 'TrimStringOnFirstZero' "$natf")"
        grep -n 'SetEnvironmentVariableNative' "$natf" | head -4 | tee -a "$REPORT"
    fi
done

say ""
say "=== latest v9 tag recorded ==="
git ls-remote --tags https://github.com/dotnet/runtime 'v9.*' 2>/dev/null | grep -v '\^{}' | awk '{print $2}' | sed 's#refs/tags/##' | sort -V | tail -1 | tee -a "$REPORT"
say ""
say "FIXEDBITS_DONE"
