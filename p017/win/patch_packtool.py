#!/usr/bin/env python3
"""Apply the SSR2-P017 R3 repair overlay to Microsoft.NET.PackTool.targets.

Overlay: reserve `shims/` for SDK-generated shims. At pack time, remove any
publish file that originated from a NuGet content item (None item with
NuGetPackageId) whose Link target is under `shims/`. This is the minimal
local implementation of fix site (2)/(4) in REPAIR-CONTROL.md; it uses only
data the SDK already has at pack time.
"""
import hashlib, re, sys

path = sys.argv[1]
s = open(path, encoding='utf-8-sig').read()
needle = 'Include="$(PublishDir)/**/*" />'
if s.count(needle) != 1:
    sys.exit(f'needle count={s.count(needle)} in {path}')
anchor = '      <_PublishFiles Condition="\'$(UseAppHost)\' == \'true\' and \'$(RuntimeIdentifier)\' == \'\'" Remove="$(PublishDir)$(AssemblyName)$(_NativeExecutableExtension)"/>\n'
if s.count(anchor) != 1:
    sys.exit(f'anchor count={s.count(anchor)}')
overlay = (
    '      <!-- SSR2-P017 R3 repair overlay (lab): reserve shims/ for SDK-generated shims. -->\n'
    '      <_R3ContentShims Include="@(None)" Condition="\'%(None.NuGetPackageId)\' != \'\' and \'%(None.Link)\' != \'\' and $([System.String]::Copy(\'%(None.Link)\').Replace(\'\\\',\'/\').StartsWith(\'shims/\'))" />\n'
    '      <_PublishFiles Remove="@(_R3ContentShims->\'$(PublishDir)%(Link)\')" />\n'
)
if 'SSR2-P017 R3 repair overlay' in s:
    sys.exit('already patched')
s = s.replace(anchor, anchor + overlay)
open(path, 'w', encoding='utf-8').write(s)
print('sha256-before', hashlib.sha256(open(path,'rb').read()).hexdigest(), '(after write)')
print('patched', path)
