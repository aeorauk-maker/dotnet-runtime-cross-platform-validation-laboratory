#!/usr/bin/env python3
"""Summarise an executed-method list from run-win.ps1.
Usage: analyse-win.py <scan-prefix> <mode> <methods-file> <out-prefix>
"""
import collections
import re
import sys

scan, mode, methods_file, out = sys.argv[1:5]
types = set()
try:
    with open(scan + ".pubfile.tsv", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            f = line.rstrip("\n").split("\t")
            if len(f) >= 3:
                types.add(f[2])
except OSError:
    pass

INFRA = (
    "System.Management.Automation.", "System.Linq.", "System.Dynamic.", "System.Runtime", "System.Reflection",
    "System.Collections.", "System.Text.", "System.Threading", "System.SpanHelpers", "System.String",
    "System.Type", "System.Array", "System.Enum", "System.Object", "System.Number", "System.Span",
    "System.ReadOnlySpan", "System.Memory", "System.Delegate", "System.Func", "System.Action", "System.Guid",
    "System.Version", "System.Globalization", "System.Buffers", "System.Exception", "System.Diagnostics.Tracing",
    "System.Numerics", "System.Private", "System.Convert", "System.Char", "System.Byte", "System.Int",
    "System.UInt", "System.IO.Path", "System.HashCode", "System.Math", "System.Attribute", "System.RuntimeType",
    "System.Resources", "dynamicClass", "System.MulticastDelegate", "System.Activator", "System.Nullable",
    "System.ValueType", "System.ArgumentE", "System.ArgumentN", "System.Invalid", "System.Environment",
    "System.Void", "System.Boolean", "System.Double", "System.Decimal", "System.Single", "System.DefaultBinder",
    "System.ThrowHelper", "System.SR", "System.Lazy", "System.GC", "System.Buffer", "System.Marvin",
    "System.DateTime", "System.Tuple", "System.ValueTuple", "System.Unity", "System.BitConverter",
    "System.LocalAppContextSwitches", "System.AppContext", "System.IntPtr", "System.UIntPtr", "System.Index",
    "System.Range", "System.Half", "System.ComponentModel.TypeConverterAttribute", "System.Diagnostics.Stopwatch",
    "System.Collections.Generic.List", "System.Collections.Concurrent", "Dyn36", "Ran", "Microsoft.Win32.SafeHandles",
    "Interop+", "System.Runtime.CompilerServices", "System.IO.FileSystem", "System.IO.Enumeration", "System.IO.Strategies",
)
SENSITIVE = (
    "System.IO.File::", "System.IO.FileInfo::", "System.IO.Directory::", "System.IO.FileStream::",
    "System.Diagnostics.Process::", "System.Diagnostics.ProcessStartInfo::", "System.Net.", "Microsoft.Win32.Registry",
    "System.Reflection.Assembly::Load", "System.Reflection.Assembly::UnsafeLoad", "System.Reflection.Emit",
    "System.Runtime.InteropServices.NativeLibrary::", "System.Runtime.InteropServices.Marshal::",
    "System.Xml.XmlDocument::Load", "System.Xml.XmlReader::Create", "System.Security.Cryptography.X509Certificates.X509Certificate2::",
    "System.Management.Automation.PowerShell::", "System.AppDomain::ExecuteAssembly", "System.Threading.Thread::Start",
    "System.IO.Compression.ZipFile::", "System.IO.Compression.ZipArchive::", "System.DirectoryServices.",
    "System.Configuration.", "System.Windows.Forms.WebBrowser", "System.Web.", "System.Uri::", "System.Net.WebClient::",
    "System.Net.Http.HttpClient::", "System.Net.Sockets.", "System.Net.Dns::", "System.Diagnostics.EventLog::",
    "System.IO.IsolatedStorage.", "System.Security.Principal.WindowsIdentity::", "System.Security.Principal.WindowsPrincipal::",
)

with open(methods_file, encoding="utf-8", errors="replace") as fh:
    methods = [l.rstrip("\n") for l in fh]

groups = collections.Counter()
sensitive = []
module_inits = []
own_code = []
noninfra = []
for m in methods:
    t = m.split("::")[0]
    base = t.split("[")[0]
    if "<Module>" in m or "ModuleInitializer" in m or "PayloadInit" in m:
        module_inits.append(m)
    if any(m.startswith(s) for s in SENSITIVE) or "::Load(" in m and "Assembly" in m:
        sensitive.append(m)
    if base in types:
        own_code.append(m)
    if not t.startswith(INFRA):
        groups[t] += 1
        noninfra.append(m)

with open(out + ".own-types.txt", "w", encoding="utf-8") as fh:
    for m in sorted(set(own_code)):
        fh.write(m + "\n")
with open(out + ".sensitive.txt", "w", encoding="utf-8") as fh:
    for m in sorted(set(sensitive)):
        fh.write(m + "\n")
with open(out + ".module-inits.txt", "w", encoding="utf-8") as fh:
    for m in sorted(set(module_inits)):
        fh.write(m + "\n")
with open(out + ".groups.txt", "w", encoding="utf-8") as fh:
    for t, n in groups.most_common():
        fh.write("%8d  %s\n" % (n, t))
with open(out + ".summary.txt", "w", encoding="utf-8") as fh:
    fh.write("mode %s, executed methods %d, scanned public types %d\n" % (mode, len(methods), len(types)))
    fh.write("own-type methods %d, module-initializer methods %d, sensitive-API methods %d, other non-infrastructure groups %d\n" % (
        len(set(own_code)), len(set(module_inits)), len(set(sensitive)), len(groups)))
    fh.write("top non-infrastructure groups (count, type):\n")
    for t, n in groups.most_common(80):
        fh.write("%8d  %s\n" % (n, t))
    fh.write("own-type methods (unique):\n")
    for m in sorted(set(own_code)):
        fh.write("  " + m + "\n")
    fh.write("module initializers (unique):\n")
    for m in sorted(set(module_inits)):
        fh.write("  " + m + "\n")
    fh.write("sensitive API methods (unique):\n")
    for m in sorted(set(sensitive)):
        fh.write("  " + m + "\n")
sys.stdout.write("analysed %s: own=%d modinit=%d sensitive=%d groups=%d\n" % (
    mode, len(set(own_code)), len(set(module_inits)), len(set(sensitive)), len(groups)))
