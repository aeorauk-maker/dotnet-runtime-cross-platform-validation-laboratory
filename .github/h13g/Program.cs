// H13-G inert Uri/Path classification census. No network, no file open outside RUNNER_TEMP,
// no external packages, ASCII output only. Reads only string-level Uri/Path decisions.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

static class P
{
    static string E(string? s)
    {
        if (s == null) return "<null>";
        var sb = new StringBuilder(s.Length + 8);
        foreach (char c in s)
        {
            if (c == '|') sb.Append("¦");
            else if (c == '\r') sb.Append("\\r");
            else if (c == '\n') sb.Append("\\n");
            else if (c == '\t') sb.Append("\\t");
            else if (c < 0x20 || c == 0x7f) sb.Append("\\u").Append(((int)c).ToString("x4"));
            else sb.Append(c);
        }
        return sb.ToString();
    }

    static void U(string id, string input)
    {
        string kind;
        try
        {
            var u = new Uri(input, UriKind.Absolute);
            string flags = $"IsFile={u.IsFile};IsUnc={u.IsUnc};IsLoop={u.IsLoopback};HostEmpty={(u.Host.Length == 0)};" +
                           $"FileGate={(u.IsFile && u.Host.Length == 0)};UncGate={u.IsUnc};" +
                           $"LPUnc={(u.LocalPath.StartsWith("\\\\", StringComparison.Ordinal) || u.LocalPath.StartsWith("//", StringComparison.Ordinal))}";
            string rt;
            try
            {
                var r = new Uri(u.AbsoluteUri, UriKind.Absolute);
                rt = $"rtOk=True;rtHost={E(r.Host)};rtAbsPath={E(r.AbsolutePath)};rtEquals={u.Equals(r)};rtIsBase={u.IsBaseOf(r)}";
            }
            catch (Exception ex) { rt = $"rtOk=False;rtEx={ex.GetType().Name}"; }
            kind = $"OK|flags={flags}|Scheme={u.Scheme}|Host={E(u.Host)}|Idn={E(u.IdnHost)}|DnsSafe={E(u.DnsSafeHost)}|" +
                   $"Authority={E(u.Authority)}|UserInfo={E(u.UserInfo)}|Port={u.Port}|DefPort={u.IsDefaultPort}|" +
                   $"AbsPath={E(u.AbsolutePath)}|LocalPath={E(u.LocalPath)}|AbsUri={E(u.AbsoluteUri)}|Orig={E(u.OriginalString)}|{rt}";
        }
        catch (Exception ex) { kind = $"THROW|{ex.GetType().Name}"; }

        string tryc;
        try
        {
            if (Uri.TryCreate(input, UriKind.Absolute, out var t) && t != null)
                tryc = $"TryAbs=True|TryScheme={t.Scheme}|TryHost={E(t.Host)}|TryIsFile={t.IsFile}|TryIsUnc={t.IsUnc}|TryLocalPath={E(t.LocalPath)}";
            else tryc = "TryAbs=False";
        }
        catch (Exception ex) { tryc = $"TryAbs=THROW|{ex.GetType().Name}"; }

        string rel;
        try
        {
            var r = new Uri(input, UriKind.RelativeOrAbsolute);
            rel = $"RelOrAbs=True|IsAbs={r.IsAbsoluteUri}" + (r.IsAbsoluteUri ? $"|RelScheme={r.Scheme}|RelHost={E(r.Host)}" : $"|RelStr={E(r.OriginalString)}");
        }
        catch (Exception ex) { rel = $"RelOrAbs=THROW|{ex.GetType().Name}"; }

        string pth;
        try
        {
            string fp = Path.GetFullPath(input);
            pth = $"PathFull={E(fp)}|Rooted={Path.IsPathRooted(input)}|FullyQualified={Path.IsPathFullyQualified(input)}";
        }
        catch (Exception ex) { pth = $"PathFull=THROW|{ex.GetType().Name}"; }

        Console.WriteLine($"ROW|{id}|{kind}|{tryc}|{rel}|{pth}");
    }

    static void Base(string[] bases, string[] targets, string[] labels)
    {
        for (int i = 0; i < targets.Length; i++)
        {
            for (int b = 0; b < bases.Length; b++)
            {
                try
                {
                    var bu = new Uri(bases[b], UriKind.Absolute);
                    var tu = new Uri(targets[i], UriKind.Absolute);
                    Console.WriteLine($"BASE|{labels[b]}|{labels[i]}|BaseIsBaseOf={bu.IsBaseOf(tu)}|TargetIsBaseOf={tu.IsBaseOf(bu)}|BaseHost={E(bu.Host)}|TargetHost={E(tu.Host)}|BasePath={E(bu.AbsolutePath)}|TargetPath={E(tu.AbsolutePath)}");
                }
                catch (Exception ex) { Console.WriteLine($"BASE|{labels[b]}|{labels[i]}|THROW|{ex.GetType().Name}"); }
            }
        }
    }

    static void Eq(string[] items, string[] labels)
    {
        for (int i = 0; i < items.Length; i++)
        {
            for (int j = i + 1; j < items.Length; j++)
            {
                try
                {
                    var a = new Uri(items[i], UriKind.Absolute);
                    var b = new Uri(items[j], UriKind.Absolute);
                    Console.WriteLine($"EQ|{labels[i]}|{labels[j]}|Equals={a.Equals(b)}|HashEq={a.GetHashCode() == b.GetHashCode()}|AHost={E(a.Host)}|BHost={E(b.Host)}|APort={a.Port}|BPort={b.Port}");
                }
                catch (Exception ex) { Console.WriteLine($"EQ|{labels[i]}|{labels[j]}|THROW|{ex.GetType().Name}"); }
            }
        }
    }

    static int Main()
    {
        Console.WriteLine($"ENV|OS|{E(Environment.OSVersion.ToString())}|FW|{E(System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription)}|" +
                          $"UriAsm|{E(typeof(Uri).Assembly.GetName().Version?.ToString())}|PathAsm|{E(typeof(Path).Assembly.GetName().Version?.ToString())}|" +
                          $"CWD|{E(Directory.GetCurrentDirectory())}|Temp|{E(Path.GetTempPath())}");

        var forms = new (string id, string s)[]
        {
            ("unix_abs", "/tmp/h13/x"),
            ("dos_abs", @"C:\h13\x"),
            ("dos_fs", "C:/h13/x"),
            ("dos_drvrel", @"C:h13"),
            ("dos_drvonly", @"C:"),
            ("rooted_nodrive", @"\h13\x"),
            ("unc_bs", @"\\srv\share\x"),
            ("unc_fs", "//srv/share/x"),
            ("unc_dotdot", @"\\srv\share\..\..\x"),
            ("dev_disk", @"\\?\C:\h13\x"),
            ("dev_unc", @"\\?\UNC\srv\share\x"),
            ("dev_dotdisk", @"\\.\C:\h13\x"),
            ("dev_dotunc", @"\\.\UNC\srv\share\x"),
            ("dev_nt", @"\??\C:\h13\x"),
            ("dev_fs_disk", "//?/C:/h13/x"),
            ("dev_fs_unc", "//?/UNC/srv/share/x"),
            ("dev_dotdot", @"\\?\C:\h13\..\..\x"),
            ("ads_file", @"C:\h13\file.txt:stream"),
            ("ads_unc", @"\\srv\share\file.txt:stream"),
            ("file_uri_disk", "file:///C:/h13/x"),
            ("file_uri_local", "file://localhost/C:/h13/x"),
            ("file_uri_unc", "file://srv/share/x"),
            ("file_uri_4slash", "file:////srv/share/x"),
            ("file_uri_pctdot", "file:///%2e%2e/x"),
            ("file_uri_noslash", @"file:C:\h13\x"),
            ("file_uri_rel", "file:..\\..\\x"),
            ("file_unix", "file:///tmp/h13/x"),
            ("pctdot_rel", "..\\..\\x"),
            ("http_plain", "http://example.com/h13"),
            ("http_trailingdot", "http://example.com./h13"),
            ("http_userinfo_at", "http://example.com%2f@evil.example/h13"),
            ("http_userpw", "http://user:pass@example.com/h13"),
            ("http_ipv6zone", "http://[fe80::1%25eth0]/h13"),
            ("http_lo_port80", "http://127.0.0.1:80/h13"),
            ("http_int_ip", "http://2130706433/h13"),
            ("http_hex_ip", "http://0x7f.1/h13"),
            ("http_pct2e_dotdot", "http://example.com/a/%2e%2e/b"),
            ("http_pct2f_path", "http://example.com/a%2fb"),
            ("http_pct5c_path", "http://example.com/a%5cb"),
            ("http_dotdot_path", "http://example.com/a/../../b"),
            ("http_pct2e_path", "http://example.com/a/%2e/b"),
            ("http_port080", "http://example.com:080/h13"),
            ("http_bs_authority", @"http://example.com\@evil.example/h13"),
            ("http_frag", "https://example.com/h13#frag"),
            ("http_query_pct2f", "http://example.com/h13?q=%2f"),
            ("http_dbl_slash", "http://example.com//evil.example/h13"),
            ("http_trailingspace", "http://example.com/h13 "),
            ("http_backslash_path", @"http://example.com/a\b"),
        };
        foreach (var f in forms) U(f.id, f.s);

        var bases = new[] { "https://api.example.com/admin/" };
        var targets = new[]
        {
            "https://api.example.com/admin/users",
            "https://api.example.com/admin/../public",
            "https://api.example.com/admin/%2e%2e/public",
            "https://api.example.com/admin%2f..%2fpublic/",
            "https://api.example.com/administrator/",
            "https://api.example.com./admin/",
            "https://api.example.com:443/admin/",
            "https://API.EXAMPLE.COM/admin/",
            @"https://api.example.com/admin%5c..%5cpublic",
            "https://evil.example/admin/users",
            "https://api.example.com//admin/users",
            "https://api.example.com/admin/%2e/users",
        };
        var tlabels = new[]
        {
            "plain_child", "dotdot_lex", "pct2e_dotdot", "pct2f_dotdot", "sibling_prefix", "base_trailingdot",
            "base_port443", "upper_host", "pct5c_dotdot", "cross_host", "dbl_slash", "pct2e_single",
        };
        Base(bases, targets, tlabels);

        var eqItems = new[]
        {
            "http://example.com/", "http://example.com", "http://example.com./", "http://example.com:80/",
            "HTTP://EXAMPLE.COM/", "http://example.com/%2e/", "http://example.com/a/../",
        };
        var eqLabels = new[] { "slash", "noslash", "trailingdot", "port80", "upper", "pct2e", "dotdot" };
        Eq(eqItems, eqLabels);

        Console.WriteLine("DONE");
        return 0;
    }
}
