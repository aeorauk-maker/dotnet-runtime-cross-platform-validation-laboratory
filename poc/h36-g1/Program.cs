// H36 G1 - inert header list-parser cost matrix (no external network, loopback only).
// Question: after the 11.0.1 header-recovery-loop change, does any list-valued header
// parser (or its shipped consumer) still spend super-linear CPU on a bounded input?
// Units are characters of a single header value; Kestrel's default total header cap is 32 KiB.
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Localization;
using Microsoft.AspNetCore.ResponseCompression;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace H36G1;

internal static class Program
{
    private static async Task Main()
    {
        Console.WriteLine($"INFO rt={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"INFO os={RuntimeInformation.OSDescription}");
        Console.WriteLine($"INFO ver={Environment.Version}");
        Console.WriteLine($"INFO procs={Environment.ProcessorCount} servergc={System.Runtime.GCSettings.IsServerGC}");

        RunLibraryArms();
        await RunHttpArmsAsync();

        Console.WriteLine("PROBE_DONE");
    }

    // ---------- shapes ----------

    private static string Repeat(string unit, int count)
    {
        var sb = new StringBuilder(unit.Length * Math.Max(count, 0));
        for (var i = 0; i < count; i++) { sb.Append(unit); }
        return sb.ToString();
    }

    private static string Sized(string unit, int size)
    {
        var n = Math.Max(1, size / unit.Length);
        return Repeat(unit, n);
    }

    // DQUOTE + escaped-quote pairs + a trailing lone backslash: every quoted-string scan that
    // starts at one of the inner DQUOTEs reaches the end of the value without closing.
    private static string QuotePathology(int size)
    {
        var pairs = Math.Max(1, (size - 2) / 2);
        var sb = new StringBuilder(2 + pairs * 2);
        sb.Append('"');
        for (var i = 0; i < pairs; i++) { sb.Append('\\'); sb.Append('"'); }
        sb.Append('\\');
        return sb.ToString();
    }

    // ---------- library arms (the parser itself, no HTTP) ----------

    private static int ParseEntityTag(string v) => EntityTagHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;
    private static int ParseNameValue(string v) => NameValueHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;
    private static int ParseMediaType(string v) => MediaTypeHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;
    private static int ParseStringWithQuality(string v) => StringWithQualityHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;
    private static int ParseCookie(string v) => CookieHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;
    private static int ParseSetCookie(string v) => SetCookieHeaderValue.TryParseList(new[] { v }, out var r) ? r.Count : -1;

    private static void LibraryArm(string id, string value, Func<string, int> parse)
    {
        try
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            var alloc0 = GC.GetAllocatedBytesForCurrentThread();
            var sw = Stopwatch.StartNew();
            var count = parse(value);
            sw.Stop();
            var alloc = GC.GetAllocatedBytesForCurrentThread() - alloc0;
            Console.WriteLine($"ARM id={id} bytes={value.Length} ms={sw.Elapsed.TotalMilliseconds:F3} alloc={alloc} count={count} status=lib");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ARM id={id} bytes={value.Length} ms=-1 alloc=-1 count=-1 status=ERR:{ex.GetType().Name}");
        }
    }

    private static void RunLibraryArms()
    {
        // Control: the decision the public fix did address (ETag list recovery) - must be flat on 11.0.1.
        LibraryArm("L-ETAG-BENIGN", "\"abc\"", ParseEntityTag);
        LibraryArm("L-ETAG-7K", QuotePathology(7500), ParseEntityTag);
        LibraryArm("L-ETAG-15K", QuotePathology(15000), ParseEntityTag);
        LibraryArm("L-ETAG-30K", QuotePathology(30000), ParseEntityTag);

        // NameValueHeaderValue exposes a public list entry point; its element parser always returns a
        // non-zero consumed length once it has read a name, so the recovery loop cannot re-scan here.
        LibraryArm("L-NAMEVAL-BENIGN", "a=b", ParseNameValue);
        LibraryArm("L-NAMEVAL-30K-A", new string('a', 29990) + "=b", ParseNameValue);
        LibraryArm("L-NAMEVAL-30K-B", "a=" + QuotePathology(29990), ParseNameValue);

        // Siblings: media type / string-with-quality / cookie list parsers.
        LibraryArm("L-MEDIA-BENIGN", "application/json", ParseMediaType);
        LibraryArm("L-MEDIA-30K-A", new string('a', 30000) + "/", ParseMediaType);
        LibraryArm("L-MEDIA-30K-B", "text/plain;a=" + QuotePathology(29980), ParseMediaType);
        LibraryArm("L-SWQ-BENIGN", "gzip", ParseStringWithQuality);
        LibraryArm("L-SWQ-30K-A", new string('a', 29980) + ";q=zz", ParseStringWithQuality);
        LibraryArm("L-SWQ-30K-B", "gzip;q=z" + new string('a', 29980), ParseStringWithQuality);
        LibraryArm("L-COOKIE-BENIGN", "a=b", ParseCookie);
        LibraryArm("L-COOKIE-30K-A", Sized("a=b; ", 30000), ParseCookie);
        LibraryArm("L-COOKIE-30K-B", "a=" + QuotePathology(29990), ParseCookie);
        // SetCookieHeaderValue is the sixth and last public list entry point (no untrusted server-side consumer).
        LibraryArm("L-SETCOOKIE-BENIGN", "a=b; Path=/", ParseSetCookie);
        LibraryArm("L-SETCOOKIE-30K-A", "a=" + QuotePathology(29980), ParseSetCookie);
        LibraryArm("L-SETCOOKIE-30K-B", Sized("a=b; Path=/,", 30000), ParseSetCookie);
    }

    // ---------- HTTP arms (stock consumers) ----------

    private sealed record Arm(string Id, string Path, string? Header, string Value);

    private static async Task RunHttpArmsAsync()
    {
        var staticDir = Path.Combine(Path.GetTempPath(), "h36g1-static");
        Directory.CreateDirectory(staticDir);
        File.WriteAllText(Path.Combine(staticDir, "x.txt"), "h36g1-canary");

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddProblemDetails();
        builder.Services.AddResponseCompression();
        builder.Services.AddLocalization();

        var app = builder.Build();

        app.UseStaticFiles(new StaticFileOptions { FileProvider = new PhysicalFileProvider(staticDir) });
        app.UseResponseCompression();
        app.UseRequestLocalization("en-US", "fr-FR");

        app.MapGet("/problem", () => Results.Problem(detail: "h36g1-probe", statusCode: 500));
        app.MapGet("/neg", () => "neg-ok").Accepts<Dictionary<string, string>>("application/json");
        app.MapGet("/ae", () => Results.Text(new string('a', 4096), "text/plain"));
        app.MapGet("/al", () => "al-ok");
        app.MapGet("/cookie", (HttpContext ctx) => ctx.Request.GetTypedHeaders().Cookie.Count.ToString());

        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        Console.WriteLine($"INFO listen={address}");

        using var client = new HttpClient { BaseAddress = new Uri(address), Timeout = TimeSpan.FromMinutes(5) };

        var arms = new List<Arm>
        {
            // ProblemDetails writer: Request.Headers.Accept.GetList<MediaTypeHeaderValue>() -> MediaType list parser.
            new("H-PD-BENIGN", "/problem", "Accept", "application/json"),
            new("H-PD-30K-A", "/problem", "Accept", new string('a', 30000) + "/"),
            new("H-PD-30K-B", "/problem", "Accept", QuotePathology(30000)),
            // Routing content-negotiation policy: StringWithQuality list parser on the negotiation header.
            new("H-NEG-BENIGN", "/neg", "Accept", "application/json;q=0.9"),
            new("H-NEG-30K-A", "/neg", "Accept", new string('a', 29980) + ";q=zz"),
            // Static files: If-None-Match -> EntityTag list parser (the fixed decision, as a live control).
            new("H-SF-BENIGN", "/x.txt", "If-None-Match", "\"abc\""),
            new("H-SF-7K", "/x.txt", "If-None-Match", QuotePathology(7500)),
            new("H-SF-15K", "/x.txt", "If-None-Match", QuotePathology(15000)),
            new("H-SF-30K", "/x.txt", "If-None-Match", QuotePathology(30000)),
            // Response compression: Accept-Encoding -> StringWithQuality list parser.
            new("H-AE-BENIGN", "/ae", "Accept-Encoding", "gzip"),
            new("H-AE-30K-A", "/ae", "Accept-Encoding", new string('a', 29980) + ";q=zz"),
            // Request localization: Accept-Language -> StringWithQuality list parser.
            new("H-AL-BENIGN", "/al", "Accept-Language", "en-US"),
            new("H-AL-30K-A", "/al", "Accept-Language", new string('a', 29980) + ";q=zz"),
            // Typed-headers accessor: Request.Headers.Cookie.GetList<CookieHeaderValue>() -> cookie list parser.
            new("H-COOKIE-BENIGN", "/cookie", "Cookie", "a=b"),
            new("H-COOKIE-15K", "/cookie", "Cookie", Sized("a=b; ", 15000)),
            new("H-COOKIE-30K", "/cookie", "Cookie", Sized("a=b; ", 30000)),
        };

        var warmed = new HashSet<string>();
        foreach (var arm in arms)
        {
            if (warmed.Add(arm.Path))
            {
                try { using var w = await client.GetAsync(arm.Path); await w.Content.ReadAsByteArrayAsync(); }
                catch (Exception ex) { Console.WriteLine($"WARM-ERR path={arm.Path} {ex.GetType().Name}"); }
            }

            var times = new List<double>();
            var status = -1;
            for (var i = 0; i < 3; i++)
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, arm.Path);
                    req.Headers.TryAddWithoutValidation(arm.Header!, arm.Value);
                    var sw = Stopwatch.StartNew();
                    using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead);
                    await resp.Content.ReadAsByteArrayAsync();
                    sw.Stop();
                    status = (int)resp.StatusCode;
                    times.Add(sw.Elapsed.TotalMilliseconds);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"ARM id={arm.Id} bytes={arm.Value.Length} ms=-1 alloc=-1 count=-1 status=ERR:{ex.GetType().Name}");
                    times.Clear();
                    break;
                }
            }

            if (times.Count > 0)
            {
                times.Sort();
                var median = times[times.Count / 2];
                Console.WriteLine($"ARM id={arm.Id} bytes={arm.Value.Length} ms={median:F3} alloc=-1 count=3 status={status}");
            }
        }

        await app.StopAsync();
        await app.DisposeAsync();
    }
}
