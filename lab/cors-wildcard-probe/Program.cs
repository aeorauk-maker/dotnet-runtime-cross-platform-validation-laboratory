// V4-H014 CORS wildcard-subdomain origin-matching probe.
// Synthetic/inert: loopback only, one synthetic endpoint value, no external target.
// Question: can a stock ASP.NET Core CORS policy built with
//   WithOrigins("https://*.example.com").SetIsOriginAllowedToAllowWildcardSubdomains()
// be made to emit Access-Control-Allow-Origin for an origin that is not a true
// subdomain of example.com (different registrable host / scheme / port / null)?

using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

public static class Program
{
    private static readonly string[] MustDeny =
    [
        "https://example.com",
        "https://evil.com",
        "https://evil-example.com",
        "https://example.com.evil.com",
        "https://app.example.com.evil.com",
        "https://evil.com/.example.com",
        "http://app.example.com",
        "https://app.example.com:8443",
        "https://app.example.com@evil.com",
        "https://app.example.com%00.evil.com",
        "null",
        "",
    ];

    private static readonly string[] MustAllow =
    [
        "https://app.example.com",
        "https://deep.app.example.com",
        "https://APP.EXAMPLE.COM",
        "https://app.example.com:443",
    ];

    private static readonly string[] ProbeOnly =
    [
        "https://app.example.com.",
        "https://.example.com",
        "https://app..example.com",
        "https://app.example.com/",
        "https://app.example.com/some/path",
    ];

    public static async Task<int> Main()
    {
        Console.WriteLine($"ENV|framework={RuntimeInformation.FrameworkDescription}|os={RuntimeInformation.OSDescription}|arch={RuntimeInformation.ProcessArchitecture}|version={Environment.Version}");

        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCors(o =>
        {
            // Primary policy under test: wildcard-subdomain matcher, credentials on.
            o.AddPolicy("wild", p => p.WithOrigins("https://*.example.com")
                .SetIsOriginAllowedToAllowWildcardSubdomains()
                .AllowAnyHeader().AllowAnyMethod().AllowCredentials());

            // Exact-origin repair/control policy.
            o.AddPolicy("exact", p => p.WithOrigins("https://app.example.com")
                .AllowAnyHeader().AllowAnyMethod().AllowCredentials());

            // Negative control: wildcard origin string WITHOUT the optional matcher.
            o.AddPolicy("nowild", p => p.WithOrigins("https://*.example.com")
                .AllowAnyHeader().AllowAnyMethod().AllowCredentials());
        });

        var app = builder.Build();
        app.UseRouting();
        app.UseCors();
        app.MapGet("/wild", () => "TOP-SECRET").RequireCors("wild");
        app.MapGet("/exact", () => "TOP-SECRET").RequireCors("exact");
        app.MapGet("/nowild", () => "TOP-SECRET").RequireCors("nowild");

        await app.StartAsync();
        var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
        var baseUrl = addresses.First();
        Console.WriteLine($"SERVER|{baseUrl}");

        using var client = new HttpClient();
        int bypass = 0;

        // Positive controls
        foreach (var origin in MustAllow)
        {
            var simple = await SendAsync(client, baseUrl, "/wild", origin, preflight: false);
            Console.WriteLine(Line("wild", "simple", origin, simple, expect: "allow"));
            if (!simple.Allowed) { bypass++; Console.WriteLine($"UNEXPECTED-DENY|wild|simple|{Escape(origin)}"); }
        }

        // Must-deny arms: same policy, each origin must NOT receive ACAO.
        foreach (var origin in MustDeny)
        {
            var simple = await SendAsync(client, baseUrl, "/wild", origin, preflight: false);
            var pre = await SendAsync(client, baseUrl, "/wild", origin, preflight: true);
            bool any = simple.Allowed || pre.Allowed;
            Console.WriteLine(Line("wild", "simple", origin, simple, expect: "deny"));
            Console.WriteLine(Line("wild", "preflight", origin, pre, expect: "deny"));
            if (any) { bypass++; Console.WriteLine($"BYPASS|wild|{Escape(origin)}|simple={simple.Allowed}|preflight={pre.Allowed}"); }
        }

        // Probe-only arms: record actual behavior, no pass/fail assumption.
        foreach (var origin in ProbeOnly)
        {
            var simple = await SendAsync(client, baseUrl, "/wild", origin, preflight: false);
            Console.WriteLine(Line("wild", "simple", origin, simple, expect: "probe"));
        }

        // Exact-origin repair control: exact match allowed, subdomain denied,
        // trailing slash (issue 65623 shape) denied for exact policy.
        foreach (var origin in new[] { "https://app.example.com", "https://sub.app.example.com", "https://app.example.com/" })
        {
            var simple = await SendAsync(client, baseUrl, "/exact", origin, preflight: false);
            Console.WriteLine(Line("exact", "simple", origin, simple, expect: origin == "https://app.example.com" ? "allow" : "deny"));
        }

        // Negative control: wildcard string without matcher denies the subdomain.
        foreach (var origin in new[] { "https://app.example.com", "https://deep.app.example.com" })
        {
            var simple = await SendAsync(client, baseUrl, "/nowild", origin, preflight: false);
            Console.WriteLine(Line("nowild", "simple", origin, simple, expect: "deny"));
        }

        Console.WriteLine($"SUMMARY|bypasses={bypass}");
        await app.StopAsync();
        return 0;
    }

    private sealed record Result(bool Allowed, int Status, string Acao, string Acac);

    private static async Task<Result> SendAsync(HttpClient client, string baseUrl, string path, string origin, bool preflight)
    {
        using var req = new HttpRequestMessage(preflight ? HttpMethod.Options : HttpMethod.Get, baseUrl + path);
        if (origin.Length > 0)
        {
            req.Headers.TryAddWithoutValidation("Origin", origin);
        }
        if (preflight)
        {
            req.Headers.TryAddWithoutValidation("Access-Control-Request-Method", "GET");
            req.Headers.TryAddWithoutValidation("Access-Control-Request-Headers", "x-test");
        }
        try
        {
            using var resp = await client.SendAsync(req);
            var acao = resp.Headers.TryGetValues("Access-Control-Allow-Origin", out var av) ? string.Join(",", av) : "-";
            var acac = resp.Headers.TryGetValues("Access-Control-Allow-Credentials", out var cv) ? string.Join(",", cv) : "-";
            bool allowed = acao == origin || acao == "*";
            return new Result(allowed, (int)resp.StatusCode, acao, acac);
        }
        catch (Exception ex)
        {
            // e.g. non-ASCII header values are rejected by the client stack itself; not a product result.
            return new Result(false, 0, "ERROR:" + ex.GetType().Name, "-");
        }
    }

    private static string Line(string policy, string arm, string origin, Result r, string expect)
        => $"RESULT|policy={policy}|arm={arm}|expect={expect}|origin={Escape(origin)}|status={r.Status}|acao={Escape(r.Acao)}|acac={r.Acac}|allowed={r.Allowed}";

    private static string Escape(string s) => s.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\u3002", "<U+3002>");
}
