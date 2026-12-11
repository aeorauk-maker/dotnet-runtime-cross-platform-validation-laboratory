// H24 inert probe: HttpSys HttpAuthenticationHardeningLevel + TLS channel binding token (CBT)
// Authorized remote-execution target: Aeora public GitHub Actions runner (windows-2025).
// Inert: loopback only, no external traffic, no secrets, no destructive payload.
using System.Net.Http;
using System.Security.Authentication.ExtendedProtection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.HttpSys;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

const string QueueName = "h24cbtq";

Console.WriteLine($"ENV os={Environment.OSVersion.VersionString} runtime={Environment.Version}");

var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
    UseProxy = false,
};
using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };

async Task<string> TryGetAsync(string url)
{
    try
    {
        return await client.GetStringAsync(url);
    }
    catch (Exception ex)
    {
        return $"CLIENT-ERROR {ex.GetType().Name}: {ex.Message}";
    }
}

WebApplication Build(string label, string level, Action<HttpSysOptions> configure)
{
    var builder = WebApplication.CreateBuilder(Array.Empty<string>());
    builder.Logging.ClearProviders();
    builder.WebHost.UseHttpSys(options =>
    {
        options.Authentication.Schemes = AuthenticationSchemes.None;
        options.Authentication.AllowAnonymous = true;
        options.HttpAuthenticationHardeningLevel = level switch
        {
            "Strict" => HttpAuthenticationHardeningLevel.Strict,
            "Legacy" => HttpAuthenticationHardeningLevel.Legacy,
            _ => HttpAuthenticationHardeningLevel.Medium,
        };
        configure(options);
    });

    var app = builder.Build();
    app.Run(async context =>
    {
        var tls = context.Features.Get<ITlsConnectionFeature>();
        ReadOnlyMemory<byte> token = default;
        var hasCbt = tls is not null
            && tls.TryGetChannelBindingBytes(ChannelBindingKind.Endpoint, out token);
        var length = hasCbt ? token.Length : 0;
        var head = hasCbt ? Convert.ToHexString(token.Span[..Math.Min(32, token.Length)]) : "-";
        context.Response.ContentType = "text/plain";
        await context.Response.WriteAsync(
            $"RESULT app={label} level={level} scheme={context.Request.Scheme} cbt={hasCbt} len={length} head32={head}");
    });
    return app;
}

async Task DisposeAsync(WebApplication app)
{
    try { await app.StopAsync(); } catch { }
    try { await app.DisposeAsync(); } catch { }
}

// A: Create mode + Medium (the documented default) over HTTPS.
var appA = Build("create-medium-https", "Medium", o => o.UrlPrefixes.Add("https://localhost:7001/"));
await appA.StartAsync();
Console.WriteLine(await TryGetAsync("https://localhost:7001/"));
await DisposeAsync(appA);

// B: Create mode + Legacy over HTTPS (positive control for "no CBT").
var appB = Build("create-legacy-https", "Legacy", o => o.UrlPrefixes.Add("https://localhost:7004/"));
await appB.StartAsync();
Console.WriteLine(await TryGetAsync("https://localhost:7004/"));
await DisposeAsync(appB);

// C: Create mode + Strict over plain HTTP (does the Strict property-set fail closed?).
try
{
    var appC = Build("create-strict-http", "Strict", o => o.UrlPrefixes.Add("http://localhost:7003/"));
    await appC.StartAsync();
    Console.WriteLine("RESULT app=create-strict-http start=OK");
    Console.WriteLine(await TryGetAsync("http://localhost:7003/"));
    await DisposeAsync(appC);
}
catch (Exception ex)
{
    Console.WriteLine($"RESULT app=create-strict-http start=THROW {ex.GetType().Name}: {ex.Message}");
}

// D: Create mode + Medium over plain HTTP (swallowed property-set path).
try
{
    var appD = Build("create-medium-http", "Medium", o => o.UrlPrefixes.Add("http://localhost:7005/"));
    await appD.StartAsync();
    Console.WriteLine("RESULT app=create-medium-http start=OK");
    Console.WriteLine(await TryGetAsync("http://localhost:7005/"));
    await DisposeAsync(appD);
}
catch (Exception ex)
{
    Console.WriteLine($"RESULT app=create-medium-http start=THROW {ex.GetType().Name}: {ex.Message}");
}

// E: Attach mode + Strict on a queue whose creator URL group is Legacy.
// If Attach applied the hardening level, the CBT would be requested/delivered for
// the attaching server's own view; the measured value shows whether it is.
var baseApp = Build("base-create-legacy", "Legacy", o =>
{
    o.RequestQueueName = QueueName;
    o.UrlPrefixes.Add("https://localhost:7002/");
});
await baseApp.StartAsync();

var attachApp = Build("attach-strict", "Strict", o =>
{
    o.RequestQueueMode = RequestQueueMode.Attach;
    o.RequestQueueName = QueueName;
});
await attachApp.StartAsync();

for (var i = 0; i < 12; i++)
{
    Console.WriteLine(await TryGetAsync("https://localhost:7002/"));
}

await DisposeAsync(attachApp);
await DisposeAsync(baseApp);

Console.WriteLine("PROBE-DONE");
