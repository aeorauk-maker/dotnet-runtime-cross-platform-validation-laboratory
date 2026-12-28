using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// EOP-049 R3: a NativeAOT-published synthetic app. PublishAot=true selects RDG by default.
// No EnableRequestDelegateGenerator property is set. Loopback only, synthetic data.
var builder = WebApplication.CreateSlimBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT") ?? "5391";
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.Services.AddSingleton<Counters>();
var app = builder.Build();

app.MapGet("/m/{code}", (HttpContext ctx, Counters c) =>
{
    var code = int.Parse(ctx.Request.RouteValues["code"]!.ToString()!);
    c.Inc($"h:{code}");
    return Results.Text($"HANDLER:{code}");
}).AddEndpointFilter<DenyFilter>();

app.MapGet("/m/nonext/{code}", (HttpContext ctx, Counters c) =>
{
    var code = int.Parse(ctx.Request.RouteValues["code"]!.ToString()!);
    c.Inc($"h:nonext:{code}");
    return Results.Text($"NEXTHANDLER:{code}");
}).AddEndpointFilter<NoNextFilter>();

app.MapGet("/stats", (Counters c) => Results.Text(c.Dump()));
app.Run();

public sealed class Counters
{
    private static int Uid()
    {
        if (OperatingSystem.IsWindows()) return -1;
        try
        {
            var p = Process.Start(new ProcessStartInfo("id", "-u") { RedirectStandardOutput = true, UseShellExecute = false })!;
            var s = p.StandardOutput.ReadToEnd().Trim(); p.WaitForExit();
            return int.TryParse(s, out var id) ? id : -1;
        }
        catch { return -1; }
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, int> _c = new();
    public void Inc(string key) { lock (_gate) _c[key] = _c.GetValueOrDefault(key) + 1; }
    public string Dump()
    {
        lock (_gate)
        {
            var lines = _c.OrderBy(k => k.Key).Select(k => $"c:{k.Key}={k.Value}").ToList();
            lines.Add($"framework={RuntimeInformation.FrameworkDescription}");
            lines.Add($"os={RuntimeInformation.OSDescription}");
            lines.Add($"pid={Environment.ProcessId}");
            lines.Add($"uid={Uid()}");
            lines.Add($"user={Environment.UserName}");
            lines.Add($"dynamicCodeSupported={RuntimeFeature.IsDynamicCodeSupported}");
            return string.Join("\n", lines);
        }
    }
}

public sealed class DenyFilter : IEndpointFilter
{
    private readonly Counters _c;
    public DenyFilter(Counters c) { _c = c; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = int.Parse(ctx.HttpContext.Request.RouteValues["code"]!.ToString()!);
        _c.Inc($"f:{code}");
        ctx.HttpContext.Response.StatusCode = code;
        return await next(ctx);
    }
}

public sealed class NoNextFilter : IEndpointFilter
{
    private readonly Counters _c;
    public NoNextFilter(Counters c) { _c = c; }
    public ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = int.Parse(ctx.HttpContext.Request.RouteValues["code"]!.ToString()!);
        _c.Inc($"f:nonext:{code}");
        ctx.HttpContext.Response.StatusCode = code;
        return ValueTask.FromResult<object?>(Results.Text("FILTERED"));
    }
}
