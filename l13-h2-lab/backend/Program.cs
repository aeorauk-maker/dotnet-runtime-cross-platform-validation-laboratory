// L13 backend: minimal Kestrel (ASP.NET Core 11.0.0 / 10.0.15) endpoint-routing target.
// Listens h1+h2c on 5211. Logs exactly what Kestrel parsed (path view, raw target, host, framing)
// and which handler executed. Inert lab only.
using System.Net;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(o =>
    o.Listen(IPAddress.Loopback, 5211, l => l.Protocols = HttpProtocols.Http1AndHttp2));
var app = builder.Build();

app.Use(async (ctx, next) =>
{
    var raw = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "<null>";
    var req = ctx.Request;
    Console.Out.WriteLine($"BE-IN PROTO=[{req.Protocol}] M=[{req.Method}] PATH=[{req.Path.Value}] BASE=[{req.PathBase.Value}] RAW=[{raw}] Q=[{req.QueryString.Value}] HOST=[{req.Host.Value}] CL=[{req.ContentLength}] TE=[{req.Headers.TransferEncoding.ToString()}] CONN=[{req.Headers.Connection.ToString()}] UPGRADE=[{req.Headers.Upgrade.ToString()}] SESSION=[{req.Headers["X-Lab-Session"].ToString()}]");
    Console.Out.Flush();
    ctx.Response.OnStarting(() =>
    {
        Console.Out.WriteLine($"BE-OUT STATUS=[{ctx.Response.StatusCode}]");
        Console.Out.Flush();
        return Task.CompletedTask;
    });
    await next();
});

app.MapMethods("/admin", new[] { "GET", "POST" }, () => Admin("flat"));
app.MapMethods("/admin/{**rest}", new[] { "GET", "POST" }, (string? rest) => Admin(rest ?? ""));
app.MapMethods("/public", new[] { "GET", "POST" }, () => Public("flat"));
app.MapMethods("/public/{**rest}", new[] { "GET", "POST" }, (string? rest) => Public(rest ?? ""));

// Fallback: anything that did not match a route is echoed (so we can see what path Kestrel delivered).
app.MapFallback(async ctx =>
{
    Console.Out.WriteLine($"APP-FALLBACK PATH=[{ctx.Request.Path.Value}]");
    Console.Out.Flush();
    ctx.Response.ContentType = "text/plain";
    await ctx.Response.WriteAsync($"BE-FALLBACK PATH=[{ctx.Request.Path.Value}] RAW=[{ctx.Features.Get<IHttpRequestFeature>()?.RawTarget}]");
});

app.Run();

static IResult Admin(string rest)
{
    Console.Out.WriteLine($"APP-ADMIN rest=[{rest}]");
    Console.Out.Flush();
    return Results.Text($"ADMIN-CANARY rest=[{rest}]");
}

static IResult Public(string rest)
{
    Console.Out.WriteLine($"APP-PUBLIC rest=[{rest}]");
    Console.Out.Flush();
    return Results.Text($"PUBLIC-OK rest=[{rest}]");
}
