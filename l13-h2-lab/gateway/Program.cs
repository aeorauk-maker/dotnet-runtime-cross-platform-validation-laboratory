// L13 lab gateway (runner copy): stock YARP 2.3.0 reverse proxy on an HTTP/2 (h2c, prior-knowledge) Kestrel ingress.
// Inert lab only: two routes to one local backend cluster, one path-scoped inert authorization policy.
// The policy assertion and logging middleware are research plumbing, not a disputed product decision.
using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Yarp.ReverseProxy.Configuration;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("admin-policy", policy =>
        policy.RequireAssertion(ctx =>
            ctx.Resource is HttpContext http
            && http.Request.Headers["X-Lab-Session"] == "valid-session"));
});
builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, LabAuthResultHandler>();

var routes = new[]
{
    new RouteConfig
    {
        RouteId = "admin",
        ClusterId = "backend",
        Match = new RouteMatch { Path = "/admin/{**catch-all}" },
        AuthorizationPolicy = "admin-policy",
    },
    new RouteConfig
    {
        RouteId = "public",
        ClusterId = "backend",
        Match = new RouteMatch { Path = "/public/{**catch-all}" },
    },
};

var clusters = new[]
{
    new ClusterConfig
    {
        ClusterId = "backend",
        Destinations = new Dictionary<string, DestinationConfig>
        {
            ["d1"] = new DestinationConfig { Address = "http://127.0.0.1:5211/" }
        },
    },
};

builder.Services.AddReverseProxy().LoadFromMemory(routes, clusters);

builder.WebHost.ConfigureKestrel(options =>
{
    // Cleartext HTTP/2 (h2c) requires a dedicated Http2 endpoint: Http1AndHttp2 on cleartext falls back to HTTP/1.1.
    options.Listen(IPAddress.Loopback, 5210, l => l.Protocols = HttpProtocols.Http2);
});

var app = builder.Build();

app.Use(async (ctx, next) =>
{
    var raw = ctx.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "<null>";
    var req = ctx.Request;
    Console.Out.WriteLine($"GW-IN PROTO=[{req.Protocol}] M=[{req.Method}] PATH=[{req.Path.Value}] BASE=[{req.PathBase.Value}] RAW=[{raw}] Q=[{req.QueryString.Value}] HOST=[{req.Host.Value}] CL=[{req.ContentLength}] TE=[{req.Headers.TransferEncoding.ToString()}] NH=[{req.Headers.Count}]");
    Console.Out.Flush();
    ctx.Response.OnStarting(() =>
    {
        Console.Out.WriteLine($"GW-OUT STATUS=[{ctx.Response.StatusCode}] EP=[{ctx.GetEndpoint()?.DisplayName ?? "<none>"}]");
        Console.Out.Flush();
        return Task.CompletedTask;
    });
    await next();
});

app.UseRouting();

app.Use(async (ctx, next) =>
{
    var ep = ctx.GetEndpoint();
    Console.Out.WriteLine($"GW-ROUTE PATH=[{ctx.Request.Path.Value}] EP=[{ep?.DisplayName ?? "<none>"}]");
    Console.Out.Flush();
    await next();
});

app.UseAuthorization();
app.MapReverseProxy();
app.Run();

sealed class LabAuthResultHandler : IAuthorizationMiddlewareResultHandler
{
    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Challenged || authorizeResult.Forbidden)
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "text/plain";
            await context.Response.WriteAsync($"GATEWAY-DENIED policy={policy} challenged={authorizeResult.Challenged} forbidden={authorizeResult.Forbidden}");
            return;
        }
        await next(context);
    }
}
