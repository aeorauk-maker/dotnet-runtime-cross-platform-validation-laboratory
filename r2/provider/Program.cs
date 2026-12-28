var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("EOP034_PROVIDER_URLS") ?? "http://127.0.0.1:7411");
var appToken = Environment.GetEnvironmentVariable("EOP034_APP_SVC_TOKEN") ?? "svc-app-unset";
var rootToken = Environment.GetEnvironmentVariable("EOP034_ROOT_SVC_TOKEN") ?? "root-token-unset";
var app = builder.Build();
app.MapGet("/healthz", () => Results.Json(new { ok = true, service = "provider" }));
app.MapGet("/whoami", (HttpContext ctx) =>
{
    var h = ctx.Request.Headers.Authorization.ToString();
    if (h == "Bearer " + appToken)
        return Results.Json(new { identity = "svc-portal-prod", scope = "all-tenants" });
    if (h == "Bearer " + rootToken)
        return Results.Json(new { identity = "svc-platform-root", scope = "platform-root" });
    return Results.Unauthorized();
});
app.Run();
