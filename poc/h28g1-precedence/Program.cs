// H28-G1 inert probe: does MapStaticAssets() endpoint precedence (-100) suppress an
// authorization-protected dynamic endpoint registered for the same path?
// Sibling comparison: identical app, only the static-file middleware flavour differs
// (MapStaticAssets endpoints vs UseStaticFiles middleware). Loopback only, canaries only.
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

var mode = Environment.GetEnvironmentVariable("H28_MODE") ?? "mapstatic";

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.Services.AddAuthentication("H28")
    .AddScheme<AuthenticationSchemeOptions, H28AuthHandler>("H28", configureOptions: null);
builder.Services.AddAuthorization();

var app = builder.Build();

if (mode is "mapstatic" or "mapstatic-auth")
{
    var assets = app.MapStaticAssets();
    if (mode == "mapstatic-auth")
    {
        // REVERSE control: protect the static asset endpoints themselves.
        assets.RequireAuthorization();
    }
    Console.WriteLine($"H28G1|MOUNT|{mode}|MapStaticAssets(){(mode == "mapstatic-auth" ? ".RequireAuthorization()" : "")}");
}
else
{
    app.UseStaticFiles();
    Console.WriteLine("H28G1|MOUNT|usestatic|UseStaticFiles()");
}

// A dynamic endpoint that gates a file-download path with endpoint authorization.
app.MapGet("/gated/report.txt", () => Results.Text("DYNAMIC-REPORT-CONTENT", "text/plain"))
    .RequireAuthorization();
// A patterned download route that collides with a single static asset path.
app.MapGet("/files/{name}", (string name) => Results.Text($"DYNAMIC-FILE-{name}", "text/plain"))
    .RequireAuthorization();
// Controls: authorization without any static sibling; dynamic without authorization.
app.MapGet("/gated/dynamic-only", () => "DYNAMIC-ONLY").RequireAuthorization();
app.MapGet("/gated/open-dynamic", () => "DYNAMIC-OPEN");

var webEnv = app.Environment;
Console.WriteLine($"H28G1|WEBROOT|{mode}|content={webEnv.ContentRootPath}|webroot={webEnv.WebRootPath}|report_exists={File.Exists(Path.Combine(webEnv.WebRootPath ?? string.Empty, "gated/report.txt"))}|public_exists={File.Exists(Path.Combine(webEnv.WebRootPath ?? string.Empty, "public.txt"))}");

// Negative-space receipt: every routable endpoint, its order, and whether it carries authorization.
foreach (var ep in ((IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().OrderBy(e => e.Order))
{
    var authz = ep.Metadata.GetMetadata<IAuthorizeData>() is null ? "none" : "require";
    var descriptor = ep.Metadata.GetMetadata<Microsoft.AspNetCore.StaticAssets.StaticAssetDescriptor>();
    var assetPath = descriptor is null ? "-" : descriptor.AssetPath;
    Console.WriteLine($"H28G1|EP|{mode}|{ep.RoutePattern.RawText}|order={ep.Order}|authz={authz}|asset={assetPath}");
}

Console.WriteLine($"H28G1|ENV|{mode}|runtime={Environment.Version}|fx={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
app.Run();

public sealed class H28AuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public H28AuthHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : base(options, logger, encoder) { }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-H28-Auth", out var v) || v != "1")
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }
        var id = new ClaimsIdentity([new Claim(ClaimTypes.Name, "h28-canary")], "H28");
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(id), "H28")));
    }
}
