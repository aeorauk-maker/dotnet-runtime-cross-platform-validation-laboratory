// H16 r11 — INERT probe: on a SHIPPED runtime, does a cookie Path derived from Request.PathBase keep a
// raw ';' (attribute injection) or is it escaped to %3B?
//
// FIX under test: every cookie whose Path comes from Request.PathBase / OriginalPathBase must escape ';'
// before it reaches the Set-Cookie path attribute (RFC 6265 4.1.1: path is a cookie-av terminated by ';').
//
// Arms (one loopback request each, per prefix):
//   /signin        cookie-authentication ticket      RequestPathBaseCookieBuilder
//   /af            antiforgery cookie                DefaultAntiforgeryTokenStore.SaveCookieToken
//   /mvc-tempdata  MVC TempData cookie               Mvc.ViewFeatures CookieTempDataProvider
//   /corr          remote-auth correlation cookie    RemoteAuthenticationOptions.CorrelationCookie
//   /oidc          OIDC nonce + correlation cookie   OpenIdConnectOptions.NonceCookie
//   /raw           layer control: Response.Cookies.Append with a caller-chosen Path (expected raw)
//   /set           net11 only: Components TempData control (r4 measured escaping on shipped 11.0.1)
//
// INERT: loopback Kestrel only. Every remote endpoint is https://issuer.invalid and redirects are not
// followed, so there is no egress. No file IO of its own, no secrets, no customer data, no report narrative.
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

const string ListenUrl = "http://127.0.0.1:5199";
const string OAuthScheme = "probe-oauth";
const string OidcScheme = "probe-oidc";

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.WebHost.UseUrls(ListenUrl);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie()
    .AddOAuth(OAuthScheme, o =>
    {
        o.ClientId = "probe-client";
        o.ClientSecret = "probe-constant"; // inert constant; the challenge never redeems a code
        o.CallbackPath = "/signin-oauth";
        o.AuthorizationEndpoint = "https://issuer.invalid/authorize";
        o.TokenEndpoint = "https://issuer.invalid/token";
        o.UserInformationEndpoint = "https://issuer.invalid/userinfo";
        o.SaveTokens = false;
    })
    .AddOpenIdConnect(OidcScheme, o =>
    {
        o.ClientId = "probe-client";
        o.ClientSecret = "probe-constant";
        o.CallbackPath = "/signin-oidc";
        o.SignedOutCallbackPath = "/signout-callback-oidc";
        o.ResponseType = "code";
        o.RequireHttpsMetadata = false;
        // Static metadata: the handler never fetches discovery, so the challenge stays fully local.
        o.Configuration = new OpenIdConnectConfiguration
        {
            Issuer = "https://issuer.invalid",
            AuthorizationEndpoint = "https://issuer.invalid/authorize",
            TokenEndpoint = "https://issuer.invalid/token",
        };
    });
builder.Services.AddAntiforgery();
builder.Services.AddControllersWithViews();
#if NET11_0
builder.Services.AddRazorComponents();
#endif

var app = builder.Build();

// The documented reverse-proxy configuration: X-Forwarded-Prefix becomes Request.PathBase.
// KnownProxies/KnownNetworks keep the framework default (loopback only); the probe client is loopback.
app.UseForwardedHeaders(new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedPrefix });
app.UseAuthentication();
#if NET11_0
app.UseAntiforgery();
#endif

app.MapGet("/echo", (HttpContext c) => Results.Text("PATHBASE=" + c.Request.PathBase.Value));

app.MapGet("/signin", async (HttpContext c) =>
{
    var id = new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, "probe") }, "ProbeAuth");
    await c.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(id));
    return Results.Text("SIGNED_IN");
});

app.MapGet("/af", (HttpContext c, IAntiforgery af) =>
{
    _ = af.GetAndStoreTokens(c); // issues the antiforgery cookie for this response
    return Results.Text("AF_SET");
});

app.MapGet("/corr", async (HttpContext c) =>
{
    await c.ChallengeAsync(OAuthScheme); // correlation cookie, then a redirect we do not follow
    return Results.Empty;
});

app.MapGet("/oidc", async (HttpContext c) =>
{
    await c.ChallengeAsync(OidcScheme); // nonce cookie + correlation cookie, then a redirect we do not follow
    return Results.Empty;
});

app.MapGet("/raw", (HttpContext c) =>
{
    // Layer control: the shared cookie writer, called directly with a caller-chosen Path.
    c.Response.Cookies.Append("probe_raw_const", "1", new CookieOptions { Path = "/a;b" });
    c.Response.Cookies.Append("probe_raw_prefixbase", "1", new CookieOptions { Path = c.Request.PathBase.Value + "/raw" });
    return Results.Text("RAW_SET");
});

app.MapControllers();
#if NET11_0
app.MapRazorComponents<global::H16R11.App>();
#endif

await app.StartAsync();

Console.WriteLine("PROBE|runtime|" + RuntimeInformation.FrameworkDescription);
Console.WriteLine("PROBE|runtime-dir|" + RuntimeEnvironment.GetRuntimeDirectory());
var assemblies = new List<Assembly>
{
    typeof(HttpContext).Assembly,
    typeof(CookieAuthenticationOptions).Assembly,
    typeof(IAntiforgery).Assembly,
    typeof(Microsoft.AspNetCore.Mvc.ViewFeatures.ITempDataProvider).Assembly,
};
#if NET11_0
assemblies.Add(typeof(Microsoft.AspNetCore.Components.Web.SupplyParameterFromTempDataAttribute).Assembly);
#endif
foreach (var asm in assemblies)
{
    var name = asm.GetName().Name ?? "?";
    var av = asm.GetName().Version?.ToString() ?? "?";
    var fv = "?";
    var iv = "?";
    try { fv = FileVersionInfo.GetVersionInfo(asm.Location).FileVersion ?? "?"; } catch { }
    try { iv = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?"; } catch { }
    Console.WriteLine($"ASM|{name}|{av}|{fv}|{iv}");
}

using var handler = new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false };
using var client = new HttpClient(handler) { BaseAddress = new Uri(ListenUrl), Timeout = TimeSpan.FromSeconds(20) };

var prefixes = new[] { "", "/app", "/a;b", "/a;domain=.example.com" };
var endpoints = new List<string> { "/signin", "/af", "/mvc-tempdata", "/corr", "/oidc", "/raw" };
#if NET11_0
endpoints.Add("/set");
#endif

static string Label(string prefix) => prefix.Length == 0 ? "(none)" : prefix;

foreach (var prefix in prefixes)
{
    using var echoReq = new HttpRequestMessage(HttpMethod.Get, "/echo");
    if (prefix.Length > 0) echoReq.Headers.TryAddWithoutValidation("X-Forwarded-Prefix", prefix);
    using var echoRes = await client.SendAsync(echoReq);
    var echoBody = (await echoRes.Content.ReadAsStringAsync()).Trim();
    Console.WriteLine($"ECHO|prefix={Label(prefix)}|status={(int)echoRes.StatusCode}|{echoBody}");
}

foreach (var endpoint in endpoints)
{
    foreach (var prefix in prefixes)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, endpoint);
        if (prefix.Length > 0) req.Headers.TryAddWithoutValidation("X-Forwarded-Prefix", prefix);
        using var res = await client.SendAsync(req);
        var status = (int)res.StatusCode;
        if (!res.Headers.TryGetValues("Set-Cookie", out var cookies))
        {
            Console.WriteLine($"ARM|{endpoint}|prefix={Label(prefix)}|status={status}|SETCOOKIE=(none)");
            continue;
        }
        foreach (var cookie in cookies)
        {
            Console.WriteLine($"ARM|{endpoint}|prefix={Label(prefix)}|status={status}|SETCOOKIE={cookie}");
        }
    }
}

await app.StopAsync();
Console.WriteLine("DONE");

// MVC TempData arm: writing TempData makes the CookieTempDataProvider emit its cookie on this response.
[ApiController]
public class ProbeController : Controller
{
    [HttpGet("/mvc-tempdata")]
    public IActionResult TempDataArm()
    {
        TempData["probe"] = "1";
        return Ok("MVC_TEMPDATA_SET");
    }
}
