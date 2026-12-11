// H22 G — inert loopback antiforgery consumer matrix.
// Question: does [RequireAntiforgeryToken] on a minimal API endpoint that does NOT bind a
// form (state from query/route) reject a cross-site token-less POST, or does the request
// reach the handler because the framework only records IAntiforgeryValidationFeature and
// only form-reading consumers enforce it?
// Loopback only, no external network, no files, no secrets, no persistence.
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

var useAntiforgery = Environment.GetEnvironmentVariable("H22G_USE_ANTIFORGERY") == "1";

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args });
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(o => o.ListenLocalhost(0));
builder.Services.AddAntiforgery();

var app = builder.Build();

// Test-only principal injection (loopback, fake identity, no auth middleware).
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Headers["X-Test-User"] == "alice")
    {
        ctx.User = Alice();
    }
    await next();
});

if (useAntiforgery)
{
    app.UseAntiforgery();
}

app.MapGet("/issue", (HttpContext ctx, IAntiforgery af) =>
{
    ctx.User = ctx.Request.Query["user"] == "alice" ? Alice() : new ClaimsPrincipal(new ClaimsIdentity());
    var tokens = af.GetAndStoreTokens(ctx);
    return Results.Json(new { token = tokens.RequestToken, field = tokens.FormFieldName });
});

// No form binding: state from the query string. Annotated for antiforgery.
app.MapPost("/state", [RequireAntiforgeryToken] (HttpContext ctx) =>
{
    var id = ctx.Request.Query["id"].ToString();
    return Results.Text($"state:{id}");
});

// Same, but returns the verdict the framework recorded for this request.
app.MapPost("/state-probe", [RequireAntiforgeryToken] (HttpContext ctx) =>
{
    var feature = ctx.Features.Get<IAntiforgeryValidationFeature>();
    return Results.Text($"probe|feature={feature?.IsValid.ToString() ?? "null"}");
});

// Same, but the handler manually enforces the verdict (the shipped-template pattern).
app.MapPost("/state-check", [RequireAntiforgeryToken] (HttpContext ctx) =>
{
    var feature = ctx.Features.Get<IAntiforgeryValidationFeature>();
    return feature is { IsValid: true }
        ? Results.Text("checked:ok")
        : Results.BadRequest($"checked:invalid|{feature?.Error?.GetType().Name ?? "null"}");
});

// Control: form-binding consumer (RDF checks IAntiforgeryValidationFeature before reading the form).
app.MapPost("/state-form", [RequireAntiforgeryToken] ([FromForm] string value) => Results.Text($"form:{value}"));

// Baseline: no antiforgery metadata at all.
app.MapPost("/plain", (HttpContext ctx) => Results.Text("plain"));

// Opt-out endpoint.
app.MapPost("/disabled", (HttpContext ctx) => Results.Text("disabled")).DisableAntiforgery();

await app.StartAsync();
var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses;
var baseUrl = addresses.First();
var asm = typeof(WebApplication).Assembly.GetName().Version?.ToString() ?? "?";
Console.WriteLine($"HDR|runtime={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}|aspnetcore={asm}|config={(useAntiforgery ? "useantiforgery" : "auto")}|base={baseUrl}");

using var http = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(baseUrl), Timeout = TimeSpan.FromSeconds(15) };

static string Origin(string baseUrl) => baseUrl.TrimEnd('/');

// Issue an alice-bound antiforgery token pair; returns (requestToken, formFieldName, cookieHeaderValue).
async Task<(string Token, string Field, string Cookie)> IssueAsync(string user)
{
    using var resp = await http.GetAsync($"/issue{(user == "alice" ? "?user=alice" : "")}");
    resp.EnsureSuccessStatusCode();
    var json = await resp.Content.ReadFromJsonAsync<Dictionary<string, string>>() ?? [];
    string cookie = "";
    if (resp.Headers.TryGetValues("Set-Cookie", out var setCookies))
    {
        foreach (var sc in setCookies)
        {
            var eq = sc.IndexOf('=');
            var semi = sc.IndexOf(';');
            if (eq > 0)
            {
                var name = sc[..eq];
                var value = semi > eq ? sc[(eq + 1)..semi] : sc[(eq + 1)..];
                cookie = $"{name}={value}";
                break;
            }
        }
    }
    return (json["token"], json["field"], cookie);
}

// One arm: POST with no body (Content-Length 0, form content type) unless formBody is given.
async Task ArmAsync(string name, string path, bool hostile, string? formBody = null, string? token = null, string? tokenField = null, string? cookie = null, string? user = null)
{
    using var req = new HttpRequestMessage(HttpMethod.Post, path);
    req.Content = new StringContent(formBody ?? "", Encoding.UTF8, "application/x-www-form-urlencoded");
    if (hostile)
    {
        req.Headers.TryAddWithoutValidation("Origin", "https://evil.example");
        req.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "cross-site");
    }
    else
    {
        req.Headers.TryAddWithoutValidation("Origin", Origin(baseUrl));
        req.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "same-origin");
    }
    if (!string.IsNullOrEmpty(token) && tokenField is null)
    {
        req.Headers.TryAddWithoutValidation("RequestVerificationToken", token);
    }
    if (!string.IsNullOrEmpty(cookie))
    {
        req.Headers.TryAddWithoutValidation("Cookie", cookie);
    }
    if (!string.IsNullOrEmpty(user))
    {
        req.Headers.TryAddWithoutValidation("X-Test-User", user);
    }
    string body;
    int status;
    try
    {
        using var resp = await http.SendAsync(req);
        status = (int)resp.StatusCode;
        body = await resp.Content.ReadAsStringAsync();
    }
    catch (Exception ex)
    {
        status = -1;
        body = ex.GetType().Name + ": " + ex.Message;
    }
    body = body.Replace("\r", " ").Replace("\n", " ");
    if (body.Length > 160) body = body[..160];
    Console.WriteLine($"CASE|{name}|status={status}|body={body}");
}

// Token pairs (alice-bound and anonymous).
var alice = await IssueAsync("alice");
var anon = await IssueAsync("");

// 1. Benign same-origin, no token: annotated no-form endpoint must run.
await ArmAsync("sameorigin_notoken_state", "/state?id=1", hostile: false);
// 2. HOSTILE cross-site, no token, no body: the question.
await ArmAsync("crosssite_notoken_state", "/state?id=7", hostile: true);
// 3. Same as 2, read the recorded verdict at the endpoint.
await ArmAsync("crosssite_notoken_state_probe", "/state-probe", hostile: true);
// 4. Cross-site with a valid alice-bound token in the header (token validation, not Fetch).
await ArmAsync("crosssite_alice_header_token_state", "/state?id=9", hostile: true, token: alice.Token, cookie: alice.Cookie, user: "alice");
// 5. Control: form-binding endpoint, cross-site no token -> must be rejected by the form consumer.
await ArmAsync("crosssite_notoken_state_form", "/state-form", hostile: true, formBody: "value=hello");
// 6. Same-origin with the valid alice form token -> must be accepted.
await ArmAsync("sameorigin_alice_form_token_state_form", "/state-form", hostile: false, formBody: $"value=hello&{alice.Field}={Uri.EscapeDataString(alice.Token)}", cookie: alice.Cookie, user: "alice");
// 7. Manual-check endpoint: cross-site no token -> 400 (the shipped-template pattern).
await ArmAsync("crosssite_notoken_state_check", "/state-check", hostile: true);
// 8. Manual-check endpoint: same-origin no token -> token validation verdict (auto = valid, useantiforgery = invalid).
await ArmAsync("sameorigin_notoken_state_check", "/state-check", hostile: false);
// 9. Plain endpoint without metadata: cross-site no token -> baseline (no protection expected).
await ArmAsync("crosssite_notoken_plain", "/plain", hostile: true);
// 10. DisableAntiforgery endpoint: cross-site -> explicit opt-out.
await ArmAsync("crosssite_notoken_disabled", "/disabled", hostile: true);
// 11. Benign again (PAIR close).
await ArmAsync("sameorigin_notoken_state_again", "/state?id=2", hostile: false);

await app.StopAsync();
return 0;

static ClaimsPrincipal Alice() => new(new ClaimsIdentity(
[
    new Claim(ClaimTypes.Name, "alice"),
    new Claim("sub", "alice"),
], authenticationType: "test"));
