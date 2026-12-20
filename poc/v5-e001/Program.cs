using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://0.0.0.0:5087");

const string DefaultOrigin = "https://default-trusted.example:4443";
const string SameSiteOrigin = "http://spa.example.com:5100";
const string StrictOrigin = "https://strict-trusted.example:4443";

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy => policy
        .WithOrigins(DefaultOrigin, SameSiteOrigin)
        .AllowCredentials());
    options.AddPolicy("Strict", policy => policy
        .WithOrigins(StrictOrigin)
        .AllowCredentials());
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();
builder.Services.AddAuthorization();

var app = builder.Build();
var logPath = "/tmp/v5e001/requests.log";
app.Use(async (ctx, next) =>
{
    try
    {
        await next();
    }
    finally
    {
        var h = ctx.Request.Headers;
        File.AppendAllText(logPath,
            $"REQ {ctx.Request.Method} {ctx.Request.Path} origin='{h.Origin}' sfs='{h["Sec-Fetch-Site"]}' cookie={h.Cookie.Count > 0} user='{ctx.User.Identity?.Name ?? ""}' status={ctx.Response.StatusCode}\n");
    }
});

app.UseCors("Strict");
app.UseAuthentication();
app.UseAuthorization();

var store = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);

app.MapGet("/ping", () => Results.Text("pong"));

app.MapGet("/auth", async (HttpContext ctx) =>
{
    var identity = new ClaimsIdentity(
        new[] { new Claim(ClaimTypes.Name, "alice") },
        CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));
    return Results.Text("signed-in");
});

string Mutate(string email, HttpContext ctx)
{
    var user = ctx.User.Identity?.Name ?? "(anonymous)";
    store["email"] = email;
    File.AppendAllText(logPath,
        $"HANDLER user='{user}' email='{email}' origin='{ctx.Request.Headers.Origin}' sfs='{ctx.Request.Headers["Sec-Fetch-Site"]}'\n");
    return $"HANDLER_RAN user={user} email={email}";
}

app.MapPost("/mutate", ([FromForm] string email, HttpContext ctx) => Mutate(email, ctx))
    .RequireAuthorization();
app.MapPost("/mutate-meta", ([FromForm] string email, HttpContext ctx) => Mutate(email, ctx))
    .RequireAuthorization()
    .RequireCors("Strict");
app.MapGet("/state", (HttpContext ctx) =>
{
    store.TryGetValue("email", out var email);
    return Results.Json(new { user = ctx.User.Identity?.Name, email = email ?? "(none)" });
}).RequireAuthorization();
app.MapGet("/reset", () =>
{
    store.Clear();
    return Results.Text("reset");
});
app.MapGet("/env", () => Results.Json(new
{
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    version = Environment.Version.ToString(),
    os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
    arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
    aspnet = typeof(WebApplication).Assembly.GetName().Version?.ToString()
}));

app.Run();
