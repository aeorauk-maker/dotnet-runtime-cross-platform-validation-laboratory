using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;

var builder = WebApplication.CreateBuilder(args);

string url = Environment.GetEnvironmentVariable("EOP_URL") ?? "http://127.0.0.1:6122";
builder.WebHost.UseUrls(url);
string mode = Environment.GetEnvironmentVariable("EOP_MODE") ?? "compression";
string dataDir = Environment.GetEnvironmentVariable("EOP_DATA") ?? "/tmp/eop022-r3-data";
Directory.CreateDirectory(dataDir);
string boot = Environment.GetEnvironmentVariable("EOP_BOOT") ?? Rnd("BOOT", 8);
string ownerSecret = Environment.GetEnvironmentVariable("EOP_OWNER_SECRET") ?? Rnd("OWNER-SECRET", 16);
string serviceMasterKey = Environment.GetEnvironmentVariable("EOP_SERVICE_MASTER_KEY") ?? Rnd("SERVICE-MASTER", 16);
string serviceSecret = Environment.GetEnvironmentVariable("EOP_SERVICE_SECRET") ?? Rnd("SERVICE-SECRET", 16);
string loginKey = Environment.GetEnvironmentVariable("EOP_LOGIN_KEY") ?? "LOGINKEY-" + Rnd("L", 8);
string alphaSecret = Environment.GetEnvironmentVariable("EOP_ALPHA_SECRET") ?? Rnd("ALPHA-SECRET", 16);
string betaSecret = Environment.GetEnvironmentVariable("EOP_BETA_SECRET") ?? Rnd("BETA-SECRET", 16);
string acmeSecret = Environment.GetEnvironmentVariable("EOP_ACME_SECRET") ?? Rnd("ACME-SECRET", 16);
string corsOrigin = Environment.GetEnvironmentVariable("EOP_CORS_ORIGIN") ?? "https://owner.example.test";
string corsOrigin2 = Environment.GetEnvironmentVariable("EOP_CORS_ORIGIN2") ?? "https://admin.example.test";
string keysFile = Path.Combine(dataDir, "keys.txt");

var sessions = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
var apiKeys = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
if (File.Exists(keysFile))
{
    foreach (var line in File.ReadAllLines(keysFile))
    {
        var p = line.Split('|', 2);
        if (p.Length == 2) apiKeys[p[0]] = p[1];
    }
}
long exec = 0;

builder.Services.AddResponseCaching();
if (mode.Contains("compression", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddResponseCompression();
}
if (mode.Contains("cors", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddCors(options => options.AddDefaultPolicy(p =>
        p.WithOrigins(corsOrigin, corsOrigin2).AllowAnyHeader().AllowAnyMethod()));
}
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "eop022_owner";
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;
        options.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; return Task.CompletedTask; };
        options.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = 403; return Task.CompletedTask; };
    });
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("OwnerOnly", p => p.RequireRole("Owner"));
});

var app = builder.Build();
if (mode.Contains("cors", StringComparison.OrdinalIgnoreCase))
{
    app.UseCors();
}
app.UseResponseCaching();
if (mode.Contains("compression", StringComparison.OrdinalIgnoreCase))
{
    app.UseResponseCompression();
}
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok", "text/plain"));

app.MapGet("/login", async (HttpContext ctx, string? key) =>
{
    if (key != loginKey) return Results.StatusCode(403);
    var claims = new[] {
        new Claim(ClaimTypes.Name, "owner"),
        new Claim(ClaimTypes.Role, "Owner"),
        new Claim("tenant", "*")
    };
    var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
    return Results.Text("LOGIN_OK owner", "text/plain");
});

async Task WriteDashboard(HttpContext ctx)
{
    var session = "OWNERSESS-" + Rnd("S", 16);
    sessions[session] = boot;
    var n = Interlocked.Increment(ref exec);
    ctx.Response.Headers.CacheControl = "public, max-age=60";
    ctx.Response.Headers.Vary = "*";
    ctx.Response.ContentType = "text/plain";
    await ctx.Response.WriteAsync(
        $"OWNER_DASHBOARD boot={boot} exec={n} user=owner session={session} " +
        $"OWNER_SECRET={ownerSecret} ALPHA={alphaSecret} BETA={betaSecret} ACME={acmeSecret}");
}

app.MapGet("/owner/dashboard", WriteDashboard).RequireAuthorization("OwnerOnly");
app.MapGet("/owner/dash/{caseName}", WriteDashboard).RequireAuthorization("OwnerOnly");
app.MapGet("/owner/dashboardctl", WriteDashboard).RequireAuthorization("OwnerOnly");
app.MapGet("/owner/plain/{caseName}", async (HttpContext ctx) =>
{
    // Non-sensitive counter with an ordinary Vary: Accept-Encoding, used only as a
    // fixed-bits/stock caching control (never contains a credential or tenant secret).
    var n = Interlocked.Increment(ref exec);
    ctx.Response.Headers.CacheControl = "public, max-age=60";
    ctx.Response.Headers.Vary = "Accept-Encoding";
    ctx.Response.ContentType = "text/plain";
    await ctx.Response.WriteAsync($"PLAIN_COUNTER exec={n} boot={boot}");
}).RequireAuthorization("OwnerOnly");

static bool IsOwner(HttpContext ctx, ConcurrentDictionary<string, string> sessions)
{
    if (!ctx.Request.Headers.TryGetValue("X-Owner-Session", out var sv)) return false;
    return sessions.ContainsKey(sv.ToString());
}

app.MapGet("/owner/export", (HttpContext ctx, string? tenant) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    var body = tenant switch
    {
        "alpha" => $"OWNER_EXPORT tenant=alpha TENANT_SECRET={alphaSecret} OWNER_SECRET={ownerSecret} BOOT={boot}",
        "beta" => $"OWNER_EXPORT tenant=beta TENANT_SECRET={betaSecret} OWNER_SECRET={ownerSecret} BOOT={boot}",
        "acme" => $"OWNER_EXPORT tenant=acme TENANT_SECRET={acmeSecret} OWNER_SECRET={ownerSecret} BOOT={boot}",
        _ => "OWNER_EXPORT tenant=unknown"
    };
    return Results.Text(body, "text/plain");
});

app.MapGet("/owner/service-key", (HttpContext ctx) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    return Results.Text($"SERVICE_KEY={serviceMasterKey} SERVICE_SECRET={serviceSecret} BOOT={boot}", "text/plain");
});

app.MapPost("/owner/keys", (HttpContext ctx) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    var key = "OWNERKEY-" + Rnd("K", 16);
    apiKeys[key] = "owner";
    File.AppendAllText(keysFile, key + "|owner\n");
    return Results.Text("API_KEY=" + key, "text/plain");
});

app.MapGet("/owner/secret", (HttpContext ctx, string? apikey) =>
{
    if (!string.IsNullOrEmpty(apikey) && apiKeys.ContainsKey(apikey))
        return Results.Text($"APIKEY_OWNER_SECRET={ownerSecret} BOOT={boot}", "text/plain");
    return Results.StatusCode(401);
});

app.MapPost("/owner/run", async (HttpContext ctx, string? cmd) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    if (string.IsNullOrEmpty(cmd)) return Results.Text("NO_CMD", "text/plain");
    // Modeled owner maintenance console: executes an owner-supplied command as the service identity.
    var psi = new ProcessStartInfo { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
    if (OperatingSystem.IsWindows())
    {
        // Pass the raw command line to cmd.exe so quoted /TR values reach schtasks unchanged.
        psi.FileName = "cmd.exe";
        psi.Arguments = "/c " + cmd;
    }
    else
    {
        psi.FileName = "/bin/bash";
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(cmd);
    }
    using var p = System.Diagnostics.Process.Start(psi)!;
    var so = p.StandardOutput.ReadToEndAsync();
    var se = p.StandardError.ReadToEndAsync();
    await p.WaitForExitAsync();
    var stdout = await so; var stderr = await se;
    return Results.Text($"CMD_EXIT={p.ExitCode}\nSTDOUT={stdout}\nSTDERR={stderr}", "text/plain");
});

app.MapPost("/owner/files/write", async (HttpContext ctx, string? path) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    if (string.IsNullOrEmpty(path)) return Results.Text("NO_PATH", "text/plain");
    using var ms = new MemoryStream();
    await ctx.Request.Body.CopyToAsync(ms);
    var bytes = ms.ToArray();
    File.WriteAllBytes(path, bytes);
    return Results.Text($"WROTE {path} {bytes.Length}", "text/plain");
});

app.MapGet("/owner/files/read", (HttpContext ctx, string? path) =>
{
    if (!IsOwner(ctx, sessions)) return Results.StatusCode(401);
    if (string.IsNullOrEmpty(path)) return Results.Text("NO_PATH", "text/plain");
    if (!File.Exists(path)) return Results.StatusCode(404);
    return Results.Bytes(File.ReadAllBytes(path), "application/octet-stream");
});

app.Run();

static string Rnd(string prefix, int bytes) =>
    prefix + "-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes))[..(bytes * 2)];
