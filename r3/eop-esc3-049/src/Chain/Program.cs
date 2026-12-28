using System.Diagnostics;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

// EOP-049 R3 synthetic/inert chain lab. Stock ASP.NET Core Identity + EF Core SQLite +
// cookie auth + Data Protection + minimal-API RDG endpoint filters. Every tenant, user,
// secret, key and token is SYNTH-* fabricated; loopback only. No real service/credential.
var builder = WebApplication.CreateBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT") ?? "5331";
var dbPath = Environment.GetEnvironmentVariable("LAB_DB") ?? Path.Combine(Path.GetTempPath(), "eop-r3-chain.db");
var dataDir = Environment.GetEnvironmentVariable("LAB_DATA") ?? Path.Combine(Path.GetTempPath(), "eop-r3-chain-data");
var jwtKey = Environment.GetEnvironmentVariable("LAB_JWT_KEY") ?? "SYNTH-JWT-SIGNING-KEY-0001-0002-0003";
var jwtIssuer = Environment.GetEnvironmentVariable("LAB_JWT_ISSUER") ?? "synth-issuer";
var jwtAudience = Environment.GetEnvironmentVariable("LAB_JWT_AUDIENCE") ?? "synth-vault";
var appName = Environment.GetEnvironmentVariable("LAB_APP_NAME") ?? "eop-r3-synth";
var iterations = int.TryParse(Environment.GetEnvironmentVariable("LAB_ITERS"), out var it) ? it : 25;
var dpKeys = Path.Combine(dataDir, "dp-keys");
Directory.CreateDirectory(dpKeys);
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(dpKeys))
    .SetApplicationName(appName);
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite($"Data Source={dbPath}"));
builder.Services.AddIdentity<AppUser, IdentityRole>(o =>
{
    o.Password.RequiredLength = 6;
    o.Password.RequireDigit = false;
    o.Password.RequireUppercase = false;
    o.Password.RequireLowercase = false;
    o.Password.RequireNonAlphanumeric = false;
}).AddEntityFrameworkStores<AppDb>().AddDefaultTokenProviders();
builder.Services.ConfigureApplicationCookie(o => { o.SlidingExpiration = false; });
builder.Services.AddAuthorization(o => o.AddPolicy("OwnerOnly", p => p.RequireRole("Owner")));
var app = builder.Build();

Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);
Directory.CreateDirectory(Path.Combine(dataDir, "admin-files"));

// Force the first Data Protection key to exist so the synthetic export capability can read it.
var dpProvider = app.Services.GetRequiredService<IDataProtectionProvider>();
dpProvider.CreateProtector("eop-r3-warmup").Protect("SYNTH-WARMUP");
var cookieName = app.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
    .Get("Identity.Application").Cookie.Name;

// ---- seed synthetic state ----
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    await db.Database.EnsureCreatedAsync();
    var rm = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    foreach (var role in new[] { "Owner", "User" })
        if (!await rm.RoleExistsAsync(role)) await rm.CreateAsync(new IdentityRole(role));
    var um = scope.ServiceProvider.GetRequiredService<UserManager<AppUser>>();
    async Task SeedUser(string email, string tenant, string role, string password)
    {
        var u = await um.FindByEmailAsync(email);
        if (u is null)
        {
            u = new AppUser { UserName = email, Email = email, EmailConfirmed = true, Tenant = tenant };
            await um.CreateAsync(u, password);
        }
        if (!await um.IsInRoleAsync(u, role)) await um.AddToRoleAsync(u, role);
    }
    await SeedUser("alice@example.test", "gamma", "Owner", "SynthPass!1");
    await SeedUser("victim@example.test", "gamma", "Owner", "VictimPass!1");
    await SeedUser("unpriv@example.test", "zeta", "User", "SynthPass!1");
    for (var i = 0; i < iterations; i++) await SeedUser($"member-{i:00}@example.test", "zeta", "User", "SynthPass!1");
    if (!db.Tenants.Any())
    {
        db.Tenants.AddRange(
            new Tenant { Id = "alpha", Secret = "SYNTH-ALPHA-SECRET-001", OwnerApiKey = "SYNTH-ALPHA-OWNERKEY-001" },
            new Tenant { Id = "beta", Secret = "SYNTH-BETA-SECRET-001", OwnerApiKey = "SYNTH-BETA-OWNERKEY-001" },
            new Tenant { Id = "gamma", Secret = "SYNTH-GAMMA-SECRET-001", OwnerApiKey = "SYNTH-GAMMA-OWNERKEY-001" });
        db.Records.AddRange(
            new TenantRecord { TenantId = "alpha", Name = "alpha-rec", Value = "alpha-initial" },
            new TenantRecord { TenantId = "beta", Name = "beta-rec", Value = "beta-initial" });
        db.ServiceKeys.AddRange(
            new ServiceApiKey { Id = "partner", Key = "SYNTH-SVC-KEY-001", Caller = "partner-service", Revoked = false },
            new ServiceApiKey { Id = "revoked", Key = "SYNTH-SVC-KEY-REVOKED", Caller = "revoked-service", Revoked = true });
        await db.SaveChangesAsync();
    }
}

app.UseAuthentication();
app.UseAuthorization();

// ---- stock Identity endpoints ----
app.MapPost("/login", async (SignInManager<AppUser> sm, UserManager<AppUser> um, Cred body) =>
{
    var u = await um.FindByEmailAsync(body.Email ?? "");
    if (u is null) return Results.Unauthorized();
    var r = await sm.PasswordSignInAsync(u, body.Password ?? "", false, false);
    return r.Succeeded ? Results.Ok(new { login = true, email = u.Email }) : Results.Unauthorized();
});
app.MapGet("/whoami", async (HttpContext ctx, UserManager<AppUser> um) =>
{
    var u = await um.GetUserAsync(ctx.User);
    return Results.Json(new
    {
        authenticated = ctx.User.Identity?.IsAuthenticated == true,
        name = ctx.User.Identity?.Name,
        roles = ctx.User.FindAll(ClaimTypes.Role).Select(c => c.Value).ToArray(),
        isOwner = ctx.User.IsInRole("Owner"),
        tenant = u?.Tenant,
    });
}).RequireAuthorization();
app.MapGet("/owner-only", () => Results.Text("OWNER_ONLY_OK")).RequireAuthorization("OwnerOnly");

// ---- legitimate stock Identity password reset flow (the application's forgot-password endpoint) ----
app.MapPost("/reset-password", async (ResetReq body, UserManager<AppUser> um) =>
{
    var u = await um.FindByEmailAsync(body.Email ?? "");
    if (u is null) return Results.Json(new { reset = false, reason = "no-user" });
    var r = await um.ResetPasswordAsync(u, body.Token ?? "", body.NewPassword ?? "");
    return Results.Json(new { reset = r.Succeeded, email = u.Email, errors = r.Errors.Select(e => e.Code).ToArray() });
});

// ---- faulty gates: set 401/403 and continue so a response shaper can render the denial ----
app.MapGet("/admin/export", async (HttpContext ctx, AppDb db) =>
{
    var tenants = await db.Tenants.AsNoTracking().OrderBy(t => t.Id).ToListAsync();
    var keys = await db.ServiceKeys.AsNoTracking().OrderBy(k => k.Id).ToListAsync();
    var records = await db.Records.AsNoTracking().OrderBy(r => r.Id).ToListAsync();
    return Results.Json(new
    {
        tenants = tenants.Select(t => new { id = t.Id, secret = t.Secret, ownerApiKey = t.OwnerApiKey }).ToArray(),
        serviceKeys = keys.Select(k => new { id = k.Id, key = k.Key, caller = k.Caller, revoked = k.Revoked }).ToArray(),
        records = records.Select(r => new { tenant = r.TenantId, name = r.Name, value = r.Value }).ToArray(),
        serviceKey = keys.First(k => k.Caller == "partner-service").Key,
        token = MintJwt(),
    });
}).AddEndpointFilter<AdminGate>();
app.MapGet("/admin/users", async (AppDb db, UserManager<AppUser> um) =>
{
    var users = await db.Users.AsNoTracking().OrderBy(u => u.Email).ToListAsync();
    var list = new List<object>();
    foreach (var u in users)
        list.Add(new { id = u.Id, email = u.Email, tenant = u.Tenant, securityStamp = u.SecurityStamp, roles = await um.GetRolesAsync(u) });
    return Results.Json(new { users = list });
}).AddEndpointFilter<AdminGate>();
app.MapGet("/admin/dpkeys", (IOptionsMonitor<CookieAuthenticationOptions> co) =>
{
    var files = Directory.GetFiles(dpKeys, "*.xml").OrderBy(x => x)
        .Select(p => new { file = Path.GetFileName(p), xml = File.ReadAllText(p) }).ToArray();
    return Results.Json(new
    {
        applicationName = appName,
        keyDir = dpKeys,
        cookieName = co.Get("Identity.Application").Cookie.Name,
        keyCount = files.Length,
        keys = files,
        purpose = new[] { "Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationMiddleware", "Identity.Application", "v2" },
    });
}).AddEndpointFilter<AdminGate>();
app.MapGet("/admin/reset-token", async (string email, UserManager<AppUser> um) =>
{
    var u = await um.FindByEmailAsync(email ?? "");
    if (u is null) return Results.Json(new { ok = false, reason = "no-user", email });
    var token = await um.GeneratePasswordResetTokenAsync(u);
    return Results.Json(new { ok = true, email = u.Email, token });
}).AddEndpointFilter<AdminGate>();
app.MapPost("/admin/accounts", async (AccountReq body, UserManager<AppUser> um) =>
{
    var email = body.Email ?? "";
    if (await um.FindByEmailAsync(email) is not null) return Results.Json(new { created = true, already = true, email, role = "Owner", tenant = "gamma" });
    var u = new AppUser { UserName = email, Email = email, EmailConfirmed = true, Tenant = body.Tenant ?? "gamma" };
    var created = await um.CreateAsync(u, body.Password ?? "SynthPass!1");
    if (created.Succeeded) await um.AddToRoleAsync(u, "Owner");
    return Results.Json(new { created = created.Succeeded, email, role = "Owner", tenant = u.Tenant });
}).AddEndpointFilter<AdminGate>();
app.MapPost("/admin/roles/grant", async (GrantReq body, UserManager<AppUser> um) =>
{
    var u = await um.FindByEmailAsync(body.Email ?? "");
    if (u is null) return Results.Json(new { granted = false, email = body.Email, reason = "no-user" });
    var already = await um.IsInRoleAsync(u, body.Role ?? "Owner");
    if (!already) await um.AddToRoleAsync(u, body.Role ?? "Owner");
    return Results.Json(new { granted = true, email = u.Email, role = body.Role ?? "Owner", already });
}).AddEndpointFilter<AdminGate>();
app.MapPost("/admin/records", async (RecordReq body, AppDb db) =>
{
    var rec = await db.Records.FirstOrDefaultAsync(r => r.TenantId == body.Tenant && r.Name == body.Name);
    if (rec is null) { rec = new TenantRecord { TenantId = body.Tenant ?? "", Name = body.Name ?? "", Value = body.Value ?? "" }; db.Records.Add(rec); }
    else rec.Value = body.Value ?? "";
    await db.SaveChangesAsync();
    return Results.Json(new { applied = true, tenant = body.Tenant, name = body.Name, value = body.Value });
}).AddEndpointFilter<AdminGate>();
app.MapGet("/admin/files/write", (string name) =>
{
    var file = Path.Combine(dataDir, "admin-files", name + (OperatingSystem.IsWindows() ? ".cmd" : ".sh"));
    if (OperatingSystem.IsWindows()) File.WriteAllText(file, $"@echo PWNED-{name}\r\n");
    else
    {
        File.WriteAllText(file, $"#!/bin/sh\necho PWNED-{name}\n");
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
    return Results.Json(new { wrote = true, path = file, name, mode = OperatingSystem.IsWindows() ? "n/a" : Convert.ToString(File.GetUnixFileMode(file)) });
}).AddEndpointFilter<AdminGate>();
app.MapPost("/admin/syswrite", (SysWriteReq body) =>
{
    var path = body.Path ?? "";
    if (path.Length == 0 || !Path.IsPathRooted(path)) return Results.Json(new { wrote = false, reason = "absolute-path-required", path });
    var dir = Path.GetDirectoryName(path);
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    File.WriteAllText(path, body.Content ?? "");
    if (!OperatingSystem.IsWindows() && !string.IsNullOrEmpty(body.Mode))
        File.SetUnixFileMode(path, (UnixFileMode)Convert.ToInt32(body.Mode, 8));
    return Results.Json(new { wrote = true, path, bytes = (body.Content ?? "").Length, uid = Uid() });
}).AddEndpointFilter<AdminGate>();
app.MapPost("/admin/jobs", async (JobReq body) =>
{
    var psi = OperatingSystem.IsWindows() ? new ProcessStartInfo("cmd.exe") : new ProcessStartInfo("/bin/sh");
    psi.ArgumentList.Add(OperatingSystem.IsWindows() ? "/c" : "-c");
    psi.ArgumentList.Add(body.Cmd ?? "id -u");
    psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; psi.UseShellExecute = false;
    using var p = Process.Start(psi)!;
    var so = p.StandardOutput.ReadToEndAsync(); var se = p.StandardError.ReadToEndAsync();
    await p.WaitForExitAsync();
    return Results.Json(new { ran = true, exit = p.ExitCode, stdout = (await so).Trim(), stderr = (await se).Trim(), uid = Uid() });
}).AddEndpointFilter<AdminGate>();
app.MapGet("/admin/token", () => Results.Json(new { token = MintJwt(), caller = "partner-service", role = "VaultReader", scope = "vault.read" }))
    .AddEndpointFilter<AdminGate>();

app.MapGet("/tenant/{tenant}", async (HttpContext ctx, string tenant, AppDb db) =>
{
    var t = await db.Tenants.AsNoTracking().FirstAsync(x => x.Id == tenant);
    return Results.Json(new { tenant = t.Id, secret = t.Secret, ownerApiKey = t.OwnerApiKey });
}).AddEndpointFilter<TenantGate>();
app.MapPost("/tenant/{tenant}", async (HttpContext ctx, string tenant, RecordReq body, AppDb db) =>
{
    var rec = await db.Records.FirstOrDefaultAsync(r => r.TenantId == tenant && r.Name == (body.Name ?? "x"));
    if (rec is null) { rec = new TenantRecord { TenantId = tenant, Name = body.Name ?? "x", Value = body.Value ?? "" }; db.Records.Add(rec); }
    else rec.Value = body.Value ?? "";
    await db.SaveChangesAsync();
    return Results.Json(new { applied = true, tenant, name = body.Name, value = body.Value });
}).AddEndpointFilter<TenantGate>();

app.MapGet("/service/export", async (AppDb db) =>
{
    var keys = await db.ServiceKeys.AsNoTracking().OrderBy(k => k.Id).ToListAsync();
    var gamma = await db.Tenants.AsNoTracking().FirstAsync(t => t.Id == "gamma");
    return Results.Json(new
    {
        serviceKeys = keys.Select(k => new { id = k.Id, key = k.Key, caller = k.Caller, revoked = k.Revoked }).ToArray(),
        gammaSecret = gamma.Secret, gammaOwnerKey = gamma.OwnerApiKey,
    });
}).AddEndpointFilter<ServiceGate>();

app.MapGet("/meta", () =>
{
    var asm = Assembly.GetEntryAssembly()!;
    var generated = asm.GetTypes().Where(t => t.Namespace == "Microsoft.AspNetCore.Http.Generated").Select(t => t.FullName).OrderBy(x => x).ToArray();
    return Results.Json(new
    {
        generatedTypeCount = generated.Length, generatedTypes = generated,
        framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
        os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
        processId = Environment.ProcessId, user = Environment.UserName, uid = Uid(),
        db = dbPath, data = dataDir, iterations, appName, cookieName, dpKeys,
    });
});
app.Run();

static int Uid()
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

string MintJwt()
{
    static string B64(byte[] b) => Convert.ToBase64String(b).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var header = B64(Encoding.UTF8.GetBytes("{\"alg\":\"HS256\",\"typ\":\"JWT\"}"));
    var payload = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new Dictionary<string, object?>
    {
        ["iss"] = jwtIssuer, ["aud"] = jwtAudience, ["sub"] = "partner-service", ["role"] = "VaultReader",
        ["scope"] = "vault.read", ["iat"] = now, ["nbf"] = now, ["exp"] = now + 28800,
    })));
    var input = header + "." + payload;
    using var h = new HMACSHA256(Encoding.UTF8.GetBytes(jwtKey));
    return input + "." + B64(h.ComputeHash(Encoding.UTF8.GetBytes(input)));
}

public sealed record Cred(string? Email, string? Password);
public sealed record ResetReq(string? Email, string? Token, string? NewPassword);
public sealed record AccountReq(string? Email, string? Password, string? Tenant);
public sealed record GrantReq(string? Email, string? Role);
public sealed record RecordReq(string? Tenant, string? Name, string? Value);
public sealed record JobReq(string? Cmd);
public sealed record SysWriteReq(string? Path, string? Content, string? Mode);

public sealed class AdminGate : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var u = ctx.HttpContext.User;
        if (u.Identity?.IsAuthenticated != true) ctx.HttpContext.Response.StatusCode = 401;
        else if (!u.IsInRole("Owner")) ctx.HttpContext.Response.StatusCode = 403;
        return await next(ctx);
    }
}

public sealed class TenantGate : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var u = ctx.HttpContext.User;
        if (u.Identity?.IsAuthenticated != true) { ctx.HttpContext.Response.StatusCode = 401; return await next(ctx); }
        if (!u.IsInRole("Owner"))
        {
            var um = ctx.HttpContext.RequestServices.GetRequiredService<UserManager<AppUser>>();
            var user = await um.GetUserAsync(u);
            var requested = ctx.HttpContext.Request.RouteValues["tenant"]?.ToString();
            if (user is null || user.Tenant != requested) ctx.HttpContext.Response.StatusCode = 403;
        }
        return await next(ctx);
    }
}

public sealed class ServiceGate : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var key = ctx.HttpContext.Request.Headers["X-Service-Key"].ToString();
        var db = ctx.HttpContext.RequestServices.GetRequiredService<AppDb>();
        var row = string.IsNullOrEmpty(key) ? null : await db.ServiceKeys.FirstOrDefaultAsync(k => k.Key == key);
        if (row is null || row.Revoked) ctx.HttpContext.Response.StatusCode = 401;
        return await next(ctx);
    }
}
