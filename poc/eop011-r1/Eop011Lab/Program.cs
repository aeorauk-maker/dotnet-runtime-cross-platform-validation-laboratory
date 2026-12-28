using System.ComponentModel.DataAnnotations;
using System.Diagnostics;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.AspNetCore.HttpOverrides;
using SysIPNetwork = System.Net.IPNetwork;
using Microsoft.EntityFrameworkCore;

var dataDir = Environment.GetEnvironmentVariable("EOP011_DATA")
              ?? Path.Combine(Path.GetTempPath(), "eop011-lab-data");
Directory.CreateDirectory(dataDir);
var dbPath = Path.Combine(dataDir, "app.db");

const string ServiceSecret = "SYNTHETIC-SVC-CRED-eop011-3f3838c4";

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);

builder.Services.AddDbContext<AppDb>(o => o.UseSqlite($"Data Source={dbPath}"));
builder.Services.AddIdentity<AppUser, IdentityRole>(o =>
    {
        o.Password.RequireDigit = false;
        o.Password.RequireLowercase = false;
        o.Password.RequireUppercase = false;
        o.Password.RequireNonAlphanumeric = false;
        o.Password.RequiredLength = 6;
    })
    .AddEntityFrameworkStores<AppDb>();
builder.Services.AddAuthorization();

builder.Services.ConfigureApplicationCookie(o =>
{
    o.LoginPath = "/";
    o.Events.OnRedirectToLogin = ctx =>
    {
        ctx.Response.StatusCode = 401;
        return Task.CompletedTask;
    };
    o.Events.OnRedirectToAccessDenied = ctx =>
    {
        ctx.Response.StatusCode = 403;
        return Task.CompletedTask;
    };
});

// Stock first-party consumer of IPNetwork.Contains: ForwardedHeadersOptions.KnownIPNetworks.
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownIPNetworks.Add(SysIPNetwork.Parse("fc00::/7"));
});

var port = int.Parse(Environment.GetEnvironmentVariable("EOP011_PORT") ?? "5088");
builder.WebHost.ConfigureKestrel(o =>
{
    if (Environment.GetEnvironmentVariable("EOP011_LISTEN_ANY") == "1")
    {
        o.ListenAnyIP(port); // dual-stack: an IPv4 client is observed as ::ffff:a.b.c.d
    }
    else
    {
        o.ListenLocalhost(port);
    }
});

var app = builder.Build();

var adminNetworks = builder.Configuration.GetSection("Eop011:AdminNetworks").Get<string[]>()
                    ?? ["10.0.0.0/8", "172.16.0.0/12", "fc00::/7", "::1/128"];
var adminIpNetworks = adminNetworks.Select(SysIPNetwork.Parse).ToArray();

// ---- seed synthetic data -------------------------------------------------
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDb>();
    await db.Database.EnsureCreatedAsync();

    var roleMgr = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
    foreach (var role in new[] { "Owner", "Member" })
    {
        if (!await roleMgr.RoleExistsAsync(role))
        {
            await roleMgr.CreateAsync(new IdentityRole(role));
        }
    }

    var userMgr = scope.ServiceProvider.GetRequiredService<UserManager<AppUser>>();
    async Task EnsureUser(string email, string tenant, string role, string password)
    {
        var existing = await userMgr.FindByEmailAsync(email);
        if (existing is null)
        {
            var u = new AppUser { UserName = email, Email = email, EmailConfirmed = true, TenantId = tenant };
            var r = await userMgr.CreateAsync(u, password);
            if (!r.Succeeded)
            {
                throw new InvalidOperationException("seed user failed: " + string.Join(";", r.Errors.Select(e => e.Description)));
            }
            await userMgr.AddToRoleAsync(u, role);
        }
    }

    await EnsureUser("owner@contoso.test", "global", "Owner", "Synthetic-Owner-Pass-011!");
    await EnsureUser("member-a@contoso.test", "alpha", "Member", "Synthetic-Member-Pass-011!");
    await EnsureUser("member-b@contoso.test", "beta", "Member", "Synthetic-Member-Pass-011!");

    if (!await db.Records.AnyAsync())
    {
        db.Records.AddRange(
            new TenantRecord { TenantId = "alpha", Name = "customer-ref", Payload = "SYNTHETIC-ALPHA-CUSTOMER-REF-0001" },
            new TenantRecord { TenantId = "alpha", Name = "revenue", Payload = "SYNTHETIC-ALPHA-REVENUE-7741" },
            new TenantRecord { TenantId = "beta", Name = "customer-ref", Payload = "SYNTHETIC-BETA-CUSTOMER-REF-0002" },
            new TenantRecord { TenantId = "beta", Name = "revenue", Payload = "SYNTHETIC-BETA-REVENUE-9920" },
            new TenantRecord { TenantId = "gamma", Name = "customer-ref", Payload = "SYNTHETIC-GAMMA-CUSTOMER-REF-0003" },
            new TenantRecord { TenantId = "gamma", Name = "revenue", Payload = "SYNTHETIC-GAMMA-REVENUE-4417" });
        await db.SaveChangesAsync();
    }

    if (!await db.ServiceCreds.AnyAsync())
    {
        db.ServiceCreds.Add(new ServiceCred
        {
            Name = "tenant-export", ClientId = "svc-export@contoso.test", Secret = ServiceSecret
        });
        await db.SaveChangesAsync();
    }

    if (!await db.ApiKeys.AnyAsync())
    {
        db.ApiKeys.AddRange(
            new ApiKey
            {
                Key = "SYNTHETIC-MEMBER-ALPHA-KEY-eop011-3f3838c4", Role = "Member", TenantId = "alpha",
                Label = "seed-member-alpha", CreatedUtc = "2026-12-28T00:00:00Z"
            },
            new ApiKey
            {
                Key = "SYNTHETIC-OWNER-SEED-KEY-eop011-3f3838c4", Role = "Owner", TenantId = "*",
                Label = "seed-owner", CreatedUtc = "2026-12-28T00:00:00Z"
            });
        await db.SaveChangesAsync();
    }
}

// ---- helpers -------------------------------------------------------------
bool IsInternal(HttpContext ctx)
{
    var ip = ctx.Connection.RemoteIpAddress;
    if (ip is null)
    {
        return false;
    }
    foreach (var n in adminIpNetworks)
    {
        if (n.Contains(ip))
        {
            return true;
        }
    }
    return false;
}

IResult NetworkDenied(HttpContext ctx) =>
    Results.Json(new
    {
        error = "network_not_allowed",
        peer = ctx.Connection.RemoteIpAddress?.ToString()
    }, statusCode: 403);

async Task<T?> ReadJson<T>(HttpContext ctx)
{
    try
    {
        return await JsonSerializer.DeserializeAsync<T>(ctx.Request.Body,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
    }
    catch
    {
        return default;
    }
}

object BuildExport(AppDb db)
{
    var records = db.Records.OrderBy(r => r.Id)
        .Select(r => new { r.TenantId, r.Name, r.Payload }).ToList();
    var creds = db.ServiceCreds.OrderBy(c => c.Name)
        .Select(c => new { c.Name, c.ClientId, c.Secret }).ToList();
    var users = db.Users.OrderBy(u => u.Email)
        .Select(u => new { u.Email, u.TenantId }).ToList();
    var keys = db.ApiKeys.OrderBy(k => k.Label)
        .Select(k => new { k.Label, k.Role, k.TenantId, k.CreatedUtc }).ToList();
    return new { tenants = new[] { "alpha", "beta", "gamma" }, records, serviceCredentials = creds, users, apiKeys = keys };
}

string? KeyRole(AppDb db, string key)
{
    var k = db.ApiKeys.FirstOrDefault(x => x.Key == key);
    return k?.Role;
}

// ---- pipeline ------------------------------------------------------------
// Lab-only transport simulator. In a real deployment the dual-stack socket
// supplies RemoteIpAddress. This maps a synthetic peer address onto the
// connection before stock ForwardedHeadersMiddleware runs; it is not an app
// feature and is disabled by Eop011:TransportSimulation=false.
if (builder.Configuration.GetValue("Eop011:TransportSimulation", true))
{
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Headers.TryGetValue("X-EOP011-Lab-Peer", out var peerHeader)
            && IPAddress.TryParse(peerHeader.ToString(), out var simulatedPeer))
        {
            ctx.Connection.RemoteIpAddress = simulatedPeer;
        }
        await next();
    });
}

app.UseForwardedHeaders();
app.UseAuthentication();
app.UseAuthorization();

// ---- public --------------------------------------------------------------
app.MapGet("/", () => Results.Text("Contoso Portal (synthetic EOP-011 lab)\n"));
app.MapGet("/health", () => Results.Json(new { ok = true, pid = Environment.ProcessId, runtime = Environment.Version.ToString() }));

app.MapPost("/account/login", async (HttpContext ctx, SignInManager<AppUser> sm, UserManager<AppUser> um) =>
{
    var req = await ReadJson<LoginRequest>(ctx);
    if (req is null || string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
    {
        return Results.BadRequest(new { error = "invalid_request" });
    }
    var user = await um.FindByEmailAsync(req.Email);
    if (user is null)
    {
        return Results.Json(new { error = "invalid_credentials" }, statusCode: 401);
    }
    var res = await sm.PasswordSignInAsync(user, req.Password, isPersistent: true, lockoutOnFailure: false);
    if (!res.Succeeded)
    {
        return Results.Json(new { error = "invalid_credentials" }, statusCode: 401);
    }
    var roles = await um.GetRolesAsync(user);
    return Results.Json(new { signedIn = true, email = user.Email, tenantId = user.TenantId, roles });
});

app.MapGet("/account/me", async (ClaimsPrincipal user, UserManager<AppUser> um) =>
{
    if (user.Identity?.IsAuthenticated != true)
    {
        return Results.Unauthorized();
    }
    var u = await um.GetUserAsync(user);
    if (u is null)
    {
        return Results.Unauthorized();
    }
    var roles = await um.GetRolesAsync(u);
    return Results.Json(new
    {
        email = u.Email,
        tenantId = u.TenantId,
        roles,
        isOwner = roles.Contains("Owner"),
        peer = (string?)null
    });
}).RequireAuthorization();

// ---- internal control plane: network allowlist is the only gate ----------
app.MapGet("/ops/status", (HttpContext ctx) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    return Results.Json(new
    {
        ok = true,
        peer = ctx.Connection.RemoteIpAddress?.ToString(),
        runtime = Environment.Version.ToString(),
        framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
        os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
        adminNetworks,
        pid = Environment.ProcessId
    });
});

app.MapGet("/ops/vault", (HttpContext ctx, AppDb db) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    return Results.Json(BuildExport(db));
});

app.MapPost("/ops/users/create-owner", async (HttpContext ctx, UserManager<AppUser> um) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    var req = await ReadJson<CreateOwnerRequest>(ctx);
    if (req is null || string.IsNullOrWhiteSpace(req.Email) || string.IsNullOrWhiteSpace(req.Password))
    {
        return Results.BadRequest(new { error = "invalid_request" });
    }
    if (await um.FindByEmailAsync(req.Email) is not null)
    {
        return Results.Json(new { error = "exists" }, statusCode: 409);
    }
    var u = new AppUser
    {
        UserName = req.Email, Email = req.Email, EmailConfirmed = true,
        TenantId = string.IsNullOrWhiteSpace(req.TenantId) ? "global" : req.TenantId
    };
    var res = await um.CreateAsync(u, req.Password);
    if (!res.Succeeded)
    {
        return Results.Json(new { error = "create_failed", details = res.Errors.Select(e => e.Description) }, statusCode: 400);
    }
    await um.AddToRoleAsync(u, "Owner");
    var final = await um.GetRolesAsync(u);
    return Results.Json(new { created = true, email = u.Email, roles = final, tenantId = u.TenantId });
});

app.MapPost("/ops/apikeys/mint", async (HttpContext ctx, AppDb db) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    var req = await ReadJson<MintKeyRequest>(ctx);
    if (req is null)
    {
        return Results.BadRequest(new { error = "invalid_request" });
    }
    var label = string.IsNullOrWhiteSpace(req.Label) ? "minted" : req.Label!;
    var role = string.IsNullOrWhiteSpace(req.Role) ? "Owner" : req.Role!;
    var tenant = string.IsNullOrWhiteSpace(req.TenantId) ? "*" : req.TenantId!;
    var clean = new string(label.Where(char.IsLetterOrDigit).ToArray());
    var key = "EOP011-OWNERKEY-" + clean + "-" + Guid.NewGuid().ToString("N");
    db.ApiKeys.Add(new ApiKey
    {
        Key = key, Role = role, TenantId = tenant, Label = label, CreatedUtc = DateTime.UtcNow.ToString("O")
    });
    await db.SaveChangesAsync();
    return Results.Json(new { key, role, tenantId = tenant, label });
});

app.MapPost("/ops/records", async (HttpContext ctx, AppDb db) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    var req = await ReadJson<AddRecordRequest>(ctx);
    if (req is null || string.IsNullOrWhiteSpace(req.TenantId))
    {
        return Results.BadRequest(new { error = "invalid_request" });
    }
    db.Records.Add(new TenantRecord
    {
        TenantId = req.TenantId, Name = string.IsNullOrWhiteSpace(req.Name) ? "injected" : req.Name!,
        Payload = req.Payload ?? ""
    });
    await db.SaveChangesAsync();
    return Results.Json(new { added = true, tenantId = req.TenantId });
});

// Modeled owner-only ops diagnostics: the only gate is the network allowlist.
app.MapPost("/ops/diagnostics/run", async (HttpContext ctx) =>
{
    if (!IsInternal(ctx))
    {
        return NetworkDenied(ctx);
    }
    var req = await ReadJson<RunCommandRequest>(ctx);
    if (req is null || string.IsNullOrWhiteSpace(req.Command))
    {
        return Results.BadRequest(new { error = "command_required" });
    }
    var psi = new ProcessStartInfo("/bin/sh")
    {
        RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
    };
    psi.ArgumentList.Add("-c");
    psi.ArgumentList.Add(req.Command);
    using var p = Process.Start(psi);
    if (p is null)
    {
        return Results.Json(new { error = "start_failed" }, statusCode: 500);
    }
    var stdoutTask = p.StandardOutput.ReadToEndAsync();
    var stderrTask = p.StandardError.ReadToEndAsync();
    if (!p.WaitForExit(10000))
    {
        try { p.Kill(true); } catch { }
    }
    var stdout = await stdoutTask;
    var stderr = await stderrTask;
    return Results.Json(new
    {
        exitCode = p.HasExited ? p.ExitCode : -999,
        stdout,
        stderr,
        osUser = Environment.UserName,
        uid = Environment.UserName
    });
});

// ---- automation API: Owner API key is the only gate, no network gate -----
app.MapGet("/api/automation/export", async (HttpContext ctx, AppDb db) =>
{
    var key = ctx.Request.Headers["X-Api-Key"].ToString();
    if (string.IsNullOrWhiteSpace(key))
    {
        return Results.Unauthorized();
    }
    var role = KeyRole(db, key);
    if (role is null)
    {
        return Results.Unauthorized();
    }
    if (role != "Owner")
    {
        return Results.Json(new { error = "owner_key_required", role }, statusCode: 403);
    }
    await Task.CompletedTask;
    return Results.Json(BuildExport(db));
});

app.MapGet("/api/tenant/records", async (HttpContext ctx, AppDb db, UserManager<AppUser> um) =>
{
    string? role;
    string? principalTenant;
    var key = ctx.Request.Headers["X-Api-Key"].ToString();
    if (!string.IsNullOrWhiteSpace(key))
    {
        var k = await db.ApiKeys.FirstOrDefaultAsync(x => x.Key == key);
        if (k is null)
        {
            return Results.Unauthorized();
        }
        role = k.Role;
        principalTenant = k.TenantId;
    }
    else
    {
        if (ctx.User.Identity?.IsAuthenticated != true)
        {
            return Results.Unauthorized();
        }
        role = ctx.User.IsInRole("Owner") ? "Owner" : "Member";
        var u = await um.GetUserAsync(ctx.User);
        principalTenant = u?.TenantId;
    }
    var tenant = ctx.Request.Query["tenant"].ToString();
    if (string.IsNullOrWhiteSpace(tenant))
    {
        tenant = principalTenant ?? "";
    }
    if (role != "Owner" && tenant != principalTenant)
    {
        return Results.Json(new { error = "tenant_forbidden", principalTenant, requestedTenant = tenant }, statusCode: 403);
    }
    var recs = await db.Records.Where(r => r.TenantId == tenant).OrderBy(r => r.Id).ToListAsync();
    return Results.Json(new
    {
        tenant,
        records = recs.Select(r => new { r.Name, r.Payload }),
        principalTenant,
        role
    });
});

app.Run();

public sealed class AppUser : IdentityUser
{
    public string TenantId { get; set; } = "alpha";
}

public class AppDb : IdentityDbContext<AppUser>
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<TenantRecord> Records => Set<TenantRecord>();
    public DbSet<ApiKey> ApiKeys => Set<ApiKey>();
    public DbSet<ServiceCred> ServiceCreds => Set<ServiceCred>();
}

public class TenantRecord
{
    public int Id { get; set; }
    public string TenantId { get; set; } = "";
    public string Name { get; set; } = "";
    public string Payload { get; set; } = "";
}

public class ApiKey
{
    [Key]
    public string Key { get; set; } = "";
    public string Role { get; set; } = "Member";
    public string TenantId { get; set; } = "alpha";
    public string Label { get; set; } = "";
    public string CreatedUtc { get; set; } = "";
}

public class ServiceCred
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string Secret { get; set; } = "";
}

public sealed class LoginRequest
{
    public string? Email { get; set; }
    public string? Password { get; set; }
}

public sealed class CreateOwnerRequest
{
    public string? Email { get; set; }
    public string? Password { get; set; }
    public string? TenantId { get; set; }
}

public sealed class MintKeyRequest
{
    public string? Label { get; set; }
    public string? Role { get; set; }
    public string? TenantId { get; set; }
}

public sealed class AddRecordRequest
{
    public string? TenantId { get; set; }
    public string? Name { get; set; }
    public string? Payload { get; set; }
}

public sealed class RunCommandRequest
{
    public string? Command { get; set; }
}
