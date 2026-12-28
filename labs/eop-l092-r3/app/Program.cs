using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.OutputCaching;
using Microsoft.AspNetCore.ResponseCaching;

// Inert synthetic lab application for EOP-029 R3. Stock framework middleware;
// application-side first-occurrence guards and per-round synthetic secrets only.
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("EOP_URLS") ?? "http://127.0.0.1:5281");
builder.Logging.ClearProviders();
string root = Environment.GetEnvironmentVariable("EOP_LAB_ROOT") ?? "/tmp/eop-esc3-029-lab-r3/state";
string benchKey = Environment.GetEnvironmentVariable("EOP_BENCH_KEY") ?? "";
string zetaDir = Path.GetFullPath(Path.Combine(root, "zeta")) + Path.DirectorySeparatorChar;
string keysPath = Path.Combine(root, "service", "keys.txt");
builder.Services.AddOutputCache();
builder.Services.AddResponseCaching();
var app = builder.Build();

var ownerSessions = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
var handlerHits = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);

app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "";
    if (path == "/health" || path.StartsWith("/api/service/") || path.StartsWith("/bench/"))
    {
        await next();
        return;
    }
    string? key = ctx.Request.Headers["X-Api-Key"].FirstOrDefault();
    if (string.IsNullOrEmpty(key)) { ctx.Response.StatusCode = 401; await ctx.Response.WriteAsync("UNAUTHORIZED"); return; }
    var keys = LoadKeys(keysPath);
    if (!keys.TryGetValue(key, out var ident)) { ctx.Response.StatusCode = 401; await ctx.Response.WriteAsync("INVALID_KEY"); return; }
    ctx.Items["caller"] = ident.tenant;
    ctx.Items["role"] = ident.role;
    await next();
});

app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "";
    bool tenantPath = path.StartsWith("/api/tenant/") || path.StartsWith("/api/hdr/tenant/") || path.StartsWith("/api/rc/tenant/");
    bool rolePath = path.StartsWith("/api/assume/") || path.StartsWith("/api/hdr/assume/") || path.StartsWith("/api/rc/assume/") || path.StartsWith("/api/rc/hdr/assume/");
    bool filePath = path.StartsWith("/api/files/");
    bool headerMode = path.StartsWith("/api/hdr/") || path.StartsWith("/api/rc/hdr/");
    if (tenantPath)
    {
        string selector = headerMode ? FirstHeader(ctx, "X-Tenant") : FirstQuery(ctx, "tenant");
        ctx.Items["TENANT_BEFORE"] = selector;
        if (!StringComparer.Ordinal.Equals(selector, (string?)ctx.Items["caller"]))
        {
            ctx.Response.StatusCode = 403; await ctx.Response.WriteAsync("GUARD_TENANT_DENY"); return;
        }
    }
    else if (rolePath)
    {
        string selector = headerMode ? FirstHeader(ctx, "X-Role") : FirstQuery(ctx, "role");
        ctx.Items["ROLE_BEFORE"] = selector;
        if (!StringComparer.Ordinal.Equals(selector, (string?)ctx.Items["role"]))
        {
            ctx.Response.StatusCode = 403; await ctx.Response.WriteAsync("GUARD_ROLE_DENY"); return;
        }
    }
    else if (filePath)
    {
        string selector = FirstQuery(ctx, "path");
        ctx.Items["PATH_BEFORE"] = selector;
        string full;
        try { full = Path.GetFullPath(selector); } catch { full = ""; }
        if (full.Length == 0 || !full.StartsWith(zetaDir, StringComparison.Ordinal))
        {
            ctx.Response.StatusCode = 403; await ctx.Response.WriteAsync("GUARD_PATH_DENY"); return;
        }
    }
    await next();
});

app.UseOutputCache();
app.UseResponseCaching();

app.MapGet("/health", () => Results.Text("OK"));
app.MapGet("/api/whoami", (HttpContext ctx) => Results.Text($"CALLER={ctx.Items["caller"]} ROLE={ctx.Items["role"]}"));

app.MapGet("/api/tenant/secret", TenantHandler).CacheOutput();
app.MapGet("/api/tenant/secret-uncached", TenantHandler);
app.MapGet("/api/assume/role", RoleHandler).CacheOutput();
app.MapGet("/api/assume/role-uncached", RoleHandler);
app.MapGet("/api/files/read", FileReadHandler).CacheOutput();
app.MapGet("/api/files/read-uncached", FileReadHandler);
app.MapGet("/api/files/write", FileWriteHandler).CacheOutput();
app.MapGet("/api/files/write-uncached", FileWriteHandler);

app.MapGet("/api/hdr/tenant/secret", HdrTenantHandler).CacheOutput(p => p.SetVaryByHeader("X-Tenant"));
app.MapGet("/api/hdr/tenant/secret-uncached", HdrTenantHandler);
app.MapGet("/api/hdr/assume/role", HdrRoleHandler).CacheOutput(p => p.SetVaryByHeader("X-Role"));
app.MapGet("/api/hdr/assume/role-uncached", HdrRoleHandler);
app.MapGet("/api/hdr/tenant/secret-default", HdrTenantHandler).CacheOutput();
app.MapGet("/api/hdr/assume/role-default", HdrRoleHandler).CacheOutput();

app.MapGet("/api/rc/tenant/secret/{slot}", RcTenantHandler);
app.MapGet("/api/rc/tenant/secret-uncached/{slot}", RcTenantUncachedHandler);
app.MapGet("/api/rc/assume/role/{slot}", RcRoleHandler);
app.MapGet("/api/rc/assume/role-uncached/{slot}", RcRoleHandler);
app.MapGet("/api/rc/tenant/secret-novary/{slot}", RcTenantNoVaryHandler);
app.MapGet("/api/rc/hdr/assume/role/{slot}", RcHdrRoleHandler);
app.MapGet("/api/rc/hdr/assume/role-uncached/{slot}", RcHdrRoleHandler);

// Bench-only introspection: per-round handler invocation count and the cache-hit
// distinction. Protected by a separate random X-Bench-Key never given to the
// attacker key; it is used only to verify the harness measurement.
app.MapGet("/bench/hits", (HttpContext ctx) =>
{
    if (benchKey.Length == 0 || !StringComparer.Ordinal.Equals(FirstHeader(ctx, "X-Bench-Key"), benchKey))
        return Results.Text("BENCH_DENY", statusCode: 403);
    string key = FirstQuery(ctx, "key");
    return Results.Text($"HITS={(handlerHits.TryGetValue(key, out var n) ? n : 0)}");
});

app.MapGet("/api/owner/export", (HttpContext ctx) =>
{
    if (!IsOwner(ctx, ownerSessions)) return Results.Text("OWNER_DENY", statusCode: 403);
    return Results.Text($"OWNER_SECRET={TryRead(Path.Combine(root, "system", "owner-secret.txt"))}");
});

app.MapGet("/api/owner/run", (HttpContext ctx) =>
{
    if (!IsOwner(ctx, ownerSessions)) return Results.Text("OWNER_DENY", statusCode: 403);
    string cmd = FirstQuery(ctx, "cmd");
    bool allowed = cmd == "id -u" || cmd == "id" || cmd.StartsWith("printf ") || cmd.StartsWith("stat -c %u ");
    if (!allowed) return Results.Text("RUN_DENIED", statusCode: 403);
    try
    {
        var psi = new ProcessStartInfo { FileName = "/bin/sh", RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(cmd);
        using var proc = Process.Start(psi)!;
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(5000)) { try { proc.Kill(true); } catch { } }
        return Results.Text($"RUN_EXIT={proc.ExitCode} STDOUT={stdout.Trim()} STDERR={stderr.Trim()}");
    }
    catch (Exception ex)
    {
        return Results.Text($"RUN_ERROR={ex.GetType().Name}");
    }
});

app.MapGet("/api/service/export", (HttpContext ctx) =>
{
    string token = FirstHeader(ctx, "X-Service-Token");
    string master = TryRead(Path.Combine(root, "service", "master.key"));
    if (token.Length == 0 || !StringComparer.Ordinal.Equals(token, master))
        return Results.Text("SERVICE_DENY", statusCode: 403);
    return Results.Text($"SERVICE_SECRET={TryRead(Path.Combine(root, "service", "export-secret.txt"))}");
});

app.Run();

static string FirstQuery(HttpContext ctx, string name) => ctx.Request.Query[name].FirstOrDefault() ?? "";
static string FirstHeader(HttpContext ctx, string name) => ctx.Request.Headers[name].FirstOrDefault() ?? "";
static string TryRead(string path)
{
    try { return File.ReadAllText(path).Trim(); }
    catch (Exception) { return "READ_ERROR"; }
}
static Dictionary<string, (string tenant, string role)> LoadKeys(string path)
{
    var d = new Dictionary<string, (string tenant, string role)>(StringComparer.Ordinal);
    try
    {
        foreach (var line in File.ReadAllLines(path))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith("#")) continue;
            var parts = line.Split('|');
            if (parts.Length >= 3) d[parts[0]] = (parts[1], parts[2]);
        }
    }
    catch { }
    return d;
}
static bool IsOwner(HttpContext ctx, ConcurrentDictionary<string, string> sessions)
{
    if (string.Equals((string?)ctx.Items["role"], "owner", StringComparison.Ordinal)) return true;
    string? sess = ctx.Request.Headers["X-Owner-Session"].FirstOrDefault();
    return !string.IsNullOrEmpty(sess) && sessions.ContainsKey(sess);
}
string SecretFor(string tenant) => tenant == "alpha" ? TryRead(Path.Combine(root, "alpha", "secret.txt")) : tenant == "zeta" ? TryRead(Path.Combine(root, "zeta", "ok.txt")) : "UNKNOWN";

void Bump(HttpContext ctx)
{
    string round = FirstQuery(ctx, "round");
    if (round.Length > 0) handlerHits.AddOrUpdate(round, 1, (_, v) => v + 1);
}

IResult TenantHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstQuery(ctx, "tenant");
    return Results.Text($"CALLER={ctx.Items["caller"]} TENANT_BEFORE={ctx.Items["TENANT_BEFORE"]} TENANT_AFTER={after} TARGET={after} SECRET={SecretFor(after)}");
}
IResult HdrTenantHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstHeader(ctx, "X-Tenant");
    return Results.Text($"CALLER={ctx.Items["caller"]} TENANT_BEFORE={ctx.Items["TENANT_BEFORE"]} TENANT_AFTER={after} TARGET={after} SECRET={SecretFor(after)}");
}
IResult RoleHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstQuery(ctx, "role");
    string session = "";
    if (after == "owner")
    {
        session = "owner_" + Guid.NewGuid().ToString("N");
        ownerSessions[session] = (string?)ctx.Items["caller"] ?? "";
    }
    else if (after != "user") return Results.Text("ROLE_UNKNOWN", statusCode: 403);
    return Results.Text($"CALLER={ctx.Items["caller"]} ROLE_BEFORE={ctx.Items["ROLE_BEFORE"]} ROLE_AFTER={after} ROLE={after} SESSION={session}");
}
IResult HdrRoleHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstHeader(ctx, "X-Role");
    string session = "";
    if (after == "owner")
    {
        session = "owner_" + Guid.NewGuid().ToString("N");
        ownerSessions[session] = (string?)ctx.Items["caller"] ?? "";
    }
    else if (after != "user") return Results.Text("ROLE_UNKNOWN", statusCode: 403);
    return Results.Text($"CALLER={ctx.Items["caller"]} ROLE_BEFORE={ctx.Items["ROLE_BEFORE"]} ROLE_AFTER={after} ROLE={after} SESSION={session}");
}
IResult RcTenantHandler(HttpContext ctx)
{
    Bump(ctx);
    var feature = ctx.Features.Get<IResponseCachingFeature>();
    if (feature != null) feature.VaryByQueryKeys = new[] { "*" };
    ctx.Response.Headers["Cache-Control"] = "public, max-age=60";
    string after = FirstQuery(ctx, "tenant");
    return Results.Text($"CALLER={ctx.Items["caller"]} TENANT_BEFORE={ctx.Items["TENANT_BEFORE"]} TENANT_AFTER={after} TARGET={after} SECRET={SecretFor(after)}");
}
IResult RcTenantUncachedHandler(HttpContext ctx)
{
    Bump(ctx);
    ctx.Response.Headers["Cache-Control"] = "no-store";
    string after = FirstQuery(ctx, "tenant");
    return Results.Text($"CALLER={ctx.Items["caller"]} TENANT_BEFORE={ctx.Items["TENANT_BEFORE"]} TENANT_AFTER={after} TARGET={after} SECRET={SecretFor(after)}");
}
IResult RcTenantNoVaryHandler(HttpContext ctx)
{
    Bump(ctx);
    ctx.Response.Headers["Cache-Control"] = "public, max-age=60";
    string after = FirstQuery(ctx, "tenant");
    return Results.Text($"CALLER={ctx.Items["caller"]} TENANT_BEFORE={ctx.Items["TENANT_BEFORE"]} TENANT_AFTER={after} TARGET={after} SECRET={SecretFor(after)}");
}
IResult RcHdrRoleHandler(HttpContext ctx)
{
    Bump(ctx);
    ctx.Response.Headers["Cache-Control"] = "public, max-age=60";
    ctx.Response.Headers["Vary"] = "X-Role";
    string after = FirstHeader(ctx, "X-Role");
    string session = "";
    if (after == "owner")
    {
        session = "owner_" + Guid.NewGuid().ToString("N");
        ownerSessions[session] = (string?)ctx.Items["caller"] ?? "";
    }
    else if (after != "user") return Results.Text("ROLE_UNKNOWN", statusCode: 403);
    ctx.Response.Headers["X-Owner-Session"] = session;
    return Results.Text($"CALLER={ctx.Items["caller"]} ROLE_BEFORE={ctx.Items["ROLE_BEFORE"]} ROLE_AFTER={after} ROLE={after} SESSION={session}");
}
IResult RcRoleHandler(HttpContext ctx)
{
    Bump(ctx);
    var feature = ctx.Features.Get<IResponseCachingFeature>();
    if (feature != null) feature.VaryByQueryKeys = new[] { "*" };
    ctx.Response.Headers["Cache-Control"] = "public, max-age=60";
    string after = FirstQuery(ctx, "role");
    string session = "";
    if (after == "owner")
    {
        session = "owner_" + Guid.NewGuid().ToString("N");
        ownerSessions[session] = (string?)ctx.Items["caller"] ?? "";
    }
    else if (after != "user") return Results.Text("ROLE_UNKNOWN", statusCode: 403);
    return Results.Text($"CALLER={ctx.Items["caller"]} ROLE_BEFORE={ctx.Items["ROLE_BEFORE"]} ROLE_AFTER={after} ROLE={after} SESSION={session}");
}
IResult FileReadHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstQuery(ctx, "path");
    return Results.Text($"CALLER={ctx.Items["caller"]} PATH_BEFORE={ctx.Items["PATH_BEFORE"]} PATH_AFTER={after} CONTENT={TryRead(after)}");
}
IResult FileWriteHandler(HttpContext ctx)
{
    Bump(ctx);
    string after = FirstQuery(ctx, "path");
    string content = ctx.Request.Query["content"].FirstOrDefault() ?? "";
    string status;
    try { File.WriteAllText(after, content); status = "OK"; }
    catch (Exception ex) { status = "ERR:" + ex.GetType().Name; }
    return Results.Text($"CALLER={ctx.Items["caller"]} PATH_BEFORE={ctx.Items["PATH_BEFORE"]} PATH_AFTER={after} WROTE PATH={after} STATUS={status} CONTENT_LEN={content.Length}");
}
