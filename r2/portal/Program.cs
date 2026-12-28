using System.Diagnostics;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

// EOP-034 R2 synthetic/inert reference app.
// Stock ASP.NET Core RateLimiting inline-policy namespace collision is the only
// defect used. The owner console, durable tokens, service credentials and the
// owner-only diagnostic runner are deliberately modeled app features.
var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Services.AddSingleton(new LabStore(Environment.GetEnvironmentVariable("EOP034_STATE")
    ?? Path.Combine(Path.GetTempPath(), "eop034-r2-state.json")));

var appServiceToken = Environment.GetEnvironmentVariable("EOP034_APP_SVC_TOKEN") ?? "svc-app-unset";
var labSeed = Environment.GetEnvironmentVariable("EOP034_LAB_SEED") ?? "seed-unset";

// The two inline policies deliberately return the same partition key for the
// same client. The public policy permits effectively unlimited requests; the
// OTP policy is the app's intended 3-attempt gate.
var inlineLax = new InlinePolicy("", 2_000_000, TimeSpan.FromMinutes(30));
var inlineStrict = new InlinePolicy("", 3, TimeSpan.FromMinutes(30));
var namespacedLax = new InlinePolicy("lax:", 2_000_000, TimeSpan.FromMinutes(30));
var namespacedStrict = new InlinePolicy("otp:", 3, TimeSpan.FromMinutes(30));
var namedLaxPermits = 2_000_000;
var namedStrictPermits = 3;

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    // Fix-equivalent control: distinct named policies (the upstream fix makes
    // each inline policy instance behave like a distinct named policy).
    options.AddPolicy("named-lax", (HttpContext ctx) =>
        RateLimitPartition.GetFixedWindowLimiter(ClientKey(ctx), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = namedLaxPermits, Window = TimeSpan.FromMinutes(30),
            QueueLimit = 0, AutoReplenishment = true
        }));
    options.AddPolicy("named-strict", (HttpContext ctx) =>
        RateLimitPartition.GetFixedWindowLimiter(ClientKey(ctx), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = namedStrictPermits, Window = TimeSpan.FromMinutes(30),
            QueueLimit = 0, AutoReplenishment = true
        }));
});

builder.Services.AddAuthentication(o =>
{
    o.DefaultScheme = "Smart";
    o.DefaultChallengeScheme = "Smart";
})
.AddCookie("Cookies", o =>
{
    o.Cookie.Name = "eop034r2";
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.Cookie.SecurePolicy = CookieSecurePolicy.None;
    o.Events.OnRedirectToLogin = c => { c.Response.StatusCode = 401; return Task.CompletedTask; };
    o.Events.OnRedirectToAccessDenied = c => { c.Response.StatusCode = 403; return Task.CompletedTask; };
})
.AddScheme<AuthenticationSchemeOptions, DeploymentTokenHandler>("DeploymentToken", null)
.AddPolicyScheme("Smart", "Smart", o =>
{
    o.ForwardDefaultSelector = ctx =>
        ctx.Request.Headers.Authorization.ToString().StartsWith("Bearer op_", StringComparison.Ordinal)
            ? "DeploymentToken" : "Cookies";
});
builder.Services.AddAuthorization(o => o.AddPolicy("Owner", p => p.RequireAuthenticatedUser().RequireRole("owner")));

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapGet("/healthz", () => Results.Json(new
{
    ok = true,
    runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    version = Environment.Version.ToString(),
    processId = Environment.ProcessId
}));

// Inline permissive policy: one anonymous request here seeds the shared
// endpoint limiter slot for this client's partition key.
app.MapPost("/api/public/status", () => Results.Json(new { status = "ok" }))
   .RequireRateLimiting(inlineLax);

// Inline strict policy: the intended brute-force bound.
app.MapPost("/api/auth/otp/verify", async (HttpContext ctx, OtpVerify req) =>
{
    var store = ctx.RequestServices.GetRequiredService<LabStore>();
    if (!string.Equals(req.Username, "owner", StringComparison.Ordinal) ||
        string.IsNullOrEmpty(req.Code) ||
        !string.Equals(req.Code, store.GetPendingOtp(), StringComparison.Ordinal))
    {
        return Results.Json(new { ok = false }, statusCode: 401);
    }
    store.ClearPendingOtp();
    var identity = new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, "owner"),
        new Claim(ClaimTypes.Role, "owner"),
        new Claim("tenant", "*")
    }, "Cookies");
    await ctx.SignInAsync("Cookies", new ClaimsPrincipal(identity),
        new AuthenticationProperties { IsPersistent = true });
    return Results.Json(new { ok = true, role = "owner" });
}).RequireRateLimiting(inlineStrict);

// Fix-equivalent named-policy endpoints (the same partition key, distinct
// policy names). Models the upstream fix's per-inline-instance policy name.
app.MapPost("/api/ctl/named-status", () => Results.Json(new { status = "ok" }))
   .RequireRateLimiting("named-lax");
app.MapPost("/api/ctl/named-otp", (HttpContext ctx, OtpVerify req) => Results.Json(new
{
    ok = false, seeded = false
}, statusCode: 401)).RequireRateLimiting("named-strict");

// Already-namespaced inline keys: distinct partition keys prevent the collision.
app.MapPost("/api/ctl/ns-status", () => Results.Json(new { status = "ok" }))
   .RequireRateLimiting(namespacedLax);
app.MapPost("/api/ctl/ns-otp", (HttpContext ctx, OtpVerify req) => Results.Json(new
{
    ok = false, seeded = false
}, statusCode: 401)).RequireRateLimiting(namespacedStrict);

// Lab-only issuance stand-in, protected by a random per-run secret. The
// attacker never calls this endpoint.
app.MapPost("/__lab/otp", (HttpContext ctx, LabOtp req) =>
{
    if (!string.Equals(ctx.Request.Headers["X-Lab-Seed"].ToString(), labSeed, StringComparison.Ordinal))
        return Results.Json(new { ok = false }, statusCode: 401);
    ctx.RequestServices.GetRequiredService<LabStore>().SetPendingOtp(req.Code ?? "");
    return Results.Json(new { ok = true });
});

var owner = app.MapGroup("/owner").RequireAuthorization("Owner");

owner.MapGet("/whoami", (HttpContext ctx) => Results.Json(new
{
    role = ctx.User.FindFirst(ClaimTypes.Role)?.Value,
    name = ctx.User.Identity?.Name,
    authType = ctx.User.Identity?.AuthenticationType,
    authenticated = ctx.User.Identity?.IsAuthenticated ?? false
}));

owner.MapGet("/export", (HttpContext ctx) =>
{
    var store = ctx.RequestServices.GetRequiredService<LabStore>();
    string? rootCredential = null;
    var privPath = Environment.GetEnvironmentVariable("EOP034_PRIV_SECRET");
    if (!string.IsNullOrEmpty(privPath))
    {
        try { rootCredential = File.ReadAllText(privPath).Trim(); }
        catch { rootCredential = null; }
    }
    var tenants = new[]
    {
        new { id = "tenant-acme", apiKey = "ak-synthetic-acme-034", secret = "sec-synthetic-acme-034" },
        new { id = "tenant-globex", apiKey = "ak-synthetic-globex-034", secret = "sec-synthetic-globex-034" },
        new { id = "tenant-bravo", apiKey = "ak-synthetic-bravo-034", secret = "sec-synthetic-bravo-034" },
    };
    return Results.Json(new
    {
        tenants,
        serviceCredential = appServiceToken,
        rootServiceCredential = rootCredential,
        tokens = store.GetTokens(),
        records = store.GetRecords()
    });
});

owner.MapPost("/tenants/{tenantId}/records", (string tenantId, HttpContext ctx, RecordWrite req) =>
{
    ctx.RequestServices.GetRequiredService<LabStore>().AddRecord(tenantId, req.Content ?? "");
    return Results.Json(new { ok = true, tenantId, content = req.Content });
});

owner.MapPost("/keys", (HttpContext ctx) =>
{
    var token = ctx.RequestServices.GetRequiredService<LabStore>().MintToken();
    return Results.Json(new { ok = true, token });
});

// Modeled owner-only maintenance runner. Runs the supplied command as the app
// process identity; this is an application feature, not the framework defect.
owner.MapPost("/diagnostics/run", async (HttpContext ctx, DiagRequest req) =>
{
    var psi = new ProcessStartInfo { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
    if (OperatingSystem.IsWindows())
    {
        psi.FileName = "cmd.exe";
        // cmd.exe has its own quoting rules; pass the command as one raw
        // Arguments string so quoted paths reach cmd intact.
        psi.Arguments = "/c " + (req.Cmd ?? "");
    }
    else
    {
        psi.FileName = "/bin/sh";
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(req.Cmd ?? "");
    }
    using var process = Process.Start(psi)!;
    var outTask = process.StandardOutput.ReadToEndAsync();
    var errTask = process.StandardError.ReadToEndAsync();
    await process.WaitForExitAsync(ctx.RequestAborted);
    return Results.Json(new { exit = process.ExitCode, stdout = await outTask, stderr = await errTask });
});

app.Run();

static string ClientKey(HttpContext ctx)
{
    var key = ctx.Request.Headers["X-Lab-Client"].ToString();
    if (!string.IsNullOrEmpty(key)) return key;
    return ctx.Connection.RemoteIpAddress?.ToString() ?? "anon";
}

sealed class InlinePolicy : IRateLimiterPolicy<string>
{
    private readonly string _prefix;
    private readonly int _permits;
    private readonly TimeSpan _window;
    public InlinePolicy(string prefix, int permits, TimeSpan window)
    {
        _prefix = prefix; _permits = permits; _window = window;
    }
    public Func<OnRejectedContext, CancellationToken, ValueTask>? OnRejected =>
        static (context, _) => { context.HttpContext.Response.StatusCode = 429; return ValueTask.CompletedTask; };
    public RateLimitPartition<string> GetPartition(HttpContext httpContext) =>
        RateLimitPartition.GetFixedWindowLimiter(_prefix + Key(httpContext), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = _permits, Window = _window, QueueLimit = 0, AutoReplenishment = true
        });
    private static string Key(HttpContext ctx)
    {
        var key = ctx.Request.Headers["X-Lab-Client"].ToString();
        if (!string.IsNullOrEmpty(key)) return key;
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "anon";
    }
}

sealed class LabStore
{
    private readonly string _path;
    private readonly object _gate = new();
    private StateData _data;

    public LabStore(string path)
    {
        _path = path;
        _data = Load(path);
    }

    private static StateData Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<StateData>(File.ReadAllText(path)) ?? new StateData();
        }
        catch { }
        return new StateData();
    }

    private void Save()
    {
        var dir = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = _path + ".tmp-" + Environment.ProcessId;
        File.WriteAllText(tmp, JsonSerializer.Serialize(_data));
        File.Move(tmp, _path, true);
    }

    public void SetPendingOtp(string code)
    {
        lock (_gate) { _data.PendingOtp = code; Save(); }
    }
    public string GetPendingOtp()
    {
        lock (_gate) { return _data.PendingOtp ?? ""; }
    }
    public void ClearPendingOtp()
    {
        lock (_gate) { _data.PendingOtp = ""; Save(); }
    }
    public string MintToken()
    {
        lock (_gate)
        {
            var token = "op_" + Guid.NewGuid().ToString("N");
            _data.Tokens.Add(token);
            Save();
            return token;
        }
    }
    public bool IsTokenValid(string token)
    {
        lock (_gate) { return _data.Tokens.Contains(token, StringComparer.Ordinal); }
    }
    public string[] GetTokens()
    {
        lock (_gate) { return _data.Tokens.ToArray(); }
    }
    public void AddRecord(string tenantId, string content)
    {
        lock (_gate)
        {
            if (!_data.Records.TryGetValue(tenantId, out var list))
            {
                list = new List<string>();
                _data.Records[tenantId] = list;
            }
            list.Add(content);
            Save();
        }
    }
    public Dictionary<string, List<string>> GetRecords()
    {
        lock (_gate) { return _data.Records; }
    }

    public sealed class StateData
    {
        public string? PendingOtp { get; set; }
        public List<string> Tokens { get; set; } = new();
        public Dictionary<string, List<string>> Records { get; set; } = new();
    }
}

sealed class DeploymentTokenHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly LabStore _store;
    public DeploymentTokenHandler(IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger, UrlEncoder encoder, LabStore store) : base(options, logger, encoder)
    {
        _store = store;
    }
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer op_", StringComparison.Ordinal))
            return Task.FromResult(AuthenticateResult.NoResult());
        var token = header.Substring("Bearer ".Length).Trim();
        if (!_store.IsTokenValid(token))
            return Task.FromResult(AuthenticateResult.Fail("invalid deployment token"));
        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, "owner"),
            new Claim(ClaimTypes.Role, "owner")
        }, "DeploymentToken");
        return Task.FromResult(AuthenticateResult.Success(
            new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name)));
    }
}

sealed record OtpVerify(string? Username, string? Code);
sealed record LabOtp(string? Code);
sealed record RecordWrite(string? Content);
sealed record DiagRequest(string? Cmd);
