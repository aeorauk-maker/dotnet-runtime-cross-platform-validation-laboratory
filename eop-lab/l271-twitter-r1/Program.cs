// EOP-512 R1 synthetic, inert lab. Loopback only; no real Twitter endpoint,
// credential, account, customer data or production system.
//
// App model (one process, many Twitter arms):
//  - stock AddAuthentication(Cookie) + AddTwitter(scheme) with a fake backchannel;
//  - the ONLY admission decision is inside TwitterEvents.OnCreatingTicket;
//  - r0_* arms reproduce the R0 allowlist-only admin portal model (admit only id 999999);
//  - r1_* arms are the most permissive stock model: any provider account is admitted
//    except the two id 424242 accounts on the app's explicit deny list;
//  - admitted users receive an "admitted=true" claim; the event's deny paths do not add it.
//  - all signed-in users are treated as support staff (the app's sole gate is sign-in).

using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Twitter;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;

var builder = WebApplication.CreateBuilder(args);

var listen = Environment.GetEnvironmentVariable("LAB_URL") ?? "http://127.0.0.1:5197";
builder.WebHost.UseUrls(listen);

var root = Environment.GetEnvironmentVariable("LAB_ROOT") ?? Path.Combine(Path.GetTempPath(), "eop-l271-lab-state");
var keysDir = Path.Combine(root, "keys");
var stateDir = Path.Combine(root, "state");
Directory.CreateDirectory(keysDir);
Directory.CreateDirectory(stateDir);
LabState.Init(stateDir);

builder.Logging.SetMinimumLevel(LogLevel.Information);

// Realistic stock deployment persistence for cookies across an app restart.
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(keysDir))
    .SetApplicationName("eop-l271-twitter-r1");

var arms = new[]
{
    "r0_allowlist_fail", "r0_allowlist_allow",
    "r1_fail_string", "r1_fail_exception", "r1_no_result", "r1_throw",
    "r1_throw_handled", "r1_null_principal", "r1_unauth_principal", "r1_allow"
};

var authBuilder = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, o =>
    {
        o.Cookie.Name = "LabAuth";
        o.Cookie.HttpOnly = true;
        o.ExpireTimeSpan = TimeSpan.FromDays(7);
        o.SlidingExpiration = false;
        // API-style responses so the driver can count 401/403 exactly.
        o.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };
        o.Events.OnRedirectToAccessDenied = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
    });

foreach (var arm in arms)
{
    var scheme = arm;
    authBuilder.AddTwitter(scheme, o =>
    {
        o.ConsumerKey = "synthetic-consumer-key";
        o.ConsumerSecret = "synthetic-consumer-secret";
        o.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        o.BackchannelHttpHandler = new FakeTwitterHandler();
        o.CallbackPath = $"/signin-{scheme}";
        o.Events = new TwitterEvents
        {
            OnCreatingTicket = ctx => HandleCreatingTicket(scheme, ctx),
            OnRemoteFailure = ctx =>
            {
                if (scheme == "r1_throw_handled")
                {
                    ctx.Response.Redirect("/denied");
                    ctx.HandleResponse();
                }
                return Task.CompletedTask;
            }
        };
    });
}

builder.Services.AddAuthorization(o => o.AddPolicy("Admitted", p => p.RequireClaim("admitted", "true")));

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/env", () => Results.Json(new
{
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
    arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
    twitterAssemblyVersion = typeof(TwitterHandler).Assembly.GetName().Version?.ToString(),
    twitterAssembly = typeof(TwitterHandler).Assembly.Location,
    twitterAssemblySha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(typeof(TwitterHandler).Assembly.Location))).ToLowerInvariant(),
    machine = Environment.MachineName
}));
app.MapGet("/metrics", () => Results.Json(Metrics.Snapshot()));
app.MapGet("/denied", () => Results.Text("DENIED", statusCode: StatusCodes.Status403Forbidden));

// Starts the stock Twitter challenge; the fake backchannel never leaves loopback.
app.MapGet("/login/{arm}", (string arm) =>
    Results.Challenge(new AuthenticationProperties { RedirectUri = "/admin" }, new List<string> { arm }));

app.MapGet("/app/me", (ClaimsPrincipal user) => Results.Json(new
{
    name = user.Identity?.Name,
    authenticated = user.Identity?.IsAuthenticated ?? false,
    claims = user.Claims.Select(c => new { c.Type, c.Value }).ToArray()
})).RequireAuthorization();

// Synthetic multi-tenant support data and the synthetic admin secret (R0 floor).
app.MapGet("/app/tickets", () => Results.Json(LabState.Tickets())).RequireAuthorization();
app.MapGet("/admin/secret", (ClaimsPrincipal user) => Results.Text(
    $"ADMIN_SECRET_TWITTER_FAIL_IGNORED|{user.Identity?.Name}|{user.FindFirst("urn:twitter:userid")?.Value}"))
    .RequireAuthorization();

app.MapPost("/app/tickets/{id}/note", (string id, NoteRequest req, ClaimsPrincipal user) =>
    Results.Json(LabState.AddNote(id, req.Note ?? "", user.Identity?.Name ?? "?"), statusCode: StatusCodes.Status201Created))
    .RequireAuthorization();

app.MapPost("/admin/tickets/{id}/refund", (string id, ClaimsPrincipal user) =>
{
    var t = LabState.Refund(id, user.Identity?.Name ?? "?");
    return t is null ? Results.NotFound() : Results.Json(t);
}).RequireAuthorization();

app.MapPost("/admin/apikeys", (ClaimsPrincipal user) =>
    Results.Json(LabState.NewKey(user.Identity?.Name ?? "?"), statusCode: StatusCodes.Status201Created))
    .RequireAuthorization();

// A durable credential minted by a signed-in portal user; survives app restart.
app.MapGet("/api/admin/export", (HttpRequest req) =>
{
    var key = req.Headers["X-API-Key"].ToString();
    if (string.IsNullOrEmpty(key) || !LabState.KeyValid(key))
    {
        return Results.Unauthorized();
    }
    return Results.Json(new
    {
        secret = "ADMIN_SECRET_TWITTER_FAIL_IGNORED|exported-key",
        tickets = LabState.Tickets(),
        notes = LabState.Notes()
    });
});

// App-side mitigation bound: an independent authorization policy that requires the
// claim the event adds only on its admit path. The ignored Fail cannot grant it.
app.MapGet("/hardened/admin", (ClaimsPrincipal user) => Results.Text(
    $"ADMITTED_STAFF_ONLY|{user.Identity?.Name}"))
    .RequireAuthorization("Admitted");

app.Run();

static Task HandleCreatingTicket(string scheme, TwitterCreatingTicketContext ctx)
{
    Metrics.Inc(scheme, "creating_ticket");

    var admitted = scheme.StartsWith("r0_allowlist", StringComparison.Ordinal)
        ? ctx.UserId == "999999"
        : ctx.UserId != "424242";

    if (admitted)
    {
        ctx.Principal!.Identities.First().AddClaim(new Claim("admitted", "true"));
        Metrics.Inc(scheme, "admit");
        return Task.CompletedTask;
    }

    Metrics.Inc(scheme, "denied");
    switch (scheme)
    {
        case "r0_allowlist_fail":
        case "r1_fail_string":
            ctx.Fail("denied by the application's OnCreatingTicket admission policy");
            Metrics.Inc(scheme, "fail_string");
            break;
        case "r1_fail_exception":
            ctx.Fail(new AuthenticationFailureException("denied by the application's OnCreatingTicket admission policy"));
            Metrics.Inc(scheme, "fail_exception");
            break;
        case "r1_no_result":
            ctx.NoResult();
            Metrics.Inc(scheme, "no_result");
            break;
        case "r1_throw":
        case "r1_throw_handled":
            Metrics.Inc(scheme, "throw");
            throw new AuthenticationFailureException("denied by the application's OnCreatingTicket admission policy");
        case "r1_null_principal":
            ctx.Principal = null;
            Metrics.Inc(scheme, "null_principal");
            break;
        case "r1_unauth_principal":
            ctx.Principal = new ClaimsPrincipal(new ClaimsIdentity(ctx.Principal!.Identities.First().Claims));
            Metrics.Inc(scheme, "unauth_principal");
            break;
        default:
            ctx.Fail("unknown deny arm");
            break;
    }
    return Task.CompletedTask;
}

sealed class FakeTwitterHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri?.ToString() ?? "";
        var auth = request.Headers.Authorization?.Parameter ?? "";

        if (uri == "https://api.twitter.com/oauth/request_token")
        {
            var m = Regex.Match(auth, "oauth_callback=\"([^\"]+)\"");
            var callback = m.Success ? Uri.UnescapeDataString(m.Groups[1].Value) : "";
            var scheme = SchemeFromCallback(callback);
            var uid = UidFor(scheme);
            return Form($"oauth_token=labreq-{scheme}-{uid}&oauth_token_secret=reqsecret&oauth_callback_confirmed=true");
        }

        if (uri == "https://api.twitter.com/oauth/access_token")
        {
            var m = Regex.Match(auth, "oauth_token=\"([^\"]+)\"");
            var token = m.Success ? Uri.UnescapeDataString(m.Groups[1].Value) : "";
            var idx = token.LastIndexOf('-');
            var uid = idx > 0 ? token[(idx + 1)..] : "";
            var scheme = token.StartsWith("labreq-", StringComparison.Ordinal) && idx > 0 ? token[7..idx] : "";
            return Form($"oauth_token=labat-{scheme}-{uid}&oauth_token_secret=atsecret&user_id={uid}&screen_name=lab_{uid}");
        }

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)
        {
            Content = new StringContent("unexpected backchannel request " + uri)
        });
    }

    private static Task<HttpResponseMessage> Form(string body) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
    {
        Content = new StringContent(body, Encoding.UTF8, "application/x-www-form-urlencoded")
    });

    private static string SchemeFromCallback(string callback)
    {
        var path = Uri.TryCreate(callback, UriKind.Absolute, out var u) ? u.AbsolutePath : callback;
        const string prefix = "/signin-";
        return path.StartsWith(prefix, StringComparison.Ordinal) ? path[prefix.Length..] : "";
    }

    private static string UidFor(string scheme) =>
        scheme is "r1_allow" or "r0_allowlist_allow" ? "999999" : "424242";
}

static class Metrics
{
    private static readonly ConcurrentDictionary<string, ConcurrentDictionary<string, long>> Data = new();

    public static void Inc(string scheme, string name)
    {
        var d = Data.GetOrAdd(scheme, _ => new ConcurrentDictionary<string, long>());
        d.AddOrUpdate(name, 1, (_, v) => v + 1);
    }

    public static object Snapshot() => Data.ToDictionary(
        kv => kv.Key,
        kv => (object)kv.Value.ToDictionary(x => x.Key, x => x.Value));
}

sealed class Ticket
{
    public string Id { get; set; } = "";
    public string Tenant { get; set; } = "";
    public string Customer { get; set; } = "";
    public string Subject { get; set; } = "";
    public decimal Balance { get; set; }
    public string? LastAction { get; set; }
}

sealed class Note
{
    public string Id { get; set; } = "";
    public string TicketId { get; set; } = "";
    public string NoteText { get; set; } = "";
    public string By { get; set; } = "";
    public string Ts { get; set; } = "";
}

sealed class ApiKey
{
    public string Key { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public string Created { get; set; } = "";
}

sealed record NoteRequest(string? Note);

static class LabState
{
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Opts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };
    private static string _dir = "";
    private static string TicketsPath => Path.Combine(_dir, "tickets.json");
    private static string NotesPath => Path.Combine(_dir, "notes.json");
    private static string KeysPath => Path.Combine(_dir, "apikeys.json");

    public static void Init(string dir)
    {
        _dir = dir;
        lock (Gate)
        {
            if (!File.Exists(TicketsPath))
            {
                File.WriteAllText(TicketsPath, JsonSerializer.Serialize(new List<Ticket>
                {
                    new() { Id = "T-1001", Tenant = "tenant-a", Customer = "alice@example.invalid", Subject = "Refund request", Balance = 1200m },
                    new() { Id = "T-1002", Tenant = "tenant-b", Customer = "bob@example.invalid", Subject = "Account closure", Balance = 9999m },
                    new() { Id = "T-1003", Tenant = "tenant-a", Customer = "carol@example.invalid", Subject = "Billing dispute", Balance = 450m }
                }, Opts));
            }
            if (!File.Exists(NotesPath)) File.WriteAllText(NotesPath, "[]");
            if (!File.Exists(KeysPath)) File.WriteAllText(KeysPath, "[]");
        }
    }

    public static List<Ticket> Tickets()
    {
        lock (Gate) return Read<Ticket>(TicketsPath);
    }

    public static List<Note> Notes()
    {
        lock (Gate) return Read<Note>(NotesPath);
    }

    public static Note AddNote(string ticketId, string note, string by)
    {
        lock (Gate)
        {
            var notes = Read<Note>(NotesPath);
            var n = new Note
            {
                Id = "N-" + Guid.NewGuid().ToString("N")[..8],
                TicketId = ticketId,
                NoteText = note,
                By = by,
                Ts = DateTimeOffset.UtcNow.ToString("O")
            };
            notes.Add(n);
            Write(NotesPath, notes);
            return n;
        }
    }

    public static Ticket? Refund(string ticketId, string by)
    {
        lock (Gate)
        {
            var tickets = Read<Ticket>(TicketsPath);
            var t = tickets.FirstOrDefault(x => x.Id == ticketId);
            if (t is null) return null;
            t.Balance = 0m;
            t.LastAction = "refund by " + by;
            Write(TicketsPath, tickets);
            return t;
        }
    }

    public static ApiKey NewKey(string by)
    {
        lock (Gate)
        {
            var keys = Read<ApiKey>(KeysPath);
            var k = new ApiKey
            {
                Key = "LABADMINKEY-" + Guid.NewGuid().ToString("N"),
                CreatedBy = by,
                Created = DateTimeOffset.UtcNow.ToString("O")
            };
            keys.Add(k);
            Write(KeysPath, keys);
            return k;
        }
    }

    public static bool KeyValid(string key)
    {
        lock (Gate) return Read<ApiKey>(KeysPath).Any(k => k.Key == key);
    }

    private static List<T> Read<T>(string path) =>
        JsonSerializer.Deserialize<List<T>>(File.ReadAllText(path), Opts) ?? new();

    private static void Write<T>(string path, List<T> value) =>
        File.WriteAllText(path, JsonSerializer.Serialize(value, Opts));
}
