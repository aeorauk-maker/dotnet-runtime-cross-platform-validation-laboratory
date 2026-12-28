// EOP-512 R3 synthetic, inert lab. Loopback only; no real Twitter endpoint,
// credential, account, customer data or production system.
//
// App model (one process, many Twitter arms):
//  - stock AddAuthentication(Cookie) + AddCookie + AddTwitter(scheme) with a fake
//    in-process backchannel;
//  - the ONLY admission decision is inside TwitterEvents.OnCreatingTicket;
//  - the most permissive realistic stock model: any provider account is admitted
//    except provider id 424242, which the app's explicit deny list rejects;
//  - admitted users receive admitted=true, role Support and validated=true claims;
//  - all signed-in users are treated as support staff (the app's sole gate is sign-in);
//  - R2 adds staff create/delete of synthetic tenant tickets (irreversible), a
//    key-authenticated delete and key-to-key chaining, plus a second cookie scheme
//    whose OnValidatePrincipal independently requires the validated=true claim.
//  - LAB_HARDEN=throw models the app applying the fail-closed fix: the event throws
//    for every denied provider account instead of calling Fail/NoResult.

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
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;

var builder = WebApplication.CreateBuilder(args);

var listen = Environment.GetEnvironmentVariable("LAB_URL") ?? "http://127.0.0.1:5297";
builder.WebHost.UseUrls(listen);

var root = Environment.GetEnvironmentVariable("LAB_ROOT") ?? Path.Combine(Path.GetTempPath(), "eop-l291-lab-state");
var keysDir = Environment.GetEnvironmentVariable("LAB_KEYS_DIR") ?? Path.Combine(root, "keys");
var stateDir = Path.Combine(root, "state");
Directory.CreateDirectory(keysDir);
Directory.CreateDirectory(stateDir);
LabState.Init(stateDir);

var harden = (Environment.GetEnvironmentVariable("LAB_HARDEN") ?? "admit").ToLowerInvariant();
var instance = Environment.GetEnvironmentVariable("LAB_INSTANCE") ?? "A";

builder.Logging.SetMinimumLevel(LogLevel.Information);

// Realistic stock deployment persistence: cookies validate after restart and across
// independently started instances that share the DataProtection key ring.
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(keysDir))
    .SetApplicationName("eop-l300-twitter-r3");

var arms = new[]
{
    "r1_fail_string", "r1_allow", "r1_throw",
    "p_retrieve_fail_string", "p_retrieve_throw",
    "t_throw_generic", "t_fail_then_throw", "t_throw_rf_no_handle",
    "t_throw_rf_handled_status", "t_fail_then_throw_handled",
    "c_denied_query", "c_wrong_token", "c_missing_verifier",
    "b_cookie_validate", "b_cookie_validate_allow", "b_fail_clear_principal",
    "r3_noresult", "r3_fail_exception", "r3_durable_admin",
    "cb_claims_before_deny", "cb_claims_before_deny_v",
    "default_twitter"
};

var authBuilder = builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme);

authBuilder.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, o =>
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

// Independent cookie-validation bound: this scheme refuses any principal that lacks
// the validated=true claim; that claim is added only on the event's admit path.
authBuilder.AddCookie("ValidatedCookie", o =>
{
    o.Cookie.Name = "LabValidated";
    o.Cookie.HttpOnly = true;
    o.ExpireTimeSpan = TimeSpan.FromDays(7);
    o.SlidingExpiration = false;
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
    o.Events.OnValidatePrincipal = async ctx =>
    {
        Metrics.Inc("ValidatedCookie", "validate_principal");
        if (!(ctx.Principal?.HasClaim("validated", "true") ?? false))
        {
            Metrics.Inc("ValidatedCookie", "validate_reject");
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync("ValidatedCookie");
            return;
        }
        Metrics.Inc("ValidatedCookie", "validate_accept");
    };
});

foreach (var arm in arms)
{
    if (arm == "default_twitter") continue;
    var scheme = arm;
    authBuilder.AddTwitter(scheme, o =>
    {
        o.ConsumerKey = "synthetic-consumer-key";
        o.ConsumerSecret = "synthetic-consumer-secret";
        o.SignInScheme = (scheme.StartsWith("b_cookie_validate", StringComparison.Ordinal)
            || scheme == "cb_claims_before_deny_v")
            ? "ValidatedCookie"
            : CookieAuthenticationDefaults.AuthenticationScheme;
        o.BackchannelHttpHandler = new FakeTwitterHandler();
        o.CallbackPath = $"/signin-{scheme}";
        // TwitterOptions.RetrieveUserDetails is the handler path that first calls
        // verify_credentials (fake backchannel) and maps email via default ClaimActions.
        o.RetrieveUserDetails = scheme.StartsWith("p_retrieve", StringComparison.Ordinal);
        o.Events = new TwitterEvents
        {
            OnCreatingTicket = ctx => HandleCreatingTicket(scheme, ctx, harden),
            OnRemoteFailure = ctx => HandleRemoteFailure(scheme, ctx)
        };
    });
}

// R3 canonical default configuration: the stock scheme name "Twitter", the default
// CallbackPath /signin-twitter, the default RetrieveUserDetails=false and default
// ClaimActions. The only app setting is the stock Events.OnCreatingTicket admission
// decision, which calls Fail(string) for the denied provider id.
authBuilder.AddTwitter(o =>
{
    o.ConsumerKey = "synthetic-consumer-key";
    o.ConsumerSecret = "synthetic-consumer-secret";
    o.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    o.BackchannelHttpHandler = new FakeTwitterHandler();
    o.Events = new TwitterEvents
    {
        OnCreatingTicket = ctx => HandleCreatingTicket("default_twitter", ctx, harden),
        OnRemoteFailure = ctx => HandleRemoteFailure("default_twitter", ctx)
    };
});

builder.Services.AddAuthorization(o =>
{
    o.AddPolicy("Admitted", p => p.RequireClaim("admitted", "true"));
    o.AddPolicy("SupportRole", p => p.RequireRole("Support"));
    // R3: an independent policy that reads the provider id the handler itself put in
    // the principal, not a claim the event assigned. It is the app-side "enforce the
    // allowlist directly" shape and should reject the denied id even when the event
    // assigned privileged claims before calling Fail.
    o.AddPolicy("ProviderIdAllowed", p => p.RequireClaim("urn:twitter:userid", "999999"));
    // R3: either the LabAuth cookie or the independently validated LabValidated cookie,
    // requiring the admitted claim. Used to test the claims-before-deny arms.
    o.AddPolicy("AdmittedEither", p =>
    {
        p.AddAuthenticationSchemes(CookieAuthenticationDefaults.AuthenticationScheme, "ValidatedCookie");
        p.RequireClaim("admitted", "true");
    });
});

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
    machine = Environment.MachineName,
    harden,
    instance,
    pid = Environment.ProcessId
}));
app.MapGet("/metrics", () => Results.Json(Metrics.Snapshot()));
app.MapGet("/denied", () => Results.Text("DENIED", statusCode: StatusCodes.Status403Forbidden));

// Starts the stock Twitter challenge; the fake backchannel never leaves loopback.
app.MapGet("/login/{arm}", (string arm) =>
    Results.Challenge(new AuthenticationProperties { RedirectUri = "/admin" },
        new List<string> { arm == "default_twitter" ? "Twitter" : arm }));

app.MapGet("/admin", () => Results.Text("ADMIN_LANDING")).RequireAuthorization();

app.MapGet("/app/me", (ClaimsPrincipal user) => Results.Json(new
{
    name = user.Identity?.Name,
    authenticated = user.Identity?.IsAuthenticated ?? false,
    claims = user.Claims.Select(c => new { c.Type, c.Value }).ToArray()
})).RequireAuthorization();

// Synthetic multi-tenant support data and the synthetic admin secret (R0/R1 floor).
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

// R2 stronger downstream: staff may create a synthetic tenant ticket and irreversibly
// delete it. Each iteration creates and deletes its own ticket, so state stays auditable.
app.MapPost("/app/tickets", (TicketRequest req, ClaimsPrincipal user) =>
    Results.Json(LabState.CreateTicket(req.Tenant, req.Customer, req.Subject, user.Identity?.Name ?? "?"),
        statusCode: StatusCodes.Status201Created))
    .RequireAuthorization();

app.MapDelete("/app/tickets/{id}", (string id, ClaimsPrincipal user) =>
{
    var t = LabState.Delete(id, user.Identity?.Name ?? "?");
    return t is null ? Results.NotFound() : Results.Json(t);
}).RequireAuthorization();

// A durable credential minted by a signed-in portal user; survives restart and
// validates on an independently started instance that shares the key ring.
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

// R2: an admin API key can mint another durable key (key chaining) and can delete a
// synthetic tenant ticket. Both are ordinary staff-capability admin API surfaces.
app.MapPost("/api/admin/apikeys", (HttpRequest req) =>
{
    var key = req.Headers["X-API-Key"].ToString();
    if (string.IsNullOrEmpty(key) || !LabState.KeyValid(key))
    {
        return Results.Unauthorized();
    }
    return Results.Json(LabState.NewKey("api-key"), statusCode: StatusCodes.Status201Created);
});

app.MapDelete("/api/admin/tickets/{id}", (string id, HttpRequest req) =>
{
    var key = req.Headers["X-API-Key"].ToString();
    if (string.IsNullOrEmpty(key) || !LabState.KeyValid(key))
    {
        return Results.Unauthorized();
    }
    var t = LabState.Delete(id, "api-key");
    return t is null ? Results.NotFound() : Results.Json(t);
});

// Independent authorization bounds.
app.MapGet("/hardened/admin", (ClaimsPrincipal user) => Results.Text(
    $"ADMITTED_STAFF_ONLY|{user.Identity?.Name}"))
    .RequireAuthorization("Admitted");

app.MapGet("/role/admin", (ClaimsPrincipal user) => Results.Text(
    $"SUPPORT_ROLE_ONLY|{user.Identity?.Name}"))
    .RequireAuthorization("SupportRole");

app.MapGet("/bound/validate", () => Results.Text("VALIDATED_ADMIN"))
    .RequireAuthorization(new AuthorizeAttribute { AuthenticationSchemes = "ValidatedCookie" });

// R3: independent provider-id allowlist policy (reads the handler's own claim, not an
// event-assigned claim) and the either-cookie admitted policy.
app.MapGet("/idpolicy/admin", (ClaimsPrincipal user) => Results.Text(
    $"PROVIDER_ID_ALLOWED_ONLY|{user.FindFirst("urn:twitter:userid")?.Value}"))
    .RequireAuthorization("ProviderIdAllowed");

app.MapGet("/both/admin", (ClaimsPrincipal user) => Results.Text(
    $"ADMITTED_EITHER_COOKIE|{user.Identity?.Name}"))
    .RequireAuthorization("AdmittedEither");

// R3 modeled staff user-management capabilities (normal staff-admin portal features):
// any signed-in staff user may create a local administrator or reset a local
// account's password. These are app choices, not stock framework behavior.
app.MapPost("/admin/users", (CreateLocalAdminRequest req, ClaimsPrincipal user) =>
{
    if (string.IsNullOrEmpty(req.Username) || string.IsNullOrEmpty(req.Password))
    {
        return Results.BadRequest();
    }
    var u = LabState.SetLocalAdmin(req.Username!, req.Password!, req.Role ?? "Administrator",
        user.Identity?.Name ?? "?");
    return Results.Json(new { username = u.Username, role = u.Role }, statusCode: StatusCodes.Status201Created);
}).RequireAuthorization();

app.MapPost("/admin/users/{username}/password", (string username, PasswordRequest req, ClaimsPrincipal user) =>
{
    if (string.IsNullOrEmpty(req.Password))
    {
        return Results.BadRequest();
    }
    var u = LabState.ResetLocalAdminPassword(username, req.Password!, user.Identity?.Name ?? "?");
    return u is null ? Results.NotFound() : Results.Json(
        new { username = u.Username, role = u.Role }, statusCode: StatusCodes.Status201Created);
}).RequireAuthorization();

// Local (non-Twitter) administrator login. It does not use the Twitter handler, cookies
// or DataProtection: it is the modeled app's own durable credential path.
app.MapPost("/api/localadmin/login", (LocalLoginRequest req) =>
{
    var u = LabState.CheckLocalAdmin(req.Username ?? "", req.Password ?? "");
    return u is null
        ? Results.Unauthorized()
        : Results.Json(new { authenticated = true, username = u.Username, role = u.Role });
});

app.Run();

static Task HandleCreatingTicket(string scheme, TwitterCreatingTicketContext ctx, string harden)
{
    Metrics.Inc(scheme, "creating_ticket");

    var isAllowed = ctx.UserId == "999999";
    if (isAllowed)
    {
        var identity = ctx.Principal!.Identities.First();
        identity.AddClaim(new Claim("admitted", "true"));
        identity.AddClaim(new Claim(ClaimTypes.Role, "Support"));
        identity.AddClaim(new Claim("validated", "true"));
        Metrics.Inc(scheme, "admit");
        return Task.CompletedTask;
    }

    Metrics.Inc(scheme, "denied");

    // Modeled fail-closed remediation: the event throws for every denied account.
    if (harden == "throw")
    {
        Metrics.Inc(scheme, "harden_throw");
        throw new AuthenticationFailureException(
            "hardened app: OnCreatingTicket throws for a denied provider account");
    }

    switch (scheme)
    {
        case "r1_fail_string":
        case "p_retrieve_fail_string":
        case "b_cookie_validate":
        case "r3_durable_admin":
        case "default_twitter":
            ctx.Fail("denied by the application's OnCreatingTicket admission policy");
            Metrics.Inc(scheme, "fail_string");
            break;
        case "r3_noresult":
            ctx.NoResult();
            Metrics.Inc(scheme, "noresult");
            break;
        case "r3_fail_exception":
            ctx.Fail(new AuthenticationFailureException(
                "denied by the application's OnCreatingTicket admission policy"));
            Metrics.Inc(scheme, "fail_exception");
            break;
        case "cb_claims_before_deny":
        case "cb_claims_before_deny_v":
        {
            // R3 claims-before-deny shape: the app maps the provider account into its
            // staff/admin principal first, then evaluates its admission rule and calls
            // Fail(string). Result claims are already on the principal the handler keeps.
            var identity = ctx.Principal!.Identities.First();
            identity.AddClaim(new Claim("admitted", "true"));
            identity.AddClaim(new Claim(ClaimTypes.Role, "Support"));
            identity.AddClaim(new Claim("validated", "true"));
            Metrics.Inc(scheme, "claims_before_deny");
            ctx.Fail("denied by the application's OnCreatingTicket admission policy");
            Metrics.Inc(scheme, "fail_string");
            break;
        }
        case "r1_throw":
        case "p_retrieve_throw":
        case "t_throw_rf_no_handle":
        case "t_throw_rf_handled_status":
            Metrics.Inc(scheme, "throw");
            throw new AuthenticationFailureException(
                "denied by the application's OnCreatingTicket admission policy");
        case "t_throw_generic":
            Metrics.Inc(scheme, "throw_generic");
            throw new InvalidOperationException(
                "denied by the application's OnCreatingTicket admission policy");
        case "t_fail_then_throw":
        case "t_fail_then_throw_handled":
            ctx.Fail("denied by the application's OnCreatingTicket admission policy");
            Metrics.Inc(scheme, "fail_string");
            Metrics.Inc(scheme, "throw");
            throw new AuthenticationFailureException(
                "denied by the application's OnCreatingTicket admission policy");
        case "b_fail_clear_principal":
            ctx.Fail("denied by the application's OnCreatingTicket admission policy");
            Metrics.Inc(scheme, "fail_string");
            ctx.Principal = null;
            Metrics.Inc(scheme, "principal_clear");
            break;
        default:
            ctx.Fail("unknown deny arm");
            Metrics.Inc(scheme, "unknown_deny");
            break;
    }
    return Task.CompletedTask;
}

static Task HandleRemoteFailure(string scheme, RemoteFailureContext ctx)
{
    if (scheme == "t_throw_rf_no_handle")
    {
        // Sets a status but does not call HandleResponse: the base handler still sees
        // the unhandled failure and rethrows, so this is not a working mitigation.
        Metrics.Inc(scheme, "remote_failure_event");
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
    if (scheme == "t_throw_rf_handled_status" || scheme == "t_fail_then_throw_handled")
    {
        Metrics.Inc(scheme, "remote_failure_event");
        Metrics.Inc(scheme, "remote_failure_handled");
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        ctx.HandleResponse();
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

        if (uri.StartsWith("https://api.twitter.com/1.1/account/verify_credentials.json", StringComparison.Ordinal))
        {
            var m = Regex.Match(auth, "oauth_token=\"([^\"]+)\"");
            var token = m.Success ? Uri.UnescapeDataString(m.Groups[1].Value) : "";
            var idx = token.LastIndexOf('-');
            var uid = idx > 0 ? token[(idx + 1)..] : "";
            var scheme = token.StartsWith("labat-", StringComparison.Ordinal) && idx > 0 ? token[6..idx] : "";
            Metrics.Inc(scheme, "verify_credentials");
            var json = "{\"id_str\":\"" + uid + "\",\"screen_name\":\"lab_" + uid +
                       "\",\"name\":\"Lab " + uid + "\",\"email\":\"lab_" + uid + "@example.invalid\"}";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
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
        scheme is "r1_allow" or "b_cookie_validate_allow" ? "999999" : "424242";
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

sealed class LocalAdmin
{
    public string Username { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public string Salt { get; set; } = "";
    public string Role { get; set; } = "Administrator";
    public string UpdatedBy { get; set; } = "";
    public string Updated { get; set; } = "";
}

sealed record NoteRequest(string? Note);
sealed record TicketRequest(string? Tenant, string? Customer, string? Subject);
sealed record CreateLocalAdminRequest(string? Username, string? Password, string? Role);
sealed record PasswordRequest(string? Password);
sealed record LocalLoginRequest(string? Username, string? Password);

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
    private static string LocalAdminsPath => Path.Combine(_dir, "localadmins.json");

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
            if (!File.Exists(LocalAdminsPath))
            {
                // Two pre-existing local administrator accounts with known synthetic
                // initial passwords. The bypassed staff session can reset either.
                var initial = new List<LocalAdmin>
                {
                    MakeLocalAdmin("root", "initial-root-synthetic-pass", "Administrator", "seed"),
                    MakeLocalAdmin("support-lead", "initial-lead-synthetic-pass", "Administrator", "seed")
                };
                Write(LocalAdminsPath, initial);
            }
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

    public static List<ApiKey> Keys()
    {
        lock (Gate) return Read<ApiKey>(KeysPath);
    }

    public static List<LocalAdmin> LocalAdmins()
    {
        lock (Gate) return Read<LocalAdmin>(LocalAdminsPath);
    }

    private static LocalAdmin MakeLocalAdmin(string username, string password, string role, string by)
    {
        var salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        return new LocalAdmin
        {
            Username = username,
            Salt = salt,
            PasswordHash = HashPassword(salt, password),
            Role = role,
            UpdatedBy = by,
            Updated = DateTimeOffset.UtcNow.ToString("O")
        };
    }

    private static string HashPassword(string salt, string password) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(salt + ":" + password))).ToLowerInvariant();

    public static LocalAdmin SetLocalAdmin(string username, string password, string role, string by)
    {
        lock (Gate)
        {
            var admins = Read<LocalAdmin>(LocalAdminsPath);
            var existing = admins.FirstOrDefault(a => a.Username == username);
            if (existing is null)
            {
                var u = MakeLocalAdmin(username, password, role, by);
                admins.Add(u);
                Write(LocalAdminsPath, admins);
                return u;
            }
            existing.Salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            existing.PasswordHash = HashPassword(existing.Salt, password);
            existing.Role = role;
            existing.UpdatedBy = by;
            existing.Updated = DateTimeOffset.UtcNow.ToString("O");
            Write(LocalAdminsPath, admins);
            return existing;
        }
    }

    public static LocalAdmin? ResetLocalAdminPassword(string username, string password, string by)
    {
        lock (Gate)
        {
            var admins = Read<LocalAdmin>(LocalAdminsPath);
            var existing = admins.FirstOrDefault(a => a.Username == username);
            if (existing is null) return null;
            existing.Salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            existing.PasswordHash = HashPassword(existing.Salt, password);
            existing.UpdatedBy = by;
            existing.Updated = DateTimeOffset.UtcNow.ToString("O");
            Write(LocalAdminsPath, admins);
            return existing;
        }
    }

    public static LocalAdmin? CheckLocalAdmin(string username, string password)
    {
        lock (Gate)
        {
            var admins = Read<LocalAdmin>(LocalAdminsPath);
            var existing = admins.FirstOrDefault(a => a.Username == username);
            if (existing is null) return null;
            return existing.PasswordHash == HashPassword(existing.Salt, password) ? existing : null;
        }
    }

    public static Ticket CreateTicket(string? tenant, string? customer, string? subject, string by)
    {
        lock (Gate)
        {
            var tickets = Read<Ticket>(TicketsPath);
            var t = new Ticket
            {
                Id = "T-" + Guid.NewGuid().ToString("N")[..8],
                Tenant = string.IsNullOrEmpty(tenant) ? "tenant-a" : tenant!,
                Customer = string.IsNullOrEmpty(customer) ? "created@example.invalid" : customer!,
                Subject = string.IsNullOrEmpty(subject) ? "R2 synthetic ticket" : subject!,
                Balance = 10m,
                LastAction = "created by " + by
            };
            tickets.Add(t);
            Write(TicketsPath, tickets);
            return t;
        }
    }

    public static Ticket? Delete(string ticketId, string by)
    {
        lock (Gate)
        {
            var tickets = Read<Ticket>(TicketsPath);
            var t = tickets.FirstOrDefault(x => x.Id == ticketId);
            if (t is null) return null;
            t.LastAction = "deleted by " + by;
            tickets.Remove(t);
            Write(TicketsPath, tickets);
            return t;
        }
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
