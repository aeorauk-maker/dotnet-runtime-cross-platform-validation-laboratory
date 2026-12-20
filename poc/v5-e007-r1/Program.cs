using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;

var mode = Environment.GetEnvironmentVariable("PROBE_MODE") ?? "form";
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews(options =>
{
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
    if (mode == "filterfix")
    {
        options.Filters.Add<MethodRewriteGuardFilter>();
    }
});
if (mode == "filterfix")
{
    builder.Services.AddTransient<MethodRewriteGuardFilter>();
}
builder.Services.AddAntiforgery();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, o =>
    {
        o.Cookie.Name = "probe_auth";
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = 401;
            return Task.CompletedTask;
        };
    })
    .AddCookie("None", o =>
    {
        o.Cookie.Name = "probe_auth_none";
        o.Cookie.SameSite = SameSiteMode.None;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = 401;
            return Task.CompletedTask;
        };
    });
builder.Services.AddAuthorization(o =>
{
    o.DefaultPolicy = new AuthorizationPolicyBuilder(
        CookieAuthenticationDefaults.AuthenticationScheme,
        "None").RequireAuthenticatedUser().Build();
});

var app = builder.Build();

if (mode == "repair")
{
    app.UseHttpMethodOverride(new HttpMethodOverrideOptions { FormFieldName = "_method" });
    app.UseRouting();
}
else if (mode == "header")
{
    app.UseHttpMethodOverride();
}
else
{
    app.UseHttpMethodOverride(new HttpMethodOverrideOptions { FormFieldName = "_method" });
}

var execLog = Environment.GetEnvironmentVariable("PROBE_EXEC_LOG") ?? "/tmp/v5e007-exec.log";
var reqLog = Environment.GetEnvironmentVariable("PROBE_REQ_LOG") ?? "/tmp/v5e007-req.log";

app.Use(async (ctx, next) =>
{
    var h = ctx.Request.Headers;
    System.IO.File.AppendAllText(reqLog,
        $"REQ mode={mode} method={ctx.Request.Method} path={ctx.Request.Path} user='{ctx.User.Identity?.Name}' auth={ctx.User.Identity?.IsAuthenticated} cookie={(h["Cookie"].Count > 0)} origin='{h["Origin"]}' sfs='{h["Sec-Fetch-Site"]}' fmode='{h["Sec-Fetch-Mode"]}' fdest='{h["Sec-Fetch-Dest"]}' ua='{h["User-Agent"]}'\n");
    await next();
});

app.MapGet("/ping", () => "PONG");
app.MapGet("/login", async (HttpContext ctx) =>
{
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, MakePrincipal());
    return Results.Text("LOGGED_IN_LAX");
});
app.MapGet("/login-none", async (HttpContext ctx) =>
{
    await ctx.SignInAsync("None", MakePrincipal());
    return Results.Text("LOGGED_IN_NONE");
});
app.MapControllers();

#if NET11_0
app.MapPost("/minimal/form", ([FromForm] string note, HttpContext ctx) =>
{
    System.IO.File.AppendAllText(execLog, $"MINIMAL note={note} method={ctx.Request.Method}\n");
    return Results.Text("MINIMAL_EXECUTED:" + note);
});
#endif

app.Run();

static ClaimsPrincipal MakePrincipal()
{
    var identity = new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, "victim"),
        new Claim(ClaimTypes.Role, "User")
    }, CookieAuthenticationDefaults.AuthenticationScheme);
    return new ClaimsPrincipal(identity);
}

[Route("probe")]
public class ProbeController : Controller
{
    private readonly string _execLog = Environment.GetEnvironmentVariable("PROBE_EXEC_LOG") ?? "/tmp/v5e007-exec.log";

    [Authorize]
    [HttpPost("auto/{id}")]
    public string Auto(string id)
    {
        System.IO.File.AppendAllText(_execLog,
            $"AUTO id={id} method={Request.Method} user={User.Identity?.Name} auth={User.Identity?.IsAuthenticated}\n");
        return $"AUTO_EXECUTED:{id}:{Request.Method}:{User.Identity?.Name}";
    }

    [Authorize]
    [HttpPost("strict/{id}")]
    [ValidateAntiForgeryToken]
    public string Strict(string id)
    {
        System.IO.File.AppendAllText(_execLog,
            $"STRICT id={id} method={Request.Method} user={User.Identity?.Name} auth={User.Identity?.IsAuthenticated}\n");
        return $"STRICT_EXECUTED:{id}:{Request.Method}:{User.Identity?.Name}";
    }

    [Authorize]
    [HttpGet("whoami")]
    public string WhoAmI() => $"user={User.Identity?.Name};auth={User.Identity?.IsAuthenticated}";

    [AllowAnonymous]
    [HttpGet("token")]
    public string Token([FromServices] IAntiforgery antiforgery)
    {
        var set = antiforgery.GetAndStoreTokens(HttpContext);
        return set.RequestToken ?? "";
    }
}

public sealed class MethodRewriteGuardFilter : IAsyncAuthorizationFilter, IOrderedFilter
{
    private readonly IAntiforgery _antiforgery;

    public MethodRewriteGuardFilter(IAntiforgery antiforgery)
    {
        _antiforgery = antiforgery;
    }

    public int Order => 999;

    public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
    {
        var method = context.HttpContext.Request.Method;
        if (!IsSafe(method))
        {
            return;
        }

        var methods = context.HttpContext.GetEndpoint()?.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods;
        if (methods is null || methods.Count == 0)
        {
            return;
        }

        foreach (var endpointMethod in methods)
        {
            if (string.Equals(endpointMethod, method, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        try
        {
            await _antiforgery.ValidateRequestAsync(context.HttpContext);
        }
        catch (AntiforgeryValidationException)
        {
            context.Result = new AntiforgeryValidationFailedResult();
        }
    }

    private static bool IsSafe(string method) =>
        HttpMethods.IsGet(method) ||
        HttpMethods.IsHead(method) ||
        HttpMethods.IsOptions(method) ||
        HttpMethods.IsTrace(method) ||
        HttpMethods.IsQuery(method);
}
