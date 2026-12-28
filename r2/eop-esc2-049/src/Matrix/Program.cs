using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT") ?? "5301";
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, TestAuthHandler>("Test", _ => { });
builder.Services.AddAuthorization(o => o.AddPolicy("OwnerOnly", p => p.RequireRole("Owner")));
var app = builder.Build();
var counters = new Dictionary<string, int>();
object gate = new();
void Inc(string key) { lock (gate) { counters[key] = counters.GetValueOrDefault(key) + 1; } }
int Code(HttpContext ctx)
{
    var s = ctx.Request.RouteValues.TryGetValue("code", out var v) ? v?.ToString() : null;
    s ??= ctx.Request.Query["code"].ToString();
    return int.TryParse(s, out var c) ? c : 403;
}
string C(HttpContext ctx) => Code(ctx).ToString();

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

// ---- filtered endpoints, every Map shape ----
app.MapGet("/m/get/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:get:{c}"); return Results.Text($"GETHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "get"));

app.MapGet("/m/async/{code}", async (HttpContext ctx) => { var c = C(ctx); await Task.Yield(); Inc($"h:async:{c}"); return Results.Text($"ASYNCHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "async"));

app.MapPost("/m/post/{code}", (HttpContext ctx, Item body) => { var c = C(ctx); Inc($"h:post:{c}"); return Results.Text($"POSTHANDLER:{c}:{body.Name}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "post"));

app.MapPut("/m/put/{code}", (HttpContext ctx, Item body) => { var c = C(ctx); Inc($"h:put:{c}"); return Results.Text($"PUTHDANDLER:{c}:{body.Name}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "put"));

app.MapDelete("/m/delete/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:delete:{c}"); return Results.Text($"DELETEHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "delete"));

app.MapMethods("/m/methods/{code}", new[] { "PATCH" }, (HttpContext ctx) => { var c = C(ctx); Inc($"h:methods:{c}"); return Results.Text($"METHODSHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "methods"));

var grp = app.MapGroup("/grp");
grp.MapGet("/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:group:{c}"); return Results.Text($"GROUPHANDLER:{c}"); });
grp.AddEndpointFilter(new DenyFilter(counters, gate, "group"));

app.MapGet("/m/two/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:two:{c}"); return Results.Text($"TWOHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "two"))
    .AddEndpointFilter(new NoopFilter(counters, gate, "two2"));

app.MapGet("/m/order/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:order:{c}"); return Results.Text($"ORDERHANDLER:{c}"); })
    .AddEndpointFilter(new PostDenyFilter(counters, gate, "order"));

app.MapGet("/m/reset/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:reset:{c}"); return Results.Text($"RESETHANDLER:{c}"); })
    .AddEndpointFilter(new SetThenResetFilter(counters, gate, "reset"));

app.MapGet("/m/400reset/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:400reset:{c}"); return Results.Text($"FOURHUNDREDRESETHANDLER:{c}"); })
    .AddEndpointFilter(new Set400ThenResetFilter(counters, gate, "400reset"));

app.MapGet("/m/nonext/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:nonext:{c}"); return Results.Text($"NEXTHANDLER:{c}"); })
    .AddEndpointFilter(new NoNextFilter(counters, gate, "nonext"));

// ---- stock authorization ordering controls ----
app.MapGet("/a/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:auth:{c}"); return Results.Text($"AUTHHANDLER:{c}"); })
    .RequireAuthorization("OwnerOnly")
    .AddEndpointFilter(new DenyFilter(counters, gate, "auth"));

app.MapGet("/a/filteronly/{code}", (HttpContext ctx) => { var c = C(ctx); Inc($"h:filteronly:{c}"); return Results.Text($"FILTERONLYHANDLER:{c}"); })
    .AddEndpointFilter(new DenyFilter(counters, gate, "filteronly"));

app.MapGet("/stats", () =>
{
    var asm = Assembly.GetEntryAssembly()!;
    var generated = asm.GetTypes().Where(t => t.Namespace == "Microsoft.AspNetCore.Http.Generated").Select(t => t.FullName).OrderBy(x => x).ToArray();
    lock (gate)
    {
        return Results.Json(new
        {
            counters = new Dictionary<string, int>(counters),
            generatedTypeCount = generated.Length,
            generatedTypes = generated,
            framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
            processId = Environment.ProcessId,
            user = Environment.UserName,
            uid = OperatingSystem.IsWindows() ? -1 : geteuid(),
        });
    }
});
app.Run();

static int geteuid() { try { return System.Diagnostics.Process.GetCurrentProcess().Id > 0 ? int.Parse(System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("id", "-u") { RedirectStandardOutput = true })!.StandardOutput.ReadToEnd().Trim()) : -1; } catch { return -1; } }

public sealed record Item(string Name);

public sealed class TestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public TestAuthHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder) : base(options, logger, encoder) { }
    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Test-Role", out var role)) return Task.FromResult(AuthenticateResult.NoResult());
        var claims = new[] { new Claim(ClaimTypes.Name, "tester"), new Claim(ClaimTypes.Role, role.ToString()) };
        var id = new ClaimsIdentity(claims, "Test");
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(id), "Test")));
    }
}

public sealed class DenyFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public DenyFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = ctx.HttpContext.Request.RouteValues.TryGetValue("code", out var v) ? int.Parse(v!.ToString()!) : int.Parse(ctx.HttpContext.Request.Query["code"].ToString());
        lock (_g) { _c[$"f:{_n}:{code}"] = _c.GetValueOrDefault($"f:{_n}:{code}") + 1; }
        ctx.HttpContext.Response.StatusCode = code;
        return await next(ctx);
    }
}
public sealed class NoopFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public NoopFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = ctx.HttpContext.Request.RouteValues.TryGetValue("code", out var v) ? int.Parse(v!.ToString()!) : 0;
        lock (_g) { _c[$"f:{_n}:{code}"] = _c.GetValueOrDefault($"f:{_n}:{code}") + 1; }
        return await next(ctx);
    }
}
public sealed class PostDenyFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public PostDenyFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = ctx.HttpContext.Request.RouteValues.TryGetValue("code", out var v) ? int.Parse(v!.ToString()!) : 403;
        lock (_g) { _c[$"f:{_n}:{code}"] = _c.GetValueOrDefault($"f:{_n}:{code}") + 1; }
        var r = await next(ctx);
        ctx.HttpContext.Response.StatusCode = code;
        return r;
    }
}
public sealed class SetThenResetFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public SetThenResetFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = ctx.HttpContext.Request.RouteValues.TryGetValue("code", out var v) ? int.Parse(v!.ToString()!) : 403;
        lock (_g) { _c[$"f:{_n}:{code}"] = _c.GetValueOrDefault($"f:{_n}:{code}") + 1; }
        ctx.HttpContext.Response.StatusCode = code;
        var r = await next(ctx);
        ctx.HttpContext.Response.StatusCode = 200;
        return r;
    }
}
public sealed class Set400ThenResetFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public Set400ThenResetFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        lock (_g) { _c[$"f:{_n}:0"] = _c.GetValueOrDefault($"f:{_n}:0") + 1; }
        ctx.HttpContext.Response.StatusCode = 400;
        var r = await next(ctx);
        ctx.HttpContext.Response.StatusCode = 200;
        return r;
    }
}
public sealed class NoNextFilter : IEndpointFilter
{
    private readonly Dictionary<string, int> _c; private readonly object _g; private readonly string _n;
    public NoNextFilter(Dictionary<string, int> c, object g, string n) { _c = c; _g = g; _n = n; }
    public ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var code = ctx.HttpContext.Request.RouteValues.TryGetValue("code", out var v) ? int.Parse(v!.ToString()!) : 403;
        lock (_g) { _c[$"f:{_n}:{code}"] = _c.GetValueOrDefault($"f:{_n}:{code}") + 1; }
        ctx.HttpContext.Response.StatusCode = code;
        return ValueTask.FromResult<object?>(Results.Text("FILTERED"));
    }
}
