// H32-G — inert antiforgery-consumer differential.
// No network egress, no secrets, loopback only. Canaries are fixed strings.
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddRazorPages();
var app = builder.Build();

// Documented configuration: UseAntiforgery() must be added for token validation.
// UA=0 exercises the 11.0.1 auto-injected CsrfProtectionMiddleware path only.
if (Environment.GetEnvironmentVariable("UA") == "1")
{
    app.UseAntiforgery();
}

app.MapGet("/health", () => "OK");
app.MapGet("/token", (HttpContext ctx, IAntiforgery af) =>
{
    var tokens = af.GetAndStoreTokens(ctx);
    return Results.Json(new { token = tokens.RequestToken });
});
app.MapControllers();
app.MapRazorPages();
app.Run();

[Route("/ctl")]
public class CtlController : Controller
{
    [HttpPost("require")]
    [RequireAntiforgeryToken]
    public IActionResult Require()
    {
        Response.Headers["X-Canary"] = "CTL-REQUIRE";
        return Ok("CTL-REQUIRE");
    }

    [HttpPost("classic")]
    [ValidateAntiForgeryToken]
    public IActionResult Classic()
    {
        Response.Headers["X-Canary"] = "CTL-CLASSIC";
        return Ok("CTL-CLASSIC");
    }
}

// Controller-level opt-out + action-level opt-in (the MVC precedence shape).
[Route("/ctl2")]
[IgnoreAntiforgeryToken]
public class CtlIgnoreController : Controller
{
    [HttpPost("require")]
    [RequireAntiforgeryToken]
    public IActionResult Require()
    {
        Response.Headers["X-Canary"] = "CTL-IGN-REQUIRE";
        return Ok("CTL-IGN-REQUIRE");
    }
}
