using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();

var order = Environment.GetEnvironmentVariable("E004_ORDER") ?? "before";
if (string.Equals(order, "after", StringComparison.OrdinalIgnoreCase))
{
    app.UseRouting();
    app.UseHttpMethodOverride();
}
else
{
    app.UseHttpMethodOverride();
    app.UseRouting();
}

app.MapGet("/health", () => Results.Text("E004_HEALTH_OK"));
app.MapDelete("/items/{id}", (HttpContext context, string id) =>
    Results.Text(ProbeMarker.Write(context, id, "minimal-api")));
app.MapPost("/post-only", (HttpContext context) => Results.Text($"E004_POST_OK method={context.Request.Method}"));
app.MapControllers();

app.Run();

public static class ProbeMarker
{
    public static string Write(HttpContext context, string id, string route)
    {
        var markerPath = Environment.GetEnvironmentVariable("E004_MARKER")
            ?? Path.Combine(AppContext.BaseDirectory, "marker.txt");
        var method = context.Request.Method;
        var header = context.Request.Headers["X-Http-Method-Override"].ToString();
        var identity = context.User.Identity;
        var authenticated = identity?.IsAuthenticated ?? false;
        var user = authenticated ? identity?.Name ?? "authenticated" : "anonymous";
        var line = $"E004_ENDPOINT_EXECUTED route={route} id={id} effective_method={method} header={header} user={user} authenticated={authenticated} utc={DateTime.UtcNow:O}";
        var dir = Path.GetDirectoryName(markerPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.AppendAllText(markerPath, line + Environment.NewLine, Encoding.UTF8);
        return line;
    }
}

[ApiController]
[Route("mvc")]
public class ProbeController : ControllerBase
{
    [HttpDelete("items/{id}")]
    public IActionResult Delete(string id) => Content(ProbeMarker.Write(HttpContext, id, "mvc-controller"));
}
