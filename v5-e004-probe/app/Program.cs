using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// Explicit pipeline order: transform, then route, then endpoint.
app.UseHttpMethodOverride();
app.UseRouting();

app.MapGet("/health", () => Results.Text("E004_HEALTH_OK"));

app.MapDelete("/items/{id}", (HttpContext context, string id) =>
{
    var markerPath = Environment.GetEnvironmentVariable("E004_MARKER")
        ?? Path.Combine(AppContext.BaseDirectory, "marker.txt");
    var method = context.Request.Method;
    var header = context.Request.Headers["X-Http-Method-Override"].ToString();
    var identity = context.User.Identity;
    var authenticated = identity?.IsAuthenticated ?? false;
    var user = authenticated ? identity?.Name ?? "authenticated" : "anonymous";
    var line = $"E004_ENDPOINT_EXECUTED route=DELETE id={id} effective_method={method} header={header} user={user} authenticated={authenticated} utc={DateTime.UtcNow:O}";
    var dir = Path.GetDirectoryName(markerPath);
    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    File.AppendAllText(markerPath, line + Environment.NewLine, Encoding.UTF8);
    return Results.Text(line);
});

app.MapPost("/post-only", (HttpContext context) => Results.Text($"E004_POST_OK method={context.Request.Method}"));

app.Run();
