using System.Net;
var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 5471));
var app = builder.Build();
app.MapGet("/secret", (HttpContext ctx) =>
{
    var auth = ctx.Request.Headers.Authorization.ToString();
    Console.WriteLine($"VICTIM_SECRET auth={auth}");
    return "L45-VICTIM-" + (auth.Length > 0 ? "AUTH-SEEN" : "NOAUTH");
});
app.MapGet("/health", () => "L45-VICTIM-HEALTH");
Console.WriteLine("L45_VICTIM_LISTENING http://127.0.0.1:5471");
app.Run();
