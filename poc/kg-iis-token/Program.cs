using System.Diagnostics.EventLog;
using Microsoft.Extensions.Logging.EventLog;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseIISIntegration();
builder.Logging.AddEventLog(new EventLogSettings { SourceName = "KG-IIS-Probe", LogName = "Application" });
var app = builder.Build();
app.MapGet("/secret", () => "PROTECTED-CONTENT");
app.MapGet("/whoami", (HttpContext ctx) =>
{
    var user = ctx.User?.Identity?.Name ?? "null";
    var auth = ctx.User?.Identity?.IsAuthenticated.ToString() ?? "false";
    var proc = System.Security.Principal.WindowsIdentity.GetCurrent().Name;
    return $"user={user}; auth={auth}; process={proc}; env={Environment.UserName}";
});
app.Run();
