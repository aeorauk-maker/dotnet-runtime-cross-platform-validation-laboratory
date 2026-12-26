// Minimal HTTP.sys Windows-auth probe: documented UseHttpSys + AddAuthentication(HttpSysDefaults.AuthenticationScheme).
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Server.HttpSys;
using System.Runtime.InteropServices;
using System.Security.Principal;

var b = WebApplication.CreateBuilder();
b.Logging.ClearProviders();
b.Services.AddAuthentication(HttpSysDefaults.AuthenticationScheme);
b.Services.AddAuthorization();
if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
{
    b.WebHost.UseHttpSys(o =>
    {
        o.Authentication.Schemes = AuthenticationSchemes.NTLM | AuthenticationSchemes.Negotiate;
        o.Authentication.AllowAnonymous = false;
    });
}
var app = b.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/me", (HttpContext c) =>
{
    string cur;
    try { using var w = WindowsIdentity.GetCurrent(); cur = w.Name; } catch (Exception e) { cur = "err:" + e.Message; }
    return $"{c.User.Identity?.Name}|{c.User.Identity?.AuthenticationType}|{c.Connection.Id}|{cur}";
});
app.MapGet("/who", (HttpContext c) => c.User.Identity?.Name ?? "-");
app.Run();
