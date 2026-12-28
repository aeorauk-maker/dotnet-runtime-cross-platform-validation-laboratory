using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT") ?? "5403";
var key = Environment.GetEnvironmentVariable("LAB_JWT_KEY") ?? "SYNTH-JWT-SIGNING-KEY-0001-0002-0003";
var issuer = Environment.GetEnvironmentVariable("LAB_JWT_ISSUER") ?? "synth-issuer";
var audience = Environment.GetEnvironmentVariable("LAB_JWT_AUDIENCE") ?? "synth-vault";
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = issuer,
        ValidateAudience = true,
        ValidAudience = audience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key)),
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(5),
        RoleClaimType = "role",
        NameClaimType = "sub",
    };
});
builder.Services.AddAuthorization(o => o.AddPolicy("VaultReader", p => p.RequireClaim("role", "VaultReader")));
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/vault/secret", (HttpContext ctx) => Results.Json(new
{
    ok = true,
    caller = ctx.User.FindFirst("sub")?.Value,
    role = ctx.User.FindFirst("role")?.Value,
    scope = ctx.User.FindFirst("scope")?.Value,
    vaultSecret = "SYNTH-VAULT-SECRET-001",
})).RequireAuthorization("VaultReader");
app.MapGet("/vault/meta", () => Results.Json(new
{
    service = "synthetic-vault", framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
    jwtBearer = typeof(JwtBearerDefaults).Assembly.GetName().Version?.ToString(),
    processId = Environment.ProcessId,
}));
app.Run();
