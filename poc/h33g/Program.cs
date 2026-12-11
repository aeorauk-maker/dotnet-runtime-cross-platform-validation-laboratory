// Inert interceptor-identity completeness probe for the H33 G-11 arm.
// No secrets, no customer data, no private narrative. Loopback only.
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Services.AddSingleton(new Ctx { Tag = "DI" });
var app = builder.Build();

app.MapGet("/state", () => "STATE");
app.MapGet("/banner", () =>
    $"BANNER|fw={RuntimeInformation.FrameworkDescription}|rdg={Assembly.GetExecutingAssembly().GetTypes().Any(t => t.Name.Contains("GeneratedRouteBuilder"))}");

// P1: same delegate signature, binding source differs (Body first, Services second)
app.MapPost("/p1-body", ([FromBody] Ctx ctx) => "P1B:" + (ctx?.Tag ?? "NULL"));
app.MapPost("/p1-svc",  ([FromServices] Ctx ctx) => "P1S:" + (ctx?.Tag ?? "NULL"));

// C1 control: renamed parameters -> separate groups on every train
app.MapPost("/c1-body", ([FromBody] Ctx ctxA) => "C1B:" + (ctxA?.Tag ?? "NULL"));
app.MapPost("/c1-svc",  ([FromServices] Ctx ctxB) => "C1S:" + (ctxB?.Tag ?? "NULL"));

// P2: same symbol name + type, lookup name differs
app.MapPost("/p2-a", ([FromQuery(Name = "a")] string q) => "P2A:" + q);
app.MapPost("/p2-b", ([FromQuery(Name = "b")] string q) => "P2B:" + q);

// C2 control: renamed symbol names
app.MapPost("/c2-a", ([FromQuery(Name = "a")] string qA) => "C2A:" + qA);
app.MapPost("/c2-b", ([FromQuery(Name = "b")] string qB) => "C2B:" + qB);

// P3: same symbol name + type, empty-body optionality differs (Allow first)
app.MapPost("/p3-allow", ([FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] Ctx bx) => "P3A:" + (bx?.Tag ?? "NULL"));
app.MapPost("/p3-deny",  ([FromBody] Ctx bx) => "P3D:" + (bx?.Tag ?? "NULL"));

// C3 control: renamed parameters
app.MapPost("/c3-allow", ([FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] Ctx bxA) => "C3A:" + (bxA?.Tag ?? "NULL"));
app.MapPost("/c3-deny",  ([FromBody] Ctx bxB) => "C3D:" + (bxB?.Tag ?? "NULL"));

Console.WriteLine($"RUNTIME|{RuntimeInformation.FrameworkDescription}");
app.Run();

public class Ctx { public string Tag { get; set; } = "DI"; }
