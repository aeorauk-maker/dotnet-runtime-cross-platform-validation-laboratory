using System.Net.Http.Json;
using System.Security.Principal;
using System.Text.Json;
using Eop458;
using Microsoft.Extensions.Hosting.WindowsServices;

if (args.Length > 0 && args[0] == "client")
    return ClientMain(args);

return Host(args);

static int ClientMain(string[] args)
{
    // client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <baseUrl>
    if (args.Length < 10)
    {
        Console.Error.WriteLine("usage: client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <baseUrl>");
        return 2;
    }
    string arm = args[1];
    int rounds = int.Parse(args[2]);
    string outFile = args[3];
    string hookPath = args[4];
    string hookLog = args[5];
    string selfLog = args[6];
    string dotnetPath = args[7];
    string selfDll = args[8];
    string baseUrl = args[9];

    string caller = (Environment.MachineName + "\\" + Environment.UserName);
    Console.WriteLine($"CLIENT arm={arm} rounds={rounds} identity={caller} isAdmin={(OperatingSystem.IsWindows() && new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))} isSystem={(OperatingSystem.IsWindows() && WindowsIdentity.GetCurrent().IsSystem)} runtime={Environment.Version} broker={baseUrl}");

    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(240) };
    return ClientCases.Run(arm, rounds, outFile, hookPath, hookLog, selfLog, dotnetPath, selfDll, r =>
    {
        if (string.IsNullOrEmpty(r.Caller)) r.Caller = caller;
        using var content = new StringContent(JsonSerializer.Serialize(r, JsonOpts.Options), System.Text.Encoding.UTF8, "application/json");
        using var resp = http.PostAsync(baseUrl.TrimEnd('/') + "/setenv", content).GetAwaiter().GetResult();
        string body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        if (!resp.IsSuccessStatusCode) return new Response { Ok = false, Detail = "http-" + (int)resp.StatusCode + ":" + body };
        return JsonSerializer.Deserialize<Response>(body, JsonOpts.Options) ?? new Response { Detail = "empty-response" };
    });
}

static int Host(string[] args)
{
    var builder = WebApplication.CreateBuilder(args);
    if (OperatingSystem.IsWindows())
        builder.Host.UseWindowsService();

    string cfgPath = builder.Configuration["config"] ?? "";
    BrokerConfig cfg = BrokerConfig.Load(cfgPath);

    // Stock service startup: clear any inherited startup hook, then record the synthetic
    // tenant context paths the modeled app uses. The broker itself never sets the hook.
    try { Environment.SetEnvironmentVariable("DOTNET_STARTUP_HOOKS", null); } catch { }
    try { Environment.SetEnvironmentVariable("EOP458_HOOK_LOG", cfg.HookLog); } catch { }
    try { if (!string.IsNullOrEmpty(cfg.AdminPassword)) Environment.SetEnvironmentVariable("EOP458_R2_ADMIN_PW", cfg.AdminPassword); } catch { }

    string brokerName = Environment.UserName;
    bool brokerIsSystem = Environment.UserName == "root";
    if (OperatingSystem.IsWindows())
    {
        using var wi = WindowsIdentity.GetCurrent();
        brokerName = wi.Name;
        brokerIsSystem = wi.IsSystem;
    }

    var app = builder.Build();
    app.MapGet("/ping", () => Results.Text("pong"));
    app.MapPost("/setenv", (Request req) =>
    {
        string caller = string.IsNullOrEmpty(req.Caller) ? "anonymous" : req.Caller!;
        Response resp;
        try
        {
            resp = Engine.Handle(req, cfg, caller, brokerName, Environment.Version.ToString(), brokerIsSystem);
        }
        catch (Exception ex)
        {
            resp = new Response { Ok = false, Reason = "exception", Detail = ex.GetType().Name + ": " + ex.Message };
        }
        return Results.Json(resp, JsonOpts.Options);
    });
    app.Run();
    return 0;
}
