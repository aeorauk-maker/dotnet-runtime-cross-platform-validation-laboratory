using Microsoft.AspNetCore.Server.HttpSys;
var mode = args.Length > 0 ? args[0] : "createorattach";
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpSys(options =>
{
    options.RequestQueueName = "l43queue";
    options.RequestQueueMode = mode == "create" ? RequestQueueMode.Create : RequestQueueMode.CreateOrAttach;
    options.UrlPrefixes.Add("http://localhost:5151/");
});
var app = builder.Build();
app.MapGet("/secret", () => "L43-VICTIM-SECRET-CANARY");
app.MapGet("/health", () => "victim-healthy");
Console.WriteLine($"L43_VICTIM_LISTENING queue=l43queue mode={mode} http://localhost:5151/");
app.Run();
