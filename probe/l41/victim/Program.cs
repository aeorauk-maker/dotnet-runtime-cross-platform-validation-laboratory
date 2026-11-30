using Microsoft.AspNetCore.Server.HttpSys;

if (args.Length > 0 && args[0] == "rawlisten")
{
    RawVictim.Run();
    return;
}
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpSys(options =>
{
    options.RequestQueueName = "l41victim";
    options.RequestQueueMode = RequestQueueMode.Create;
    options.UrlPrefixes.Add("http://localhost:5141/");
});
var app = builder.Build();
app.MapGet("/secret", () => "L41-VICTIM-CANARY-SECRET");
app.MapGet("/health", () => "victim-ok");
Console.WriteLine("VICTIM_LISTENING http://localhost:5141/ queue=l41victim");
app.Run();
