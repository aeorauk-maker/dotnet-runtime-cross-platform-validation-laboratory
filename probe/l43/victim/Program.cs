using Microsoft.AspNetCore.Server.HttpSys;
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpSys(options =>
{
    options.RequestQueueName = "l43queue";
    options.RequestQueueMode = RequestQueueMode.CreateOrAttach;
    options.UrlPrefixes.Add("http://localhost:5151/");
});
var app = builder.Build();
app.MapGet("/secret", () => "L43-VICTIM-SECRET-CANARY");
app.MapGet("/health", () => "victim-healthy");
Console.WriteLine("L43_VICTIM_LISTENING queue=l43queue http://localhost:5151/");
app.Run();
