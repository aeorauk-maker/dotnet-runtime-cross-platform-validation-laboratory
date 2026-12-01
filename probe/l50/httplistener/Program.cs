using System.Net;
using System.Text;

int port = args.Length > 0 ? int.Parse(args[0]) : 5591;
string logPath = args.Length > 1 ? args[1] : @"C:\Users\Public\l50-httplistener.log";
File.WriteAllText(logPath, "HTTPLISTENER_START\n");
void Log(string s) { try { File.AppendAllText(logPath, s + "\n"); } catch { } }

var listener = new HttpListener();
listener.Prefixes.Add($"http://+:{port}/");
listener.AuthenticationSchemes = AuthenticationSchemes.NTLM; // NTLM-only so the client does not stall on Kerberos-first Negotiate for unknown SPNs
try
{
    listener.Start();
    Log($"LISTENING http://+:{port}/ IntegratedWindowsAuthentication");
}
catch (Exception e)
{
    Log("START_FAIL " + e.GetType().Name + " :: " + e.Message);
    return;
}
while (true)
{
    HttpListenerContext ctx;
    try { ctx = await listener.GetContextAsync(); }
    catch (Exception e) { Log("GETCTX_EX " + e.GetType().Name); continue; }
    var req = ctx.Request;
    var auth = req.Headers["Authorization"];
    Log($"REQUEST {req.HttpMethod} {req.Url} Host={req.Headers["Host"]} authHdr={(auth is null ? "none" : auth.Split(' ')[0] + " len=" + auth.Length)}");
    Log($"AUTHENTICATED IsAuthenticated={req.IsAuthenticated} User={ctx.User?.Identity?.Name ?? "(none)"} AuthType={ctx.User?.Identity?.AuthenticationType ?? "(none)"}");
    var body = Encoding.UTF8.GetBytes("L50-ATTACKER-RESPONSE");
    ctx.Response.StatusCode = 200;
    ctx.Response.ContentLength64 = body.Length;
    try { ctx.Response.OutputStream.Write(body); ctx.Response.Close(); } catch { }
    Log("RESPONDED_200");
}
