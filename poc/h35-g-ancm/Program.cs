// H35 G-lane inert probe: ANCM V2 out-of-process -> Kestrel request-framing hop.
// Reports exactly what the backend request looks like after the client's framing
// headers (Transfer-Encoding / Content-Length) crossed the IIS/ANCM process
// boundary, and how many body bytes (and which bytes) the backend actually sees.
// Inert: loopback only, bounded reads, no files, no external traffic, no secrets.
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

Console.WriteLine($"ENV os={Environment.OSVersion.VersionString} runtime={Environment.Version} " +
    $"fw={RuntimeInformation.FrameworkDescription} pid={Environment.ProcessId}");

var builder = WebApplication.CreateBuilder(args);
// Keep the console logger: a request that reaches Kestrel without the ANCM
// pairing token is logged at Error by IISMiddleware, which lands in the ANCM
// stdout log and is the canary for an out-of-band backend request.
builder.Logging.SetMinimumLevel(LogLevel.Warning);
// No-op unless ANCM set ASPNETCORE_PORT/APPL_PATH/TOKEN (i.e. only when hosted
// out-of-process behind IIS). Explicit call keeps this probe on the shipped path.
builder.WebHost.UseIISIntegration();
var app = builder.Build();

app.MapMethods("/probe", new[] { "GET", "POST", "PUT" }, ProbeAsync);
app.MapGet("/version", (HttpContext ctx) => Results.Text(
    $"VERSION runtime={Environment.Version} fw={RuntimeInformation.FrameworkDescription} pid={Environment.ProcessId}"));

app.Run();

static async Task ProbeAsync(HttpContext ctx)
{
    var marker = ctx.Request.Query["m"].ToString();
    var detection = ctx.Features.Get<IHttpRequestBodyDetectionFeature>();
    bool? canHave = detection?.CanHaveBody;

    var headers = ctx.Request.Headers;
    var hasContentLength = headers.ContainsKey("Content-Length");
    var contentLength = headers.ContentLength?.ToString() ?? "";
    var hasXContentLength = headers.ContainsKey("X-Content-Length");
    var xContentLength = headers["X-Content-Length"].ToString();
    var transferEncoding = headers.TransferEncoding.ToString();
    var teCount = headers.TransferEncoding.Count;

    var body = new MemoryStream();
    long bodyBytes = 0;
    var bodyErr = "";
    string readState = "eof";
    try
    {
        var buffer = new byte[8192];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        while (bodyBytes <= 100_000)
        {
            var read = await ctx.Request.Body.ReadAsync(buffer, cts.Token);
            if (read <= 0)
            {
                break;
            }
            body.Write(buffer, 0, read);
            bodyBytes += read;
        }
        readState = "ok";
    }
    catch (OperationCanceledException)
    {
        readState = "TIMEOUT";
        bodyErr = "Cancelled";
    }
    catch (Exception ex)
    {
        readState = "EX";
        bodyErr = ex.GetType().Name;
    }

    var hex = Convert.ToHexString(body.ToArray());
    if (hex.Length > 200)
    {
        hex = hex.Substring(0, 200) + "..";
    }

    var line = new StringBuilder()
        .Append("PROBE m=").Append(marker)
        .Append(" runtime=").Append(Environment.Version.ToString())
        .Append(" proto=").Append(ctx.Request.Protocol)
        .Append(" method=").Append(ctx.Request.Method)
        .Append(" te=[").Append(transferEncoding).Append(']')
        .Append(" te_lines=").Append(teCount)
        .Append(" cl_present=").Append(hasContentLength ? "1" : "0")
        .Append(" cl=[").Append(contentLength).Append(']')
        .Append(" xcl_present=").Append(hasXContentLength ? "1" : "0")
        .Append(" xcl=[").Append(xContentLength).Append(']')
        .Append(" canhave=").Append(canHave is null ? "null" : (canHave.Value ? "true" : "false"))
        .Append(" body_bytes=").Append(bodyBytes)
        .Append(" read=").Append(readState)
        .Append(" body_err=").Append(bodyErr)
        .Append(" body_hex=").Append(hex)
        .ToString();

    Console.WriteLine(line);
    ctx.Response.ContentType = "text/plain";
    await ctx.Response.WriteAsync(line);
}
