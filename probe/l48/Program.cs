using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
var app = builder.Build();
app.MapGet("/secret", async (HttpContext ctx) =>
{
    var host = ctx.Request.Host.Host;
    var cert = await ctx.Connection.GetClientCertificateAsync();
    var hasCert = cert != null;
    return host == "secure.example.com"
        ? $"MTLS-SECRET host={host} hasCert={hasCert}"
        : $"PUBLIC host={host} hasCert={hasCert}";
});
app.MapGet("/health", () => "OK");
await app.StartAsync();
Console.WriteLine("L48_SERVER_STARTED https://127.0.0.1:5491");

string? clientPfx = Environment.GetEnvironmentVariable("L48_CLIENT_PFX");
X509Certificate2? clientCert = null;
if (clientPfx is not null && File.Exists(clientPfx))
{
    clientCert = X509CertificateLoader.LoadPkcs12FromFile(clientPfx, "test");
    Console.WriteLine("L48_CLIENT_CERT_LOADED");
}

async Task RunClient(string name, string sni, string hostHeader, bool useClientCert)
{
    try
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", 5491);
        using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        var sslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = sni,
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
        };
        if (useClientCert && clientCert is not null) sslOptions.ClientCertificates = new X509CertificateCollection { clientCert };
        try
        {
            await ssl.AuthenticateAsClientAsync(sslOptions);
        }
        catch (Exception e)
        {
            Console.WriteLine($"CASE {name}: TLS_REJECTED {e.GetType().Name} :: {e.Message}");
            return;
        }
        var req = Encoding.ASCII.GetBytes($"GET /secret HTTP/1.1\r\nHost: {hostHeader}\r\nConnection: close\r\n\r\n");
        await ssl.WriteAsync(req);
        var buf = new byte[8192];
        int n = await ssl.ReadAsync(buf);
        var resp = Encoding.ASCII.GetString(buf, 0, Math.Max(0, n)).Replace("\r", " ").Replace("\n", " | ");
        Console.WriteLine($"CASE {name}: HANDshake_OK resp={resp}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"CASE {name}: ERROR {e.GetType().Name} :: {e.Message}");
    }
}

await RunClient("A_sni_public_host_secure_nocert", "public.example.com", "secure.example.com", false);
await RunClient("B_sni_secure_host_secure_nocert", "secure.example.com", "secure.example.com", false);
await RunClient("C_sni_secure_host_secure_withcert", "secure.example.com", "secure.example.com", true);
await RunClient("D_sni_public_host_public_nocert", "public.example.com", "public.example.com", false);
await RunClient("E_sni_secure_host_public_withcert", "secure.example.com", "public.example.com", true);

await app.StopAsync();
Console.WriteLine("DONE");
