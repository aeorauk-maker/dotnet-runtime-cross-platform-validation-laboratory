using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using System.Net.Quic;
using System.Net.Security;

static X509Certificate2 MakeCert()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

Console.WriteLine("QUIC_LISTENER_SUPPORTED=" + TryQuicSupport());
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseQuic();
builder.Logging.SetMinimumLevel(LogLevel.Debug);
builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Loopback, 5443, o =>
    {
        o.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
        o.UseHttps(MakeCert());
    });
});
var app = builder.Build();
app.MapGet("/q3", () => "HTTP3-OK");
try
{
    await app.StartAsync();
    Console.WriteLine("KESTREL_STARTED_HTTP3 https://localhost:5443/q3");
}
catch (Exception e)
{
    Console.WriteLine("KESTREL_START_FAIL " + e.GetType().FullName + " :: " + e.Message);
    return;
}
try
{
    var handler = new SocketsHttpHandler
    {
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    };
    using var client = new HttpClient(handler);
    using var req = new HttpRequestMessage(HttpMethod.Get, "https://localhost:5443/q3");
    req.Version = HttpVersion.Version30;
    req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    var resp = await client.SendAsync(req);
    Console.WriteLine($"HTTP3_REQUEST status={(int)resp.StatusCode} version={resp.Version} body={await resp.Content.ReadAsStringAsync()}");
}
catch (Exception e)
{
    Console.WriteLine("HTTP3_REQUEST_FAIL " + e.GetType().FullName + " :: " + e.Message);
    Console.WriteLine("INNER=" + e.InnerException?.GetType().FullName + " :: " + e.InnerException?.Message);
}
try
{
    var quicOptions = new QuicClientConnectionOptions
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, 5443),
        DefaultCloseErrorCode = 0x0a,
        DefaultStreamErrorCode = 0x0a,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http3 },
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        },
    };
    await using var conn = await QuicConnection.ConnectAsync(quicOptions);
    Console.WriteLine("RAW_QUIC_OK alpn=" + conn.NegotiatedApplicationProtocol.ToString());
}
catch (Exception e)
{
    Console.WriteLine("RAW_QUIC_FAIL " + e.GetType().FullName + " :: " + e.Message);
}
await app.StopAsync();
Console.WriteLine("DONE");

static string TryQuicSupport()
{
    try
    {
        var t = Type.GetType("System.Net.Quic.QuicListener, System.Net.Quic");
        if (t == null) return "TYPE_MISSING";
        var p = t.GetProperty("IsSupported");
        return p != null ? p.GetValue(null)?.ToString() ?? "NULL" : "PROP_MISSING";
    }
    catch (Exception e) { return "EX:" + e.GetType().Name; }
}
