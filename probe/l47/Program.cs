using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;

static X509Certificate2 MakeCert()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Error);
builder.WebHost.UseQuic();
builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Loopback, 5481, o =>
    {
        o.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
        o.UseHttps(MakeCert());
    });
});
var app = builder.Build();
app.MapGet("/secret", () => "L47-SECRET");
await app.StartAsync();
Console.WriteLine("L47_SERVER_STARTED self-signed HTTP/3 on 127.0.0.1:5481");

static QuicClientConnectionOptions Opts(bool setCallback, bool acceptAny, string targetHost = "localhost")
{
    var o = new QuicClientConnectionOptions
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, 5481),
        DefaultCloseErrorCode = 0x0a,
        DefaultStreamErrorCode = 0x0a,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http3 },
        },
    };
    if (setCallback)
    {
        o.ClientAuthenticationOptions.RemoteCertificateValidationCallback = (_, _, _, _) => acceptAny;
    }
    return o;
}

async Task<string> Try(string name, bool setCallback, bool acceptAny, string targetHost = "localhost")
{
    try
    {
        await using var conn = await QuicConnection.ConnectAsync(Opts(setCallback, acceptAny, targetHost));
        return $"{name}: CONNECTED alpn={conn.NegotiatedApplicationProtocol}";
    }
    catch (Exception e)
    {
        var detail = e.ToString().Replace("\n", " | ").Replace("\r", " ");
        return $"{name}: FAIL {detail}";
    }
}

Console.WriteLine(await Try("H3_DEFAULT_VALIDATION", setCallback: false, acceptAny: false));
Console.WriteLine(await Try("H3_ACCEPT_ANY_CONTROL", setCallback: true, acceptAny: true));
Console.WriteLine(await Try("H3_REJECT_CONTROL", setCallback: true, acceptAny: false));
Console.WriteLine(await Try("H3_WRONG_HOST_ACCEPT_ANY", setCallback: true, acceptAny: true, targetHost: "wrong.example"));
Console.WriteLine(await Try("H3_DEFAULT_WRONG_HOST", setCallback: false, acceptAny: false, targetHost: "wrong.example"));

// HTTP/2 baseline over TCP with default validation
try
{
    var handler = new SocketsHttpHandler();
    using var c = new HttpClient(handler);
    using var req = new HttpRequestMessage(HttpMethod.Get, "https://127.0.0.1:5481/secret");
    req.Version = HttpVersion.Version20;
    req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    var r = await c.SendAsync(req);
    Console.WriteLine($"H2_DEFAULT_VALIDATION: status={(int)r.StatusCode}");
}
catch (Exception e) { Console.WriteLine($"H2_DEFAULT_VALIDATION: FAIL {e.GetType().Name} :: {(e.InnerException?.Message ?? e.Message)}"); }

await app.StopAsync();
Console.WriteLine("DONE");
