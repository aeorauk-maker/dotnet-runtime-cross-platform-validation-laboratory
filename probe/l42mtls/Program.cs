using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

static X509Certificate2 MakeCert(string cn, bool client)
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    if (client) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
    else req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName(cn); san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

var serverCert = MakeCert("localhost", false);
var clientCert = MakeCert("l42-client", true);
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseQuic();
builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Loopback, 5444, o =>
    {
        o.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
        o.UseHttps(h =>
        {
            h.ServerCertificate = serverCert;
            h.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            h.ClientCertificateValidation = (_, _, _) => true; // accept any client cert; require one
        });
    });
});
var app = builder.Build();
app.MapGet("/secret", () => "MTLS-SECRET");
try { await app.StartAsync(); Console.WriteLine("SERVER_STARTED https://localhost:5444/secret require-client-cert"); }
catch (Exception e) { Console.WriteLine("SERVER_FAIL " + e.GetType().Name + " :: " + e.Message); return; }

// 1) HTTP/2 without client cert -> expect reject
try
{
    var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
    using var c = new HttpClient(handler);
    using var req = new HttpRequestMessage(HttpMethod.Get, "https://127.0.0.1:5444/secret");
    req.Version = HttpVersion.Version20; req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    var r = await c.SendAsync(req);
    Console.WriteLine($"H2_NOCERT status={(int)r.StatusCode}");
}
catch (Exception e) { Console.WriteLine("H2_NOCERT_REJECT " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

// 2) HTTP/2 with client cert (base64 PFX via SslOptions.ClientCertificates)
try
{
    var handler = new SocketsHttpHandler
    {
        SslOptions =
        {
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
            ClientCertificates = new X509CertificateCollection { clientCert },
        },
    };
    using var c = new HttpClient(handler);
    using var req = new HttpRequestMessage(HttpMethod.Get, "https://127.0.0.1:5444/secret");
    req.Version = HttpVersion.Version20; req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    var r = await c.SendAsync(req);
    Console.WriteLine($"H2_CERT status={(int)r.StatusCode} body={await r.Content.ReadAsStringAsync()}");
}
catch (Exception e) { Console.WriteLine("H2_CERT_FAIL " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

static QuicClientConnectionOptions QuicOpts(X509Certificate2? cert)
{
    var o = new QuicClientConnectionOptions
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, 5444),
        DefaultCloseErrorCode = 0x0a,
        DefaultStreamErrorCode = 0x0a,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http3 },
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        },
    };
    if (cert != null) o.ClientAuthenticationOptions.ClientCertificates = new X509CertificateCollection { cert };
    return o;
}

// 3) HTTP/3 QUIC without client cert -> expect reject
try
{
    await using var conn = await QuicConnection.ConnectAsync(QuicOpts(null));
    Console.WriteLine($"H3_NOCERT_CONNECTED alpn={conn.NegotiatedApplicationProtocol}");
}
catch (Exception e) { Console.WriteLine("H3_NOCERT_REJECT " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

// 4) HTTP/3 QUIC with client cert -> expect success (positive control)
try
{
    await using var conn = await QuicConnection.ConnectAsync(QuicOpts(clientCert));
    Console.WriteLine($"H3_CERT_CONNECTED alpn={conn.NegotiatedApplicationProtocol}");
}
catch (Exception e) { Console.WriteLine("H3_CERT_FAIL " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

await app.StopAsync();
Console.WriteLine("DONE");
