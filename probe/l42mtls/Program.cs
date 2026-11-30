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


static byte[] Varint(int v)
{
    if (v < 64) return new[] { (byte)v };
    if (v < 16384) return new[] { (byte)(0x40 | (v >> 8)), (byte)(v & 0xff) };
    return new[] { (byte)(0x80 | (v >> 24)), (byte)((v >> 16) & 0xff), (byte)((v >> 8) & 0xff), (byte)(v & 0xff) };
}
static byte[] QpackIndexed(int staticIndex) => new[] { (byte)(0xC0 | staticIndex) };
static byte[] QpackLiteralStaticName(int staticNameIndex, string value)
{
    var namePart = new List<byte> { (byte)(0x50 | staticNameIndex) };
    var vb = Encoding.UTF8.GetBytes(value);
    namePart.Add((byte)vb.Length);
    namePart.AddRange(vb);
    return namePart.ToArray();
}
static byte[] Http3Frame(int type, byte[] payload)
{
    var t = Varint(type); var l = Varint(payload.Length);
    var all = new List<byte>(); all.AddRange(t); all.AddRange(l); all.AddRange(payload);
    return all.ToArray();
}

async Task<string> H3Request(QuicConnection conn)
{
    await using var stream = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional);
    var headers = new List<byte>();
    headers.Add(0x00); headers.Add(0x00); // QPACK field section prefix: RIC=0, DeltaBase=0
    headers.AddRange(QpackIndexed(17));  // :method GET
    headers.AddRange(QpackIndexed(23));  // :scheme https
    headers.AddRange(QpackLiteralStaticName(1, "/secret"));       // :path
    headers.AddRange(QpackLiteralStaticName(0, "localhost:5444")); // :authority
    var frame = Http3Frame(0x01, headers.ToArray());
    await stream.WriteAsync(frame);
    await stream.FlushAsync();
    var buf = new byte[8192];
    var read = await stream.ReadAsync(buf, 0, buf.Length);
    var text = Encoding.ASCII.GetString(buf, 0, read);
    var marker = text.IndexOf("MTLS-SECRET", StringComparison.Ordinal);
    return $"read={read} ascii={text.Replace("\r","").Replace("\n","")} MARKER={(marker >= 0 ? "FOUND" : "absent")}";
}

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
    try { Console.WriteLine("H3_NOCERT_REQUEST " + await H3Request(conn)); }
    catch (Exception ex) { Console.WriteLine("H3_NOCERT_REQUEST_FAIL " + ex.GetType().Name + " :: " + ex.Message); }
}
catch (Exception e) { Console.WriteLine("H3_NOCERT_REJECT " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

// 4) HTTP/3 QUIC with client cert -> expect success (positive control)
try
{
    await using var conn = await QuicConnection.ConnectAsync(QuicOpts(clientCert));
    Console.WriteLine($"H3_CERT_CONNECTED alpn={conn.NegotiatedApplicationProtocol}");
    try { Console.WriteLine("H3_CERT_REQUEST " + await H3Request(conn)); }
    catch (Exception ex) { Console.WriteLine("H3_CERT_REQUEST_FAIL " + ex.GetType().Name + " :: " + (ex.InnerException?.Message ?? ex.Message)); }
}
catch (Exception e) { Console.WriteLine("H3_CERT_FAIL " + e.GetType().Name + " :: " + (e.InnerException?.Message ?? e.Message)); }

await app.StopAsync();
Console.WriteLine("DONE");
