using System.Collections.Concurrent;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var apiPort = 6101; var quicPort = 6102; var tlsPort = 6103; var noCertPort = 6104;
var counts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
var serverCert = CreateServerCert();
var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(k =>
{
    k.ListenAnyIP(apiPort, o => o.Protocols = HttpProtocols.Http1);
    k.ListenAnyIP(quicPort, o =>
    {
        o.Protocols = HttpProtocols.Http3;
        o.UseHttps(h => { h.ServerCertificate = serverCert; h.ClientCertificateMode = ClientCertificateMode.RequireCertificate; });
    });
    k.ListenAnyIP(tlsPort, o =>
    {
        o.Protocols = HttpProtocols.Http1;
        o.UseHttps(h => { h.ServerCertificate = serverCert; h.ClientCertificateMode = ClientCertificateMode.RequireCertificate; });
    });
    k.ListenAnyIP(noCertPort, o =>
    {
        o.Protocols = HttpProtocols.Http3;
        o.UseHttps(h => { h.ServerCertificate = serverCert; h.ClientCertificateMode = ClientCertificateMode.NoCertificate; });
    });
});
var app = builder.Build();
app.MapGet("/admin/{id}", (string id) => { counts.AddOrUpdate(id, 1, (_, n) => n + 1); return "ok"; });
app.MapGet("/counts", () => string.Join(",", counts.Select(p => $"{p.Key}={p.Value}")));
var runTask = app.RunAsync();
await Task.Delay(2000);
Console.WriteLine($"STARTED QUIC={QuicListener.IsSupported}");
for (int i = 0; i < 3; i++)
{
    var id = $"quic-mtls-{i}";
    var (leaf, inter) = CreateChain(i, $"http://127.0.0.1:{apiPort}/admin/{id}");
    var r = await QuicArm(serverCert, leaf, inter, quicPort, "h3", requireClientCert: true);
    await WaitCount(counts, id);
    Console.WriteLine($"ARM {id} result={r} fetch={Count(counts, id)}");
}
for (int i = 0; i < 3; i++)
{
    var id = $"tls-mtls-{i}";
    var (leaf, inter) = CreateChain(i, $"http://127.0.0.1:{apiPort}/admin/{id}");
    var r = await TlsArm(serverCert, leaf, inter, tlsPort);
    await WaitCount(counts, id);
    Console.WriteLine($"ARM {id} result={r} fetch={Count(counts, id)}");
}
for (int i = 0; i < 3; i++)
{
    var id = $"quic-nocert-{i}";
    var (leaf, inter) = CreateChain(i, $"http://127.0.0.1:{apiPort}/admin/{id}");
    var r = await QuicArm(serverCert, leaf, inter, noCertPort, "h3", requireClientCert: false);
    await WaitCount(counts, id);
    Console.WriteLine($"ARM {id} result={r} fetch={Count(counts, id)}");
}
Console.WriteLine("COUNTS " + string.Join(",", counts.Select(p => $"{p.Key}={p.Value}")));
await app.StopAsync();
try { await runTask; } catch { }

static int Count(ConcurrentDictionary<string,int> c, string id) => c.TryGetValue(id, out var n) ? n : 0;
static async Task WaitCount(ConcurrentDictionary<string,int> c, string id)
{
    for (int i = 0; i < 30; i++) { if (Count(c, id) > 0) return; await Task.Delay(200); }
}

static async Task<string> QuicArm(X509Certificate2 serverCert, X509Certificate2 clientCert, X509Certificate2 inter, int port, string alpn, bool requireClientCert)
{
    var protocol = new SslApplicationProtocol(alpn);
    var clientContext = SslStreamCertificateContext.Create(clientCert, new X509Certificate2Collection { inter }, offline: true);
    var options = new QuicClientConnectionOptions
    {
        RemoteEndPoint = new IPEndPoint(IPAddress.Loopback, port),
        DefaultCloseErrorCode = 0xE055,
        DefaultStreamErrorCode = 0xE055,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ApplicationProtocols = new List<SslApplicationProtocol> { protocol },
            ClientCertificateContext = clientContext,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
            CertificateChainPolicy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true }
        }
    };
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    QuicConnection? conn = null;
    try
    {
        conn = await QuicConnection.ConnectAsync(options, cts.Token);
        return "CONNECTED";
    }
    catch (Exception ex)
    {
        await Task.Delay(700);
        return "FAILED:" + ex.GetType().Name;
    }
    finally
    {
        if (conn is not null) await conn.DisposeAsync();
    }
}

static async Task<string> TlsArm(X509Certificate2 serverCert, X509Certificate2 clientCert, X509Certificate2 inter, int port)
{
    using var tcp = new TcpClient();
    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    try
    {
        await tcp.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        await using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        var clientContext = SslStreamCertificateContext.Create(clientCert, new X509Certificate2Collection { inter }, offline: true);
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ClientCertificateContext = clientContext,
            EnabledSslProtocols = SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            CertificateChainPolicy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true }
        };
        await ssl.AuthenticateAsClientAsync(options, cts.Token);
        return "CONNECTED";
    }
    catch (Exception ex)
    {
        await Task.Delay(700);
        return "FAILED:" + ex.GetType().Name;
    }
}

static X509Certificate2 CreateServerCert()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); san.AddIpAddress(IPAddress.Loopback); req.CertificateExtensions.Add(san.Build());
    var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    var pfx = cert.Export(X509ContentType.Pfx, "eop055-synthetic");
    return X509CertificateLoader.LoadPkcs12(pfx, "eop055-synthetic", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
}

static (X509Certificate2 Leaf, X509Certificate2 Inter) CreateChain(int i, string aiaUrl)
{
    var nb = DateTimeOffset.UtcNow.AddDays(-1); var na = DateTimeOffset.UtcNow.AddDays(30);
    using var rootKey = RSA.Create(2048);
    var rootReq = new CertificateRequest($"CN=EOP055 Probe Root {i}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    var root = rootReq.CreateSelfSigned(nb, na);
    using var interKey = RSA.Create(2048);
    var interReq = new CertificateRequest($"CN=EOP055 Probe Inter {i}", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    interReq.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, new[] { aiaUrl }));
    var inter = interReq.Create(root, nb, na, RandomNumberGenerator.GetBytes(16));
    using var leafKey = RSA.Create(2048);
    var leafReq = new CertificateRequest($"CN=EOP055 Probe Leaf {i}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
    var leaf = leafReq.Create(inter.CopyWithPrivateKey(interKey), nb, na, RandomNumberGenerator.GetBytes(16));
    var pfx = leaf.CopyWithPrivateKey(leafKey).Export(X509ContentType.Pfx, "eop055-synthetic");
    return (X509CertificateLoader.LoadPkcs12(pfx, "eop055-synthetic", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet),
            X509CertificateLoader.LoadCertificate(inter.Export(X509ContentType.Cert)));
}
