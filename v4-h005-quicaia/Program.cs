// V4-H005 local synthetic lab: QUIC vs SslStream server-side client-certificate validation
// and AIA (Authority Information Access) downloads. Synthetic PKI, loopback only.
using System.Collections.Concurrent;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

string? mode = args.Length > 0 ? args[0] : "both";
string runId = Guid.NewGuid().ToString("N")[..8];
Console.WriteLine($"runId={runId} mode={mode} runtime={Environment.Version} ({(OperatingSystem.IsMacOS() ? "macOS" : OperatingSystem.IsLinux() ? "Linux" : "other")})");

// ---- local HTTP sink that logs every request and serves the intermediate cert ----
var httpListener = new TcpListener(IPAddress.Loopback, 0);
httpListener.Start();
int httpPort = ((IPEndPoint)httpListener.LocalEndpoint).Port;
var hits = new List<string>();
var aiaResponses = new ConcurrentDictionary<string, byte[]>();
var hitsLock = new object();
var sinkCts = new CancellationTokenSource();
_ = Task.Run(async () =>
{
    while (!sinkCts.IsCancellationRequested)
    {
        TcpClient accepted;
        try { accepted = await httpListener.AcceptTcpClientAsync(sinkCts.Token); }
        catch { break; }
        _ = Task.Run(async () =>
        {
            try
            {
                using (accepted)
                {
                    NetworkStream ns = accepted.GetStream();
                    var buf = new byte[8192];
                    var sb = new StringBuilder();
                    while (!sb.ToString().Contains("\r\n\r\n"))
                    {
                        int n = await ns.ReadAsync(buf, 0, buf.Length);
                        if (n <= 0) break;
                        sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                        if (sb.Length > 16384) break;
                    }
                    string req = sb.ToString();
                    string firstLine = req.Split("\r\n")[0];
                    lock (hitsLock) { hits.Add(firstLine); }
                    Console.WriteLine($"HTTP-SINK-HIT: {firstLine}");
                    string path = firstLine.Split(' ').ElementAtOrDefault(1) ?? "/";
                    if (aiaResponses.TryGetValue(path, out byte[]? der))
                    {
                        string respDer = "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: " + der.Length + "\r\nConnection: close\r\n\r\n";
                        await ns.WriteAsync(Encoding.ASCII.GetBytes(respDer));
                        await ns.WriteAsync(der);
                    }
                    else
                    {
                        byte[] body = Encoding.ASCII.GetBytes("h005-aia-sink");
                        string resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
                        await ns.WriteAsync(Encoding.ASCII.GetBytes(resp));
                        await ns.WriteAsync(body);
                    }
                }
            }
            catch (Exception ex) { Console.WriteLine($"HTTP-SINK-ERR: {ex.GetType().Name}: {ex.Message}"); }
        });
    }
});

// ---- synthetic PKI ----
static X509Certificate2 MakeServerCert()
{
    using RSA rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
}

(X509Certificate2 root, X509Certificate2 intermediateCertWithKey, X509Certificate2 leafCertWithKey, string aiaUrl) MakeClientPki(string aiaUrl)
{
    // root CA
    using RSA rootKey = RSA.Create(2048);
    var rootReq = new CertificateRequest("CN=H005 Synthetic Root CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
    X509Certificate2 root = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(60));

    // intermediate CA (signed by root)
    using RSA interKey = RSA.Create(2048);
    var interReq = new CertificateRequest("CN=H005 Synthetic Intermediate CA", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
    interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    interReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(interReq.PublicKey, false));
    X509Certificate2 interPublicOnly = interReq.Create(root, DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(9));
    X509Certificate2 intermediateCertWithKey = interPublicOnly.CopyWithPrivateKey(interKey);
    aiaResponses[new Uri(aiaUrl).AbsolutePath] = intermediateCertWithKey.Export(X509ContentType.Cert);

    // leaf client certificate, AIA caIssuers points at the attacker sink
    using RSA leafKey = RSA.Create(2048);
    var leafReq = new CertificateRequest("CN=H005 Synthetic Client", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
    leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
    leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
    leafReq.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, new[] { aiaUrl }));
    X509Certificate2 leafPublicOnly = leafReq.Create(intermediateCertWithKey, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20), RandomNumberGenerator.GetBytes(9));
    X509Certificate2 leafCertWithKey = leafPublicOnly.CopyWithPrivateKey(leafKey);

    return (root, intermediateCertWithKey, leafCertWithKey, aiaUrl);
}

X509Certificate2 serverCert = MakeServerCert();

bool? lastDownloadPolicy = null;
string lastArm = "";
string? lastChainStatus = null;
SslPolicyErrors? lastErrors = null;

void RecordChain(string arm, X509Chain? chain, SslPolicyErrors errors)
{
    lastArm = arm;
    lastDownloadPolicy = chain?.ChainPolicy.DisableCertificateDownloads;
    lastChainStatus = chain is null ? null : string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()));
    lastErrors = errors;
    Console.WriteLine($"CHAIN-Observed arm={arm} DisableCertificateDownloads={chain?.ChainPolicy.DisableCertificateDownloads} errors={errors} chainStatus=[{lastChainStatus}] elements={chain?.ChainElements.Count}");
}

async Task<int> CountHits(string aiaUrl)
{
    string path = new Uri(aiaUrl).AbsolutePath;
    await Task.Delay(800);
    lock (hitsLock) { return hits.Count(h => h.Contains(path, StringComparison.Ordinal)); }
}

async Task RunSslStreamArm(string label)
{
    string aiaUrl = $"http://127.0.0.1:{httpPort}/aia-{label}-{runId}.cer";
    var pki = MakeClientPki(aiaUrl);
    using (X509Certificate2 root = pki.root, inter = pki.intermediateCertWithKey, leaf = pki.leafCertWithKey)
    {
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        int port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        Task<TcpClient> acceptTask = tcp.AcceptTcpClientAsync();

        var clientTcp = new TcpClient();
        await clientTcp.ConnectAsync(IPAddress.Loopback, port);
        using var clientNet = clientTcp.GetStream();
        using var sslClient = new SslStream(clientNet, false, (_, _, _, _) => true);
        var clientCertificateContext = SslStreamCertificateContext.Create(leaf, null, offline: true);
        TcpClient serverTcp = await acceptTask;
        using var serverNet = serverTcp.GetStream();
        using var sslServer = new SslStream(serverNet, false, (sender, cert, chain, errors) => { RecordChain(label, chain, errors); return true; });

        var clientAuth = sslClient.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            ClientCertificateContext = clientCertificateContext,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });
        var serverAuth = sslServer.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = serverCert,
            ClientCertificateRequired = true,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });
        try { await Task.WhenAll(clientAuth, serverAuth); }
        catch (Exception ex) { Console.WriteLine($"SSL-HANDSHAKE-ERR {ex.GetType().Name}: {ex.Message}"); }

        int n = await CountHits(aiaUrl);
        Console.WriteLine($"ARM {label}: policy={lastDownloadPolicy} aiaHits={n} chainStatus=[{lastChainStatus}] errors={lastErrors}");
        tcp.Stop();
    }
}

async Task RunQuicArm(string label, bool disableDownloads)
{
    if (!QuicListener.IsSupported)
    {
        Console.WriteLine($"ARM {label}: QUIC not supported on this platform");
        return;
    }
    string aiaUrl = $"http://127.0.0.1:{httpPort}/aia-{label}-{runId}.cer";
    var pki = MakeClientPki(aiaUrl);
    using (X509Certificate2 root = pki.root, inter = pki.intermediateCertWithKey, leaf = pki.leafCertWithKey)
    {
        var proto = new SslApplicationProtocol("h005-aia");
        var listenerOptions = new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = new List<SslApplicationProtocol> { proto },
            ConnectionOptionsCallback = (_, _, _) =>
            {
                var opts = new QuicServerConnectionOptions
                {
                    DefaultCloseErrorCode = 0,
                    DefaultStreamErrorCode = 0,
                    ServerAuthenticationOptions = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ApplicationProtocols = new List<SslApplicationProtocol> { proto },
                        ClientCertificateRequired = true,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        CertificateChainPolicy = disableDownloads
                            ? new X509ChainPolicy
                            {
                                RevocationMode = X509RevocationMode.NoCheck,
                                RevocationFlag = X509RevocationFlag.ExcludeRoot,
                                DisableCertificateDownloads = true,
                            }
                            : null,
                        RemoteCertificateValidationCallback = (sender, cert, chain, errors) => { RecordChain(label, chain, errors); return true; },
                    },
                };
                return ValueTask.FromResult(opts);
            },
        };
        await using QuicListener listener = await QuicListener.ListenAsync(listenerOptions);
        var acceptTask = listener.AcceptConnectionAsync();

        var clientCertificateContext = SslStreamCertificateContext.Create(leaf, null, offline: true);
        var clientOptions = new QuicClientConnectionOptions
        {
            RemoteEndPoint = listener.LocalEndPoint,
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = new List<SslApplicationProtocol> { proto },
                TargetHost = "localhost",
                ClientCertificateContext = clientCertificateContext,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        };
        try
        {
            await using QuicConnection client = await QuicConnection.ConnectAsync(clientOptions);
            await using QuicConnection server = await acceptTask;
            Console.WriteLine($"QUIC-CONNECTED {label}");
        }
        catch (Exception ex) { Console.WriteLine($"QUIC-HANDSHAKE-ERR {ex.GetType().Name}: {ex.Message}"); }

        int n = await CountHits(aiaUrl);
        Console.WriteLine($"ARM {label}: policy={lastDownloadPolicy} aiaHits={n} chainStatus=[{lastChainStatus}] errors={lastErrors}");
    }
}


async Task RunChainArm(string label, bool disable)
{
    string aiaUrl = $"http://127.0.0.1:{httpPort}/aia-{label}-{runId}.cer";
    var pki = MakeClientPki(aiaUrl);
    using X509Certificate2 root = pki.root, inter = pki.intermediateCertWithKey, leaf = pki.leafCertWithKey;
    var chain = new X509Chain();
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
    chain.ChainPolicy.DisableCertificateDownloads = disable;
    bool ok = chain.Build(leaf);
    RecordChain(label, chain, SslPolicyErrors.None);
    int n = await CountHits(aiaUrl);
    Console.WriteLine($"ARM {label}: built={ok} policy={chain.ChainPolicy.DisableCertificateDownloads} aiaHits={n} elements={chain.ChainElements.Count} status=[{string.Join(",", chain.ChainStatus.Select(s => s.Status))}]");
}

if (mode is "chain" or "both") { await RunChainArm("chain-default", false); await RunChainArm("chain-disabled", true); }
if (mode is "ssl" or "both") await RunSslStreamArm("ssl-inproc-" + mode);
if (mode is "quic" or "both")
{
    await RunQuicArm("quic-default-" + mode, false);
    await RunQuicArm("quic-fixed-" + mode, true);
}

Console.WriteLine("SUMMARY " + string.Join(" | ", hits));
sinkCts.Cancel();
httpListener.Stop();
