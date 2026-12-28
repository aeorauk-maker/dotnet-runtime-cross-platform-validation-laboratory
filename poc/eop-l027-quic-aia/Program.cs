using System.Collections.Concurrent;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

if (args.Length > 0 && args[0] == "chain-only")
{
    using var httpOnly = new MiniAiaServer();
    var bundle = CreateChain(httpOnly, "chain-default", includeAia: true);
    using var leaf = bundle.Client;
    using var intermediate = bundle.Intermediate;
    foreach (var disable in new[] { true, false })
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = disable;
        chain.ChainPolicy.ExtraStore.Add(intermediate);
        var ok = chain.Build(leaf);
        Console.WriteLine($"CHAIN_DEFAULT disable={disable} build={ok} fetches={httpOnly.CountFor("chain-default")} status={string.Join(',', chain.ChainStatus.Select(s => s.Status))}");
    }
    return;
}

Console.WriteLine($"FRAMEWORK={RuntimeInformation.FrameworkDescription} OS={RuntimeInformation.OSDescription} QUIC={QuicListener.IsSupported}");
if (!QuicListener.IsSupported)
{
    Console.WriteLine("QUIC_UNSUPPORTED");
    Environment.ExitCode = 2;
    return;
}

using var http = new MiniAiaServer();
using var serverCert = CreateServerCert();
var results = new Dictionary<string, object>();
var allExpected = true;

var arms = new (string Arm, bool UseCallback, bool DisableDownloads, bool IncludeAia, int Iterations, bool RequireClientCert)[]
{
    ("armA-cb", true, false, true, 20, true),      // default chain policy + permissive app callback
    ("armB-default", false, false, true, 20, true), // stock server, default validation (handshake fails)
    ("armC-nodl-cb", true, true, true, 20, true),   // control: custom policy disables downloads + callback
    ("armD-nodl", false, true, true, 20, true),     // control: custom policy disables downloads, stock validation
    ("armE-noaia", true, false, false, 5, true),    // control: client cert with no AIA extension
    ("armF-noreq", false, false, true, 5, false),   // control: server does not request a client cert
    ("armG-admin", true, false, true, 5, true),     // internal admin endpoint reached only via server AIA fetch, permissive callback
    ("armH-admin-default", false, false, true, 5, true), // stock default validation, no callback, admin URL via AIA
};

foreach (var arm in arms)
{
    int connected = 0, failed = 0, fetch = 0, noFetch = 0, observedFalse = 0, observedTrue = 0;
    var outcomes = new List<string>();
    for (int i = 1; i <= arm.Iterations; i++)
    {
        var id = $"{arm.Arm}-{i}";
        var aiaPath = arm.Arm is "armG-admin" or "armH-admin-default" ? $"admin/promote-{id}" : null;
        var bundle = CreateChain(http, id, arm.IncludeAia, aiaPath);
        using var clientCert = bundle.Client;
        using var intermediateCert = bundle.Intermediate;
        X509ChainPolicy? policy = arm.DisableDownloads
            ? new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true }
            : null;
        int observed = 0; // 0 unknown, 1 false, 2 true
        RemoteCertificateValidationCallback? callback = arm.UseCallback
            ? (_, _, chain, _) =>
            {
                Interlocked.Exchange(ref observed, chain is null ? 0 : (chain.ChainPolicy.DisableCertificateDownloads ? 2 : 1));
                return true;
            }
            : null;

        var outcome = await RunQuicArm(serverCert, clientCert, intermediateCert, policy, callback, arm.RequireClientCert);
        var fetches = http.CountFor(id);
        if (outcome == "CONNECTED") connected++; else failed++;
        if (fetches > 0) fetch++; else noFetch++;
        if (observed == 1) observedFalse++;
        if (observed == 2) observedTrue++;
        outcomes.Add($"id={id} outcome={outcome} fetches={fetches} observedDisableDownloads={(observed == 2 ? "true" : observed == 1 ? "false" : "unset")}");
        await Task.Delay(100);
    }

    var armSummary = new
    {
        iterations = arm.Iterations,
        connected,
        failed,
        aia_fetch = fetch,
        no_aia_fetch = noFetch,
        observed_disable_downloads_false = observedFalse,
        observed_disable_downloads_true = observedTrue,
        sample = outcomes[0]
    };
    results[arm.Arm] = armSummary;
    allExpected &= arm.Arm switch
    {
        "armA-cb" => connected == arm.Iterations && fetch == arm.Iterations && observedFalse == arm.Iterations,
        "armB-default" => failed == arm.Iterations && fetch == arm.Iterations,
        "armC-nodl-cb" => connected == arm.Iterations && noFetch == arm.Iterations && observedTrue == arm.Iterations,
        "armD-nodl" => failed == arm.Iterations && noFetch == arm.Iterations,
        "armE-noaia" => connected == arm.Iterations && noFetch == arm.Iterations,
        "armF-noreq" => connected == arm.Iterations && noFetch == arm.Iterations,
        "armG-admin" => fetch == arm.Iterations,
        "armH-admin-default" => failed == arm.Iterations && fetch == arm.Iterations,
        _ => false
    };
    Console.WriteLine($"ARM {arm.Arm} {JsonSerializer.Serialize(armSummary)}");
    foreach (var line in outcomes.Take(3)) Console.WriteLine($"SAMPLE {line}");
}

allExpected &= http.GetAdminPromotions() == 10;
Console.WriteLine($"ADMIN_PROMOTIONS={http.GetAdminPromotions()} ADMIN_STATE={http.GetAdminState()}");
Console.WriteLine("RESULT " + JsonSerializer.Serialize(new
{
    framework = RuntimeInformation.FrameworkDescription,
    os = RuntimeInformation.OSDescription,
    quic_supported = QuicListener.IsSupported,
    admin_promotions = http.GetAdminPromotions(),
    admin_state = http.GetAdminState(),
    http_requests = http.AllRequests().Take(30).ToArray(),
    arms = results
}));
Console.WriteLine(allExpected ? "VERDICT=CONFIRMED_QUIC_AIA_FETCH_AND_ADMIN" : "VERDICT=UNEXPECTED");
Console.WriteLine("DONE");
Environment.ExitCode = allExpected ? 0 : 3;

static async Task<string> RunQuicArm(X509Certificate2 serverCert, X509Certificate2 clientCert, X509Certificate2 intermediateCert, X509ChainPolicy? policy, RemoteCertificateValidationCallback? callback, bool requireClientCert)
{
    var protocol = new SslApplicationProtocol("eop-l027-aia");
    var serverOptions = new QuicServerConnectionOptions
    {
        DefaultCloseErrorCode = 0xE024,
        DefaultStreamErrorCode = 0xE024,
        ServerAuthenticationOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = serverCert,
            ApplicationProtocols = new List<SslApplicationProtocol> { protocol },
            ClientCertificateRequired = requireClientCert,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            CertificateChainPolicy = policy,
            RemoteCertificateValidationCallback = callback
        }
    };
    QuicListener listener;
    try
    {
        listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = new List<SslApplicationProtocol> { protocol },
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(serverOptions)
        });
    }
    catch (Exception ex)
    {
        return "LISTEN_FAILED:" + ex.GetType().Name;
    }

    await using (listener)
    {
        var acceptTask = listener.AcceptConnectionAsync().AsTask();
        var clientContext = SslStreamCertificateContext.Create(clientCert, new X509Certificate2Collection { intermediateCert }, offline: true);
        var clientOptions = new QuicClientConnectionOptions
        {
            DefaultCloseErrorCode = 0xE025,
            DefaultStreamErrorCode = 0xE025,
            RemoteEndPoint = listener.LocalEndPoint,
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
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        QuicConnection? client = null;
        QuicConnection? server = null;
        try
        {
            client = await QuicConnection.ConnectAsync(clientOptions, cts.Token);
            server = await acceptTask.WaitAsync(cts.Token);
            return "CONNECTED";
        }
        catch (Exception ex)
        {
            // Give the server-side validation a moment to complete any AIA fetch before returning.
            await Task.Delay(500);
            return "FAILED:" + ex.GetType().Name;
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            if (server is not null) await server.DisposeAsync();
            _ = acceptTask.ContinueWith(t => { _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
        }
    }
}

static X509Certificate2 CreateServerCert()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    var pfx = cert.Export(X509ContentType.Pfx, "eop-l027-synthetic");
    return X509CertificateLoader.LoadPkcs12(pfx, "eop-l027-synthetic", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
}

static ChainBundle CreateChain(MiniAiaServer http, string id, bool includeAia, string? aiaPathOverride = null)
{
    var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
    var notAfter = DateTimeOffset.UtcNow.AddDays(30);
    using var rootKey = RSA.Create(2048);
    var rootReq = new CertificateRequest($"CN=EOP L027 Root {id}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
    var root = rootReq.CreateSelfSigned(notBefore, notAfter);

    using var interKey = RSA.Create(2048);
    var interReq = new CertificateRequest($"CN=EOP L027 Intermediate {id}", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    interReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(interReq.PublicKey, false));
    if (includeAia)
    {
        var interAia = $"http://127.0.0.1:{http.Port}/{aiaPathOverride ?? $"root-{id}.der"}";
        interReq.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, new[] { interAia }));
    }
    var inter = interReq.Create(root, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
    var interWithKey = inter.CopyWithPrivateKey(interKey);

    using var leafKey = RSA.Create(2048);
    var leafReq = new CertificateRequest($"CN=EOP L027 Client {id}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
    leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
    var leaf = leafReq.Create(interWithKey, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
    var leafWithKey = leaf.CopyWithPrivateKey(leafKey);
    var pfx = leafWithKey.Export(X509ContentType.Pfx, "eop-l027-synthetic");
    var client = X509CertificateLoader.LoadPkcs12(pfx, "eop-l027-synthetic", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

    http.AddAsset($"intermediate-{id}.der", inter.Export(X509ContentType.Cert));
    http.AddAsset($"root-{id}.der", root.Export(X509ContentType.Cert));
    var intermCopy = X509CertificateLoader.LoadCertificate(inter.Export(X509ContentType.Cert));
    return new ChainBundle(client, intermCopy);
}

sealed record ChainBundle(X509Certificate2 Client, X509Certificate2 Intermediate);

sealed class MiniAiaServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, byte[]> _assets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _requests = new(StringComparer.Ordinal);
    private int _adminPromotions;
    private string _adminState = "none";
    public int Port { get; }
    public MiniAiaServer()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = Task.Run(AcceptLoopAsync);
    }
    public void AddAsset(string name, byte[] der) => _assets[name] = der;
    public int GetAdminPromotions() => Volatile.Read(ref _adminPromotions);
    public string GetAdminState() => Volatile.Read(ref _adminState);
    public int CountFor(string id)
    {
        int total = 0;
        foreach (var pair in _requests)
        {
            if (pair.Key.Contains(id, StringComparison.Ordinal)) total += pair.Value;
        }
        return total;
    }
    public string[] AllRequests() => _requests.Select(p => $"{p.Key}={p.Value}").ToArray();
    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
            catch { break; }
            _ = Task.Run(() => HandleAsync(client));
        }
    }
    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                var buffer = new byte[8192];
                var text = new StringBuilder();
                while (!text.ToString().Contains("\r\n\r\n", StringComparison.Ordinal) && text.Length < 16384)
                {
                    var read = await stream.ReadAsync(buffer, _cts.Token);
                    if (read <= 0) break;
                    text.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }
                var firstLine = text.ToString().Split('\n', 2)[0].TrimEnd('\r');
                var parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2 || parts[0] != "GET") return;
                var target = parts[1];
                string path;
                if (Uri.TryCreate(target, UriKind.Absolute, out var abs)) path = abs.AbsolutePath.TrimStart('/');
                else
                {
                    var q = target.IndexOf('?');
                    path = (q >= 0 ? target[..q] : target).TrimStart('/');
                }
                _requests.AddOrUpdate(path, 1, (_, n) => n + 1);
                Console.WriteLine($"AIA_GET {path}");
                if (path.StartsWith("admin/", StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref _adminPromotions);
                    Volatile.Write(ref _adminState, "PROMOTED:" + path);
                    var promoted = Encoding.ASCII.GetBytes("PROMOTED");
                    var adminHeader = $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {promoted.Length}\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(adminHeader), _cts.Token);
                    await stream.WriteAsync(promoted, _cts.Token);
                    await stream.FlushAsync(_cts.Token);
                    return;
                }
                if (_assets.TryGetValue(path, out var data))
                {
                    var header = $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: {data.Length}\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(header), _cts.Token);
                    await stream.WriteAsync(data, _cts.Token);
                }
                else
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), _cts.Token);
                }
                await stream.FlushAsync(_cts.Token);
            }
            catch { }
        }
    }
    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
        _cts.Dispose();
    }
}
