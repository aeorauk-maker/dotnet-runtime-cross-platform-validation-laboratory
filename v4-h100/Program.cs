// V4-H100 inert synthetic lab: QUIC server vs SslStream server client-certificate AIA downloads.
// Loopback only. No real target, credential, customer data or production system.
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal static class Program
{
    private static readonly byte[] RootSerial = [0x01, 0x02, 0x03, 0x04];
    private static readonly byte[] InterSerial = [0x05, 0x06, 0x07, 0x08];
    private static readonly byte[] ClientSerial = [0x11, 0x12, 0x13, 0x14];
    private static readonly byte[] ServerSerial = [0x21, 0x22, 0x23, 0x24];

    private static async Task<int> Main(string[] args)
    {
        bool optOut = args.Contains("--optout", StringComparer.Ordinal);
        if (optOut)
        {
            AppContext.SetSwitch("System.Net.Security.EnableServerAiaDownloads", true);
        }

        bool hangAia = args.Contains("--hang-aia", StringComparer.Ordinal);

        string arm = "all";
        int armIndex = Array.IndexOf(args, "--arm");
        if (armIndex >= 0 && armIndex + 1 < args.Length) arm = args[armIndex + 1];

        Console.WriteLine($"RUNTIME={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"ARM={arm}");
        Console.WriteLine($"OPT_OUT_SWITCH={optOut}");
        Console.WriteLine($"HANG_AIA={hangAia}");
        Console.WriteLine($"HOME={Environment.GetEnvironmentVariable("HOME")}");
        Console.WriteLine($"PROCESS_ID={Environment.ProcessId}");

        using var aia = new AiaServer();
        aia.Hang = hangAia;
        await aia.StartAsync();
        Console.WriteLine($"AIA_ENDPOINT=http://127.0.0.1:{aia.Port}/ca.der");

        var certs = CreateCerts(aia.Port);
        aia.SetIntermediate(certs.Intermediate.RawData);
        Console.WriteLine($"CERT_ROOT_SHA256={Convert.ToHexString(SHA256.HashData(certs.Root.RawData))}");
        Console.WriteLine($"CERT_INTER_SHA256={Convert.ToHexString(SHA256.HashData(certs.Intermediate.RawData))}");
        Console.WriteLine($"CERT_CLIENT_SHA256={Convert.ToHexString(SHA256.HashData(certs.Client.RawData))}");
        Console.WriteLine($"CERT_SERVER_SHA256={Convert.ToHexString(SHA256.HashData(certs.Server.RawData))}");

        async Task RunQuic(bool sendIntermediate)
        {
            aia.ClearHits();
            var quic = await QuicArmAsync(certs, sendIntermediate);
            Console.WriteLine($"QUIC_ARM={quic}");
            Console.WriteLine($"QUIC_AIA_HITS={aia.HitCount}");
            foreach (var hit in aia.Snapshot()) Console.WriteLine($"QUIC_AIA_HIT={hit}");
        }

        async Task RunSsl()
        {
            aia.ClearHits();
            var ssl = await SslArmAsync(certs);
            Console.WriteLine($"SSL_ARM={ssl}");
            Console.WriteLine($"SSL_AIA_HITS={aia.HitCount}");
            foreach (var hit in aia.Snapshot()) Console.WriteLine($"SSL_AIA_HIT={hit}");
        }

        async Task RunChain(bool downloads)
        {
            aia.ClearHits();
            var chain = await ChainArmAsync(certs, downloads);
            Console.WriteLine($"CHAIN_ARM_DOWNLOADS_{downloads}={chain}");
            Console.WriteLine($"CHAIN_AIA_HITS_{downloads}={aia.HitCount}");
            foreach (var hit in aia.Snapshot()) Console.WriteLine($"CHAIN_AIA_HIT_{downloads}={hit}");
        }

        switch (arm)
        {
            case "quic": await RunQuic(false); break;
            case "quic-complete": await RunQuic(true); break;
            case "ssl": await RunSsl(); break;
            case "chain-on": await RunChain(true); break;
            case "chain-off": await RunChain(false); break;
            default:
                await RunQuic(false);
                await RunSsl();
                await RunChain(true);
                await RunChain(false);
                await RunQuic(true);
                break;
        }

        return 0;
    }

    private static Certs CreateCerts(int aiaPort)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset notBefore = now.AddDays(-1);
        DateTimeOffset notAfter = now.AddDays(30);

        using RSA rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=V4H100 Synthetic Root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        X509Certificate2 root = rootReq.CreateSelfSigned(notBefore, notAfter);

        using RSA interKey = RSA.Create(2048);
        var interReq = new CertificateRequest("CN=V4H100 Synthetic Intermediate", interKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        X509Certificate2 intermediate = interReq.Create(root, notBefore, notAfter, InterSerial);
        intermediate = intermediate.CopyWithPrivateKey(interKey);

        using RSA clientKey = RSA.Create(2048);
        var clientReq = new CertificateRequest("CN=v4h100-client", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        clientReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        clientReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        var clientEku = new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") };
        clientReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(clientEku, false));
        clientReq.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
            ocspUris: null,
            caIssuersUris: new[] { $"http://127.0.0.1:{aiaPort}/ca.der" }));
        X509Certificate2 client = clientReq.Create(intermediate, notBefore, notAfter, ClientSerial);
        client = client.CopyWithPrivateKey(clientKey);

        using RSA serverKey = RSA.Create(2048);
        var serverReq = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        serverReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        serverReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        var serverEku = new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") };
        serverReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(serverEku, false));
        X509Certificate2 server = serverReq.Create(root, notBefore, notAfter, ServerSerial);
        server = server.CopyWithPrivateKey(serverKey);

        return new Certs(root, intermediate, client, server);
    }

    private static async Task<string> QuicArmAsync(Certs certs, bool sendIntermediate)
    {
        bool? observedDisableDownloads = null;
        SslPolicyErrors observedErrors = 0;
        var callbackTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var protocols = new List<SslApplicationProtocol> { new("v4h100") };

        QuicListener? listener = null;
        try
        {
            listener = await QuicListener.ListenAsync(new QuicListenerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                ApplicationProtocols = protocols,
                ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
                {
                    DefaultCloseErrorCode = 0x100,
                    DefaultStreamErrorCode = 0x101,
                    ServerAuthenticationOptions = new SslServerAuthenticationOptions
                    {
                        ApplicationProtocols = protocols,
                        ServerCertificate = certs.Server,
                        ClientCertificateRequired = true,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        RemoteCertificateValidationCallback = (_, _, chain, errors) =>
                        {
                            observedDisableDownloads = chain?.ChainPolicy.DisableCertificateDownloads;
                            observedErrors = errors;
                            callbackTcs.TrySetResult(true);
                            return true;
                        },
                    },
                }),
            });
        }
        catch (Exception ex)
        {
            return $"UNAVAILABLE={ex.GetType().Name}:{ex.Message.Replace('\n', ' ')}";
        }

        await using (listener)
        {
            try
            {
                var acceptTask = listener.AcceptConnectionAsync().AsTask();
                var additional = sendIntermediate ? new X509Certificate2Collection { certs.Intermediate } : null;
                var clientContext = SslStreamCertificateContext.Create(certs.Client, additional, offline: true);

                var sw = System.Diagnostics.Stopwatch.StartNew();
                await using var client = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
                {
                    RemoteEndPoint = listener.LocalEndPoint,
                    DefaultCloseErrorCode = 0x100,
                    DefaultStreamErrorCode = 0x101,
                    ClientAuthenticationOptions = new SslClientAuthenticationOptions
                    {
                        ApplicationProtocols = protocols,
                        ClientCertificateContext = clientContext,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        TargetHost = "localhost",
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    },
                });

                long connectMs = sw.ElapsedMilliseconds;
                await using var server = await acceptTask.WaitAsync(TimeSpan.FromSeconds(90));
                await Task.WhenAny(callbackTcs.Task, Task.Delay(TimeSpan.FromSeconds(90)));
                sw.Stop();

                // Give the local AIA endpoint a moment to record any fetch.
                await Task.Delay(500);
                return $"CALLBACK={callbackTcs.Task.IsCompleted} DISABLE_DOWNLOADS={observedDisableDownloads} ERRORS={observedErrors} CONNECT_ELAPSED_MS={connectMs} TOTAL_ELAPSED_MS={sw.ElapsedMilliseconds}";
            }
            catch (Exception ex)
            {
                return $"ERROR={ex.GetType().Name}:{ex.Message.Replace('\n', ' ')} CALLBACK={callbackTcs.Task.IsCompleted} DISABLE_DOWNLOADS={observedDisableDownloads}";
            }
        }
    }

    private static async Task<string> SslArmAsync(Certs certs)
    {
        bool? observedDisableDownloads = null;
        SslPolicyErrors observedErrors = 0;
        var callbackTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        int port = ((IPEndPoint)tcp.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using Socket socket = await tcp.AcceptSocketAsync();
            using var network = new NetworkStream(socket, ownsSocket: false);
            using var ssl = new SslStream(network, leaveInnerStreamOpen: false, (_, _, chain, errors) =>
            {
                observedDisableDownloads = chain?.ChainPolicy.DisableCertificateDownloads;
                observedErrors = errors;
                callbackTcs.TrySetResult(true);
                return true;
            });
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ApplicationProtocols = new List<SslApplicationProtocol> { new("v4h100") },
                ServerCertificate = certs.Server,
                ClientCertificateRequired = true,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });
            await Task.Delay(100);
            ssl.ShutdownAsync().GetAwaiter().GetResult();
        });

        try
        {
            using var clientTcp = new TcpClient();
            await clientTcp.ConnectAsync(IPAddress.Loopback, port);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var sslClient = new SslStream(clientTcp.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
            var clientContext = SslStreamCertificateContext.Create(certs.Client, additionalCertificates: null, offline: true);
            await sslClient.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                ApplicationProtocols = new List<SslApplicationProtocol> { new("v4h100") },
                TargetHost = "localhost",
                ClientCertificateContext = clientContext,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });
            await Task.WhenAny(callbackTcs.Task, Task.Delay(TimeSpan.FromSeconds(90)));
            await serverTask.WaitAsync(TimeSpan.FromSeconds(90));
            sw.Stop();
            await Task.Delay(500);
            return $"CALLBACK={callbackTcs.Task.IsCompleted} DISABLE_DOWNLOADS={observedDisableDownloads} ERRORS={observedErrors} TOTAL_ELAPSED_MS={sw.ElapsedMilliseconds}";
        }
        catch (Exception ex)
        {
            return $"ERROR={ex.GetType().Name}:{ex.Message.Replace('\n', ' ')} CALLBACK={callbackTcs.Task.IsCompleted} DISABLE_DOWNLOADS={observedDisableDownloads}";
        }
        finally
        {
            tcp.Stop();
        }
    }

    private static async Task<string> ChainArmAsync(Certs certs, bool disableDownloads)
    {
        await Task.Yield();
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = disableDownloads;
        bool ok;
        try
        {
            ok = chain.Build(certs.Client);
        }
        catch (Exception ex)
        {
            return $"ERROR={ex.GetType().Name}:{ex.Message.Replace('\n', ' ')}";
        }
        string statuses = string.Join(",", chain.ChainStatus.Select(x => x.Status.ToString()));
        return $"BUILD={ok} DISABLE_DOWNLOADS={chain.ChainPolicy.DisableCertificateDownloads} ELEMENTS={chain.ChainElements.Count} STATUSES={statuses}";
    }

    private sealed record Certs(X509Certificate2 Root, X509Certificate2 Intermediate, X509Certificate2 Client, X509Certificate2 Server);
}

internal sealed class AiaServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly List<string> _hits = new();
    private readonly object _gate = new();
    private byte[]? _intermediateDer;
    public int Port { get; private set; }
    public bool Hang { get; set; }
    public int HitCount { get { lock (_gate) return _hits.Count; } }

    public async Task StartAsync()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        Port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        _listener.Prefixes.Add($"http://127.0.0.1:{Port}/");
        _listener.Start();
        _ = Task.Run(LoopAsync);
        await Task.CompletedTask;
    }

    public void SetIntermediate(byte[] der) => _intermediateDer = der;
    public void ClearHits() { lock (_gate) _hits.Clear(); }
    public string[] Snapshot() { lock (_gate) return _hits.ToArray(); }

    private async Task LoopAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync(); }
            catch { break; }
            try
            {
                string path = ctx.Request.Url?.AbsolutePath ?? "";
                lock (_gate)
                {
                    _hits.Add($"{DateTime.UtcNow:O} {ctx.Request.HttpMethod} {path}");
                }
                if (Hang && path == "/ca.der")
                {
                    // Do-not-respond arm: hold the connection open so the caller's URL-retrieval timeout is exercised.
                    await Task.Delay(TimeSpan.FromMinutes(5));
                    try { ctx.Response.Abort(); } catch { }
                    continue;
                }
                if (path == "/ca.der" && _intermediateDer is not null)
                {
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/pkix-cert";
                    await ctx.Response.OutputStream.WriteAsync(_intermediateDer);
                }
                else
                {
                    ctx.Response.StatusCode = 404;
                }
                ctx.Response.Close();
            }
            catch
            {
                try { ctx.Response.Abort(); } catch { }
            }
        }
    }

    public void Dispose()
    {
        try { _listener.Stop(); _listener.Close(); } catch { }
    }
}
