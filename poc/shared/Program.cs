// H11-G — QUIC server mTLS trust probe (inert).
//
// Question: on the shipped .NET trains, does System.Net.Quic's server-side CLIENT
// certificate validation honour the trust list the application configured, exactly
// as SslStream does on the same build?
//
//   mode "no-store": CertificateChainPolicy=CustomRootTrust[RootA] arms (A/B) and
//                    SslStreamCertificateContext.Trust=RootA arms (A only). No system
//                    trust mutation.
//   mode "store"   : installs RootB into CurrentUser\Root (ephemeral runner, removed in
//                    finally), then measures whether a client cert chained to RootB is
//                    accepted by (i) a QUIC server with no trust config (control) and
//                    (ii) a QUIC server whose ServerCertificateContext.Trust is RootA
//                    (the SslStream-mirroring decision). SslStream is the sibling guard.
//
// Every certificate is generated in-process (2048-bit RSA, 30 days, CN probe.local SAN);
// nothing leaves the runner. Output is a set of ARM lines + SUMMARY.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

internal static class Program
{
    private const string Host = "probe.local";
    private const string PfxPassword = "g11-inert";
    private static readonly SslApplicationProtocol Alpn = new("h11g-trust");
    private static readonly TimeSpan ArmTimeout = TimeSpan.FromSeconds(20);

    private static async Task<int> Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "no-store";
        Console.WriteLine($"MODE={mode}");
        Console.WriteLine($"FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"RUNTIME={Environment.Version}");
        Console.WriteLine($"OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"ARCH={RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"QUIC_SUPPORTED={QuicConnection.IsSupported}");
        Console.WriteLine($"QUIC_ASM={typeof(QuicConnection).Assembly.Location}");
        Console.WriteLine($"QUIC_SHA256={Sha256File(typeof(QuicConnection).Assembly.Location)}");
        Console.WriteLine($"SSL_ASM={typeof(SslStream).Assembly.Location}");
        Console.WriteLine($"SSL_SHA256={Sha256File(typeof(SslStream).Assembly.Location)}");

        if (!QuicConnection.IsSupported)
        {
            Console.WriteLine("VERDICT=BLOCKED-CAPABILITY (QuicConnection.IsSupported=False)");
            return 0;
        }

        using var pki = new Pki();
        Console.WriteLine($"PKI RootA={pki.RootA.Thumbprint} RootB={pki.RootB.Thumbprint} Server={pki.Server.Thumbprint} ClientA={pki.ClientA.Thumbprint} ClientB={pki.ClientB.Thumbprint}");

        try
        {
            if (mode == "no-store")
            {
                await ArmAsync("Q-POLICY-A", ServerKind.Quic, TrustMode.PolicyRootA, pki.ClientA, pki);
                await ArmAsync("Q-POLICY-B", ServerKind.Quic, TrustMode.PolicyRootA, pki.ClientB, pki);
                await ArmAsync("S-POLICY-A", ServerKind.SslStream, TrustMode.PolicyRootA, pki.ClientA, pki);
                await ArmAsync("S-POLICY-B", ServerKind.SslStream, TrustMode.PolicyRootA, pki.ClientB, pki);
                await ArmAsync("Q-CTX-A", ServerKind.Quic, TrustMode.ContextRootA, pki.ClientA, pki);
                await ArmAsync("S-CTX-A", ServerKind.SslStream, TrustMode.ContextRootA, pki.ClientA, pki);
            }
            else if (mode == "store")
            {
                bool installed = TryInstallRootB(pki.RootB);
                Console.WriteLine($"ROOTB_SYSTEM_TRUSTED={installed}");
                if (!installed)
                {
                    Console.WriteLine("VERDICT=PARTIAL (system root unavailable; store arms skipped)");
                    return 0;
                }

                await ArmAsync("Q-SYSTEM-B", ServerKind.Quic, TrustMode.None, pki.ClientB, pki);
                await ArmAsync("S-SYSTEM-B", ServerKind.SslStream, TrustMode.None, pki.ClientB, pki);
                await ArmAsync("Q-CTX-B", ServerKind.Quic, TrustMode.ContextRootA, pki.ClientB, pki);
                await ArmAsync("S-CTX-B", ServerKind.SslStream, TrustMode.ContextRootA, pki.ClientB, pki);
            }
            else
            {
                Console.WriteLine($"VERDICT=ARG-ERROR (unknown mode '{mode}')");
                return 2;
            }
        }
        finally
        {
            if (mode == "store")
            {
                Console.WriteLine($"ROOTB_REMOVED={RemoveRootB(pki.RootB)}");
            }
        }

        return 0;
    }

    private static async Task ArmAsync(string name, ServerKind kind, TrustMode trust, X509Certificate2 clientCert, Pki pki)
    {
        // Fresh cert objects per arm: they are disposable and the platform may touch keys.
        using var serverCert = X509CertificateLoader.LoadPkcs12(pki.ServerPfx, PfxPassword,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        using var client = X509CertificateLoader.LoadPkcs12(clientCert.Export(X509ContentType.Pkcs12, PfxPassword), PfxPassword,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        using var cts = new CancellationTokenSource(ArmTimeout);

        string server = "?";
        string clientResult = "?";
        try
        {
            SslServerAuthenticationOptions serverOptions = BuildServerOptions(serverCert, trust, pki);
            SslClientAuthenticationOptions clientOptions = BuildClientOptions(client);

            (server, clientResult) = kind == ServerKind.Quic
                ? await RunQuicAsync(serverOptions, clientOptions, cts.Token).ConfigureAwait(false)
                : await RunSslStreamAsync(serverOptions, clientOptions, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            server = $"ERROR {ex.GetType().Name}: {OneLine(ex.Message)}";
        }

        Console.WriteLine($"ARM {name} SRV={server} CLI={clientResult}");
        Console.Out.Flush();
    }

    private static SslServerAuthenticationOptions BuildServerOptions(X509Certificate2 serverCert, TrustMode trust, Pki pki)
    {
        var options = new SslServerAuthenticationOptions
        {
            ClientCertificateRequired = true,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = new List<SslApplicationProtocol> { Alpn },
        };

        switch (trust)
        {
            case TrustMode.PolicyRootA:
            {
                var policy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck,
                };
                policy.CustomTrustStore.Add(pki.RootA);
                options.CertificateChainPolicy = policy;
                options.ServerCertificate = serverCert;
                break;
            }
            case TrustMode.ContextRootA:
            {
                options.ServerCertificateContext = SslStreamCertificateContext.Create(
                    serverCert, additionalCertificates: null, offline: true,
                    trust: SslCertificateTrust.CreateForX509Collection(pki.TrustA));
                break;
            }
            default:
                options.ServerCertificate = serverCert;
                break;
        }

        return options;
    }

    private static SslClientAuthenticationOptions BuildClientOptions(X509Certificate2 clientCert)
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = Host,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = new List<SslApplicationProtocol> { Alpn },
            RemoteCertificateValidationCallback = static (_, _, _, _) => true,
        };
        options.ClientCertificates = new X509CertificateCollection { clientCert };
        options.LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCert;
        return options;
    }

    private static async Task<(string Server, string Client)> RunSslStreamAsync(
        SslServerAuthenticationOptions serverOptions,
        SslClientAuthenticationOptions clientOptions,
        CancellationToken ct)
    {
        string serverResult = "?";
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient tcp = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(serverOptions, ct).ConfigureAwait(false);
                serverResult = $"ACCEPT cert={Describe(ssl.RemoteCertificate)}";
                await Task.Delay(200, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                serverResult = $"DENY {ex.GetType().Name}: {OneLine(ex.Message)}";
            }
        }, ct);

        string clientResult;
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
            await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(clientOptions, ct).ConfigureAwait(false);
            clientResult = "ACCEPT";
            await Task.Delay(250, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            clientResult = $"DENY {ex.GetType().Name}: {OneLine(ex.Message)}";
        }

        try { await serverTask.WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); } catch { }
        listener.Stop();
        return (serverResult, clientResult);
    }

    private static async Task<(string Server, string Client)> RunQuicAsync(
        SslServerAuthenticationOptions serverOptions,
        SslClientAuthenticationOptions clientOptions,
        CancellationToken ct)
    {
        string serverResult = "?";
        await using QuicListener listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = new List<SslApplicationProtocol> { Alpn },
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                ServerAuthenticationOptions = serverOptions,
                MaxInboundBidirectionalStreams = 1,
                MaxInboundUnidirectionalStreams = 0,
                IdleTimeout = TimeSpan.FromSeconds(10),
                HandshakeTimeout = TimeSpan.FromSeconds(10),
            }),
        }, ct).ConfigureAwait(false);

        Task serverTask = Task.Run(async () =>
        {
            try
            {
                await using QuicConnection connection = await listener.AcceptConnectionAsync(ct).ConfigureAwait(false);
                serverResult = $"ACCEPT cert={Describe(connection.RemoteCertificate)}";
                await Task.Delay(300, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                serverResult = $"DENY {ex.GetType().Name}: {OneLine(ex.Message)}";
            }
        }, ct);

        string clientResult;
        try
        {
            await using QuicConnection connection = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
            {
                RemoteEndPoint = listener.LocalEndPoint,
                ClientAuthenticationOptions = clientOptions,
                IdleTimeout = TimeSpan.FromSeconds(10),
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                MaxInboundBidirectionalStreams = 0,
                MaxInboundUnidirectionalStreams = 0,
            }, ct).ConfigureAwait(false);
            clientResult = $"ACCEPT alpn={connection.NegotiatedApplicationProtocol}";
            await Task.Delay(250, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            clientResult = $"DENY {ex.GetType().Name}: {OneLine(ex.Message)}";
        }

        try { await serverTask.WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); } catch { }
        return (serverResult, clientResult);
    }

    private static string Describe(X509Certificate? certificate)
        => certificate is null ? "null" : OneLine(certificate.Subject);

    private static string OneLine(string text)
        => text.Replace('\r', ' ').Replace('\n', ' ').Trim();

    private static string Sha256File(string path)
    {
        try
        {
            using FileStream stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex)
        {
            return $"unavailable({ex.GetType().Name})";
        }
    }

    private static bool TryInstallRootB(X509Certificate2 rootB)
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            using var publicOnly = X509CertificateLoader.LoadCertificate(rootB.RawData);
            store.Add(publicOnly);
            X509Certificate2Collection found = store.Certificates.Find(X509FindType.FindByThumbprint, rootB.Thumbprint, validOnly: false);
            return found.Count > 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ROOTB_INSTALL_ERROR={ex.GetType().Name}: {OneLine(ex.Message)}");
            return false;
        }
    }

    private static bool RemoveRootB(X509Certificate2 rootB)
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            X509Certificate2Collection found = store.Certificates.Find(X509FindType.FindByThumbprint, rootB.Thumbprint, validOnly: false);
            foreach (X509Certificate2 certificate in found)
            {
                store.Remove(certificate);
            }
            X509Certificate2Collection after = store.Certificates.Find(X509FindType.FindByThumbprint, rootB.Thumbprint, validOnly: false);
            return after.Count == 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ROOTB_REMOVE_ERROR={ex.GetType().Name}: {OneLine(ex.Message)}");
            return false;
        }
    }

    private enum ServerKind { Quic, SslStream }
    private enum TrustMode { None, PolicyRootA, ContextRootA }

    private sealed class Pki : IDisposable
    {
        public X509Certificate2 RootA { get; }
        public X509Certificate2 RootB { get; }
        public X509Certificate2 Server { get; }
        public X509Certificate2 ClientA { get; }
        public X509Certificate2 ClientB { get; }
        public byte[] ServerPfx { get; }
        public X509Certificate2Collection TrustA { get; }

        public Pki()
        {
            RootA = MakeRoot("G11 Root A");
            RootB = MakeRoot("G11 Root B");
            Server = MakeLeaf("probe.local", RootA, serverAuth: true);
            ClientA = MakeLeaf("client-a.probe.local", RootA, serverAuth: false);
            ClientB = MakeLeaf("client-b.probe.local", RootB, serverAuth: false);
            ServerPfx = Server.Export(X509ContentType.Pkcs12, PfxPassword);
            TrustA = new X509Certificate2Collection { RootA };
        }

        public void Dispose()
        {
            RootA.Dispose();
            RootB.Dispose();
            Server.Dispose();
            ClientA.Dispose();
            ClientB.Dispose();
        }

        private static X509Certificate2 MakeRoot(string commonName)
        {
            using RSA rsa = RSA.Create(2048);
            var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
            using X509Certificate2 selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            return Reload(selfSigned);
        }

        private static X509Certificate2 MakeLeaf(string commonName, X509Certificate2 issuer, bool serverAuth)
        {
            using RSA rsa = RSA.Create(2048);
            var request = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
            var usages = new OidCollection { new Oid(serverAuth ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") };
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, critical: true));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(Host);
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

            byte[] serial = RandomNumberGenerator.GetBytes(8);
            serial[0] &= 0x7F; // positive serial
            using X509Certificate2 issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
            using X509Certificate2 withKey = issued.CopyWithPrivateKey(rsa);
            return Reload(withKey);
        }

        private static X509Certificate2 Reload(X509Certificate2 certificate)
        {
            byte[] pfx = certificate.Export(X509ContentType.Pkcs12, PfxPassword);
            return X509CertificateLoader.LoadPkcs12(pfx, PfxPassword,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
        }
    }
}
